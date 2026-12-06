//! Loopback HTTP. Private keys are not accepted. Admin routes require the
//! bearer token stored in `rpc.token`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;

use aegis_primitives::{hex_decode, HashPair};

use crate::node::{Hub, Seed};
use crate::NetError;

#[derive(Serialize)]
struct StatusBody {
    height: u64,
    tip: String,
    work: String,
    peers: usize,
    synced: bool,
    mempool_txs: usize,
    mempool_bytes: usize,
    invalid_txs: u64,
    invalid_blocks: u64,
    rejected_hellos: u64,
    bad_frames: u64,
    paused: bool,
    peer_id: String,
}

pub fn router(hub: Arc<Hub>) -> Router {
    Router::new()
        .route("/status", get(status))
        .route("/tx", post(submit_tx))
        .route("/admin/mine", post(mine))
        .route("/admin/pause", post(pause))
        .route("/admin/resume", post(resume))
        .route("/admin/seed", post(add_seed))
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
        .with_state(hub)
}

async fn status(State(hub): State<Arc<Hub>>) -> Result<Json<StatusBody>, StatusCode> {
    if !hub.allow_public() {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let view = hub.status().await;
    Ok(Json(StatusBody {
        height: view.height,
        tip: view.tip,
        work: view.work,
        peers: view.peers,
        synced: view.synced,
        mempool_txs: view.mempool_txs,
        mempool_bytes: view.mempool_bytes,
        invalid_txs: view.invalid_txs,
        invalid_blocks: view.invalid_blocks,
        rejected_hellos: view.rejected_hellos,
        bad_frames: view.bad_frames,
        paused: view.paused,
        peer_id: view.peer_id,
    }))
}

async fn submit_tx(
    State(hub): State<Arc<Hub>>,
    body: Bytes,
) -> Result<(StatusCode, String), StatusCode> {
    if !hub.allow_public() {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    match hub.submit_tx(&body).await {
        Ok(id) => Ok((StatusCode::OK, format!("accepted {id}\n"))),
        Err(crate::mempool::Reject::Full) => Err(StatusCode::TOO_MANY_REQUESTS),
        Err(_) => Ok((StatusCode::UNPROCESSABLE_ENTITY, "rejected\n".to_string())),
    }
}

async fn mine(State(hub): State<Arc<Hub>>, headers: HeaderMap) -> Result<String, StatusCode> {
    authorize(&hub, &headers)?;
    match hub.mine_once().await {
        Ok(text) => Ok(text),
        Err(err) => Ok(format!("error: {err}\n")),
    }
}

async fn pause(
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
) -> Result<&'static str, StatusCode> {
    authorize(&hub, &headers)?;
    hub.set_paused(true).await;
    Ok("paused\n")
}

async fn resume(
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
) -> Result<&'static str, StatusCode> {
    authorize(&hub, &headers)?;
    hub.set_paused(false).await;
    Ok("resumed\n")
}

async fn add_seed(
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<String, StatusCode> {
    authorize(&hub, &headers)?;
    let text = std::str::from_utf8(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let seed = parse_seed(text).map_err(|_| StatusCode::BAD_REQUEST)?;
    hub.add_seed(seed)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok("ok\n".to_string())
}

pub fn parse_seed(text: &str) -> Result<Seed, NetError> {
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    let addr = lines.next().ok_or(NetError::Msg("seed address"))?;
    let peer_hex = lines.next().ok_or(NetError::Msg("seed peer id"))?;
    let cert_hex = lines.next().ok_or(NetError::Msg("seed certificate"))?;
    let (host, port) = split_host_port(addr).ok_or(NetError::Msg("seed address"))?;
    let peer_id = parse_peer_id(peer_hex)?;
    let cert_der = hex_decode(cert_hex).map_err(|_| NetError::Msg("seed certificate"))?;
    if cert_der.is_empty() || cert_der.len() > 16 * 1024 {
        return Err(NetError::Msg("seed certificate"));
    }
    Ok(Seed {
        host: host.to_string(),
        port,
        peer_id,
        cert_der,
    })
}

pub fn split_host_port(text: &str) -> Option<(&str, u16)> {
    let (host, port) = text.rsplit_once(':')?;
    if host.is_empty() || host.len() > 255 {
        return None;
    }
    Some((host, port.parse().ok()?))
}

pub fn parse_peer_id(text: &str) -> Result<HashPair, NetError> {
    let bytes = hex_decode(text.trim()).map_err(|_| NetError::Msg("peer id"))?;
    let bytes: [u8; 96] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| NetError::Msg("peer id"))?;
    Ok(HashPair::from_bytes(bytes))
}

fn authorize(hub: &Hub, headers: &HeaderMap) -> Result<(), StatusCode> {
    let Some(value) = headers.get(axum::http::header::AUTHORIZATION) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let Ok(text) = value.to_str() else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let Some(token) = text.strip_prefix("Bearer ") else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    if !constant_eq(token.trim().as_bytes(), hub.token.as_bytes()) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

fn constant_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub struct Limiter {
    hits: Vec<Instant>,
}

impl Limiter {
    pub fn new() -> Self {
        Self { hits: Vec::new() }
    }

    pub fn allow(&mut self, limit: usize) -> bool {
        let now = Instant::now();
        self.hits
            .retain(|hit| now.saturating_duration_since(*hit) < Duration::from_secs(1));
        if self.hits.len() >= limit {
            return false;
        }
        self.hits.push(now);
        true
    }
}
