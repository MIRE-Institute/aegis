//! Loopback HTTP. Private keys are not accepted. Admin routes require the
//! bearer token stored in `rpc.token`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;

use aegis_primitives::{hex_decode, HashPair};

use crate::node::{Hub, MineRequest, Seed};
use crate::NetError;

#[derive(Serialize)]
struct StatusBody {
    storage_ready: bool,
    build_revision: &'static str,
    height: u64,
    tip: String,
    work: String,
    peers: usize,
    synced: bool,
    sync_state: String,
    mempool_txs: usize,
    mempool_bytes: usize,
    invalid_txs: u64,
    invalid_blocks: u64,
    rejected_hellos: u64,
    pending_handshakes: usize,
    handshake_rejections_source: u64,
    handshake_rejections_capacity: u64,
    peer_disconnects: u64,
    timeouts: u64,
    tls_errors: u64,
    malformed_frames: u64,
    peer_violations: u64,
    violation_frame_rate: u64,
    violation_unexpected: u64,
    violation_transition: u64,
    violation_decode: u64,
    violation_other: u64,
    protocol_violations: u64,
    bad_frames: u64,
    paused: bool,
    peer_id: String,
    state: String,
    time: u64,
}

#[derive(Serialize)]
struct AccountBody {
    balance_atomic: String,
    nonce: u64,
}

#[derive(Serialize)]
struct BlockBody {
    height: u64,
    previous: String,
    time: u64,
}

fn base_routes() -> Router<Arc<Hub>> {
    Router::new()
        .route("/health", get(health))
        .route("/status", get(status))
        .route("/account/{id}", get(account))
        .route("/account/{id}/nonce/{nonce}", get(nonce_receipt))
        .route("/block/{id}", get(block))
        .route("/tx", post(submit_tx))
        .route("/tx/{id}", get(transaction_receipt))
}

pub fn public_router(hub: Arc<Hub>) -> Router {
    base_routes()
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
        .with_state(hub)
}

pub fn admin_router(hub: Arc<Hub>) -> Router {
    base_routes()
        .route("/metrics", get(metrics))
        .route("/admin/mine", post(mine))
        .route("/admin/pause", post(pause))
        .route("/admin/resume", post(resume))
        .route("/admin/partition", post(partition))
        .route("/admin/seed", post(add_seed))
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
        .with_state(hub)
}

async fn health(State(hub): State<Arc<Hub>>) -> Result<(StatusCode, String), StatusCode> {
    if !hub.allow_public() {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let view = hub.status().await;
    Ok((
        if view.storage_ready {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        format!(
        "{{\"ok\":{},\"storage_ready\":{},\"height\":{},\"synced\":{},\"sync_state\":\"{}\"}}\n",
        view.storage_ready,
        view.storage_ready,
        view.height,
        view.synced,
        view.sync_state.as_str()
    ),
    ))
}

async fn metrics(State(hub): State<Arc<Hub>>) -> Result<String, StatusCode> {
    let view = hub.status().await;
    let synced = u8::from(view.synced);
    let storage_ready = u8::from(view.storage_ready);
    let sync_code = match view.sync_state {
        crate::node::SyncState::StorageFault => 3,
        crate::node::SyncState::Isolated => 0,
        crate::node::SyncState::CatchingUp => 1,
        crate::node::SyncState::Synchronized => 2,
    };
    let paused = u8::from(view.paused);
    Ok(format!(
        "# HELP aegis_storage_ready 0 after uncertain persistence; restart required.\n\
         # TYPE aegis_storage_ready gauge\n\
         aegis_storage_ready {storage_ready}\n\
         # HELP aegis_chain_height Last acknowledged in-memory chain height.\n\
         # TYPE aegis_chain_height gauge\n\
         aegis_chain_height {height}\n\
         # HELP aegis_peers Connected peers.\n\
         # TYPE aegis_peers gauge\n\
         aegis_peers {peers}\n\
         # HELP aegis_synced 1 when a peer is connected and none advertises a better tip.\n\
         # TYPE aegis_synced gauge\n\
         aegis_synced {synced}\n\
         # HELP aegis_sync_state 0 isolated, 1 catching_up, 2 synchronized, 3 storage_fault.\n\
         # TYPE aegis_sync_state gauge\n\
         aegis_sync_state {sync_code}\n\
         # HELP aegis_paused 1 when the process is not dialing.\n\
         # TYPE aegis_paused gauge\n\
         aegis_paused {paused}\n\
         # HELP aegis_mempool_txs Transactions in the local pool.\n\
         # TYPE aegis_mempool_txs gauge\n\
         aegis_mempool_txs {txs}\n\
         # HELP aegis_peer_disconnects Clean closes and resets.\n\
         # TYPE aegis_peer_disconnects counter\n\
         aegis_peer_disconnects {disconnects}\n\
         # HELP aegis_pending_handshakes Unauthenticated inbound and outbound reservations.\n\
         # TYPE aegis_pending_handshakes gauge\n\
         aegis_pending_handshakes {pending_handshakes}\n\
         # HELP aegis_handshake_rejections_source Pending reservations refused by source limit.\n\
         # TYPE aegis_handshake_rejections_source counter\n\
         aegis_handshake_rejections_source {handshake_source}\n\
         # HELP aegis_handshake_rejections_capacity Pending reservations refused by capacity limit.\n\
         # TYPE aegis_handshake_rejections_capacity counter\n\
         aegis_handshake_rejections_capacity {handshake_capacity}\n\
         # HELP aegis_timeouts Handshake, write, and sync-request timeouts.\n\
         # TYPE aegis_timeouts counter\n\
         aegis_timeouts {timeouts}\n\
         # HELP aegis_tls_errors TLS handshake or record failures.\n\
         # TYPE aegis_tls_errors counter\n\
         aegis_tls_errors {tls}\n\
         # HELP aegis_malformed_frames Illegal lengths and undecodable frames.\n\
         # TYPE aegis_malformed_frames counter\n\
         aegis_malformed_frames {malformed}\n\
         # HELP aegis_peer_violations Authenticated peer frames this process rejected.\n\
         # TYPE aegis_peer_violations counter\n\
         aegis_peer_violations {peer_violations}\n\
         # HELP aegis_violation_frame_rate Gossip or transactions over the per-second cap.\n\
         # TYPE aegis_violation_frame_rate counter\n\
         aegis_violation_frame_rate {frame_rate}\n\
         # HELP aegis_violation_unexpected Header, block, or pong with no matching request.\n\
         # TYPE aegis_violation_unexpected counter\n\
         aegis_violation_unexpected {unexpected}\n\
         # HELP aegis_violation_transition Header batch that was not a legal extension.\n\
         # TYPE aegis_violation_transition counter\n\
         aegis_violation_transition {transition}\n\
         # HELP aegis_violation_decode Frame bytes that were not a message.\n\
         # TYPE aegis_violation_decode counter\n\
         aegis_violation_decode {decode}\n\
         # HELP aegis_violation_other Authenticated rejection that is none of the named reasons.\n\
         # TYPE aegis_violation_other counter\n\
         aegis_violation_other {other}\n\
         # HELP aegis_protocol_violations Sum of malformed frames and authenticated peer violations.\n\
         # TYPE aegis_protocol_violations counter\n\
         aegis_protocol_violations {violations}\n\
         # HELP aegis_invalid_blocks Blocks rejected by consensus.\n\
         # TYPE aegis_invalid_blocks counter\n\
         aegis_invalid_blocks {blocks}\n\
         # HELP aegis_rejected_hellos Hellos that failed authentication.\n\
         # TYPE aegis_rejected_hellos counter\n\
         aegis_rejected_hellos {hellos}\n",
        height = view.height,
        peers = view.peers,
        txs = view.mempool_txs,
        disconnects = view.peer_disconnects,
        pending_handshakes = view.pending_handshakes,
        handshake_source = view.handshake_rejections_source,
        handshake_capacity = view.handshake_rejections_capacity,
        timeouts = view.timeouts,
        tls = view.tls_errors,
        malformed = view.malformed_frames,
        peer_violations = view.peer_violations,
        frame_rate = view.violation_frame_rate,
        unexpected = view.violation_unexpected,
        transition = view.violation_transition,
        decode = view.violation_decode,
        other = view.violation_other,
        sync_code = sync_code,
        violations = view.protocol_violations,
        blocks = view.invalid_blocks,
        hellos = view.rejected_hellos,
    ))
}

async fn status(State(hub): State<Arc<Hub>>) -> Result<Json<StatusBody>, StatusCode> {
    if !hub.allow_public() {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let view = hub.status().await;
    Ok(Json(StatusBody {
        storage_ready: view.storage_ready,
        build_revision: option_env!("AEGIS_BUILD_COMMIT").unwrap_or("unrecorded"),
        height: view.height,
        tip: view.tip,
        work: view.work,
        peers: view.peers,
        synced: view.synced,
        sync_state: view.sync_state.as_str().to_string(),
        mempool_txs: view.mempool_txs,
        mempool_bytes: view.mempool_bytes,
        invalid_txs: view.invalid_txs,
        invalid_blocks: view.invalid_blocks,
        rejected_hellos: view.rejected_hellos,
        pending_handshakes: view.pending_handshakes,
        handshake_rejections_source: view.handshake_rejections_source,
        handshake_rejections_capacity: view.handshake_rejections_capacity,
        peer_disconnects: view.peer_disconnects,
        timeouts: view.timeouts,
        tls_errors: view.tls_errors,
        malformed_frames: view.malformed_frames,
        peer_violations: view.peer_violations,
        violation_frame_rate: view.violation_frame_rate,
        violation_unexpected: view.violation_unexpected,
        violation_transition: view.violation_transition,
        violation_decode: view.violation_decode,
        violation_other: view.violation_other,
        protocol_violations: view.protocol_violations,
        bad_frames: view.bad_frames,
        paused: view.paused,
        peer_id: view.peer_id,
        state: view.state,
        time: view.time,
    }))
}

async fn block(
    State(hub): State<Arc<Hub>>,
    Path(id): Path<String>,
) -> Result<Json<BlockBody>, StatusCode> {
    if !hub.allow_public() {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let id = parse_peer_id(&id).map_err(|_| StatusCode::BAD_REQUEST)?;
    let Some((height, previous, time)) = hub
        .block(id)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    else {
        return Err(StatusCode::NOT_FOUND);
    };
    Ok(Json(BlockBody {
        height,
        previous: previous.to_string(),
        time,
    }))
}

async fn account(
    State(hub): State<Arc<Hub>>,
    Path(id): Path<String>,
) -> Result<Json<AccountBody>, StatusCode> {
    if !hub.allow_public() {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let id = parse_peer_id(&id).map_err(|_| StatusCode::BAD_REQUEST)?;
    let Some((balance, nonce)) = hub
        .account(id)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    else {
        return Err(StatusCode::NOT_FOUND);
    };
    Ok(Json(AccountBody {
        balance_atomic: balance.to_string(),
        nonce,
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
        Err(crate::mempool::Reject::StorageUnavailable) => Ok((StatusCode::SERVICE_UNAVAILABLE,
            "pending admission unavailable or uncertain; preserve original signed bytes and restart after repair\n".to_string())),
        Err(_) => Ok((StatusCode::UNPROCESSABLE_ENTITY, "rejected\n".to_string())),
    }
}

async fn transaction_receipt(
    State(hub): State<Arc<Hub>>,
    Path(id): Path<String>,
) -> Result<Json<crate::receipts::Receipt>, StatusCode> {
    if !hub.allow_public() {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let id = parse_peer_id(&id).map_err(|_| StatusCode::BAD_REQUEST)?;
    hub.transaction_receipt(id)
        .await
        .map(Json)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

async fn nonce_receipt(
    State(hub): State<Arc<Hub>>,
    Path((id, nonce)): Path<(String, String)>,
) -> Result<Json<crate::receipts::NonceReceipt>, StatusCode> {
    if !hub.allow_public() {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let id = parse_peer_id(&id).map_err(|_| StatusCode::BAD_REQUEST)?;
    if nonce.is_empty()
        || !nonce.bytes().all(|b| b.is_ascii_digit())
        || (nonce.len() > 1 && nonce.starts_with('0'))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let nonce = nonce.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
    hub.nonce_receipt(id, nonce)
        .await
        .map(Json)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

async fn mine(
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, String), StatusCode> {
    authorize(&hub, &headers)?;
    let request = parse_mine(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    match hub.mine_with(request).await {
        Ok(text) => Ok((StatusCode::OK, text)),
        Err(NetError::PendingStorage(err)) => Ok((
            StatusCode::SERVICE_UNAVAILABLE,
            format!("error: pending commit uncertain; restart required: {err}\n"),
        )),
        Err(NetError::Chain(err)) if err.is_storage_failure() => {
            Ok((StatusCode::SERVICE_UNAVAILABLE, format!("error: {err}\n")))
        }
        Err(err) => Ok((StatusCode::OK, format!("error: {err}\n"))),
    }
}

async fn partition(
    State(hub): State<Arc<Hub>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<String, StatusCode> {
    authorize(&hub, &headers)?;
    let text = std::str::from_utf8(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut peers = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        peers.push(parse_peer_id(line).map_err(|_| StatusCode::BAD_REQUEST)?);
    }
    let count = peers.len();
    if count == 0 {
        hub.set_partition(None).await;
        Ok("partition cleared\n".to_string())
    } else {
        hub.set_partition(Some(peers)).await;
        Ok(format!("partition {count}\n"))
    }
}

fn parse_mine(body: &[u8]) -> Result<MineRequest, NetError> {
    if body.is_empty() {
        return Ok(MineRequest::default());
    }
    let text = std::str::from_utf8(body).map_err(|_| NetError::Msg("mine request"))?;
    let mut request = MineRequest::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once(' ') else {
            return Err(NetError::Msg("mine request"));
        };
        match key {
            "nonce" => {
                request.nonce_start = value.parse().map_err(|_| NetError::Msg("mine request"))?;
            }
            "timestamp" => {
                request.timestamp = Some(value.parse().map_err(|_| NetError::Msg("mine request"))?);
            }
            "parent" => request.parent = Some(parse_peer_id(value)?),
            _ => return Err(NetError::Msg("mine request")),
        }
    }
    Ok(request)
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
    if !hub.set_paused(false).await {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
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
    let hold = text.lines().any(|line| line.trim() == "hold");
    hub.add_seed(seed, !hold)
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
