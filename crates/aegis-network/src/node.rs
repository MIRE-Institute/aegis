//! One devnet process: accept, dial, sync, mine, and serve RPC.
//!
//! `synchronized` means at least one peer is connected and none of them
//! advertises a better tip. A process with no peers is `isolated`. Header
//! batches are bounded. Block bodies are applied through `Chain::ingest`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aegis_chain::{Chain, ChainError, Work};
use aegis_crypto::fill_random;
use aegis_primitives::{hex_encode, HashPair, PROTOCOL_VERSION};
use aegis_state::LedgerState;
use aegis_storage::GENESIS_FILE;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch, Mutex, Notify};
use tokio::time::{sleep, timeout, timeout_at};

use crate::admission::{canonical_ip, Admission, Reservation};
use crate::budget::ServingBudget;
use crate::frame::{
    classify_read, read_frame, write_frame, SessionFault, ViolationReason, MAX_FRAME,
};
use crate::identity::{
    self, ensure_identity, verify_binding, Identity, EXPORTER_LABEL, EXPORTER_LEN,
};
use crate::mempool::{Mempool, Reject};
use crate::message::{decode, encode, parse_header, Hello, Message, HEADER_LEN};
use crate::rpc::{self, Limiter};
use crate::tls::{self, require_hybrid};
use crate::NetError;

const MAX_OUTBOUND: usize = 8;
const MAX_INBOUND: usize = 16;
/// One address may hold at most half of the inbound table. Localhost devnet
/// peers share an address, so the cap stays above a five-node mesh.
const MAX_PER_IP: usize = 8;
const MAX_HEADER_ROUNDS: u32 = 4096;
const MAX_QUEUED_BLOCKS: usize = 256;
const BAN_SCORE: i32 = -40;
const BAN_FOR: Duration = Duration::from_secs(600);
const PUBLIC_RPS: usize = 60;
/// Frames accepted from one connection in one second. Excess is a violation.
const MAX_FRAMES_PER_SEC: u32 = 64;

#[derive(Clone)]
pub struct Seed {
    pub host: String,
    pub port: u16,
    pub peer_id: HashPair,
    pub cert_der: Vec<u8>,
}

pub struct NetConfig {
    pub home: PathBuf,
    pub listen: SocketAddr,
    pub rpc: SocketAddr,
    pub rpc_public: bool,
    /// Loopback only. Admin routes are not served on a public RPC socket.
    pub admin: SocketAddr,
    pub log_json: bool,
    pub seeds: Vec<Seed>,
    pub mine: bool,
    pub mine_interval: Duration,
    pub shutdown: Option<watch::Receiver<bool>>,
    pub bound: Option<oneshot::Sender<Bound>>,
}

pub struct Bound {
    pub listen: SocketAddr,
    pub rpc: SocketAddr,
    pub admin: SocketAddr,
    pub peer_id: HashPair,
}

#[derive(Default)]
pub struct MineRequest {
    pub parent: Option<HashPair>,
    pub timestamp: Option<u64>,
    pub nonce_start: u64,
}

/// What this process can honestly say about the rest of the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncState {
    /// Local persistence is uncertain; a verified restart is required.
    StorageFault,
    /// No authenticated peer is connected.
    Isolated,
    /// A connected peer advertises a better tip.
    CatchingUp,
    /// At least one peer is connected, and none advertises a better tip.
    Synchronized,
}

impl SyncState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StorageFault => "storage_fault",
            Self::Isolated => "isolated",
            Self::CatchingUp => "catching_up",
            Self::Synchronized => "synchronized",
        }
    }
}

pub struct Status {
    pub storage_ready: bool,
    pub height: u64,
    pub tip: String,
    pub work: String,
    pub peers: usize,
    /// True only for [`SyncState::Synchronized`]. An isolated node is not synced.
    pub synced: bool,
    pub sync_state: SyncState,
    pub mempool_txs: usize,
    pub mempool_bytes: usize,
    pub invalid_txs: u64,
    pub invalid_blocks: u64,
    pub rejected_hellos: u64,
    pub pending_handshakes: usize,
    pub handshake_rejections_source: u64,
    pub handshake_rejections_capacity: u64,
    /// Clean closes and resets. Not a timeout and not a TLS failure.
    pub peer_disconnects: u64,
    /// Handshake, write, and block-request timers.
    pub timeouts: u64,
    /// TLS handshake or record failures.
    pub tls_errors: u64,
    /// Illegal lengths and undecodable frames.
    pub malformed_frames: u64,
    /// Authenticated peer sent a frame this process rejected.
    pub peer_violations: u64,
    pub violation_frame_rate: u64,
    pub violation_unexpected: u64,
    pub violation_transition: u64,
    pub violation_decode: u64,
    pub violation_other: u64,
    /// `malformed_frames + peer_violations`. Timeouts and TLS errors are not included.
    pub protocol_violations: u64,
    /// `peer_disconnects + protocol_violations`. Kept so older status readers still parse.
    pub bad_frames: u64,
    pub paused: bool,
    pub peer_id: String,
    pub state: String,
    pub time: u64,
}

struct PeerLink {
    remote: SocketAddr,
    outbound: bool,
    tx: mpsc::Sender<Message>,
    work: Work,
    tip: HashPair,
    height: u64,
}

struct PeerTable {
    connected: BTreeMap<HashPair, PeerLink>,
    scores: BTreeMap<HashPair, i32>,
    banned: BTreeMap<HashPair, Instant>,
    invalid_tx: BTreeMap<HashPair, u32>,
}

impl PeerTable {
    fn new() -> Self {
        Self {
            connected: BTreeMap::new(),
            scores: BTreeMap::new(),
            banned: BTreeMap::new(),
            invalid_tx: BTreeMap::new(),
        }
    }

    fn banned(&self, id: HashPair) -> bool {
        self.banned
            .get(&id)
            .is_some_and(|until| Instant::now() < *until)
    }

    fn penalize(&mut self, id: HashPair, amount: i32) -> bool {
        let score = self.scores.entry(id).or_insert(0);
        *score = score.saturating_sub(amount);
        if *score <= BAN_SCORE {
            self.banned.insert(id, Instant::now() + BAN_FOR);
            self.connected.remove(&id);
            true
        } else {
            false
        }
    }
}

#[derive(Default)]
struct Counters {
    invalid_txs: u64,
    invalid_blocks: u64,
    rejected_hellos: u64,
    peer_disconnects: u64,
    timeouts: u64,
    tls_errors: u64,
    malformed_frames: u64,
    violation_frame_rate: u64,
    violation_unexpected: u64,
    violation_transition: u64,
    violation_decode: u64,
    violation_other: u64,
}

pub struct Hub {
    home: PathBuf,
    chain: Mutex<Chain>,
    pool: Mutex<Mempool>,
    peers: Mutex<PeerTable>,
    seeds: Mutex<Vec<Seed>>,
    /// `None` allows every pinned peer. `Some` is the only set this process will keep.
    allow: Mutex<Option<BTreeSet<HashPair>>>,
    pause: watch::Sender<bool>,
    pause_rx: watch::Receiver<bool>,
    mining: AtomicBool,
    storage_fault: AtomicBool,
    mine_interval: Duration,
    stats: std::sync::Mutex<Counters>,
    identity: Identity,
    pub token: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
    listen_port: AtomicUsize,
    limiter: Mutex<Limiter>,
    shutdown: watch::Receiver<bool>,
    dial_notify: Notify,
    admission: Admission,
}

struct Fetch {
    rounds: u32,
    queued: VecDeque<HashPair>,
    waiting: Option<Instant>,
    /// A `GetHeaders` is outstanding.
    expect_headers: bool,
    /// Block bodies requested and not yet received.
    expect_blocks: u32,
    /// A `Ping` is outstanding.
    expect_pong: bool,
}

struct ChannelBinding {
    peer_cert: Vec<u8>,
    exporter_ours: [u8; EXPORTER_LEN],
    exporter_peer: [u8; EXPORTER_LEN],
}

pub fn peer_identity(home: &Path) -> Result<HashPair, NetError> {
    Ok(ensure_identity(home)?.peer_id())
}

pub fn bootstrap(from: &Path, to: &Path) -> Result<(), NetError> {
    if to.join(aegis_storage::STATE_FILE).exists() {
        return Err(NetError::Msg("destination home already has a ledger"));
    }
    let src = Chain::open(from)?;
    let snapshot = src.genesis_snapshot()?;
    let state = LedgerState::decode(&snapshot).map_err(|err| NetError::Detail(err.to_string()))?;
    let genesis = fs::read(from.join(GENESIS_FILE))?;
    Chain::initialize(to, &genesis, &state)?;
    Ok(())
}

pub fn run_blocking(mut cfg: NetConfig) -> Result<(), NetError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        if cfg.shutdown.is_none() {
            let (tx, rx) = watch::channel(false);
            let ctrl = tx.clone();
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                let _ = ctrl.send(true);
            });
            #[cfg(unix)]
            {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let Ok(mut term) =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    else {
                        return;
                    };
                    let _ = term.recv().await;
                    let _ = tx.send(true);
                });
            }
            #[cfg(not(unix))]
            drop(tx);
            cfg.shutdown = Some(rx);
        }
        run(cfg).await
    })
}

pub fn check_admin_bind(addr: SocketAddr) -> Result<(), NetError> {
    if addr.ip().is_loopback() {
        Ok(())
    } else {
        Err(NetError::Msg("admin RPC must bind to a loopback address"))
    }
}

pub async fn run(cfg: NetConfig) -> Result<(), NetError> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info".parse().unwrap_or_default());
    if cfg.log_json {
        let _ = tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    }
    if !cfg.rpc.ip().is_loopback() && !cfg.rpc_public {
        return Err(NetError::Msg(
            "refusing a non-loopback RPC bind without --rpc-public",
        ));
    }
    check_admin_bind(cfg.admin)?;
    let shutdown = cfg.shutdown.clone().ok_or(NetError::Msg("shutdown"))?;
    let chain = Chain::open(&cfg.home)?;
    let mut pool = Mempool::default();
    pool.reload(&cfg.home, chain.state())?;
    // Reconcile and promote legacy bytes before any listener can acknowledge.
    pool.store(&cfg.home).map_err(NetError::PendingStorage)?;
    let identity = ensure_identity(&cfg.home)?;
    let token = identity::load_token(&cfg.home)?;
    let mut seeds = load_seeds(&cfg.home)?;
    for seed in cfg.seeds {
        if !seeds.iter().any(|have| have.peer_id == seed.peer_id) {
            seeds.push(seed);
        }
    }
    let provider = tls::provider()?;
    let (pause, pause_rx) = watch::channel(false);
    let hub = Arc::new(Hub {
        home: cfg.home.clone(),
        chain: Mutex::new(chain),
        pool: Mutex::new(pool),
        peers: Mutex::new(PeerTable::new()),
        seeds: Mutex::new(seeds),
        allow: Mutex::new(None),
        pause,
        pause_rx,
        mining: AtomicBool::new(cfg.mine),
        storage_fault: AtomicBool::new(false),
        mine_interval: cfg.mine_interval,
        stats: std::sync::Mutex::new(Counters::default()),
        identity,
        token,
        provider,
        listen_port: AtomicUsize::new(cfg.listen.port() as usize),
        limiter: Mutex::new(Limiter::new()),
        shutdown,
        dial_notify: Notify::new(),
        admission: Admission::default(),
    });
    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    let listen_addr = listener.local_addr()?;
    hub.listen_port
        .store(listen_addr.port() as usize, AtomicOrdering::Relaxed);
    let rpc_listener = tokio::net::TcpListener::bind(cfg.rpc).await?;
    let rpc_addr = rpc_listener.local_addr()?;
    let public_rpc = cfg.rpc_public || !rpc_addr.ip().is_loopback();
    let (admin_addr, admin_task) = if public_rpc || cfg.admin != cfg.rpc {
        let admin_listener = tokio::net::TcpListener::bind(cfg.admin).await?;
        let admin_addr = admin_listener.local_addr()?;
        check_admin_bind(admin_addr)?;
        let admin_hub = Arc::clone(&hub);
        let admin_shutdown = hub.shutdown.clone();
        let task = tokio::spawn(async move {
            let app = rpc::admin_router(admin_hub);
            let mut stop = admin_shutdown;
            let _ = axum::serve(admin_listener, app)
                .with_graceful_shutdown(async move {
                    let _ = stop.wait_for(|flag| *flag).await;
                })
                .await;
        });
        (admin_addr, Some(task))
    } else {
        (rpc_addr, None)
    };
    if let Some(bound) = cfg.bound {
        let _ = bound.send(Bound {
            listen: listen_addr,
            rpc: rpc_addr,
            admin: admin_addr,
            peer_id: hub.identity.peer_id(),
        });
    }
    print_banner(&hub, listen_addr, rpc_addr, admin_addr)?;
    let accept = tokio::spawn(accept_loop(Arc::clone(&hub), listener));
    let dial = tokio::spawn(dial_loop(Arc::clone(&hub)));
    let mine = tokio::spawn(mine_loop(Arc::clone(&hub)));
    let rpc_hub = Arc::clone(&hub);
    let rpc_shutdown = hub.shutdown.clone();
    let rpc = tokio::spawn(async move {
        let app = if public_rpc {
            rpc::public_router(rpc_hub)
        } else {
            rpc::admin_router(rpc_hub)
        };
        let mut stop = rpc_shutdown;
        let _ = axum::serve(rpc_listener, app)
            .with_graceful_shutdown(async move {
                let _ = stop.wait_for(|flag| *flag).await;
            })
            .await;
    });
    let mut stop = hub.shutdown.clone();
    let _ = stop.wait_for(|flag| *flag).await;
    accept.abort();
    dial.abort();
    mine.abort();
    rpc.abort();
    if let Some(task) = admin_task {
        task.abort();
    }
    Ok(())
}

fn print_banner(
    hub: &Hub,
    listen: SocketAddr,
    rpc: SocketAddr,
    admin: SocketAddr,
) -> Result<(), NetError> {
    let mut out = std::io::stdout();
    use std::io::Write;
    writeln!(out, "peer_id: {}", hub.identity.peer_id())?;
    writeln!(out, "listen: {listen}")?;
    writeln!(out, "rpc: {rpc}")?;
    writeln!(out, "admin: {admin}")?;
    writeln!(
        out,
        "note: peer transport is TLS 1.3, X25519MLKEM768 only, ML-DSA-65 certificates, plus an fips204 signature over the exporter"
    )?;
    writeln!(
        out,
        "note: devnet proof-of-work target is the maximum; this is not hashpower security and not finality"
    )?;
    writeln!(
        out,
        "note: seeds have no ledger authority; inbound peers must present a pinned certificate"
    )?;
    writeln!(
        out,
        "note: a local operator can rewrite this disk; the easy target does not authenticate it"
    )?;
    out.flush()?;
    Ok(())
}

impl Hub {
    pub fn allow_public(&self) -> bool {
        let Ok(mut limiter) = self.limiter.try_lock() else {
            return false;
        };
        limiter.allow(PUBLIC_RPS)
    }

    pub async fn status(&self) -> Status {
        let chain = self.chain.lock().await;
        let pool = self.pool.lock().await;
        let peers = self.peers.lock().await;
        let stats = self.stats.lock().unwrap_or_else(|err| err.into_inner());
        let paused = *self.pause_rx.borrow();
        let connected = peers.connected.len();
        let ahead = peers
            .connected
            .values()
            .any(|peer| chain.prefers(peer.work, peer.tip));
        let storage_ready = chain.storage_ready() && pool.storage_ready();
        let sync_state = if !storage_ready {
            SyncState::StorageFault
        } else if paused || connected == 0 {
            SyncState::Isolated
        } else if ahead {
            SyncState::CatchingUp
        } else {
            SyncState::Synchronized
        };
        let peer_violations = violation_total(&stats);
        let protocol_violations = stats.malformed_frames.saturating_add(peer_violations);
        let admission = self.admission.snapshot();
        Status {
            storage_ready,
            height: chain.height(),
            tip: chain.tip_id().to_string(),
            work: hex_encode(&chain.work_bytes()),
            peers: connected,
            synced: sync_state == SyncState::Synchronized,
            sync_state,
            mempool_txs: pool.len(),
            mempool_bytes: pool.byte_len(),
            invalid_txs: stats.invalid_txs,
            invalid_blocks: stats.invalid_blocks,
            rejected_hellos: stats.rejected_hellos,
            pending_handshakes: admission.pending,
            handshake_rejections_source: admission.rejected_source,
            handshake_rejections_capacity: admission.rejected_capacity,
            peer_disconnects: stats.peer_disconnects,
            timeouts: stats.timeouts,
            tls_errors: stats.tls_errors,
            malformed_frames: stats.malformed_frames,
            peer_violations,
            violation_frame_rate: stats.violation_frame_rate,
            violation_unexpected: stats.violation_unexpected,
            violation_transition: stats.violation_transition,
            violation_decode: stats.violation_decode,
            violation_other: stats.violation_other,
            protocol_violations,
            bad_frames: stats.peer_disconnects.saturating_add(protocol_violations),
            paused,
            peer_id: self.identity.peer_id().to_string(),
            state: chain
                .state()
                .commitment()
                .map(|id| id.to_string())
                .unwrap_or_default(),
            time: chain.tip_time(),
        }
    }

    pub fn storage_ready(&self) -> bool {
        !self.storage_fault.load(AtomicOrdering::Acquire)
    }

    pub async fn block(&self, id: HashPair) -> Result<Option<(u64, HashPair, u64)>, NetError> {
        let chain = self.chain.lock().await;
        if !chain.storage_ready() || !self.storage_ready() {
            return Err(ChainError::StorageUnavailable.into());
        }
        Ok(chain
            .block_bytes(id)
            .and_then(|bytes| aegis_chain::header_view(&bytes)))
    }

    pub async fn account(&self, id: HashPair) -> Result<Option<(u128, u64)>, NetError> {
        let chain = self.chain.lock().await;
        if !chain.storage_ready() || !self.storage_ready() {
            return Err(ChainError::StorageUnavailable.into());
        }
        Ok(chain
            .state()
            .account(id)
            .ok()
            .map(|a| (a.balance().atomic(), a.nonce())))
    }

    pub async fn submit_tx(&self, bytes: &[u8]) -> Result<HashPair, Reject> {
        let chain = self.chain.lock().await;
        if !chain.storage_ready() {
            return Err(Reject::StorageUnavailable);
        }
        let mut pool = self.pool.lock().await;
        let admitted = pool.admit_durable(&self.home, chain.state(), bytes);
        let failed = !pool.storage_ready();
        if failed {
            self.storage_fault.store(true, AtomicOrdering::Release);
        }
        drop(pool);
        drop(chain);
        if failed {
            self.halt_storage().await;
        }
        let id = admitted?;
        gossip(self, Message::TxInv(vec![id]), None).await;
        Ok(id)
    }

    pub async fn transaction_receipt(
        &self,
        id: HashPair,
    ) -> Result<crate::receipts::Receipt, NetError> {
        let chain = self.chain.lock().await;
        let pool = self.pool.lock().await;
        Ok(crate::receipts::Receipt::new(&chain, &pool, id)?)
    }

    pub async fn nonce_receipt(
        &self,
        subject: HashPair,
        nonce: u64,
    ) -> Result<crate::receipts::NonceReceipt, NetError> {
        let chain = self.chain.lock().await;
        let pool = self.pool.lock().await;
        Ok(crate::receipts::NonceReceipt::new(
            &chain, &pool, subject, nonce,
        )?)
    }

    pub async fn mine_once(&self) -> Result<String, NetError> {
        self.mine_with(MineRequest::default()).await
    }

    pub async fn mine_with(&self, request: MineRequest) -> Result<String, NetError> {
        let (text, restored) = {
            let mut chain = self.chain.lock().await;
            if !chain.storage_ready() {
                return Err(ChainError::StorageUnavailable.into());
            }
            let mut pool = self.pool.lock().await;
            if !pool.storage_ready() {
                return Err(NetError::PendingStorage(std::io::Error::other(
                    "pending storage unavailable; restart required",
                )));
            }
            let parent = request.parent.unwrap_or_else(|| chain.tip_id());
            if parent != chain.genesis_id() && !chain.has_block(parent) {
                return Err(NetError::Msg("unknown parent"));
            }
            let timestamp = match request.timestamp {
                Some(timestamp) => timestamp,
                None => chain.scheduled_time(parent)?,
            };
            let txs = if parent == chain.tip_id() {
                pool.select(chain.state())
            } else {
                Vec::new()
            };
            let sink = chain.state().fee_sink();
            let before = chain.canonical_ids().to_vec();
            let outcome =
                match chain.mine_on(parent, timestamp, sink, txs.clone(), request.nonce_start) {
                    Ok(outcome) => outcome,
                    Err(err) if err.is_storage_failure() => {
                        tracing::error!(%err,"local mining persistence failed; restart required");
                        drop(pool);
                        drop(chain);
                        self.halt_storage().await;
                        return Err(err.into());
                    }
                    Err(err) => return Err(err.into()),
                };
            pool.remove(&txs);
            let restored = reconcile_pool(&mut pool, &chain, &before);
            if let Err(err) = pool.store(&self.home) {
                self.storage_fault.store(true, AtomicOrdering::Release);
                drop(pool);
                drop(chain);
                self.halt_storage().await;
                return Err(NetError::PendingStorage(err));
            }
            (
                format!("mined {} {}\n", outcome.height, outcome.id),
                restored,
            )
        };
        if !restored.is_empty() {
            gossip(self, Message::TxInv(restored), None).await;
        }
        announce(self, None).await;
        Ok(text)
    }

    /// Restrict live peers to `peers`. `None` clears the restriction.
    ///
    /// Removing a peer drops its send channel. The session task is the only
    /// remaining receiver, so it leaves the loop and aborts the socket read.
    /// Mining still runs. Dialing resumes for peers the restriction allows.
    pub async fn set_partition(&self, peers: Option<Vec<HashPair>>) {
        let allow = peers.map(|ids| ids.into_iter().collect::<BTreeSet<_>>());
        {
            let mut current = self.allow.lock().await;
            *current = allow.clone();
            let mut table = self.peers.lock().await;
            if let Some(allow) = &allow {
                table.connected.retain(|id, _| allow.contains(id));
            }
        }
        self.dial_notify.notify_one();
    }

    async fn halt_storage(&self) {
        self.storage_fault.store(true, AtomicOrdering::Release);
        self.mining.store(false, AtomicOrdering::Relaxed);
        self.set_paused(true).await;
    }

    pub async fn set_paused(&self, paused: bool) -> bool {
        let chain = self.chain.lock().await;
        if !paused && (!chain.storage_ready() || !self.storage_ready()) {
            return false;
        }
        let _ = self.pause.send(paused);
        drop(chain);
        if paused {
            let mut peers = self.peers.lock().await;
            peers.connected.clear();
        } else {
            self.dial_notify.notify_one();
        }
        true
    }

    pub async fn add_seed(&self, seed: Seed, dial: bool) -> Result<(), NetError> {
        {
            let mut seeds = self.seeds.lock().await;
            if let Some(existing) = seeds.iter_mut().find(|have| have.peer_id == seed.peer_id) {
                *existing = seed.clone();
            } else {
                seeds.push(seed.clone());
            }
            write_seeds(&self.home, &seeds)?;
        }
        if dial {
            self.dial_notify.notify_one();
        }
        Ok(())
    }
}

async fn accept_loop(hub: Arc<Hub>, listener: tokio::net::TcpListener) {
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((stream, remote)) = accepted else { break };
                if *hub.pause_rx.borrow() {
                    continue;
                }
                if !admit_socket(&hub, remote, false).await {
                    continue;
                }
                let Some(slot) = hub.admission.reserve(remote.ip(), false) else { continue };
                let hub = Arc::clone(&hub);
                tokio::spawn(async move {
                    if let Err(err) = handshake_server(hub, stream, remote, slot).await {
                        tracing::debug!(%err, %remote, "inbound ended");
                    }
                });
            }
            _ = shutdown_flag(&hub) => break,
        }
    }
}

async fn dial_loop(hub: Arc<Hub>) {
    let mut pause = hub.pause_rx.clone();
    let mut shutdown = hub.shutdown.clone();
    loop {
        if !*pause.borrow() && !*shutdown.borrow() {
            dial_ready(Arc::clone(&hub)).await;
        }
        tokio::select! {
            _ = hub.dial_notify.notified() => {}
            _ = pause.changed() => {}
            _ = sleep(Duration::from_secs(5)) => {}
            result = shutdown.changed() => {
                if result.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

async fn mine_loop(hub: Arc<Hub>) {
    let mut tick = tokio::time::interval(hub.mine_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut shutdown = hub.shutdown.clone();
    loop {
        tokio::select! {
            _ = tick.tick() => {
                if hub.mining.load(AtomicOrdering::Relaxed) {
                    if let Err(err) = hub.mine_once().await {
                        tracing::debug!(%err, "mine attempt");
                    }
                }
            }
            result = shutdown.changed() => {
                if result.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

async fn shutdown_flag(hub: &Hub) {
    let mut shutdown = hub.shutdown.clone();
    let _ = shutdown.wait_for(|flag| *flag).await;
}

async fn paused_flag(hub: &Hub) {
    let mut pause = hub.pause_rx.clone();
    let _ = pause.wait_for(|paused| *paused).await;
}

async fn admit_socket(hub: &Hub, remote: SocketAddr, outbound: bool) -> bool {
    let peers = hub.peers.lock().await;
    established_capacity(&peers, remote, outbound)
}

fn established_capacity(peers: &PeerTable, remote: SocketAddr, outbound: bool) -> bool {
    let inbound = peers
        .connected
        .values()
        .filter(|peer| !peer.outbound)
        .count();
    let outbound_n = peers
        .connected
        .values()
        .filter(|peer| peer.outbound)
        .count();
    let same_ip = peers
        .connected
        .values()
        .filter(|peer| canonical_ip(peer.remote.ip()) == canonical_ip(remote.ip()))
        .count();
    if same_ip >= MAX_PER_IP {
        return false;
    }
    if outbound {
        outbound_n < MAX_OUTBOUND
    } else {
        inbound < MAX_INBOUND
    }
}

async fn dial_ready(hub: Arc<Hub>) {
    let seeds = hub.seeds.lock().await.clone();
    let mut seeds = seeds;
    shuffle(&mut seeds);
    for seed in seeds {
        if *hub.pause_rx.borrow() {
            return;
        }
        let allowed = peer_allowed(&hub.allow.lock().await.clone(), seed.peer_id);
        if !allowed {
            continue;
        }
        let hub = Arc::clone(&hub);
        dial_one(hub, seed).await;
    }
}

async fn dial_one(hub: Arc<Hub>, seed: Seed) {
    if hub.peers.lock().await.connected.contains_key(&seed.peer_id)
        || hub.peers.lock().await.banned(seed.peer_id)
        || seed.peer_id == hub.identity.peer_id()
    {
        return;
    }
    let Ok(mut lookup) = tokio::net::lookup_host((seed.host.as_str(), seed.port)).await else {
        return;
    };
    let Some(remote) = lookup.next() else {
        return;
    };
    if !admit_socket(&hub, remote, true).await {
        return;
    }
    let Some(slot) = hub.admission.reserve(remote.ip(), true) else {
        return;
    };
    let connect = tokio::select! {
        result = timeout_at(slot.deadline(), TcpStream::connect(remote)) => result,
        _ = shutdown_flag(&hub) => return,
        _ = paused_flag(&hub) => return,
    };
    let Ok(Ok(stream)) = connect else {
        return;
    };
    let _ = stream.set_nodelay(true);
    let hub_for_task = Arc::clone(&hub);
    let seed_for_task = seed.clone();
    tokio::spawn(async move {
        if let Err(err) = handshake_client(hub_for_task, stream, remote, seed_for_task, slot).await
        {
            tracing::debug!(%err, %remote, "outbound ended");
        }
    });
}

async fn handshake_client(
    hub: Arc<Hub>,
    stream: TcpStream,
    remote: SocketAddr,
    seed: Seed,
    slot: Reservation,
) -> Result<(), NetError> {
    let config = tls::client_config(&hub.identity, seed.cert_der.clone(), hub.provider.clone())?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from("aegis-devnet-peer")
        .map_err(|_| NetError::Msg("server name"))?;
    let tls = tokio::select! {
        result = timeout_at(slot.deadline(), connector.connect(name, stream)) => result,
        _ = shutdown_flag(&hub) => return Ok(()),
        _ = paused_flag(&hub) => return Ok(()),
    }
    .map_err(|_| {
        note_fault(&hub, SessionFault::Timeout);
        NetError::Msg("handshake timeout")
    })?
    .map_err(|err| {
        note_fault(&hub, handshake_fault(&err));
        NetError::Tls(err.to_string())
    })?;
    let binding = channel_binding(tls.get_ref().1, hub.identity.cert_der())?;
    session(hub, tls, remote, true, Some(seed), binding, slot).await
}

async fn handshake_server(
    hub: Arc<Hub>,
    stream: TcpStream,
    remote: SocketAddr,
    slot: Reservation,
) -> Result<(), NetError> {
    let _ = stream.set_nodelay(true);
    let pins: Vec<Vec<u8>> = hub
        .seeds
        .lock()
        .await
        .iter()
        .map(|seed| seed.cert_der.clone())
        .collect();
    let config = tls::server_config(&hub.identity, pins, hub.provider.clone())?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let tls = tokio::select! {
        result = timeout_at(slot.deadline(), acceptor.accept(stream)) => result,
        _ = shutdown_flag(&hub) => return Ok(()),
        _ = paused_flag(&hub) => return Ok(()),
    }
    .map_err(|_| {
        note_fault(&hub, SessionFault::Timeout);
        NetError::Msg("handshake timeout")
    })?
    .map_err(|err| {
        note_fault(&hub, handshake_fault(&err));
        NetError::Tls(err.to_string())
    })?;
    let binding = channel_binding(tls.get_ref().1, hub.identity.cert_der())?;
    session(hub, tls, remote, false, None, binding, slot).await
}

trait TlsSession {
    fn common(&self) -> &rustls::CommonState;
    fn export(&self, output: &mut [u8], context: Option<&[u8]>) -> Result<(), rustls::Error>;
}

impl TlsSession for rustls::ClientConnection {
    fn common(&self) -> &rustls::CommonState {
        self
    }

    fn export(&self, output: &mut [u8], context: Option<&[u8]>) -> Result<(), rustls::Error> {
        self.export_keying_material(output, EXPORTER_LABEL, context)
            .map(|_| ())
    }
}

impl TlsSession for rustls::ServerConnection {
    fn common(&self) -> &rustls::CommonState {
        self
    }

    fn export(&self, output: &mut [u8], context: Option<&[u8]>) -> Result<(), rustls::Error> {
        self.export_keying_material(output, EXPORTER_LABEL, context)
            .map(|_| ())
    }
}

fn channel_binding(conn: &impl TlsSession, our_cert: &[u8]) -> Result<ChannelBinding, NetError> {
    let state = conn.common();
    require_hybrid(state.negotiated_key_exchange_group())?;
    let peer_cert = state
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or(NetError::Msg("missing peer certificate"))?
        .as_ref()
        .to_vec();
    let mut exporter_ours = [0u8; EXPORTER_LEN];
    conn.export(&mut exporter_ours, Some(our_cert))
        .map_err(|err| NetError::Tls(err.to_string()))?;
    let mut exporter_peer = [0u8; EXPORTER_LEN];
    conn.export(&mut exporter_peer, Some(peer_cert.as_slice()))
        .map_err(|err| NetError::Tls(err.to_string()))?;
    Ok(ChannelBinding {
        peer_cert,
        exporter_ours,
        exporter_peer,
    })
}

async fn session<S>(
    hub: Arc<Hub>,
    mut stream: S,
    remote: SocketAddr,
    outbound: bool,
    expected: Option<Seed>,
    binding: ChannelBinding,
    slot: Reservation,
) -> Result<(), NetError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if *hub.pause_rx.borrow() || *hub.shutdown.borrow() {
        return Ok(());
    }
    let exchange = async {
        let hello = hello_with_binding(&hub, &binding.exporter_ours).await?;
        exchange_hello(&mut stream, &hello).await
    };
    let result = match tokio::select! {
        result = timeout_at(slot.deadline(), exchange) => result,
        _ = shutdown_flag(&hub) => return Ok(()),
        _ = paused_flag(&hub) => return Ok(()),
    } {
        Err(_) => {
            note_fault(&hub, SessionFault::Timeout);
            return Err(NetError::Msg("hello timeout"));
        }
        Ok(result) => result,
    };
    let frame = match result {
        Ok(frame) => frame,
        Err(NetError::Io(err)) => {
            // A clean close before this socket joins the peer table is the
            // duplicate dial losing the tie, or a peer that left during hello.
            // It is not a failure of a session this process was using.
            let fault = classify_read(&err);
            if !matches!(fault, SessionFault::Disconnect) {
                note_fault(&hub, fault);
            }
            return Err(NetError::Msg("peer frame"));
        }
        Err(err) => return Err(err),
    };
    if frame.len() > MAX_FRAME {
        note_fault(&hub, SessionFault::Malformed);
        return Err(NetError::Msg("peer frame"));
    }
    let Message::Hello(their) = decode(&frame).map_err(|_| NetError::Msg("hello"))? else {
        reject_hello(&hub).await;
        return Err(NetError::Msg("first message was not hello"));
    };
    let authorization = match tokio::select! {
        result = timeout_at(slot.deadline(), check_hello(&hub, &their, &binding, expected.as_ref())) => result,
        _ = shutdown_flag(&hub) => return Ok(()),
        _ = paused_flag(&hub) => return Ok(()),
    } {
        Ok(result) => result,
        Err(_) => {
            note_fault(&hub, SessionFault::Timeout);
            return Err(NetError::Msg("hello authorization timeout"));
        }
    };
    let peer_id = match authorization {
        Ok(id) => id,
        Err(err) => {
            reject_hello(&hub).await;
            return Err(err);
        }
    };
    if peer_id == hub.identity.peer_id() || hub.peers.lock().await.banned(peer_id) {
        release_unkept(&mut stream).await;
        return Ok(());
    }
    // The lower peer id dials. Both sides apply the same rule, so a mutual
    // dial cannot leave each process holding a different socket.
    let prefer_outbound = hub.identity.peer_id() < peer_id;
    if outbound != prefer_outbound {
        release_unkept(&mut stream).await;
        return Ok(());
    }
    let (out_tx, mut out_rx) = mpsc::channel(64);
    {
        let allowed = peer_allowed(&*hub.allow.lock().await, peer_id);
        if !allowed {
            release_unkept(&mut stream).await;
            return Ok(());
        }
        if *hub.pause_rx.borrow() || !hub.storage_ready() {
            release_unkept(&mut stream).await;
            return Ok(());
        }
        let already = hub.peers.lock().await.connected.contains_key(&peer_id);
        if already {
            release_unkept(&mut stream).await;
            return Ok(());
        }
        let mut peers = hub.peers.lock().await;
        if peers.connected.contains_key(&peer_id) {
            drop(peers);
            release_unkept(&mut stream).await;
            return Ok(());
        }
        // Recheck under the same lock as insertion. Multiple completed
        // handshakes cannot race past the established-session limits.
        if !established_capacity(&peers, remote, outbound) {
            drop(peers);
            release_unkept(&mut stream).await;
            return Ok(());
        }
        peers.connected.insert(
            peer_id,
            PeerLink {
                remote,
                outbound,
                tx: out_tx,
                work: Work::from_bytes(their.work),
                tip: their.tip,
                height: their.height,
            },
        );
    }
    // This is now an authenticated session, not a pending handshake.
    drop(slot);
    let inserted = peer_id;
    let mut fetch = Fetch {
        rounds: 0,
        queued: VecDeque::new(),
        waiting: None,
        expect_headers: false,
        expect_blocks: 0,
        expect_pong: false,
    };
    let mut local = consider_sync(&hub, &mut fetch, their.height, their.work, their.tip).await;
    let (read, mut write) = tokio::io::split(stream);
    let (frame_tx, mut frame_rx) = mpsc::channel::<Result<Vec<u8>, SessionFault>>(8);
    let reader = tokio::spawn(async move {
        let mut read = read;
        loop {
            match read_frame(&mut read).await {
                Ok(frame) => {
                    if frame_tx.send(Ok(frame)).await.is_err() {
                        break;
                    }
                }
                Err(err) => {
                    let _ = frame_tx.send(Err(classify_read(&err))).await;
                    break;
                }
            }
        }
    });
    let mut pause = hub.pause_rx.clone();
    let mut shutdown = hub.shutdown.clone();
    let mut last_rx = Instant::now();
    let mut frame_window = Instant::now();
    let mut frame_count = 0u32;
    let mut serving = ServingBudget::new();
    let mut ping = tokio::time::interval(Duration::from_secs(20));
    let mut inventory = tokio::time::interval(Duration::from_secs(5));
    inventory.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut inventory_cursor = None;
    let result = loop {
        if *pause.borrow() || *shutdown.borrow() || !hub.storage_ready() {
            break Ok(());
        }
        if let Some(since) = fetch.waiting {
            if since.elapsed() > Duration::from_secs(15) {
                // A slow honest peer during genesis catch-up hits this timer.
                // That is a timeout, not a malformed frame.
                note_fault(&hub, SessionFault::Timeout);
                break Err(NetError::Msg("block request timed out"));
            }
        }
        let mut write_failed = None;
        for message in local.drain(..) {
            note_request(&mut fetch, &message);
            if let Err(err) = write_message(&mut write, &message, Some(&mut serving)).await {
                write_failed = Some(err);
                break;
            }
        }
        if let Some(err) = write_failed {
            note_fault(&hub, write_fault(&err));
            break Err(NetError::Msg("write"));
        }
        tokio::select! {
            _ = sync_deadline(fetch.waiting) => {
                note_fault(&hub, SessionFault::Timeout);
                break Err(NetError::Msg("sync request timed out"));
            }
            incoming = frame_rx.recv() => {
                let Some(incoming) = incoming else { break Ok(()) };
                let frame = match incoming {
                    Ok(frame) => frame,
                    Err(fault) => {
                        // Pause and partition close this side without counting.
                        // The remote reader counts a disconnect. An illegal length is a violation.
                        note_fault(&hub, fault);
                        break Err(NetError::Msg("peer frame"));
                    }
                };
                last_rx = Instant::now();
                let message = match decode(&frame) {
                    Ok(message) => message,
                    Err(_) => {
                        note_fault(
                            &hub,
                            SessionFault::PeerViolation(ViolationReason::Decode),
                        );
                        break Err(NetError::Msg("message"));
                    }
                };
                if let Some(reason) = charge_frame(&mut fetch, &message, &mut frame_window, &mut frame_count)
                {
                    note_fault(&hub, SessionFault::PeerViolation(reason));
                    break Err(NetError::Msg("peer frame rejected"));
                }
                // All request types share one budget; changing request type
                // cannot bypass pacing. The reader's bounded channel applies
                // backpressure while this session waits for credit.
                if let Err(err) = serving.request(&message).await {
                    break Err(err);
                }
                let handled = on_message(&hub, peer_id, &mut fetch, message).await;
                if handled.ban {
                    break Err(NetError::Msg("peer banned"));
                }
                local = handled.outgoing;
                if handled.announce {
                    // The peer that sent the block already has it. Echoing a
                    // tip per block floods that peer and trips the frame cap.
                    announce(&hub, Some(peer_id)).await;
                }
            }
            outgoing = out_rx.recv() => {
                // Partition and ban drop the sender stored on the peer link.
                // This task holds no second sender, so the socket closes here
                // without a process restart.
                let Some(message) = outgoing else { break Ok(()) };
                note_request(&mut fetch, &message);
                if let Err(err) = write_message(&mut write, &message, Some(&mut serving)).await {
                    note_fault(&hub, write_fault(&err));
                    break Err(NetError::Msg("write"));
                }
            }
            _ = ping.tick() => {
                if last_rx.elapsed() > Duration::from_secs(60) {
                    note_fault(&hub, SessionFault::Disconnect);
                    break Err(NetError::Msg("peer silent"));
                }
                let ping_message = Message::Ping(ping_nonce());
                note_request(&mut fetch, &ping_message);
                let _ = write_message(&mut write, &ping_message, Some(&mut serving)).await;
            }
            _ = inventory.tick() => {
                let peer_tip = hub.peers.lock().await.connected.get(&peer_id).map(|link| link.tip);
                let (tip, ids) = {
                    let chain = hub.chain.lock().await;
                    let id = chain.tip_id();
                    let ids = if peer_tip == Some(id) {
                        hub.pool.lock().await.inventory_after(inventory_cursor)
                    } else { Vec::new() };
                    (Message::Tip { id, height: chain.height(), work: chain.work_bytes() }, ids)
                };
                // A bounded tip refresh acknowledges catch-up without echoing
                // one tip for every received block. Advertise pool contents only
                // when the peer is known to share this canonical tip.
                if let Err(err) = write_message(&mut write, &tip, Some(&mut serving)).await {
                    note_fault(&hub, write_fault(&err));
                    break Err(err);
                }
                if !ids.is_empty() {
                    inventory_cursor = ids.last().copied();
                    let message = Message::TxInv(ids);
                    if let Err(err) = write_message(&mut write, &message, Some(&mut serving)).await {
                        note_fault(&hub, write_fault(&err));
                        break Err(err);
                    }
                }
            }
            result = pause.changed() => {
                if result.is_err() || *pause.borrow() {
                    break Ok(());
                }
            }
            result = shutdown.changed() => {
                if result.is_err() || *shutdown.borrow() {
                    break Ok(());
                }
            }
        }
    };
    reader.abort();
    {
        let mut peers = hub.peers.lock().await;
        if peers
            .connected
            .get(&inserted)
            .is_some_and(|link| link.remote == remote && link.outbound == outbound)
        {
            peers.connected.remove(&inserted);
        }
    }
    result
}

struct Handled {
    outgoing: Vec<Message>,
    announce: bool,
    ban: bool,
}

async fn on_message(hub: &Hub, peer_id: HashPair, fetch: &mut Fetch, message: Message) -> Handled {
    let mut handled = Handled {
        outgoing: Vec::new(),
        announce: false,
        ban: false,
    };
    if !hub.storage_ready() {
        return handled;
    }
    match message {
        Message::Hello(hello) => {
            remember_tip(hub, peer_id, hello.height, hello.work, hello.tip).await;
            handled.outgoing = consider_sync(hub, fetch, hello.height, hello.work, hello.tip).await;
        }
        Message::Tip { id, height, work } => {
            remember_tip(hub, peer_id, height, work, id).await;
            handled.outgoing = consider_sync(hub, fetch, height, work, id).await;
        }
        Message::GetHeaders { from_height, max } => {
            let chain = hub.chain.lock().await;
            let headers = chain.headers_from(from_height.max(1), usize::from(max).min(64));
            handled.outgoing.push(Message::Headers(headers));
        }
        Message::Headers(headers) => match accept_headers(hub, fetch, &headers).await {
            Ok(next) => handled.outgoing = next,
            Err(()) => {
                note_fault(
                    hub,
                    SessionFault::PeerViolation(ViolationReason::InvalidTransition),
                );
                handled.ban = penalize(hub, peer_id, 20).await;
            }
        },
        Message::GetBlocks(ids) => {
            let chain = hub.chain.lock().await;
            for id in ids.into_iter().take(4) {
                if let Some(bytes) = chain.block_bytes(id) {
                    handled.outgoing.push(Message::Block(bytes));
                }
            }
        }
        Message::Block(bytes) => {
            // The batch timer stays armed until every body we asked for has
            // arrived. Clearing it on the first body hid a peer that stopped.
            if fetch.expect_blocks == 0 {
                fetch.waiting = None;
            }
            let mut storage_failed = false;
            let outcome = {
                let mut chain = hub.chain.lock().await;
                let mut pool = hub.pool.lock().await;
                let before = chain.canonical_ids().to_vec();
                match chain.ingest(bytes, Some(unix_now())) {
                    Ok(outcome) => {
                        let restored = reconcile_pool(&mut pool, &chain, &before);
                        if let Err(err) = pool.store(&hub.home) {
                            tracing::error!(%err,"local pool persistence failed; restart required");
                            storage_failed = true;
                            hub.storage_fault.store(true, AtomicOrdering::Release);
                        }
                        Some((outcome, restored))
                    }
                    Err(ChainError::Future) => None,
                    Err(ChainError::Consensus("duplicate block")) => None,
                    Err(err) if err.is_storage_failure() => {
                        tracing::error!(%err,"local block persistence failed; restart required");
                        storage_failed = true;
                        None
                    }
                    Err(_) => {
                        drop(pool);
                        drop(chain);
                        let mut stats = lock_stats(&hub.stats);
                        stats.invalid_blocks += 1;
                        handled.ban = true;
                        None
                    }
                }
            };
            if storage_failed {
                hub.halt_storage().await;
                return handled;
            }
            if handled.ban {
                handled.ban = penalize(hub, peer_id, 20).await;
            } else if outcome.is_some() {
                let _ = hub.peers.lock().await.scores.entry(peer_id).or_insert(0);
                fetch.rounds = 0;
                if let Some((outcome, restored)) = outcome {
                    fetch.queued.retain(|id| *id != outcome.id);
                    handled.announce = outcome.became_canonical;
                    if !restored.is_empty() {
                        gossip(hub, Message::TxInv(restored), Some(peer_id)).await;
                    }
                }
                if fetch.queued.is_empty() {
                    let peers = hub.peers.lock().await;
                    if let Some(link) = peers.connected.get(&peer_id) {
                        let height = link.height;
                        let work = link.work.to_bytes();
                        let tip = link.tip;
                        drop(peers);
                        handled
                            .outgoing
                            .extend(consider_sync(hub, fetch, height, work, tip).await);
                    }
                } else if let Some(request) = next_blocks(fetch) {
                    handled.outgoing.push(request);
                }
            }
        }
        Message::TxInv(ids) => {
            let pool = hub.pool.lock().await;
            let missing: Vec<HashPair> = ids
                .into_iter()
                .filter(|id| !pool.contains(*id))
                .take(8)
                .collect();
            if !missing.is_empty() {
                handled.outgoing.push(Message::GetTx(missing));
            }
        }
        Message::GetTx(ids) => {
            let pool = hub.pool.lock().await;
            for id in ids.into_iter().take(8) {
                if let Some(bytes) = pool.get(id) {
                    handled.outgoing.push(Message::Tx(bytes.to_vec()));
                }
            }
        }
        Message::Tx(bytes) => {
            let admitted = {
                let chain = hub.chain.lock().await;
                if !chain.storage_ready() {
                    return handled;
                }
                let mut pool = hub.pool.lock().await;
                let result = pool.admit_durable(&hub.home, chain.state(), &bytes);
                if !pool.storage_ready() {
                    hub.storage_fault.store(true, AtomicOrdering::Release);
                }
                result
            };
            match admitted {
                Ok(id) => {
                    gossip(hub, Message::TxInv(vec![id]), Some(peer_id)).await;
                }
                Err(Reject::StorageUnavailable) => {
                    hub.halt_storage().await;
                }
                Err(Reject::Invalid) => {
                    lock_stats(&hub.stats).invalid_txs += 1;
                    let mut peers = hub.peers.lock().await;
                    let count = peers.invalid_tx.entry(peer_id).or_insert(0);
                    *count = count.saturating_add(1);
                    if *count >= 8 {
                        handled.ban = peers.penalize(peer_id, 20);
                    }
                }
                Err(_) => {}
            }
        }
        Message::Ping(nonce) => handled.outgoing.push(Message::Pong(nonce)),
        Message::Pong(_) => {}
        Message::Peers(peers) => {
            let mut seeds = hub.seeds.lock().await;
            for announced in peers {
                if let Some(seed) = seeds
                    .iter_mut()
                    .find(|seed| seed.peer_id == announced.peer_id)
                {
                    seed.host = announced.host;
                    seed.port = announced.port;
                }
            }
        }
    }
    handled
}

async fn accept_headers(
    hub: &Hub,
    fetch: &mut Fetch,
    headers: &[Vec<u8>],
) -> Result<Vec<Message>, ()> {
    if headers.len() > 64 {
        return Err(());
    }
    let chain = hub.chain.lock().await;
    let mut previous_id: Option<HashPair> = None;
    for raw in headers {
        if raw.len() != HEADER_LEN {
            return Err(());
        }
        let Some(meta) = parse_header(raw) else {
            return Err(());
        };
        if let Some(expected) = previous_id {
            if meta.previous != expected {
                return Err(());
            }
        }
        let follows_batch = previous_id == Some(meta.previous);
        let known =
            follows_batch || meta.previous == chain.genesis_id() || chain.has_block(meta.previous);
        previous_id = Some(meta.id);
        if !known {
            drop(chain);
            let mut out = next_blocks(fetch).into_iter().collect::<Vec<_>>();
            if meta.height > 1 && fetch.rounds < MAX_HEADER_ROUNDS {
                fetch.rounds += 1;
                out.push(Message::GetHeaders {
                    from_height: meta.height.saturating_sub(64).max(1),
                    max: 64,
                });
            }
            return Ok(out);
        }
        if (!chain.has_block(meta.id) || chain.needs_revalidation(meta.id))
            && fetch.queued.len() < MAX_QUEUED_BLOCKS
        {
            fetch.queued.push_back(meta.id);
        }
    }
    Ok(next_blocks(fetch).into_iter().collect())
}

fn next_blocks(fetch: &mut Fetch) -> Option<Message> {
    // One batch at a time. A second request used to replace `expect_blocks`
    // while the first bodies were still in flight, and those extra bodies
    // were counted as unexpected and closed the session.
    if fetch.expect_blocks > 0 {
        return None;
    }
    let mut ids = Vec::new();
    while ids.len() < 4 {
        let Some(id) = fetch.queued.pop_front() else {
            break;
        };
        ids.push(id);
    }
    if ids.is_empty() {
        return None;
    }
    fetch.waiting = Some(Instant::now());
    Some(Message::GetBlocks(ids))
}

async fn consider_sync(
    hub: &Hub,
    fetch: &mut Fetch,
    peer_height: u64,
    work: [u8; 64],
    tip: HashPair,
) -> Vec<Message> {
    if fetch.rounds >= MAX_HEADER_ROUNDS {
        return Vec::new();
    }
    // A header round is already open, or bodies from the last one are still
    // outstanding. A second request would land a batch this side is not
    // expecting, and that batch closed the session.
    if fetch.expect_headers || fetch.expect_blocks > 0 || !fetch.queued.is_empty() {
        return Vec::new();
    }
    let chain = hub.chain.lock().await;
    if !chain.prefers(Work::from_bytes(work), tip) {
        return Vec::new();
    }
    if chain.has_block(tip) && !chain.needs_revalidation(tip) {
        return Vec::new();
    }
    fetch.rounds += 1;
    // A peer at the same height, or a shorter heavier chain, is not an extension
    // of our tip. Ask for a window that can include the fork, not only height+1.
    let from_height = if peer_height <= chain.height() {
        peer_height.saturating_sub(63).max(1)
    } else {
        chain.height().saturating_add(1).max(1)
    };
    vec![Message::GetHeaders {
        from_height,
        max: 64,
    }]
}

async fn remember_tip(hub: &Hub, peer_id: HashPair, height: u64, work: [u8; 64], tip: HashPair) {
    if let Some(link) = hub.peers.lock().await.connected.get_mut(&peer_id) {
        link.height = height;
        link.work = Work::from_bytes(work);
        link.tip = tip;
    }
}

async fn check_hello(
    hub: &Hub,
    hello: &Hello,
    binding: &ChannelBinding,
    expected: Option<&Seed>,
) -> Result<HashPair, NetError> {
    if hello.version != PROTOCOL_VERSION {
        return Err(NetError::Msg("protocol version"));
    }
    let (network, genesis) = {
        let chain = hub.chain.lock().await;
        (chain.view().network_id, chain.genesis_id())
    };
    if hello.network_id != network {
        return Err(NetError::Msg("network id"));
    }
    if hello.genesis != genesis {
        return Err(NetError::Msg("genesis"));
    }
    let peer_id = verify_binding(
        &hello.peer_pk,
        &binding.exporter_peer,
        &binding.peer_cert,
        &hello.peer_sig,
    )?;
    if let Some(seed) = expected {
        if seed.peer_id != peer_id || seed.cert_der != binding.peer_cert {
            return Err(NetError::Msg("peer pin"));
        }
    } else {
        let seeds = hub.seeds.lock().await;
        let pinned = seeds
            .iter()
            .any(|seed| seed.peer_id == peer_id && seed.cert_der == binding.peer_cert);
        if !pinned {
            return Err(NetError::Msg("peer pin"));
        }
    }
    Ok(peer_id)
}

async fn reject_hello(hub: &Hub) {
    lock_stats(&hub.stats).rejected_hellos += 1;
}

async fn penalize(hub: &Hub, id: HashPair, amount: i32) -> bool {
    hub.peers.lock().await.penalize(id, amount)
}

async fn announce(hub: &Hub, except: Option<HashPair>) {
    let (id, height, work) = {
        let chain = hub.chain.lock().await;
        (chain.tip_id(), chain.height(), chain.work_bytes())
    };
    gossip(hub, Message::Tip { id, height, work }, except).await;
}

/// Close a socket this process will not keep.
///
/// `shutdown` writes the TLS close. The peer's hello read then ends as a
/// clean close, which is not counted: the socket never joined the table.
async fn release_unkept<S>(stream: &mut S)
where
    S: AsyncWrite + Unpin,
{
    let _ = stream.shutdown().await;
}

async fn gossip(hub: &Hub, message: Message, except: Option<HashPair>) {
    let peers = hub.peers.lock().await;
    for (id, link) in &peers.connected {
        if Some(*id) == except {
            continue;
        }
        let _ = link.tx.try_send(message.clone());
    }
}

async fn write_message<W: AsyncWrite + Unpin>(
    write: &mut W,
    message: &Message,
    budget: Option<&mut ServingBudget>,
) -> Result<(), NetError> {
    let bytes = encode(message).map_err(|_| NetError::Msg("encode"))?;
    if let Some(budget) = budget {
        budget.frame(bytes.len()).await?;
    }
    timeout(Duration::from_secs(10), write_frame(write, &bytes))
        .await
        .map_err(|_| NetError::Msg("write timeout"))?
        .map_err(NetError::Io)
}

async fn exchange_hello<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    hello: &Message,
) -> Result<Vec<u8>, NetError> {
    write_message(stream, hello, None).await?;
    read_frame(stream).await.map_err(NetError::Io)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn ping_nonce() -> u64 {
    let mut bytes = [0u8; 8];
    let _ = fill_random(&mut bytes);
    u64::from_le_bytes(bytes)
}

fn shuffle<T>(items: &mut [T]) {
    for index in (1..items.len()).rev() {
        let mut bytes = [0u8; 8];
        if fill_random(&mut bytes).is_err() {
            return;
        }
        let pick = (u64::from_le_bytes(bytes) as usize) % (index + 1);
        items.swap(index, pick);
    }
}

async fn sync_deadline(waiting: Option<Instant>) {
    match waiting {
        Some(since) => {
            tokio::time::sleep_until(tokio::time::Instant::from_std(
                since + Duration::from_secs(15),
            ))
            .await
        }
        None => std::future::pending::<()>().await,
    }
}

fn note_request(fetch: &mut Fetch, message: &Message) {
    match message {
        Message::GetHeaders { .. } => {
            fetch.expect_headers = true;
            fetch.waiting = Some(Instant::now());
        }
        Message::GetBlocks(ids) => {
            fetch.expect_blocks = fetch.expect_blocks.saturating_add(ids.len() as u32);
            fetch.waiting = Some(Instant::now());
        }
        Message::Ping(_) => fetch.expect_pong = true,
        _ => {}
    }
}

/// Solicited sync bodies do not consume the gossip budget. Serving requests
/// are paced separately by `ServingBudget`, as are all outbound session bytes.
/// Tips, transactions, and peer lists consume the per-second budget.
fn charge_frame(
    fetch: &mut Fetch,
    message: &Message,
    window: &mut Instant,
    count: &mut u32,
) -> Option<ViolationReason> {
    match message {
        Message::Headers(_) => {
            if fetch.expect_headers {
                fetch.expect_headers = false;
                fetch.waiting = None;
                None
            } else {
                Some(ViolationReason::Unexpected)
            }
        }
        Message::Block(_) => {
            if fetch.expect_blocks > 0 {
                fetch.expect_blocks -= 1;
                None
            } else {
                Some(ViolationReason::Unexpected)
            }
        }
        Message::Pong(_) => {
            if fetch.expect_pong {
                fetch.expect_pong = false;
                None
            } else {
                Some(ViolationReason::Unexpected)
            }
        }
        Message::GetHeaders { .. } | Message::GetBlocks(_) | Message::Ping(_) => None,
        Message::Tip { .. }
        | Message::Tx(_)
        | Message::TxInv(_)
        | Message::GetTx(_)
        | Message::Peers(_)
        | Message::Hello(_) => {
            if window.elapsed() >= Duration::from_secs(1) {
                *window = Instant::now();
                *count = 0;
            }
            *count = count.saturating_add(1);
            if *count > MAX_FRAMES_PER_SEC {
                Some(ViolationReason::FrameRate)
            } else {
                None
            }
        }
    }
}

fn violation_total(stats: &Counters) -> u64 {
    stats
        .violation_frame_rate
        .saturating_add(stats.violation_unexpected)
        .saturating_add(stats.violation_transition)
        .saturating_add(stats.violation_decode)
        .saturating_add(stats.violation_other)
}

fn note_fault(hub: &Hub, fault: SessionFault) {
    // A contended counter must still move: `into_inner` keeps the increment.
    //
    // The 2026-12-07 genesis join counted about one `peer_violations` per 18
    // blocks. Those frames were the sync plane. They are not a violation.
    // TLS record errors and non-EOF reads stay in `tls_errors` or
    // `peer_disconnects`.
    let mut stats = lock_stats(&hub.stats);
    match fault {
        SessionFault::Disconnect => {
            stats.peer_disconnects = stats.peer_disconnects.saturating_add(1);
        }
        SessionFault::Timeout => stats.timeouts = stats.timeouts.saturating_add(1),
        SessionFault::Tls => stats.tls_errors = stats.tls_errors.saturating_add(1),
        SessionFault::Malformed => {
            stats.malformed_frames = stats.malformed_frames.saturating_add(1);
        }
        SessionFault::PeerViolation(reason) => match reason {
            ViolationReason::FrameRate => {
                stats.violation_frame_rate = stats.violation_frame_rate.saturating_add(1);
            }
            ViolationReason::Unexpected => {
                stats.violation_unexpected = stats.violation_unexpected.saturating_add(1);
            }
            ViolationReason::InvalidTransition => {
                stats.violation_transition = stats.violation_transition.saturating_add(1);
            }
            ViolationReason::Decode => {
                stats.violation_decode = stats.violation_decode.saturating_add(1);
            }
            ViolationReason::Other => {
                stats.violation_other = stats.violation_other.saturating_add(1);
            }
        },
    }
}

fn lock_stats(stats: &std::sync::Mutex<Counters>) -> std::sync::MutexGuard<'_, Counters> {
    stats.lock().unwrap_or_else(|err| err.into_inner())
}

fn handshake_fault(err: &std::io::Error) -> SessionFault {
    match classify_read(err) {
        SessionFault::Malformed => SessionFault::Tls,
        other => other,
    }
}

fn write_fault(err: &NetError) -> SessionFault {
    match err {
        NetError::Msg("write timeout") => SessionFault::Timeout,
        _ => SessionFault::Disconnect,
    }
}

fn peer_allowed(allow: &Option<BTreeSet<HashPair>>, id: HashPair) -> bool {
    allow.as_ref().is_none_or(|set| set.contains(&id))
}

/// Put transactions from blocks that left the canonical chain back into the pool.
/// Admission still runs `apply`. A conflicting nonce is rejected.
fn reconcile_pool(pool: &mut Mempool, chain: &Chain, before: &[HashPair]) -> Vec<HashPair> {
    let canonical: BTreeSet<HashPair> = chain.canonical_ids().iter().copied().collect();
    for id in before {
        if canonical.contains(id) {
            continue;
        }
        let Some(transactions) = chain.user_transactions(*id) else {
            continue;
        };
        for tx in transactions {
            let _ = pool.admit(chain.state(), &tx);
        }
    }
    pool.revalidate(chain.state());
    let mut restored = Vec::new();
    for id in before {
        if canonical.contains(id) {
            continue;
        }
        let Some(transactions) = chain.user_transactions(*id) else {
            continue;
        };
        for tx in transactions {
            if let Ok(id) = commit_witness(&tx) {
                if pool.contains(id) {
                    restored.push(id);
                }
            }
        }
    }
    restored
}

fn commit_witness(bytes: &[u8]) -> Result<HashPair, ()> {
    aegis_crypto::commit(aegis_primitives::domain::WITNESS, bytes).map_err(|_| ())
}

fn load_seeds(home: &Path) -> Result<Vec<Seed>, NetError> {
    let path = home.join("seeds.txt");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path)?;
    let mut seeds = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((addr, peer_hex)) = line.split_once(' ') else {
            continue;
        };
        let Some((host, port)) = rpc::split_host_port(addr) else {
            continue;
        };
        let Ok(peer_id) = rpc::parse_peer_id(peer_hex) else {
            continue;
        };
        let cert_path = home
            .join("pins")
            .join(format!("{}.cert", hex_encode(peer_id.as_bytes())));
        let Ok(cert_der) = fs::read(&cert_path) else {
            continue;
        };
        seeds.push(Seed {
            host: host.to_string(),
            port,
            peer_id,
            cert_der,
        });
    }
    Ok(seeds)
}

fn write_seeds(home: &Path, seeds: &[Seed]) -> Result<(), NetError> {
    let pin_dir = home.join("pins");
    fs::create_dir_all(&pin_dir)?;
    let mut text = String::new();
    for seed in seeds {
        let hex = hex_encode(seed.peer_id.as_bytes());
        fs::write(pin_dir.join(format!("{hex}.cert")), &seed.cert_der)?;
        text.push_str(&format!("{}:{} {hex}\n", seed.host, seed.port));
    }
    fs::write(home.join("seeds.txt"), text)?;
    Ok(())
}

pub async fn hello_with_binding(hub: &Hub, exporter: &[u8]) -> Result<Message, NetError> {
    let (network, genesis, tip, height, work) = {
        let chain = hub.chain.lock().await;
        (
            chain.view().network_id,
            chain.genesis_id(),
            chain.tip_id(),
            chain.height(),
            chain.work_bytes(),
        )
    };
    let signature = hub
        .identity
        .sign_binding(exporter, hub.identity.cert_der())?;
    Ok(Message::Hello(Hello {
        version: PROTOCOL_VERSION,
        network_id: network,
        genesis,
        tip,
        height,
        work,
        peer_pk: hub.identity.public_key().to_vec(),
        peer_sig: signature,
        listen_port: hub.listen_port.load(AtomicOrdering::Relaxed) as u16,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn silent_hello_uses_remaining_handshake_deadline() {
        let admission = Admission::default();
        let slot = admission.reserve("::1".parse().unwrap(), false).unwrap();
        tokio::time::advance(Duration::from_secs(6)).await;
        let (mut stream, mut remote) = tokio::io::duplex(8192);
        let peer = tokio::spawn(async move {
            read_frame(&mut remote).await.unwrap();
            std::future::pending::<()>().await;
        });
        let start = tokio::time::Instant::now();
        let result = timeout_at(
            slot.deadline(),
            exchange_hello(&mut stream, &Message::Ping(0)),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(start.elapsed(), Duration::from_secs(4));
        drop(slot);
        assert_eq!(admission.snapshot().pending, 0);
        peer.abort();
        let _ = peer.await;
    }

    #[tokio::test(start_paused = true)]
    async fn session_writes_pace_bytes_without_changing_frames() {
        let (mut write, mut read) = tokio::io::duplex(8192);
        let message = Message::Block(vec![0x5a; aegis_primitives::MAX_BLOCK_BYTES]);
        let expected = encode(&message).unwrap();
        let reader = tokio::spawn(async move {
            for _ in 0..3 {
                assert_eq!(read_frame(&mut read).await.unwrap(), expected);
            }
        });
        let mut serving = ServingBudget::new();
        let start = tokio::time::Instant::now();
        for _ in 0..3 {
            write_message(&mut write, &message, Some(&mut serving))
                .await
                .unwrap();
        }
        reader.await.unwrap();
        // A one-frame burst cannot send three maximum bodies immediately.
        assert!(start.elapsed() >= Duration::from_millis(480));
    }

    #[tokio::test]
    async fn unanswered_headers_expire_despite_live_pongs() {
        let mut fetch = Fetch {
            rounds: 0,
            queued: VecDeque::new(),
            waiting: None,
            expect_headers: false,
            expect_blocks: 0,
            expect_pong: false,
        };
        note_request(
            &mut fetch,
            &Message::GetHeaders {
                from_height: 1,
                max: 64,
            },
        );
        assert!(fetch.waiting.is_some());
        // Model an outstanding request whose deadline is already due. Pings
        // and valid pongs must not renew it or clear it.
        let expired = Instant::now() - Duration::from_secs(16);
        fetch.waiting = Some(expired);
        let mut window = Instant::now();
        let mut count = 0;
        for nonce in 0..10 {
            note_request(&mut fetch, &Message::Ping(nonce));
            assert_eq!(
                charge_frame(&mut fetch, &Message::Pong(nonce), &mut window, &mut count),
                None
            );
            assert_eq!(fetch.waiting, Some(expired));
        }
        timeout(Duration::from_millis(100), sync_deadline(fetch.waiting))
            .await
            .unwrap();
        assert_eq!(
            charge_frame(
                &mut fetch,
                &Message::Headers(Vec::new()),
                &mut window,
                &mut count
            ),
            None
        );
        assert!(fetch.waiting.is_none());
        assert!(
            timeout(Duration::from_millis(10), sync_deadline(fetch.waiting))
                .await
                .is_err()
        );
    }

    #[test]
    fn admin_rpc_must_stay_on_loopback() {
        let err = check_admin_bind("0.0.0.0:9733".parse().unwrap()).unwrap_err();
        assert!(err.to_string().contains("loopback"));
        assert!(check_admin_bind("127.0.0.1:9733".parse().unwrap()).is_ok());
        assert!(check_admin_bind("[::1]:9733".parse().unwrap()).is_ok());
    }
}
