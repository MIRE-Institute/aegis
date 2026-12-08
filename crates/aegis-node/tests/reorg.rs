//! Five operating-system processes, one genesis, and fork choice by work.
//!
//! Blocks move through the peer protocol and `Chain::ingest`. The test does
//! not copy a grown ledger from one home to another. A new process is given
//! the genesis manifest and the height-0 snapshot, then it downloads blocks.
//!
//! The genesis half-life is 30 seconds so a short run can produce a block
//! whose work is more than one. Devnet's published half-life is 172800
//! seconds; the fork-choice rule is the same one. Run this in release.
//! SLH-DSA-SHAKE-192s signatures are real.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use aegis_crypto::{key_id, MlDsaKey, SlhKey};
use aegis_ledger::{
    establish, prepare, seal_prepared, signing_message, ConsensusParams, Draft, GenesisSpec,
    Witness,
};
use aegis_policy::Policy;
use aegis_primitives::{AlgorithmId, Amount, HashPair, Role, DEVNET_NETWORK_ID};
use aegis_state::{derive_account_id, FeeSchedule, DEVNET_TIMELOCK};

const EXPIRY: u64 = 400;
const HALF_LIFE: u64 = 30;

struct Node {
    child: Child,
    home: PathBuf,
    rpc: SocketAddr,
    peer_id: String,
    token: String,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct View {
    height: u64,
    tip: String,
    work: u128,
    peers: usize,
    synced: bool,
    paused: bool,
    state: String,
    time: u64,
    mempool: usize,
    bad_frames: u64,
    invalid_blocks: u64,
    rejected_hellos: u64,
}

type Signer = Box<dyn Fn(&[u8]) -> Vec<u8>>;

struct Key {
    algorithm: AlgorithmId,
    public: Vec<u8>,
    sign: Signer,
}

struct World {
    genesis: Vec<u8>,
    state: aegis_state::LedgerState,
    treasury: HashPair,
    account_b: HashPair,
    tx_create: Vec<u8>,
    tx_win: Vec<u8>,
    tx_lose: Vec<u8>,
    tx_next: Vec<u8>,
}

impl Key {
    fn id(&self) -> HashPair {
        key_id(self.algorithm, &self.public).unwrap()
    }
}

#[test]
fn five_processes_reorg_on_work_and_restart() {
    let root = std::env::temp_dir().join(format!("aegis-reorg-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&root);
    let world = signed_world();
    let genesis = &world.genesis;
    let state = &world.state;
    let treasury = world.treasury;
    let account_b = world.account_b;
    let mut homes = Vec::new();
    for index in 0..5 {
        let home = root.join(format!("node{index}"));
        aegis_chain::Chain::initialize(&home, genesis, state).unwrap();
        homes.push(home);
    }
    let nodes = start_all(&homes);
    mesh(&nodes);
    wait_peers(&nodes, &[0, 1, 2, 3, 4], 4);

    let before_pause = bad_frames(&nodes);
    admin(&nodes[4], "/admin/pause", b"");
    wait_until(&nodes[4], |view| view.paused && view.peers == 0);
    let mined = mine(&nodes[0], "");
    let height_paused = status_of(&nodes[4]).height;
    assert_eq!(height_paused, 0, "paused node mined or synced");
    admin(&nodes[4], "/admin/resume", b"");
    wait_indexes(&nodes, &[0, 1, 2, 3, 4], &mined.1, 1);
    let after_pause = bad_frames(&nodes);
    eprintln!(
        "catchup height=1 tip={} bad_frames_before={before_pause} bad_frames_after={after_pause}",
        mined.1
    );

    submit(&nodes[0], &world.tx_create);
    let created = mine(&nodes[0], "");
    wait_indexes(&nodes, &[0, 1, 2, 3, 4], &created.1, 2);
    assert_account(&nodes, &treasury, 999_000, 1);
    assert_account(&nodes, &account_b, 1_000, 0);

    let common = status_of(&nodes[0]);
    partition(&nodes, &[0, 1, 2]);
    partition(&nodes, &[3, 4]);
    wait_peers(&nodes, &[0, 1, 2], 2);
    wait_peers(&nodes, &[3, 4], 1);
    let mut side_a = Vec::new();
    for _ in 0..3 {
        side_a.push(mine(&nodes[0], ""));
    }
    let mut side_b = Vec::new();
    for _ in 0..2 {
        side_b.push(mine(&nodes[3], "nonce 50000"));
    }
    wait_indexes(&nodes, &[0, 1, 2], &side_a[2].1, 5);
    wait_indexes(&nodes, &[3, 4], &side_b[1].1, 4);
    let heavy = status_of(&nodes[0]);
    let light = status_of(&nodes[3]);
    let unit_a = heavy.work - common.work;
    let unit_b = light.work - common.work;
    assert_eq!(unit_a / 3, unit_b / 2, "per-block work diverged");
    assert!(heavy.work > light.work);
    clear_partition(&nodes);
    wait_indexes(&nodes, &[0, 1, 2, 3, 4], &heavy.tip, 5);
    assert_account(&nodes, &treasury, 999_000, 1);
    assert_same_state(&nodes);
    eprintln!(
        "work_fork height_a=5 height_b=4 work_a={} work_b={} unit={}",
        heavy.work,
        light.work,
        unit_a / 3
    );

    partition(&nodes, &[0, 1, 2]);
    partition(&nodes, &[3, 4]);
    wait_peers(&nodes, &[0, 1, 2], 2);
    wait_peers(&nodes, &[3, 4], 1);
    submit(&nodes[0], &world.tx_win);
    let mut win_blocks = Vec::new();
    for _ in 0..3 {
        win_blocks.push(mine(&nodes[0], ""));
    }
    submit(&nodes[3], &world.tx_lose);
    submit(&nodes[3], &world.tx_next);
    let mut lose_blocks = Vec::new();
    for _ in 0..2 {
        lose_blocks.push(mine(&nodes[3], "nonce 50000"));
    }
    wait_indexes(&nodes, &[0, 1, 2], &win_blocks[2].1, 8);
    wait_indexes(&nodes, &[3, 4], &lose_blocks[1].1, 7);
    let win = status_of(&nodes[0]);
    let lose = status_of(&nodes[3]);
    assert!(win.work > lose.work);
    clear_partition(&nodes);
    wait_indexes(&nodes, &[0, 1, 2, 3, 4], &win.tip, 8);
    assert_account(&nodes, &treasury, 998_900, 2);
    assert_account(&nodes, &account_b, 1_100, 0);
    wait_until_all(&nodes, |view| view.mempool == 1);
    let follow = mine(&nodes[0], "");
    wait_indexes(&nodes, &[0, 1, 2, 3, 4], &follow.1, 9);
    assert_account(&nodes, &treasury, 998_899, 3);
    wait_until_all(&nodes, |view| view.mempool == 0);
    assert_same_state(&nodes);
    eprintln!(
        "conflict_reorg tip={} treasury_nonce=3 mempool_cleared=1",
        follow.1
    );

    let tied_base = status_of(&nodes[0]);
    partition(&nodes, &[0, 1, 2]);
    partition(&nodes, &[3, 4]);
    wait_peers(&nodes, &[0, 1, 2], 2);
    wait_peers(&nodes, &[3, 4], 1);
    let left = mine(&nodes[0], "nonce 0");
    let right = mine(&nodes[3], "nonce 50000");
    wait_indexes(&nodes, &[0, 1, 2], &left.1, tied_base.height + 1);
    wait_indexes(&nodes, &[3, 4], &right.1, tied_base.height + 1);
    let left_view = status_of(&nodes[0]);
    let right_view = status_of(&nodes[3]);
    assert_eq!(left_view.work, right_view.work);
    assert_ne!(left_view.tip, right_view.tip);
    let smaller = if left_view.tip < right_view.tip {
        left_view.tip.clone()
    } else {
        right_view.tip.clone()
    };
    let larger = if smaller == left_view.tip {
        right_view.tip.clone()
    } else {
        left_view.tip.clone()
    };
    clear_partition(&nodes);
    wait_indexes(&nodes, &[0, 1, 2, 3, 4], &smaller, tied_base.height + 1);
    eprintln!("equal_work_tie winner={smaller}");
    partition(&nodes, &[0, 1, 2]);
    partition(&nodes, &[3, 4]);
    wait_peers(&nodes, &[0, 1, 2], 2);
    wait_peers(&nodes, &[3, 4], 1);
    let extender = if larger == left.1 {
        &nodes[0]
    } else {
        &nodes[3]
    };
    let resolved = mine(extender, &format!("parent {larger}"));
    clear_partition(&nodes);
    wait_indexes(&nodes, &[0, 1, 2, 3, 4], &resolved.1, tied_base.height + 2);
    let parent = block_previous(&nodes[0], &resolved.1);
    assert_eq!(parent, larger);
    assert!(status_of(&nodes[0]).work > left_view.work);
    eprintln!("tie_resolved_by_work parent={larger} tip={}", resolved.1);

    let fork_base = status_of(&nodes[0]);
    partition(&nodes, &[0, 1, 2]);
    partition(&nodes, &[3, 4]);
    wait_peers(&nodes, &[0, 1, 2], 2);
    wait_peers(&nodes, &[3, 4], 1);
    let mut tall = Vec::new();
    for _ in 0..3 {
        tall.push(mine(&nodes[0], ""));
    }
    let early = fork_base.time + 1;
    mine(&nodes[3], &format!("timestamp {early}\nnonce 7"));
    let short_time = status_of(&nodes[3]).time;
    let short_second = mine(&nodes[3], &format!("timestamp {}\nnonce 7", short_time + 1));
    wait_indexes(&nodes, &[0, 1, 2], &tall[2].1, fork_base.height + 3);
    wait_indexes(&nodes, &[3, 4], &short_second.1, fork_base.height + 2);
    let tall_view = status_of(&nodes[0]);
    let short_view = status_of(&nodes[3]);
    assert!(short_view.height < tall_view.height);
    assert!(
        short_view.work > tall_view.work,
        "short {} tall {}",
        short_view.work,
        tall_view.work
    );
    clear_partition(&nodes);
    wait_indexes(&nodes, &[0, 1, 2, 3, 4], &short_view.tip, short_view.height);
    assert_same_state(&nodes);
    eprintln!(
        "short_heavier height={} work={} tall_height={} tall_work={}",
        short_view.height, short_view.work, tall_view.height, tall_view.work
    );

    let settled = status_of(&nodes[0]);
    assert_eq!(settled.invalid_blocks, 0);
    assert_eq!(settled.rejected_hellos, 0);
    let homes: Vec<PathBuf> = nodes.iter().map(|node| node.home.clone()).collect();
    let tokens: Vec<String> = nodes.iter().map(|node| node.token.clone()).collect();
    drop(nodes);
    let nodes = start_all(&homes);
    for (node, token) in nodes.iter().zip(tokens.iter()) {
        assert_eq!(node.token, *token);
    }
    mesh(&nodes);
    wait_indexes(&nodes, &[0, 1, 2, 3, 4], &settled.tip, settled.height);
    assert_eq!(status_of(&nodes[0]).state, settled.state);
    assert_account(&nodes, &treasury, 998_899, 3);
    eprintln!("restart tip={} state={}", settled.tip, settled.state);

    let fresh = root.join("node5");
    aegis_network::bootstrap(nodes[0].home.as_path(), &fresh).unwrap();
    {
        let opened = aegis_chain::Chain::open(&fresh).unwrap();
        assert_eq!(opened.height(), 0);
        assert_eq!(opened.tip_id(), opened.genesis_id());
    }
    let fresh_node = spawn_node(&fresh);
    for node in &nodes {
        seed_each(&fresh_node, node);
        seed_each(node, &fresh_node);
    }
    let mut all = nodes;
    all.push(fresh_node);
    wait_indexes(&all, &[0, 1, 2, 3, 4, 5], &settled.tip, settled.height);
    assert_eq!(status_of(&all[5]).state, settled.state);
    assert_account(&all, &treasury, 998_899, 3);
    eprintln!(
        "genesis_sync height={} tip={} bad_frames={}",
        settled.height,
        settled.tip,
        bad_frames(&all)
    );
    drop(all);
    let _ = std::fs::remove_dir_all(&root);
}

fn signed_world() -> World {
    let mut keys = Vec::new();
    for _ in 0..4 {
        let key = MlDsaKey::generate().unwrap();
        let public = key.public_key().to_vec();
        keys.push(Key {
            algorithm: AlgorithmId::ML_DSA_65,
            public,
            sign: Box::new(move |message| key.sign(message).unwrap()),
        });
    }
    for _ in 0..4 {
        let key = SlhKey::generate().unwrap();
        let public = key.public_key().to_vec();
        keys.push(Key {
            algorithm: AlgorithmId::SLH_DSA_SHAKE_192S,
            public,
            sign: Box::new(move |message| key.sign(message).unwrap()),
        });
    }
    let spend = policy(&keys, Role::Spend, 0, 4);
    let recovery = policy(&keys, Role::Recovery, 1, 5);
    let salt = [3u8; 32];
    let preimage = aegis_state::descriptor(&DEVNET_NETWORK_ID, &salt, &spend, &recovery).unwrap();
    let mut pops = Vec::new();
    for (role, policy) in [(Role::PopSpend, &spend), (Role::PopRecovery, &recovery)] {
        for described in policy.keys() {
            let key = keys
                .iter()
                .find(|key| key.id() == described.key_id)
                .unwrap();
            pops.push(Witness {
                role,
                key_id: described.key_id,
                algorithm: described.algorithm,
                signature: (key.sign)(&signing_message(role, &preimage)),
            });
        }
    }
    let mut consensus = ConsensusParams::devnet();
    consensus.half_life_seconds = HALF_LIFE;
    consensus.subsidy = 0;
    let established = establish(GenesisSpec {
        network_id: DEVNET_NETWORK_ID,
        timelock: DEVNET_TIMELOCK,
        fees: FeeSchedule::ZERO,
        allocation: Amount::new(1_000_000),
        salt,
        spend: spend.clone(),
        recovery: recovery.clone(),
        pops,
        consensus,
    })
    .unwrap();
    let spend_b = policy(&keys, Role::Spend, 2, 6);
    let recovery_b = policy(&keys, Role::Recovery, 3, 7);
    let salt_b = [5u8; 32];
    let account_b = derive_account_id(&DEVNET_NETWORK_ID, &salt_b, &spend_b, &recovery_b).unwrap();
    let create = prepare(
        &established.state,
        Draft::CreateAccount {
            funding: established.treasury,
            salt: salt_b,
            endowment: Amount::new(1_000),
            spend: spend_b,
            recovery: recovery_b,
            expiry_height: EXPIRY,
        },
    )
    .unwrap();
    let tx_create = seal(&keys, &create);
    let mut after_create = aegis_ledger::apply(&established.state, &tx_create)
        .unwrap()
        .state;
    let tx_win = transfer(&keys, &after_create, established.treasury, account_b, 100);
    let tx_lose = transfer(&keys, &after_create, established.treasury, account_b, 250);
    after_create = aegis_ledger::apply(&after_create, &tx_win).unwrap().state;
    let tx_next = transfer(&keys, &after_create, established.treasury, account_b, 1);
    World {
        genesis: established.genesis_bytes,
        state: established.state,
        treasury: established.treasury,
        account_b,
        tx_create,
        tx_win,
        tx_lose,
        tx_next,
    }
}

fn policy(keys: &[Key], role: Role, lattice: usize, hash: usize) -> Policy {
    Policy::seal(
        role,
        vec![
            (keys[lattice].algorithm, keys[lattice].public.clone()),
            (keys[hash].algorithm, keys[hash].public.clone()),
        ],
    )
    .unwrap()
}

fn seal(keys: &[Key], prepared: &aegis_ledger::PreparedTx) -> Vec<u8> {
    let mut witnesses = Vec::new();
    for required in &prepared.required {
        let key = keys
            .iter()
            .find(|key| key.id() == required.key_id)
            .expect("signer");
        witnesses.push(Witness {
            role: required.role,
            key_id: required.key_id,
            algorithm: required.algorithm,
            signature: (key.sign)(&signing_message(required.role, &prepared.intent_bytes)),
        });
    }
    seal_prepared(prepared, witnesses).unwrap()
}

fn transfer(
    keys: &[Key],
    state: &aegis_state::LedgerState,
    from: HashPair,
    to: HashPair,
    amount: u128,
) -> Vec<u8> {
    let prepared = prepare(
        state,
        Draft::Transfer {
            from,
            to,
            amount: Amount::new(amount),
            expiry_height: EXPIRY,
        },
    )
    .unwrap();
    seal(keys, &prepared)
}

fn start_all(homes: &[PathBuf]) -> Vec<Node> {
    homes.iter().map(|home| spawn_node(home)).collect()
}

fn spawn_node(home: &Path) -> Node {
    let mut child = Command::new(env!("CARGO_BIN_EXE_aegis"))
        .args([
            "--home",
            home.to_str().unwrap(),
            "net",
            "run",
            "--listen",
            "127.0.0.1:0",
            "--rpc",
            "127.0.0.1:0",
            "--mine-interval-ms",
            "60000",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(
            std::fs::File::create(home.join("network.stderr.log")).unwrap(),
        ))
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            // Keep draining after startup stops receiving banner lines.
            // Closing this pipe while print_banner is still writing can make
            // the child exit with BrokenPipe, especially on Windows restart.
            let _ = tx.send(line);
        }
    });
    let mut peer_id = None;
    let mut rpc = None;
    let mut listen = None;
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && (peer_id.is_none() || rpc.is_none() || listen.is_none()) {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(line) => {
                if let Some(value) = line.strip_prefix("peer_id: ") {
                    peer_id = Some(value.to_string());
                } else if let Some(value) = line.strip_prefix("rpc: ") {
                    rpc = value.parse().ok();
                } else if let Some(value) = line.strip_prefix("listen: ") {
                    let addr: SocketAddr = value.parse().unwrap();
                    listen = Some(addr.port());
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    let token = std::fs::read_to_string(home.join("rpc.token"))
        .unwrap()
        .trim()
        .to_string();
    std::fs::write(
        home.join("listen.port"),
        listen.expect("listen").to_string(),
    )
    .unwrap();
    Node {
        child,
        home: home.to_path_buf(),
        rpc: rpc.expect("rpc"),
        peer_id: peer_id.expect("peer id"),
        token,
    }
}

fn mesh(nodes: &[Node]) {
    for node in nodes {
        for other in nodes {
            if other.peer_id == node.peer_id {
                continue;
            }
            seed_each(other, node);
        }
    }
}

fn seed_each(into: &Node, peer: &Node) {
    let cert = std::fs::read(peer.home.join("peer.cert.der")).unwrap();
    let body = format!(
        "127.0.0.1:{}\n{}\n{}\n",
        listen_port(peer),
        peer.peer_id,
        aegis_primitives::hex_encode(&cert)
    );
    let response = admin(into, "/admin/seed", body.as_bytes());
    assert!(response.starts_with("ok"), "{response}");
}

fn listen_port(node: &Node) -> u16 {
    std::fs::read_to_string(node.home.join("listen.port"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

fn partition(nodes: &[Node], group: &[usize]) {
    for index in group {
        let mut body = String::new();
        for other in group {
            if other == index {
                continue;
            }
            body.push_str(&nodes[*other].peer_id);
            body.push('\n');
        }
        let response = admin(&nodes[*index], "/admin/partition", body.as_bytes());
        assert!(response.starts_with("partition "), "{response}");
    }
}

fn clear_partition(nodes: &[Node]) {
    for node in nodes {
        let response = admin(node, "/admin/partition", b"");
        assert!(response.starts_with("partition cleared"), "{response}");
    }
}

fn mine(node: &Node, body: &str) -> (u64, String) {
    let response = admin(node, "/admin/mine", body.as_bytes());
    assert!(response.starts_with("mined "), "{response}");
    let mut parts = response.split_whitespace();
    let _ = parts.next();
    let height: u64 = parts.next().unwrap().parse().unwrap();
    let id = parts.next().unwrap().to_string();
    (height, id)
}

fn submit(node: &Node, tx: &[u8]) {
    let response = request(node.rpc, "POST", "/tx", None, tx);
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("accepted "), "{text}");
}

fn admin(node: &Node, path: &str, body: &[u8]) -> String {
    let bytes = request(node.rpc, "POST", path, Some(&node.token), body);
    String::from_utf8_lossy(&bytes).to_string()
}

fn wait_peers(nodes: &[Node], indexes: &[usize], peers: usize) {
    for index in indexes {
        wait_until(&nodes[*index], |view| view.peers >= peers && !view.paused);
    }
}

#[track_caller]
fn wait_until_all(nodes: &[Node], mut pred: impl FnMut(&View) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let mut ready = true;
        let mut last = Vec::new();
        for node in nodes {
            let body = String::from_utf8_lossy(&request(node.rpc, "GET", "/status", None, b""))
                .to_string();
            match parse_status(&body) {
                Some(view) if pred(&view) => {}
                _ => ready = false,
            }
            last.push(body);
        }
        if ready {
            return;
        }
        if Instant::now() > deadline {
            panic!("timed out waiting for every node: {last:#?}");
        }
        thread::sleep(Duration::from_millis(200));
    }
}

fn wait_indexes(nodes: &[Node], indexes: &[usize], tip: &str, height: u64) {
    for index in indexes {
        let tip = tip.to_string();
        wait_until(&nodes[*index], move |view| {
            view.height == height && view.tip == tip && view.synced
        });
    }
}

fn wait_until(node: &Node, mut pred: impl FnMut(&View) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut last = String::new();
    while Instant::now() < deadline {
        last = String::from_utf8_lossy(&request(node.rpc, "GET", "/status", None, b"")).to_string();
        if let Some(view) = parse_status(&last) {
            if pred(&view) {
                return;
            }
        }
        thread::sleep(Duration::from_millis(200));
    }
    panic!("{} timed out: {last}", node.peer_id);
}

fn status_of(node: &Node) -> View {
    let body = String::from_utf8_lossy(&request(node.rpc, "GET", "/status", None, b"")).to_string();
    parse_status(&body).unwrap_or_else(|| panic!("status: {body}"))
}

fn assert_same_state(nodes: &[Node]) {
    let first = status_of(&nodes[0]);
    for node in &nodes[1..] {
        let view = status_of(node);
        assert_eq!(view.tip, first.tip, "{}", node.peer_id);
        assert_eq!(view.state, first.state, "{}", node.peer_id);
        assert_eq!(view.work, first.work, "{}", node.peer_id);
        assert_eq!(view.height, first.height, "{}", node.peer_id);
    }
}

fn assert_account(nodes: &[Node], id: &HashPair, balance: u128, nonce: u64) {
    for node in nodes {
        let body = String::from_utf8_lossy(&request(
            node.rpc,
            "GET",
            &format!("/account/{id}"),
            None,
            b"",
        ))
        .to_string();
        assert_eq!(
            field_string(&body, "balance_atomic").as_deref(),
            Some(balance.to_string().as_str()),
            "{body}"
        );
        assert_eq!(field_u64(&body, "nonce"), Some(nonce), "{body}");
    }
}

fn block_previous(node: &Node, id: &str) -> String {
    let body = String::from_utf8_lossy(&request(
        node.rpc,
        "GET",
        &format!("/block/{id}"),
        None,
        b"",
    ))
    .to_string();
    field_string(&body, "previous").unwrap_or_else(|| panic!("block: {body}"))
}

fn bad_frames(nodes: &[Node]) -> u64 {
    nodes.iter().map(|node| status_of(node).bad_frames).sum()
}

fn parse_status(body: &str) -> Option<View> {
    Some(View {
        height: field_u64(body, "height")?,
        tip: field_string(body, "tip")?,
        work: work_value(&field_string(body, "work")?),
        peers: field_u64(body, "peers")? as usize,
        synced: body.contains("\"synced\":true"),
        paused: body.contains("\"paused\":true"),
        state: field_string(body, "state")?,
        time: field_u64(body, "time")?,
        mempool: field_u64(body, "mempool_txs")? as usize,
        bad_frames: field_u64(body, "bad_frames")?,
        invalid_blocks: field_u64(body, "invalid_blocks")?,
        rejected_hellos: field_u64(body, "rejected_hellos")?,
    })
}

fn work_value(hex: &str) -> u128 {
    let raw = aegis_primitives::hex_decode(hex).unwrap();
    assert_eq!(raw.len(), 64, "{hex}");
    assert!(raw[16..].iter().all(|byte| *byte == 0), "{hex}");
    let mut le = [0u8; 16];
    le.copy_from_slice(&raw[..16]);
    u128::from_le_bytes(le)
}

fn field_u64(body: &str, name: &str) -> Option<u64> {
    let key = format!("\"{name}\":");
    let rest = body.split(&key).nth(1)?;
    rest.split([',', '}']).next()?.parse().ok()
}

fn field_string(body: &str, name: &str) -> Option<String> {
    let key = format!("\"{name}\":\"");
    let rest = body.split(&key).nth(1)?;
    Some(rest.split('"').next()?.to_string())
}

fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &[u8],
) -> Vec<u8> {
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(token) = token {
        head.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let split = text.find("\r\n\r\n").map(|index| index + 4).unwrap_or(0);
    buf[split..].to_vec()
}
