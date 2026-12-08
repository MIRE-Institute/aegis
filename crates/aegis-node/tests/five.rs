//! Five operating-system processes on one machine.
//!
//! They share a genesis, sync mined blocks, split, and rejoin onto the heavier
//! chain. The in-process test in `aegis-network` covers the same protocol.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use aegis_ledger::{serialize_genesis, ConsensusParams, GenesisSpec};
use aegis_policy::Policy;
use aegis_primitives::{AlgorithmId, Amount, Role, DEVNET_NETWORK_ID};
use aegis_state::{derive_account_id, Account, FeeSchedule, LedgerState, DEVNET_TIMELOCK};

struct Node {
    child: Child,
    home: PathBuf,
    listen: SocketAddr,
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

#[test]
fn five_processes_sync_and_rejoin() {
    let root = std::env::temp_dir().join(format!("aegis-m3-proc-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&root);
    let (genesis, state) = structural_genesis([9u8; 32]);
    let first = root.join("node0");
    aegis_chain::Chain::initialize(&first, &genesis, &state).unwrap();
    let mut homes = vec![first];
    for index in 1..5 {
        let home = root.join(format!("node{index}"));
        aegis_network::bootstrap(homes[0].as_path(), &home).unwrap();
        homes.push(home);
    }
    let nodes: Vec<Node> = homes.iter().map(|home| spawn_node(home)).collect();
    for node in &nodes {
        let cert = std::fs::read(node.home.join("peer.cert.der")).unwrap();
        let body = format!(
            "127.0.0.1:{}\n{}\n{}\n",
            node.listen.port(),
            node.peer_id,
            aegis_primitives::hex_encode(&cert)
        );
        for other in &nodes {
            if other.peer_id == node.peer_id {
                continue;
            }
            let response = http(other.rpc, "POST", "/admin/seed", Some(&other.token), &body);
            assert!(response.contains("ok"), "{response}");
        }
    }
    for node in &nodes {
        wait_status(node, |status| status.peers >= 3);
    }
    assert!(http(
        nodes[0].rpc,
        "POST",
        "/admin/mine",
        Some(&nodes[0].token),
        ""
    )
    .starts_with("mined "));
    assert!(http(
        nodes[0].rpc,
        "POST",
        "/admin/mine",
        Some(&nodes[0].token),
        ""
    )
    .starts_with("mined "));
    let origin = status_of(&nodes[0]);
    assert_eq!(origin.height, 2);
    for node in &nodes {
        let tip = origin.tip.clone();
        wait_status(node, move |status| status.height == 2 && status.tip == tip);
    }
    for node in &nodes {
        assert!(http(node.rpc, "POST", "/admin/pause", Some(&node.token), "").contains("paused"));
    }
    for node in &nodes {
        wait_status(node, |status| status.paused && status.peers == 0);
    }
    for _ in 0..3 {
        assert!(http(
            nodes[1].rpc,
            "POST",
            "/admin/mine",
            Some(&nodes[1].token),
            ""
        )
        .starts_with("mined "));
    }
    let heavy = status_of(&nodes[1]);
    assert_eq!(heavy.height, 5);
    for node in &nodes {
        assert!(http(node.rpc, "POST", "/admin/resume", Some(&node.token), "").contains("resumed"));
    }
    for node in &nodes {
        let tip = heavy.tip.clone();
        wait_status(node, move |status| status.height == 5 && status.tip == tip);
    }
    drop(nodes);
    let _ = std::fs::remove_dir_all(&root);
}

struct View {
    height: u64,
    tip: String,
    peers: usize,
    paused: bool,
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
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            // Keep draining after startup so later banner output retains a reader.
            let _ = tx.send(line);
        }
    });
    let mut peer_id = None;
    let mut listen = None;
    let mut rpc = None;
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline && (peer_id.is_none() || listen.is_none() || rpc.is_none()) {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(line) => {
                if let Some(value) = line.strip_prefix("peer_id: ") {
                    peer_id = Some(value.to_string());
                } else if let Some(value) = line.strip_prefix("listen: ") {
                    listen = value.parse().ok();
                } else if let Some(value) = line.strip_prefix("rpc: ") {
                    rpc = value.parse().ok();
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
    Node {
        child,
        home: home.to_path_buf(),
        listen: listen.expect("listen"),
        rpc: rpc.expect("rpc"),
        peer_id: peer_id.expect("peer id"),
        token,
    }
}

fn wait_status(node: &Node, mut pred: impl FnMut(&View) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut last = String::new();
    while Instant::now() < deadline {
        last = http(node.rpc, "GET", "/status", None, "");
        if let Some(status) = parse_status(&last) {
            if pred(&status) {
                return;
            }
        }
        thread::sleep(Duration::from_millis(200));
    }
    panic!("timed out for {} : {last}", node.peer_id);
}

fn status_of(node: &Node) -> View {
    let body = http(node.rpc, "GET", "/status", None, "");
    parse_status(&body).unwrap_or_else(|| panic!("status: {body}"))
}

fn parse_status(body: &str) -> Option<View> {
    Some(View {
        height: field_u64(body, "height")?,
        tip: field_string(body, "tip")?,
        peers: field_u64(body, "peers")? as usize,
        paused: body.contains("\"paused\":true"),
    })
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

fn http(addr: SocketAddr, method: &str, path: &str, token: Option<&str>, body: &str) -> String {
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).unwrap();
    let mut buf = String::new();
    let _ = stream.read_to_string(&mut buf);
    buf.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}

fn structural_genesis(salt: [u8; 32]) -> (Vec<u8>, LedgerState) {
    let spend = Policy::seal(
        Role::Spend,
        vec![
            (AlgorithmId::ML_DSA_65, vec![0x11; 1952]),
            (AlgorithmId::SLH_DSA_SHAKE_192S, vec![0x22; 48]),
        ],
    )
    .unwrap();
    let recovery = Policy::seal(
        Role::Recovery,
        vec![
            (AlgorithmId::ML_DSA_65, vec![0x33; 1952]),
            (AlgorithmId::SLH_DSA_SHAKE_192S, vec![0x44; 48]),
        ],
    )
    .unwrap();
    let spec = GenesisSpec {
        network_id: DEVNET_NETWORK_ID,
        timelock: DEVNET_TIMELOCK,
        fees: FeeSchedule::ZERO,
        allocation: Amount::new(1_000),
        salt,
        spend: spend.clone(),
        recovery: recovery.clone(),
        pops: Vec::new(),
        consensus: ConsensusParams::devnet(),
    };
    let (bytes, commitment) = serialize_genesis(&spec).unwrap();
    let treasury = derive_account_id(&DEVNET_NETWORK_ID, &salt, &spend, &recovery).unwrap();
    let account = Account::genesis(treasury, Amount::new(1_000), spend, recovery).unwrap();
    let state = LedgerState::from_accounts(
        DEVNET_NETWORK_ID,
        DEVNET_TIMELOCK,
        FeeSchedule::ZERO,
        treasury,
        commitment,
        vec![account],
    )
    .unwrap();
    (bytes, state)
}
