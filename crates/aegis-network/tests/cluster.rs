//! Five processes-worth of ledgers, in tasks: sync, partition, rejoin, and a bad peer.
//!
//! The OS-process test lives beside the binary. This one drives the same
//! `run` loop so a failure is a protocol failure rather than a process failure.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aegis_ledger::{serialize_genesis, ConsensusParams, GenesisSpec};
use aegis_network::{bootstrap, cert_path, run, Bound, NetConfig};
use aegis_policy::Policy;
use aegis_primitives::{AlgorithmId, Amount, Role, DEVNET_NETWORK_ID};
use aegis_state::{derive_account_id, Account, FeeSchedule, LedgerState, DEVNET_TIMELOCK};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::time::{sleep, timeout};

#[path = "support/retry_fixture.rs"]
mod retry_fixture;

#[derive(Debug, Deserialize)]
struct Status {
    storage_ready: bool,
    invalid_blocks: u64,
    state: String,
    height: u64,
    tip: String,
    peers: usize,
    mempool_txs: usize,
    synced: bool,
    sync_state: String,
    rejected_hellos: u64,
    pending_handshakes: usize,
    handshake_rejections_source: u64,
    bad_frames: u64,
    malformed_frames: u64,
    tls_errors: u64,
    timeouts: u64,
    peer_violations: u64,
    peer_disconnects: u64,
    paused: bool,
}

struct Running {
    home: PathBuf,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), aegis_network::NetError>>,
    bound: Bound,
    token: String,
}

async fn raw_rpc(
    node: &Running,
    method: &str,
    path: &str,
    body: &[u8],
    admin: bool,
) -> (u16, String) {
    let mut socket = TcpStream::connect(node.bound.rpc).await.unwrap();
    let authorization = if admin {
        format!("Authorization: Bearer {}\r\n", node.token)
    } else {
        String::new()
    };
    let header=format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{authorization}Content-Length: {}\r\n\r\n",body.len());
    socket.write_all(header.as_bytes()).await.unwrap();
    socket.write_all(body).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), socket.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let response = String::from_utf8(response).unwrap();
    let (header, body) = response.split_once("\r\n\r\n").unwrap();
    (
        header.split_whitespace().nth(1).unwrap().parse().unwrap(),
        body.to_string(),
    )
}

async fn stop(node: Running) {
    node.shutdown.send(true).unwrap();
    timeout(Duration::from_secs(5), node.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn storage_read_metadata_failure_quarantines_and_reopens_without_losing_pending() {
    let root = std::env::temp_dir().join(format!("aegis-read-metadata-rpc-{}", std::process::id()));
    let home = root.join("node");
    let f = retry_fixture::fixture();
    aegis_chain::Chain::initialize(&home, &f.genesis, &f.state).unwrap();
    let node = start(&home).await;
    assert_eq!(
        raw_rpc(&node, "POST", "/tx", &f.transactions[0], false)
            .await
            .0,
        200
    );
    std::fs::rename(home.join("state.bin"), home.join("saved-state.bin")).unwrap();
    std::fs::create_dir(home.join("state.bin")).unwrap();
    assert_eq!(
        raw_rpc(&node, "POST", "/admin/mine", b"", true).await.0,
        503
    );
    let failed = status_of(&node).await;
    assert!(!failed.storage_ready && failed.paused);
    assert_eq!(failed.height, 0);
    assert_eq!(failed.mempool_txs, 1);
    assert_eq!(failed.invalid_blocks, 0);
    assert_eq!(failed.peer_violations, 0);
    std::fs::remove_dir(home.join("state.bin")).unwrap();
    std::fs::rename(home.join("saved-state.bin"), home.join("state.bin")).unwrap();
    assert_eq!(
        raw_rpc(&node, "POST", "/admin/resume", b"", true).await.0,
        503
    );
    stop(node).await;
    let node = start(&home).await;
    assert!(status_of(&node).await.storage_ready);
    assert_eq!(status_of(&node).await.mempool_txs, 1);
    assert!(raw_rpc(&node, "POST", "/admin/mine", b"", true)
        .await
        .1
        .starts_with("mined "));
    let id = aegis_chain::transaction_identity(&f.transactions[0])
        .unwrap()
        .transaction_id;
    let receipt = receipt_json(&node, &format!("/tx/{id}")).await;
    assert_eq!(receipt["status"], "canonical");
    assert_eq!(receipt["canonical"]["height"], 1);
    assert_eq!(
        raw_rpc(&node, "POST", "/tx", &f.transactions[0], false)
            .await
            .0,
        422
    );
    stop(node).await;
    let chain = aegis_chain::Chain::open(&home).unwrap();
    assert_eq!(chain.state().account(f.sender).unwrap().nonce(), 1);
    assert_eq!(
        chain.state().account(f.recipient).unwrap().balance(),
        Amount::new(1)
    );
    std::fs::remove_dir_all(root).unwrap();
}

async fn receipt_json(node: &Running, path: &str) -> serde_json::Value {
    let (code, body) = raw_rpc(node, "GET", path, b"", false).await;
    assert_eq!(code, 200, "{path}: {body}");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["finality"], "not_established");
    let status = status_of(node).await;
    assert_eq!(value["checkpoint"]["tip"], status.tip);
    assert_eq!(value["checkpoint"]["height"], status.height);
    assert_eq!(value["checkpoint"]["state_root"], status.state);
    value
}

#[tokio::test]
async fn durable_pending_admission_and_post_commit_failure_reconcile_after_restart() {
    let root = std::env::temp_dir().join(format!("aegis-durable-rpc-{}", std::process::id()));
    let home = root.join("node");
    let f = retry_fixture::fixture_with_dependency();
    aegis_chain::Chain::initialize(&home, &f.genesis, &f.state).unwrap();
    let node = start(&home).await;
    assert_eq!(
        raw_rpc(&node, "POST", "/tx", &f.transactions[0], false)
            .await
            .0,
        200
    );
    assert_eq!(
        aegis_storage::load_pending(&home).unwrap(),
        vec![f.transactions[0].clone()]
    );
    // Valid after funding, but receiver sorts before sender: accepting this
    // candidate would make the stored queue unreplayable at the same tip.
    assert_eq!(
        raw_rpc(&node, "POST", "/tx", f.dependency.as_ref().unwrap(), false)
            .await
            .0,
        422
    );
    assert!(status_of(&node).await.storage_ready);
    assert_eq!(
        aegis_storage::load_pending(&home).unwrap(),
        vec![f.transactions[0].clone()]
    );
    std::fs::create_dir(home.join("pool.bin.tmp")).unwrap();
    let (code, error) = raw_rpc(&node, "POST", "/tx", &f.transactions[1], false).await;
    assert_eq!(code, 503);
    assert!(error.contains("uncertain"));
    let failed = status_of(&node).await;
    assert!(!failed.storage_ready && failed.paused && !failed.synced);
    assert_eq!(failed.height, 0);
    assert_eq!(failed.mempool_txs, 1);
    assert_eq!(failed.sync_state, "storage_fault");
    assert_eq!(failed.invalid_blocks, 0);
    let txid = aegis_chain::transaction_identity(&f.transactions[0])
        .unwrap()
        .transaction_id;
    for path in [
        "/health".to_string(),
        format!("/tx/{txid}"),
        format!("/account/{}/nonce/0", f.sender),
        format!("/account/{}", f.sender),
    ] {
        assert_eq!(raw_rpc(&node, "GET", &path, b"", false).await.0, 503);
    }
    assert_eq!(
        raw_rpc(&node, "POST", "/admin/resume", b"", true).await.0,
        503
    );
    std::fs::remove_dir(home.join("pool.bin.tmp")).unwrap();
    assert_eq!(
        raw_rpc(&node, "POST", "/tx", &f.transactions[1], false)
            .await
            .0,
        503
    );
    assert_eq!(
        raw_rpc(&node, "POST", "/admin/mine", b"", true).await.0,
        503
    );
    stop(node).await;
    let node = start(&home).await;
    assert_eq!(status_of(&node).await.mempool_txs, 1);
    assert_eq!(
        raw_rpc(&node, "POST", "/tx", &f.transactions[1], false)
            .await
            .0,
        200
    );
    stop(node).await;
    let node = start(&home).await;
    assert_eq!(status_of(&node).await.mempool_txs, 2);
    assert_eq!(aegis_storage::load_pending(&home).unwrap(), f.transactions);
    // Chain publication succeeds, then pool removal cannot publish. A 503 must
    // not undo the canonical block or report it as invalid.
    std::fs::create_dir(home.join("pool.bin.tmp")).unwrap();
    assert_eq!(
        raw_rpc(&node, "POST", "/admin/mine", b"", true).await.0,
        503
    );
    let committed = status_of(&node).await;
    assert_eq!(committed.height, 1);
    assert_eq!(committed.mempool_txs, 0);
    assert!(!committed.storage_ready && committed.paused);
    assert_eq!(committed.invalid_blocks, 0);
    assert_eq!(aegis_storage::load_pending(&home).unwrap(), f.transactions);
    stop(node).await;
    std::fs::remove_dir(home.join("pool.bin.tmp")).unwrap();
    let node = start(&home).await;
    assert!(status_of(&node).await.storage_ready);
    assert_eq!(status_of(&node).await.mempool_txs, 0);
    assert!(aegis_storage::load_pending(&home).unwrap().is_empty());
    for (index, tx) in f.transactions.iter().enumerate() {
        let id = aegis_chain::transaction_identity(tx)
            .unwrap()
            .transaction_id;
        let receipt = receipt_json(&node, &format!("/tx/{id}")).await;
        assert_eq!(receipt["status"], "canonical");
        assert_eq!(receipt["canonical"]["transaction_index"], index);
        assert_eq!(raw_rpc(&node, "POST", "/tx", tx, false).await.0, 422);
    }
    stop(node).await;
    let chain = aegis_chain::Chain::open(&home).unwrap();
    assert_eq!(chain.state().account(f.sender).unwrap().nonce(), 2);
    assert_eq!(
        chain.state().account(f.recipient).unwrap().balance(),
        Amount::new(2)
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn peer_pending_write_failures_do_not_blame_honest_admission_or_blocks() {
    let root = std::env::temp_dir().join(format!("aegis-durable-peer-{}", std::process::id()));
    let source_home = root.join("source");
    let follower_home = root.join("follower");
    let f = retry_fixture::fixture();
    aegis_chain::Chain::initialize(&source_home, &f.genesis, &f.state).unwrap();
    bootstrap(&source_home, &follower_home).unwrap();
    let source = start(&source_home).await;
    let follower = start(&follower_home).await;
    std::fs::create_dir(follower_home.join("pool.bin.tmp")).unwrap();
    assert_eq!(
        raw_rpc(&source, "POST", "/tx", &f.transactions[0], false)
            .await
            .0,
        200
    );
    pin_both(&source, &follower).await;
    wait_status(&follower, |s| !s.storage_ready && s.paused && s.peers == 0).await;
    let failed = status_of(&follower).await;
    assert_eq!(failed.height, 0);
    assert_eq!(failed.mempool_txs, 0);
    assert_eq!(failed.invalid_blocks, 0);
    assert_eq!(failed.peer_violations, 0);
    stop(follower).await;
    std::fs::remove_dir(follower_home.join("pool.bin.tmp")).unwrap();
    let follower = start(&follower_home).await;
    pin_both(&source, &follower).await;
    wait_status(&follower, |s| {
        s.storage_ready && s.synced && s.mempool_txs == 1
    })
    .await;
    assert_eq!(
        aegis_storage::load_pending(&follower_home).unwrap(),
        vec![f.transactions[0].clone()]
    );
    std::fs::create_dir(follower_home.join("pool.bin.tmp")).unwrap();
    assert!(raw_rpc(&source, "POST", "/admin/mine", b"", true)
        .await
        .1
        .starts_with("mined "));
    wait_status(&follower, |s| !s.storage_ready && s.paused && s.peers == 0).await;
    let failed = status_of(&follower).await;
    assert_eq!(failed.height, 1);
    assert_eq!(failed.mempool_txs, 0);
    assert_eq!(failed.invalid_blocks, 0);
    assert_eq!(failed.peer_violations, 0);
    stop(follower).await;
    std::fs::remove_dir(follower_home.join("pool.bin.tmp")).unwrap();
    let follower = start(&follower_home).await;
    pin_both(&source, &follower).await;
    wait_status(&follower, |s| s.storage_ready && s.synced && s.height == 1).await;
    assert_eq!(status_of(&follower).await.mempool_txs, 0);
    assert!(aegis_storage::load_pending(&follower_home)
        .unwrap()
        .is_empty());
    stop(follower).await;
    stop(source).await;
    std::fs::remove_dir_all(root).unwrap();
}

fn receipt_branch(
    f: &retry_fixture::Fixture,
    tx: Option<&Vec<u8>>,
    length: usize,
    seed: u64,
) -> aegis_chain::Chain {
    let mut branch = aegis_chain::Chain::in_memory(&f.genesis, f.state.clone()).unwrap();
    for height in 0..length {
        let tip = branch.tip_id();
        branch
            .mine_on(
                tip,
                branch.scheduled_time(tip).unwrap(),
                f.sender,
                if height == 0 {
                    tx.cloned().into_iter().collect()
                } else {
                    Vec::new()
                },
                seed,
            )
            .unwrap();
    }
    branch
}

#[tokio::test]
async fn canonical_receipts_follow_reorgs_conflicts_and_restart() {
    use aegis_chain::{transaction_identity, Chain};
    let root = std::env::temp_dir().join(format!("aegis-receipts-{}", std::process::id()));
    let home = root.join("node");
    let f = retry_fixture::fixture_with_variants();
    let original = transaction_identity(&f.transactions[0]).unwrap();
    let alternate = transaction_identity(&f.variants[0]).unwrap();
    let different = transaction_identity(&f.variants[1]).unwrap();
    assert_ne!(original.transaction_id, alternate.transaction_id);
    assert_eq!(original.intent_id, alternate.intent_id);
    assert_ne!(original.intent_id, different.intent_id);
    Chain::initialize(&home, &f.genesis, &f.state).unwrap();
    let path = format!("/tx/{}", original.transaction_id);
    let slot = format!("/account/{}/nonce/0", f.sender);
    let node = start(&home).await;
    assert_eq!(receipt_json(&node, &path).await["status"], "unknown");
    assert_eq!(
        raw_rpc(&node, "POST", "/tx", &f.transactions[0], false)
            .await
            .0,
        200
    );
    assert_eq!(receipt_json(&node, &path).await["status"], "pending");
    assert_eq!(
        receipt_json(&node, &slot).await["pending"]["transaction_id"],
        original.transaction_id.to_string()
    );
    stop(node).await;
    let node = start(&home).await;
    assert_eq!(receipt_json(&node, &path).await["status"], "pending");
    assert!(raw_rpc(&node, "POST", "/admin/mine", b"", true)
        .await
        .1
        .starts_with("mined "));
    let included = receipt_json(&node, &path).await;
    assert_eq!(included["status"], "canonical");
    assert_eq!(included["canonical"]["transaction_index"], 0);
    assert_eq!(included["canonical"]["confirmations"], 1);
    assert_eq!(included["pending"], false);
    assert!(receipt_json(&node, &slot).await["pending"].is_null());
    for invalid in [
        "/tx/bad".to_string(),
        format!("/account/{}/nonce/-1", f.sender),
        format!("/account/{}/nonce/01", f.sender),
        format!("/account/{}/nonce/18446744073709551616", f.sender),
    ] {
        assert_eq!(raw_rpc(&node, "GET", &invalid, b"", false).await.0, 400);
    }
    let absent = format!(
        "/account/{}/nonce/{}",
        aegis_primitives::HashPair::from_bytes([0; 96]),
        u64::MAX
    );
    let missing = receipt_json(&node, &absent).await;
    assert_eq!(missing["account_exists"], false);
    assert!(missing["canonical"].is_null() && missing["pending"].is_null());
    stop(node).await;

    let mut chain = Chain::open(&home).unwrap();
    // More than the response cap: one exact signed transaction in many competing blocks.
    for seed in 1..=9 {
        let branch = receipt_branch(&f, Some(&f.transactions[0]), 1, seed * 100_000);
        chain
            .ingest(branch.block_bytes(branch.tip_id()).unwrap(), None)
            .unwrap();
    }
    assert_eq!(
        chain
            .transaction_receipt(original.transaction_id)
            .unwrap()
            .observed
            .len(),
        8
    );
    let empty = receipt_branch(&f, None, 2, 2_000_000);
    for id in empty.canonical_ids() {
        chain.ingest(empty.block_bytes(*id).unwrap(), None).unwrap();
    }
    assert!(chain
        .transaction_receipt(original.transaction_id)
        .unwrap()
        .canonical
        .is_none());
    assert!(chain.canonical_nonce(f.sender, 0).unwrap().is_none());
    drop(chain);
    let node = start(&home).await;
    let orphan = receipt_json(&node, &path).await;
    assert_eq!(orphan["status"], "not_canonical");
    assert_eq!(orphan["observed_truncated"], true);
    assert!(orphan["observed_total"].as_u64().unwrap() >= 9);
    assert_eq!(orphan["observed"].as_array().unwrap().len(), 8);
    for p in orphan["observed"].as_array().unwrap() {
        assert_eq!(p["canonical"], false);
        assert_eq!(p["confirmations"], 0);
    }
    stop(node).await;

    // Switch the slot to another witness, another intent, then back to the original.
    for (tx, length, kind) in [
        (&f.variants[0], 3, Some("same_intent_different_witness")),
        (&f.variants[1], 4, Some("different_intent")),
        (&f.transactions[0], 5, None),
    ] {
        let mut chain = Chain::open(&home).unwrap();
        let branch = receipt_branch(&f, Some(tx), length, 3_000_000 + length as u64 * 100_000);
        for id in branch.canonical_ids() {
            chain
                .ingest(branch.block_bytes(*id).unwrap(), None)
                .unwrap();
        }
        let canonical = chain.canonical_nonce(f.sender, 0).unwrap().unwrap();
        assert_eq!(
            canonical.transaction.transaction_id,
            transaction_identity(tx).unwrap().transaction_id
        );
        assert_eq!(chain.state_root(), chain.state().commitment().unwrap());
        let before = chain.transaction_receipt(original.transaction_id).unwrap();
        assert_eq!(before.canonical.is_some(), kind.is_none());
        assert_eq!(before.conflict.is_some(), kind.is_some());
        drop(chain);
        let node = start(&home).await;
        let result = receipt_json(&node, &path).await;
        assert_eq!(
            result["status"],
            if kind.is_some() {
                "conflicted"
            } else {
                "canonical"
            }
        );
        if let Some(kind) = kind {
            assert_eq!(result["conflict"]["kind"], kind);
            assert_eq!(result["conflict"]["inclusion"]["confirmations"], length);
        } else {
            assert_eq!(result["canonical"]["confirmations"], length);
        }
        let nonce = receipt_json(&node, &slot).await;
        assert_eq!(
            nonce["canonical"]["transaction"]["transaction_id"],
            canonical.transaction.transaction_id.to_string()
        );
        assert_eq!(nonce["checkpoint"], result["checkpoint"]);
        stop(node).await;
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn uncertain_mining_quarantines_rpc_and_original_bytes_retry_once_after_restart() {
    let root = std::env::temp_dir().join(format!("aegis-retry-rpc-{}", std::process::id()));
    let home = root.join("node");
    let f = retry_fixture::fixture();
    aegis_chain::Chain::initialize(&home, &f.genesis, &f.state).unwrap();
    let node = start(&home).await;
    let initial = status_of(&node).await;
    assert!(initial.storage_ready);
    assert_eq!(
        raw_rpc(&node, "POST", "/tx", &f.transactions[0], false)
            .await
            .0,
        200
    );
    std::fs::create_dir(home.join("state.bin.tmp")).unwrap();
    let (code, error) = raw_rpc(&node, "POST", "/admin/mine", b"", true).await;
    assert_eq!(code, 503);
    assert!(error.contains("uncertain"));
    let failed = status_of(&node).await;
    assert!(!failed.storage_ready && !failed.synced && failed.paused);
    assert_eq!(failed.sync_state, "storage_fault");
    assert_eq!(failed.height, 0);
    assert_eq!(failed.state, initial.state);
    assert_eq!(failed.tip, initial.tip);
    assert_eq!(failed.mempool_txs, 1);
    assert_eq!(raw_rpc(&node, "GET", "/health", b"", false).await.0, 503);
    let txid = aegis_chain::transaction_identity(&f.transactions[0])
        .unwrap()
        .transaction_id;
    for path in [
        format!("/tx/{txid}"),
        format!("/account/{}/nonce/0", f.sender),
    ] {
        assert_eq!(raw_rpc(&node, "GET", &path, b"", false).await.0, 503);
    }
    assert_eq!(
        raw_rpc(&node, "GET", &format!("/account/{}", f.sender), b"", false)
            .await
            .0,
        503
    );
    assert_eq!(
        raw_rpc(&node, "GET", &format!("/block/{}", initial.tip), b"", false)
            .await
            .0,
        503
    );
    assert_eq!(
        raw_rpc(&node, "POST", "/tx", &f.transactions[0], false)
            .await
            .0,
        503
    );
    assert_eq!(
        raw_rpc(&node, "POST", "/admin/resume", b"", true).await.0,
        503
    );
    assert!(raw_rpc(&node, "GET", "/metrics", b"", false)
        .await
        .1
        .contains("aegis_storage_ready 0"));
    std::fs::remove_dir(home.join("state.bin.tmp")).unwrap();
    assert_eq!(
        raw_rpc(&node, "POST", "/admin/mine", b"", true).await.0,
        503
    );
    stop(node).await;

    let node = start(&home).await;
    assert_eq!(status_of(&node).await.height, 0);
    assert_eq!(status_of(&node).await.mempool_txs, 1);
    // Original bytes are still pending, so duplicate submission is rejected;
    // the single queued copy is explicitly revalidated and mined exactly once.
    assert_eq!(
        raw_rpc(&node, "POST", "/tx", &f.transactions[0], false)
            .await
            .0,
        422
    );
    let (code, body) = raw_rpc(&node, "POST", "/admin/mine", b"", true).await;
    assert_eq!(code, 200);
    assert!(body.starts_with("mined "));
    assert_eq!(
        raw_rpc(&node, "POST", "/tx", &f.transactions[1], false)
            .await
            .0,
        200
    );
    stop(node).await;

    // Model a completed block whose acknowledgement the client did not receive.
    // Keep the previously admitted pool file stale to test restart reconciliation.
    let mut disk = aegis_chain::Chain::open(&home).unwrap();
    disk.mine(vec![f.transactions[1].clone()], f.sender)
        .unwrap();
    drop(disk);
    let node = start(&home).await;
    let recovered = status_of(&node).await;
    assert!(recovered.storage_ready);
    assert_eq!(recovered.height, 2);
    assert_eq!(recovered.mempool_txs, 0);
    for tx in &f.transactions {
        assert_eq!(raw_rpc(&node, "POST", "/tx", tx, false).await.0, 422);
    }
    assert_eq!(raw_rpc(&node, "GET", "/health", b"", false).await.0, 200);
    assert!(raw_rpc(&node, "POST", "/admin/mine", b"", true)
        .await
        .1
        .starts_with("mined "));
    for (id, balance, nonce) in [(f.sender, "998", 2), (f.recipient, "2", 0)] {
        let (code, body) = raw_rpc(&node, "GET", &format!("/account/{id}"), b"", false).await;
        assert_eq!(code, 200);
        let account: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(account["balance_atomic"], balance);
        assert_eq!(account["nonce"], nonce);
    }
    stop(node).await;
    let disk = aegis_chain::Chain::open(&home).unwrap();
    assert_eq!(disk.height(), 3);
    assert_eq!(disk.state().account(f.sender).unwrap().nonce(), 2);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn local_block_storage_failure_does_not_blame_the_honest_peer() {
    let root = std::env::temp_dir().join(format!("aegis-peer-storage-{}", std::process::id()));
    let source_home = root.join("source");
    let follower_home = root.join("follower");
    let (genesis, state) = structural_genesis([0x76; 32]);
    let mut chain = aegis_chain::Chain::initialize(&source_home, &genesis, &state).unwrap();
    chain.mine(Vec::new(), chain.state().fee_sink()).unwrap();
    bootstrap(&source_home, &follower_home).unwrap();
    std::fs::create_dir(follower_home.join("state.bin.tmp")).unwrap();
    let source = start(&source_home).await;
    let follower = start(&follower_home).await;
    pin_both(&source, &follower).await;
    wait_status(&follower, |s| !s.storage_ready && s.paused && s.peers == 0).await;
    let failed = status_of(&follower).await;
    assert_eq!(failed.height, 0);
    assert_eq!(failed.invalid_blocks, 0);
    assert_eq!(failed.peer_violations, 0);
    assert_eq!(failed.sync_state, "storage_fault");
    stop(follower).await;
    std::fs::remove_dir(follower_home.join("state.bin.tmp")).unwrap();
    let follower = start(&follower_home).await;
    pin_both(&source, &follower).await;
    wait_status(&follower, |s| s.height == 1 && s.synced && s.storage_ready).await;
    assert_eq!(status_of(&follower).await.invalid_blocks, 0);
    stop(follower).await;
    stop(source).await;
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn five_nodes_sync_partition_and_reject_a_foreign_genesis() {
    let root = std::env::temp_dir().join(format!("aegis-m3-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&root);
    let genesis_home = root.join("genesis");
    let (genesis, state) = structural_genesis([9u8; 32]);
    aegis_chain::Chain::initialize(&genesis_home, &genesis, &state).unwrap();
    let mut homes = vec![genesis_home];
    for index in 1..5 {
        let home = root.join(format!("node{index}"));
        bootstrap(homes[0].as_path(), &home).unwrap();
        homes.push(home);
    }

    let mut nodes = Vec::new();
    for home in homes {
        nodes.push(start(&home).await);
    }
    for node in &nodes {
        let cert = std::fs::read(cert_path(&node.home)).unwrap();
        let body = format!(
            "127.0.0.1:{}\n{}\n{}\n",
            node.bound.listen.port(),
            node.bound.peer_id,
            aegis_primitives::hex_encode(&cert)
        );
        for other in &nodes {
            if other.bound.peer_id == node.bound.peer_id {
                continue;
            }
            let response = http(
                other.bound.rpc,
                "POST",
                "/admin/seed",
                Some(&other.token),
                &body,
            )
            .await;
            assert!(response.contains("ok"), "{response}");
        }
    }

    for node in &nodes {
        wait_status(node, |status| status.peers >= 3).await;
    }
    let mined = http(
        nodes[0].bound.rpc,
        "POST",
        "/admin/mine",
        Some(&nodes[0].token),
        "",
    )
    .await;
    assert!(mined.starts_with("mined "), "{mined}");
    let mined = http(
        nodes[0].bound.rpc,
        "POST",
        "/admin/mine",
        Some(&nodes[0].token),
        "",
    )
    .await;
    assert!(mined.starts_with("mined "), "{mined}");
    let origin = status_of(&nodes[0]).await;
    assert_eq!(origin.height, 2);
    for node in &nodes {
        let tip = origin.tip.clone();
        wait_status(node, move |status| status.height == 2 && status.tip == tip).await;
    }

    for node in &nodes {
        let response = http(
            node.bound.rpc,
            "POST",
            "/admin/pause",
            Some(&node.token),
            "",
        )
        .await;
        assert!(response.contains("paused"), "{response}");
    }
    for node in &nodes {
        wait_status(node, |status| status.paused && status.peers == 0).await;
    }
    for _ in 0..3 {
        let mined = http(
            nodes[1].bound.rpc,
            "POST",
            "/admin/mine",
            Some(&nodes[1].token),
            "",
        )
        .await;
        assert!(mined.starts_with("mined "), "{mined}");
    }
    let side = http(
        nodes[2].bound.rpc,
        "POST",
        "/admin/mine",
        Some(&nodes[2].token),
        "",
    )
    .await;
    assert!(side.starts_with("mined "), "{side}");
    let heavy = status_of(&nodes[1]).await;
    assert_eq!(heavy.height, 5);
    for node in &nodes {
        let response = http(
            node.bound.rpc,
            "POST",
            "/admin/resume",
            Some(&node.token),
            "",
        )
        .await;
        assert!(response.contains("resumed"), "{response}");
    }
    for node in &nodes {
        let tip = heavy.tip.clone();
        wait_status(node, move |status| status.height == 5 && status.tip == tip).await;
    }

    let before = status_of(&nodes[0]).await;
    let mut garbage = TcpStream::connect(nodes[0].bound.listen).await.unwrap();
    // These bytes arrive before a ClientHello, so the TLS stack rejects them.
    // They are not an application frame.
    garbage.write_all(&u32::MAX.to_le_bytes()).await.unwrap();
    let _ = garbage.read(&mut [0u8; 8]).await;
    let after = status_of(&nodes[0]).await;
    assert_eq!(after.height, 5);
    assert!(
        after.tls_errors > before.tls_errors,
        "before={before:?} after={after:?}"
    );
    assert_eq!(
        after.malformed_frames, before.malformed_frames,
        "before={before:?} after={after:?}"
    );
    assert!(after.timeouts >= before.timeouts);
    assert!(after.bad_frames >= before.bad_frames);

    let foreign_home = root.join("foreign");
    let (foreign_genesis, foreign_state) = structural_genesis([8u8; 32]);
    aegis_chain::Chain::initialize(&foreign_home, &foreign_genesis, &foreign_state).unwrap();
    let foreign = start(&foreign_home).await;
    let cert = std::fs::read(cert_path(&foreign.home)).unwrap();
    let body = format!(
        "127.0.0.1:{}\n{}\n{}\n",
        foreign.bound.listen.port(),
        foreign.bound.peer_id,
        aegis_primitives::hex_encode(&cert)
    );
    http(
        nodes[0].bound.rpc,
        "POST",
        "/admin/seed",
        Some(&nodes[0].token),
        &body,
    )
    .await;
    let our_cert = std::fs::read(cert_path(&nodes[0].home)).unwrap();
    let back = format!(
        "127.0.0.1:{}\n{}\n{}\n",
        nodes[0].bound.listen.port(),
        nodes[0].bound.peer_id,
        aegis_primitives::hex_encode(&our_cert)
    );
    http(
        foreign.bound.rpc,
        "POST",
        "/admin/seed",
        Some(&foreign.token),
        &back,
    )
    .await;
    wait_status(&nodes[0], |status| status.rejected_hellos >= 1).await;
    let still = status_of(&nodes[0]).await;
    assert_eq!(still.tip, heavy.tip);

    foreign.shutdown.send(true).unwrap();
    let _ = timeout(Duration::from_secs(5), foreign.task).await;
    for node in nodes {
        node.shutdown.send(true).unwrap();
        let _ = timeout(Duration::from_secs(5), node.task).await;
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn handshake_cap_closes_connections_past_the_limit() {
    let root = std::env::temp_dir().join(format!("aegis-cap-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&root);
    let home = root.join("node");
    let (genesis, state) = structural_genesis([7u8; 32]);
    aegis_chain::Chain::initialize(&home, &genesis, &state).unwrap();
    let node = start(&home).await;
    let mut sockets = Vec::new();
    for _ in 0..40 {
        sockets.push(TcpStream::connect(node.bound.listen).await.unwrap());
    }
    sleep(Duration::from_millis(500)).await;
    let mut open = 0u32;
    for mut socket in sockets {
        let mut buf = [0u8; 1];
        match timeout(Duration::from_millis(200), socket.read(&mut buf)).await {
            Err(_) => open += 1,
            Ok(Ok(0)) | Ok(Err(_)) => {}
            Ok(Ok(_)) => open += 1,
        }
    }
    assert!(open <= 8, "source handshake cap held {open}");
    assert!(open >= 1, "listener accepted nobody");
    node.shutdown.send(true).unwrap();
    let _ = timeout(Duration::from_secs(5), node.task).await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn late_peer_learns_retained_pool_after_chain_catchup() {
    use aegis_ledger::{apply, prepare, seal, signing_message, Draft, Witness};
    let root = std::env::temp_dir().join(format!("aegis-inventory-{}", std::process::id()));
    let source_home = root.join("source");
    let follower_home = root.join("follower");
    let lattice = aegis_crypto::MlDsaKey::generate().unwrap();
    let hash = aegis_crypto::SlhKey::generate().unwrap();
    let recovery_lattice = aegis_crypto::MlDsaKey::generate().unwrap();
    let recovery_hash = aegis_crypto::SlhKey::generate().unwrap();
    let spend = Policy::seal(
        Role::Spend,
        vec![
            (AlgorithmId::ML_DSA_65, lattice.public_key().to_vec()),
            (AlgorithmId::SLH_DSA_SHAKE_192S, hash.public_key().to_vec()),
        ],
    )
    .unwrap();
    let recovery = Policy::seal(
        Role::Recovery,
        vec![
            (
                AlgorithmId::ML_DSA_65,
                recovery_lattice.public_key().to_vec(),
            ),
            (
                AlgorithmId::SLH_DSA_SHAKE_192S,
                recovery_hash.public_key().to_vec(),
            ),
        ],
    )
    .unwrap();
    let salt = [0x65; 32];
    let spec = GenesisSpec {
        network_id: DEVNET_NETWORK_ID,
        timelock: DEVNET_TIMELOCK,
        fees: FeeSchedule::ZERO,
        allocation: Amount::new(1000),
        salt,
        spend: spend.clone(),
        recovery: recovery.clone(),
        pops: Vec::new(),
        consensus: ConsensusParams::devnet(),
    };
    let (genesis, commitment) = serialize_genesis(&spec).unwrap();
    let sender = derive_account_id(&DEVNET_NETWORK_ID, &salt, &spend, &recovery).unwrap();
    let recipient = derive_account_id(&DEVNET_NETWORK_ID, &[0x66; 32], &spend, &recovery).unwrap();
    // Structural trusted-genesis fixture; subsequent transactions use real
    // signatures and the ordinary admission/ingest path without a bypass.
    let state = LedgerState::from_accounts(
        DEVNET_NETWORK_ID,
        DEVNET_TIMELOCK,
        FeeSchedule::ZERO,
        sender,
        commitment,
        vec![
            Account::genesis(sender, Amount::new(1000), spend.clone(), recovery.clone()).unwrap(),
            Account::genesis(recipient, Amount::ZERO, spend, recovery).unwrap(),
        ],
    )
    .unwrap();
    let signed = |state: &LedgerState| {
        let prepared = prepare(
            state,
            Draft::Transfer {
                from: sender,
                to: recipient,
                amount: Amount::new(1),
                expiry_height: 400,
            },
        )
        .unwrap();
        let witnesses = prepared
            .required
            .iter()
            .map(|r| {
                let message = signing_message(r.role, &prepared.intent_bytes);
                Witness {
                    role: r.role,
                    key_id: r.key_id,
                    algorithm: r.algorithm,
                    signature: if r.algorithm == AlgorithmId::ML_DSA_65 {
                        lattice.sign(&message).unwrap()
                    } else {
                        hash.sign(&message).unwrap()
                    },
                }
            })
            .collect();
        seal(&prepared.intent, witnesses).unwrap()
    };
    aegis_chain::Chain::initialize(&source_home, &genesis, &state).unwrap();
    bootstrap(&source_home, &follower_home).unwrap();
    let pending = {
        let mut chain = aegis_chain::Chain::open(&source_home).unwrap();
        chain.mine(vec![signed(&state)], sender).unwrap();
        let pending = signed(chain.state());
        assert_eq!(
            apply(chain.state(), &pending)
                .unwrap()
                .state
                .account(recipient)
                .unwrap()
                .balance(),
            Amount::new(2)
        );
        pending
    };
    let source = start(&source_home).await;
    // The binary transaction is posted directly because the HTTP helper below
    // is intentionally text-only for admin requests.
    let mut socket = TcpStream::connect(source.bound.rpc).await.unwrap();
    let header = format!(
        "POST /tx HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        pending.len()
    );
    socket.write_all(header.as_bytes()).await.unwrap();
    socket.write_all(&pending).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), socket.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&response).contains("accepted "));
    let follower = start(&follower_home).await;
    assert_eq!(status_of(&follower).await.height, 0);
    pin_both(&source, &follower).await;
    wait_status(&follower, |s| {
        s.height == 1 && s.mempool_txs == 1 && s.synced
    })
    .await;
    assert_eq!(status_of(&follower).await.peer_violations, 0);
    assert!(http(
        source.bound.rpc,
        "POST",
        "/admin/mine",
        Some(&source.token),
        ""
    )
    .await
    .starts_with("mined "));
    wait_status(&follower, |s| s.height == 2 && s.mempool_txs == 0).await;
    assert_eq!(
        status_of(&source).await.state,
        status_of(&follower).await.state
    );
    for node in [&source, &follower] {
        let body = http(
            node.bound.rpc,
            "GET",
            &format!("/account/{recipient}"),
            None,
            "",
        )
        .await;
        let account: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(account["balance_atomic"], "2");
        let body = http(
            node.bound.rpc,
            "GET",
            &format!("/account/{sender}"),
            None,
            "",
        )
        .await;
        let account: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(account["balance_atomic"], "998");
        assert_eq!(account["nonce"], 2);
    }
    source.shutdown.send(true).unwrap();
    follower.shutdown.send(true).unwrap();
    timeout(Duration::from_secs(5), source.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(5), follower.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn honest_peer_connects_and_reconnects_during_single_source_saturation() {
    let root = std::env::temp_dir().join(format!("aegis-admission-{}", std::process::id()));
    let first_home = root.join("first");
    let second_home = root.join("second");
    let (genesis, state) = structural_genesis([8u8; 32]);
    aegis_chain::Chain::initialize(&first_home, &genesis, &state).unwrap();
    bootstrap(&first_home, &second_home).unwrap();
    let first = start(&first_home).await;
    let second = start(&second_home).await;
    // The lower identity is the canonical dialer, so the honest connection
    // must be inbound at the node receiving the silent connections.
    let (honest, victim) = if first.bound.peer_id < second.bound.peer_id {
        (&first, &second)
    } else {
        (&second, &first)
    };
    let mut silent = Vec::new();
    for _ in 0..40 {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        silent.push(socket.connect(victim.bound.listen).await.unwrap());
    }
    wait_status(victim, |s| {
        s.pending_handshakes == 8 && s.handshake_rejections_source >= 32
    })
    .await;
    pin_both(honest, victim).await;
    wait_status(victim, |s| s.peers == 1 && s.pending_handshakes == 8).await;
    wait_status(honest, |s| s.peers == 1 && s.pending_handshakes == 0).await;
    let metrics = http(victim.bound.rpc, "GET", "/metrics", Some(&victim.token), "").await;
    assert!(
        metrics.contains("aegis_pending_handshakes 8\n"),
        "{metrics}"
    );
    http(
        honest.bound.rpc,
        "POST",
        "/admin/pause",
        Some(&honest.token),
        "",
    )
    .await;
    wait_status(victim, |s| s.peers == 0 && s.pending_handshakes == 8).await;
    http(
        honest.bound.rpc,
        "POST",
        "/admin/resume",
        Some(&honest.token),
        "",
    )
    .await;
    wait_status(victim, |s| s.peers == 1 && s.pending_handshakes == 8).await;
    assert_eq!(status_of(victim).await.peer_violations, 0);
    drop(silent);
    wait_status(victim, |s| s.peers == 1 && s.pending_handshakes == 0).await;
    first.shutdown.send(true).unwrap();
    second.shutdown.send(true).unwrap();
    timeout(Duration::from_secs(5), first.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(5), second.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn pending_slots_release_after_timeout_tls_error_and_pause() {
    let root = std::env::temp_dir().join(format!("aegis-reservation-{}", std::process::id()));
    let home = root.join("node");
    let (genesis, state) = structural_genesis([6u8; 32]);
    aegis_chain::Chain::initialize(&home, &genesis, &state).unwrap();
    let node = start(&home).await;
    let silent = TcpStream::connect(node.bound.listen).await.unwrap();
    wait_status(&node, |s| s.pending_handshakes == 1).await;
    wait_status(&node, |s| s.pending_handshakes == 0 && s.timeouts >= 1).await;
    drop(silent);
    let mut malformed = TcpStream::connect(node.bound.listen).await.unwrap();
    malformed
        .write_all(b"not a TLS client hello")
        .await
        .unwrap();
    drop(malformed);
    wait_status(&node, |s| s.pending_handshakes == 0 && s.tls_errors >= 1).await;
    let silent = TcpStream::connect(node.bound.listen).await.unwrap();
    wait_status(&node, |s| s.pending_handshakes == 1).await;
    http(
        node.bound.rpc,
        "POST",
        "/admin/pause",
        Some(&node.token),
        "",
    )
    .await;
    wait_status(&node, |s| s.pending_handshakes == 0).await;
    drop(silent);
    node.shutdown.send(true).unwrap();
    timeout(Duration::from_secs(5), node.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn partition_reconnects_without_restarting_either_node() {
    let root = std::env::temp_dir().join(format!("aegis-part-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&root);
    let origin_home = root.join("origin");
    let (genesis, state) = structural_genesis([6u8; 32]);
    aegis_chain::Chain::initialize(&origin_home, &genesis, &state).unwrap();
    let other_home = root.join("other");
    bootstrap(&origin_home, &other_home).unwrap();
    let origin = start(&origin_home).await;
    let other = start(&other_home).await;
    let alone = status_of(&other).await;
    assert_eq!(alone.peers, 0);
    assert!(!alone.synced);
    assert_eq!(alone.sync_state, "isolated");
    pin_both(&origin, &other).await;
    wait_status(&origin, |status| {
        status.peers == 1 && status.sync_state == "synchronized"
    })
    .await;
    wait_status(&other, |status| status.peers == 1).await;
    let origin_link = status_of(&origin).await;
    let other_link = status_of(&other).await;
    assert_eq!(origin_link.tls_errors, 0);
    assert_eq!(other_link.tls_errors, 0);
    assert_eq!(origin_link.peer_disconnects, 0);
    assert_eq!(other_link.peer_disconnects, 0);
    assert_eq!(origin_link.peer_violations, 0);
    assert_eq!(other_link.peer_violations, 0);

    let dummy = "ab".repeat(96);
    let restricted = http(
        origin.bound.rpc,
        "POST",
        "/admin/partition",
        Some(&origin.token),
        &dummy,
    )
    .await;
    assert!(restricted.contains("partition 1"), "{restricted}");
    wait_status(&origin, |status| {
        status.peers == 0 && status.sync_state == "isolated"
    })
    .await;
    wait_status(&other, |status| {
        status.peers == 0 && status.sync_state == "isolated"
    })
    .await;

    for _ in 0..2 {
        let mined = http(
            origin.bound.rpc,
            "POST",
            "/admin/mine",
            Some(&origin.token),
            "",
        )
        .await;
        assert!(mined.starts_with("mined "), "{mined}");
    }
    let side = http(
        other.bound.rpc,
        "POST",
        "/admin/mine",
        Some(&other.token),
        "",
    )
    .await;
    assert!(side.starts_with("mined "), "{side}");
    let heavy = status_of(&origin).await;
    assert_eq!(heavy.height, 2);
    assert_eq!(status_of(&other).await.height, 1);

    let cleared = http(
        origin.bound.rpc,
        "POST",
        "/admin/partition",
        Some(&origin.token),
        "",
    )
    .await;
    assert!(cleared.contains("partition cleared"), "{cleared}");
    let tip = heavy.tip.clone();
    wait_status(&origin, {
        let tip = tip.clone();
        move |status| status.peers == 1 && status.height == 2 && status.tip == tip && status.synced
    })
    .await;
    wait_status(&other, move |status| {
        status.peers == 1 && status.height == 2 && status.tip == tip && status.synced
    })
    .await;
    sleep(Duration::from_millis(400)).await;
    assert_eq!(
        status_of(&origin).await.peers,
        1,
        "duplicate session stayed up"
    );
    assert_eq!(
        status_of(&other).await.peers,
        1,
        "duplicate session stayed up"
    );

    origin.shutdown.send(true).unwrap();
    other.shutdown.send(true).unwrap();
    let _ = timeout(Duration::from_secs(5), origin.task).await;
    let _ = timeout(Duration::from_secs(5), other.task).await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn two_thousand_blocks_sync_from_genesis_without_a_peer_violation() {
    let root = std::env::temp_dir().join(format!("aegis-sync2k-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&root);
    let origin_home = root.join("origin");
    let (genesis, state) = structural_genesis([5u8; 32]);
    aegis_chain::Chain::initialize(&origin_home, &genesis, &state).unwrap();
    let follower_home = root.join("follower");
    bootstrap(&origin_home, &follower_home).unwrap();
    {
        let mut chain = aegis_chain::Chain::open(&origin_home).unwrap();
        let sink = chain.state().fee_sink();
        for _ in 0..2_000 {
            chain.mine(Vec::new(), sink).unwrap();
        }
        assert_eq!(chain.height(), 2_000);
    }
    let origin = start(&origin_home).await;
    let follower = start(&follower_home).await;
    let behind = status_of(&follower).await;
    assert_eq!(behind.height, 0);
    assert_eq!(behind.sync_state, "isolated");
    assert_eq!(behind.peer_violations, 0);
    pin_both(&origin, &follower).await;
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut last;
    loop {
        last = http(follower.bound.rpc, "GET", "/status", None, "").await;
        if let Ok(status) = serde_json::from_str::<Status>(&last) {
            if status.height == 2_000 && status.synced && status.peer_violations == 0 {
                assert_eq!(status.sync_state, "synchronized");
                assert_eq!(status.timeouts, 0);
                assert_eq!(status.malformed_frames, 0);
                assert_eq!(status.tls_errors, 0);
                let origin_status = status_of(&origin).await;
                assert_eq!(origin_status.tip, status.tip);
                assert_eq!(origin_status.peer_violations, 0);
                assert_eq!(origin_status.peer_disconnects, 0);
                assert_eq!(origin_status.tls_errors, 0);
                assert_eq!(status.peer_disconnects, 0);
                assert_eq!(origin_status.height, 2_000);
                break;
            }
        }
        if Instant::now() > deadline {
            panic!("genesis sync did not finish cleanly: {last}");
        }
        sleep(Duration::from_millis(200)).await;
    }
    origin.shutdown.send(true).unwrap();
    follower.shutdown.send(true).unwrap();
    let _ = timeout(Duration::from_secs(5), origin.task).await;
    let _ = timeout(Duration::from_secs(5), follower.task).await;
    let _ = std::fs::remove_dir_all(&root);
}

/// Install both pins, then dial. A dial that arrives before the server has
/// the client certificate is a real TLS rejection.
async fn pin_both(a: &Running, b: &Running) {
    link_held(a, b).await;
    link_held(b, a).await;
    link(a, b).await;
    link(b, a).await;
}

async fn link_held(from: &Running, to: &Running) {
    let cert = std::fs::read(cert_path(&to.home)).unwrap();
    let body = format!(
        "127.0.0.1:{}\n{}\n{}\nhold\n",
        to.bound.listen.port(),
        to.bound.peer_id,
        aegis_primitives::hex_encode(&cert)
    );
    let response = http(
        from.bound.rpc,
        "POST",
        "/admin/seed",
        Some(&from.token),
        &body,
    )
    .await;
    assert!(response.contains("ok"), "{response}");
}

async fn link(from: &Running, to: &Running) {
    let cert = std::fs::read(cert_path(&to.home)).unwrap();
    let body = format!(
        "127.0.0.1:{}\n{}\n{}\n",
        to.bound.listen.port(),
        to.bound.peer_id,
        aegis_primitives::hex_encode(&cert)
    );
    let response = http(
        from.bound.rpc,
        "POST",
        "/admin/seed",
        Some(&from.token),
        &body,
    )
    .await;
    assert!(response.contains("ok"), "{response}");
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

async fn start(home: &Path) -> Running {
    let (shutdown, shutdown_rx) = watch::channel(false);
    let (bound_tx, bound_rx) = oneshot::channel();
    let cfg = NetConfig {
        home: home.to_path_buf(),
        listen: "127.0.0.1:0".parse().unwrap(),
        rpc: "127.0.0.1:0".parse().unwrap(),
        rpc_public: false,
        admin: "127.0.0.1:0".parse().unwrap(),
        log_json: false,
        seeds: Vec::new(),
        mine: false,
        mine_interval: Duration::from_secs(60),
        shutdown: Some(shutdown_rx),
        bound: Some(bound_tx),
    };
    let task = tokio::spawn(run(cfg));
    let bound = timeout(Duration::from_secs(10), bound_rx)
        .await
        .expect("bind")
        .expect("bound");
    let token = std::fs::read_to_string(home.join("rpc.token"))
        .unwrap()
        .trim()
        .to_string();
    Running {
        home: home.to_path_buf(),
        shutdown,
        task,
        bound,
        token,
    }
}

async fn wait_status(node: &Running, mut pred: impl FnMut(&Status) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last = String::new();
    while Instant::now() < deadline {
        last = http(node.bound.rpc, "GET", "/status", None, "").await;
        if let Ok(status) = serde_json::from_str::<Status>(&last) {
            if pred(&status) {
                return;
            }
        }
        sleep(Duration::from_millis(200)).await;
    }
    panic!("timed out waiting for {} : {last}", node.bound.peer_id);
}

async fn status_of(node: &Running) -> Status {
    let body = http(node.bound.rpc, "GET", "/status", None, "").await;
    serde_json::from_str(&body).unwrap_or_else(|_| panic!("status: {body}"))
}

async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut buf)).await;
    let text = String::from_utf8_lossy(&buf);
    text.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}
