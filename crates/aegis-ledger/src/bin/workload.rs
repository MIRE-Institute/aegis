//! Sustained dual-signature transfers on the active registry.
//!
//! SHA2-192s is not used here. The parameter comparison lives in `param-bench`
//! and does not change the registry. Run:
//!
//! ```text
//! cargo run -p aegis-ledger --release --bin workload
//! ```

use std::time::Instant;

use aegis_crypto::{MlDsaKey, SlhKey};
use aegis_ledger::{
    apply, establish, prepare, seal_prepared, signing_message, ConsensusParams, Draft, GenesisSpec,
    Witness,
};
use aegis_policy::Policy;
use aegis_primitives::{AlgorithmId, Amount, Role, DEVNET_NETWORK_ID};
use aegis_state::{derive_account_id, descriptor, Account, FeeSchedule, DEVNET_TIMELOCK};

const TRANSFERS: usize = 8;

fn main() {
    println!("os={}", std::env::consts::OS);
    println!("arch={}", std::env::consts::ARCH);
    println!("debug_assertions={}", cfg!(debug_assertions));
    println!("pid={}", std::process::id());
    if let Ok(processor) = std::env::var("PROCESSOR_IDENTIFIER") {
        println!("processor={processor}");
    }
    print_linux_cpu();
    if let Some(rss) = resident_bytes() {
        println!("rss_bytes_start={rss}");
    }
    if cfg!(debug_assertions) {
        eprintln!("this is a debug build; do not record these numbers as release measurements");
    }

    let spend_lattice = MlDsaKey::generate().expect("mldsa");
    let spend_hash = SlhKey::generate().expect("slh");
    let recovery_lattice = MlDsaKey::generate().expect("mldsa");
    let recovery_hash = SlhKey::generate().expect("slh");
    let spend = Policy::seal(
        Role::Spend,
        vec![
            (AlgorithmId::ML_DSA_65, spend_lattice.public_key().to_vec()),
            (
                AlgorithmId::SLH_DSA_SHAKE_192S,
                spend_hash.public_key().to_vec(),
            ),
        ],
    )
    .expect("spend");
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
    .expect("recovery");
    let salt = [9u8; 32];
    let preimage = descriptor(&DEVNET_NETWORK_ID, &salt, &spend, &recovery).expect("descriptor");
    let mut pops = Vec::new();
    for (role, policy, lattice, hash) in [
        (Role::PopSpend, &spend, &spend_lattice, &spend_hash),
        (
            Role::PopRecovery,
            &recovery,
            &recovery_lattice,
            &recovery_hash,
        ),
    ] {
        for key in policy.keys() {
            let signature = if key.algorithm == AlgorithmId::ML_DSA_65 {
                lattice
                    .sign(&signing_message(role, &preimage))
                    .expect("pop")
            } else {
                hash.sign(&signing_message(role, &preimage)).expect("pop")
            };
            pops.push(Witness {
                role,
                key_id: key.key_id,
                algorithm: key.algorithm,
                signature,
            });
        }
    }
    let established = establish(GenesisSpec {
        network_id: DEVNET_NETWORK_ID,
        timelock: DEVNET_TIMELOCK,
        fees: FeeSchedule::ZERO,
        allocation: Amount::new(1_000_000),
        salt,
        spend,
        recovery,
        pops,
        consensus: ConsensusParams::devnet(),
    })
    .expect("establish");
    let other_spend = Policy::seal(
        Role::Spend,
        vec![
            (AlgorithmId::ML_DSA_65, vec![0x41; 1952]),
            (AlgorithmId::SLH_DSA_SHAKE_192S, vec![0x42; 48]),
        ],
    )
    .expect("other");
    let other_recovery = Policy::seal(
        Role::Recovery,
        vec![
            (AlgorithmId::ML_DSA_65, vec![0x51; 1952]),
            (AlgorithmId::SLH_DSA_SHAKE_192S, vec![0x52; 48]),
        ],
    )
    .expect("other");
    let other = derive_account_id(
        &DEVNET_NETWORK_ID,
        &[4u8; 32],
        &other_spend,
        &other_recovery,
    )
    .expect("other id");
    let mut state = established.state;
    state
        .effect_create(
            established.treasury,
            Account::genesis(other, Amount::ZERO, other_spend, other_recovery).expect("account"),
            Amount::ZERO,
            0,
        )
        .expect("create");
    let before = state.encode().expect("state").len();
    let mut sign_ms = Vec::new();
    let mut apply_ms = Vec::new();
    let mut sealed_bytes = 0usize;
    for index in 0..TRANSFERS {
        let prepared = prepare(
            &state,
            Draft::Transfer {
                from: established.treasury,
                to: other,
                amount: Amount::new(1),
                expiry_height: 10_000,
            },
        )
        .expect("prepare");
        let mut witnesses = Vec::new();
        for required in &prepared.required {
            let started = Instant::now();
            let signature = if required.algorithm == AlgorithmId::ML_DSA_65 {
                spend_lattice
                    .sign(&signing_message(required.role, &prepared.intent_bytes))
                    .expect("sign")
            } else {
                spend_hash
                    .sign(&signing_message(required.role, &prepared.intent_bytes))
                    .expect("sign")
            };
            sign_ms.push(started.elapsed().as_secs_f64() * 1000.0);
            witnesses.push(Witness {
                role: required.role,
                key_id: required.key_id,
                algorithm: required.algorithm,
                signature,
            });
        }
        let bytes = seal_prepared(&prepared, witnesses).expect("seal");
        sealed_bytes += bytes.len();
        let started = Instant::now();
        let outcome = apply(&state, &bytes).expect("apply");
        apply_ms.push(started.elapsed().as_secs_f64() * 1000.0);
        state = outcome.state;
        println!("transfer={} height_independent=1", index + 1);
    }
    let after = state.encode().expect("state").len();
    let apply_total: f64 = apply_ms.iter().sum();
    let sign_total: f64 = sign_ms.iter().sum();
    report("sign", &sign_ms);
    report("verify", &apply_ms);
    println!("transfers={TRANSFERS}");
    println!("sign_total_ms={sign_total:.3}");
    println!("verify_total_ms={apply_total:.3}");
    println!(
        "verify_throughput_tx_per_s={:.6}",
        TRANSFERS as f64 / (apply_total / 1000.0)
    );
    println!("sealed_bytes={sealed_bytes}");
    println!("state_bytes_before={before}");
    println!("state_bytes_after={after}");
    println!(
        "storage_growth_bytes={}",
        after.saturating_sub(before) as i64
    );
    if let Some(rss) = resident_bytes() {
        println!("rss_bytes_end={rss}");
    }
}

fn report(op: &str, samples: &[f64]) {
    let mut sorted = samples.to_vec();
    sorted.sort_by(|left, right| left.partial_cmp(right).unwrap());
    let median = sorted[sorted.len() / 2];
    let max = sorted[sorted.len() - 1];
    let p95_at = ((sorted.len() - 1) as f64 * 0.95).round() as usize;
    let p95 = sorted[p95_at];
    println!(
        "op={op} n={} median_ms={median:.3} p95_ms={p95:.3} max_ms={max:.3}",
        sorted.len()
    );
}

fn resident_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("VmRSS:") else {
            continue;
        };
        let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
        return Some(kb.saturating_mul(1024));
    }
    None
}

fn print_linux_cpu() {
    let Ok(text) = std::fs::read_to_string("/proc/cpuinfo") else {
        return;
    };
    for key in ["model name", "cpu part", "hardware"] {
        if let Some(line) = text.lines().find(|line| {
            line.split(':')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case(key)
        }) {
            println!("cpuinfo={line}");
        }
    }
}
