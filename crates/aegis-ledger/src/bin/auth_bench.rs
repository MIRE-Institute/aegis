//! Release measurements for proofs of possession, account initialization,
//! and one dual-signature transfer. Uses the active registry only.
//!
//! ```text
//! cargo run -p aegis-ledger --release --bin auth-bench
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

fn main() {
    println!("os={}", std::env::consts::OS);
    println!("arch={}", std::env::consts::ARCH);
    println!("debug_assertions={}", cfg!(debug_assertions));
    if let Ok(processor) = std::env::var("PROCESSOR_IDENTIFIER") {
        println!("processor={processor}");
    }
    print_linux_cpu();
    if cfg!(debug_assertions) {
        eprintln!("this is a debug build; do not record these numbers as release measurements");
    }

    let message = b"aegis-auth-bench";
    let (spend_lattice, spend_lattice_ms) = timed(|| MlDsaKey::generate().expect("mldsa"));
    let (spend_hash, spend_hash_ms) = timed(|| SlhKey::generate().expect("slh"));
    let (recovery_lattice, recovery_lattice_ms) = timed(|| MlDsaKey::generate().expect("mldsa"));
    let (recovery_hash, recovery_hash_ms) = timed(|| SlhKey::generate().expect("slh"));
    println!(
        "op=mldsa_keygen sample_ms={spend_lattice_ms:.3} sample_ms={recovery_lattice_ms:.3} n=2"
    );
    println!(
        "op=slh_shake_192s_keygen sample_ms={spend_hash_ms:.3} sample_ms={recovery_hash_ms:.3} n=2 size_bytes=48"
    );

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
            let started = Instant::now();
            let signature = if key.algorithm == AlgorithmId::ML_DSA_65 {
                lattice
                    .sign(&signing_message(role, &preimage))
                    .expect("pop")
            } else {
                hash.sign(&signing_message(role, &preimage)).expect("pop")
            };
            let elapsed = started.elapsed().as_secs_f64() * 1000.0;
            println!(
                "op=proof_of_possession role={} algorithm={:?} ms={elapsed:.3} sig_bytes={}",
                role as u16,
                key.algorithm,
                signature.len()
            );
            pops.push(Witness {
                role,
                key_id: key.key_id,
                algorithm: key.algorithm,
                signature,
            });
        }
    }

    let (established, init_ms) = timed(|| {
        establish(GenesisSpec {
            network_id: DEVNET_NETWORK_ID,
            timelock: DEVNET_TIMELOCK,
            fees: FeeSchedule::ZERO,
            allocation: Amount::new(1_000_000),
            salt,
            spend: spend.clone(),
            recovery: recovery.clone(),
            pops: pops.clone(),
            consensus: ConsensusParams::devnet(),
        })
        .expect("establish")
    });
    println!("op=account_initialization ms={init_ms:.3} n=1");

    let other_spend = Policy::seal(
        Role::Spend,
        vec![
            (AlgorithmId::ML_DSA_65, vec![0x41; 1952]),
            (AlgorithmId::SLH_DSA_SHAKE_192S, vec![0x42; 48]),
        ],
    )
    .expect("other spend");
    let other_recovery = Policy::seal(
        Role::Recovery,
        vec![
            (AlgorithmId::ML_DSA_65, vec![0x51; 1952]),
            (AlgorithmId::SLH_DSA_SHAKE_192S, vec![0x52; 48]),
        ],
    )
    .expect("other recovery");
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
            Amount::new(10),
            0,
        )
        .expect("fund");
    let prepared = prepare(
        &state,
        Draft::Transfer {
            from: established.treasury,
            to: other,
            amount: Amount::new(1),
            expiry_height: 20,
        },
    )
    .expect("prepare");
    let mut witnesses = Vec::new();
    for required in &prepared.required {
        let started = Instant::now();
        let signature = if required.algorithm == AlgorithmId::ML_DSA_65 {
            spend_lattice
                .sign(&signing_message(required.role, &prepared.intent_bytes))
                .expect("auth sign")
        } else {
            spend_hash
                .sign(&signing_message(required.role, &prepared.intent_bytes))
                .expect("auth sign")
        };
        let elapsed = started.elapsed().as_secs_f64() * 1000.0;
        println!(
            "op=transaction_sign role={} algorithm={:?} ms={elapsed:.3} sig_bytes={}",
            required.role as u16,
            required.algorithm,
            signature.len()
        );
        witnesses.push(Witness {
            role: required.role,
            key_id: required.key_id,
            algorithm: required.algorithm,
            signature,
        });
    }
    let bytes = seal_prepared(&prepared, witnesses).expect("seal");
    let started = Instant::now();
    apply(&state, &bytes).expect("apply");
    println!(
        "op=transaction_authorization_verify ms={:.3} n=1",
        started.elapsed().as_secs_f64() * 1000.0
    );
    let _ = message;
}

fn timed<T>(op: impl FnOnce() -> T) -> (T, f64) {
    let started = Instant::now();
    let value = op();
    (value, started.elapsed().as_secs_f64() * 1000.0)
}

fn print_linux_cpu() {
    let Ok(text) = std::fs::read_to_string("/proc/cpuinfo") else {
        return;
    };
    let mut seen_model = false;
    let mut seen_part = false;
    let mut seen_hardware = false;
    for line in text.lines() {
        let key = line
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !seen_model && key == "model name" {
            println!("cpuinfo={line}");
            seen_model = true;
        } else if !seen_part && key == "cpu part" {
            println!("cpuinfo={line}");
            seen_part = true;
        } else if !seen_hardware && key == "hardware" {
            println!("cpuinfo={line}");
            seen_hardware = true;
        }
    }
}
