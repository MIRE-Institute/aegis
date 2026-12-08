//! Generate real signed inputs for disposable network workload measurements.
#![forbid(unsafe_code)]

use aegis_crypto::{MlDsaKey, SlhKey};
use aegis_ledger::{
    apply, decode_transaction, establish, prepare, seal, signing_message, ConsensusParams, Draft,
    GenesisSpec, PreparedTx, Witness,
};
use aegis_policy::Policy;
use aegis_primitives::{AlgorithmId, Amount, Role, DEVNET_NETWORK_ID};
use aegis_state::{derive_account_id, descriptor, FeeSchedule, DEVNET_TIMELOCK};
use clap::Parser;
use serde_json::json;
use std::{fs, path::PathBuf, time::Instant};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    output: PathBuf,
    #[arg(long, default_value_t = 40, value_parser = clap::value_parser!(u32).range(4..=128))]
    transfers: u32,
    /// Independent funded senders. One preserves the original baseline format.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=8))]
    accounts: u32,
}

struct Pair {
    lattice: MlDsaKey,
    hash: SlhKey,
}
impl Pair {
    fn new() -> Self {
        Self {
            lattice: MlDsaKey::generate().unwrap(),
            hash: SlhKey::generate().unwrap(),
        }
    }
    fn policy(&self, role: Role) -> Policy {
        Policy::seal(
            role,
            vec![
                (AlgorithmId::ML_DSA_65, self.lattice.public_key().to_vec()),
                (
                    AlgorithmId::SLH_DSA_SHAKE_192S,
                    self.hash.public_key().to_vec(),
                ),
            ],
        )
        .unwrap()
    }
}

fn signature(algorithm: AlgorithmId, public: &[u8], message: &[u8], keys: &[Pair]) -> Vec<u8> {
    match algorithm {
        AlgorithmId::ML_DSA_65 => keys
            .iter()
            .find(|k| k.lattice.public_key().as_slice() == public)
            .unwrap()
            .lattice
            .sign(message)
            .unwrap(),
        AlgorithmId::SLH_DSA_SHAKE_192S => keys
            .iter()
            .find(|k| k.hash.public_key().as_slice() == public)
            .unwrap()
            .hash
            .sign(message)
            .unwrap(),
        _ => panic!("inactive workload algorithm"),
    }
}

fn signed(prepared: &PreparedTx, keys: &[Pair]) -> (Vec<u8>, Vec<(AlgorithmId, f64)>) {
    let mut samples = Vec::new();
    let witnesses = prepared
        .required
        .iter()
        .map(|r| {
            let message = signing_message(r.role, &prepared.intent_bytes);
            let start = Instant::now();
            let signature = signature(r.algorithm, &r.public_key, &message, keys);
            samples.push((r.algorithm, start.elapsed().as_secs_f64() * 1000.0));
            Witness {
                role: r.role,
                key_id: r.key_id,
                algorithm: r.algorithm,
                signature,
            }
        })
        .collect();
    (seal(&prepared.intent, witnesses).unwrap(), samples)
}

fn main() {
    let args = Args::parse();
    if cfg!(debug_assertions) {
        eprintln!("workload fixtures require a release build");
        std::process::exit(2);
    }
    assert!(
        !args.output.exists(),
        "refusing to overwrite an existing workload directory"
    );
    fs::create_dir_all(&args.output).unwrap();
    let started = Instant::now();
    let keys: Vec<_> = (0..2 * (args.accounts + 1)).map(|_| Pair::new()).collect();
    let spend = keys[0].policy(Role::Spend);
    let recovery = keys[1].policy(Role::Recovery);
    let salt = [0x31; 32];
    let preimage = descriptor(&DEVNET_NETWORK_ID, &salt, &spend, &recovery).unwrap();
    let mut pops = Vec::new();
    for (role, policy) in [(Role::PopSpend, &spend), (Role::PopRecovery, &recovery)] {
        for key in policy.keys() {
            pops.push(Witness {
                role,
                key_id: key.key_id,
                algorithm: key.algorithm,
                signature: signature(
                    key.algorithm,
                    &key.public_key,
                    &signing_message(role, &preimage),
                    &keys,
                ),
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
    .unwrap();
    aegis_chain::Chain::initialize(
        &args.output.join("genesis"),
        &established.genesis_bytes,
        &established.state,
    )
    .unwrap();
    if args.accounts > 1 {
        multi_fixture(&args, &keys, established, started);
        return;
    }
    let spend = keys[2].policy(Role::Spend);
    let recovery = keys[3].policy(Role::Recovery);
    let salt = [0x32; 32];
    let recipient = derive_account_id(&DEVNET_NETWORK_ID, &salt, &spend, &recovery).unwrap();
    let create = prepare(
        &established.state,
        Draft::CreateAccount {
            funding: established.treasury,
            salt,
            endowment: Amount::new(1_000),
            spend,
            recovery,
            expiry_height: 400,
        },
    )
    .unwrap();
    let (bytes, _) = signed(&create, &keys);
    fs::write(args.output.join("create.tx"), &bytes).unwrap();
    let mut state = apply(&established.state, &bytes).unwrap().state;
    let setup_seconds = started.elapsed().as_secs_f64();
    let mut lattice_ms = Vec::new();
    let mut hash_ms = Vec::new();
    let mut verify_ms = Vec::new();
    let mut tx_bytes = 0usize;
    for index in 0..args.transfers {
        let prepared = prepare(
            &state,
            Draft::Transfer {
                from: established.treasury,
                to: recipient,
                amount: Amount::new(1),
                expiry_height: 400,
            },
        )
        .unwrap();
        let (bytes, samples) = signed(&prepared, &keys);
        for (algorithm, ms) in samples {
            if algorithm == AlgorithmId::ML_DSA_65 {
                lattice_ms.push(ms);
            } else {
                hash_ms.push(ms);
            }
        }
        fs::write(args.output.join(format!("transfer-{index:03}.tx")), &bytes).unwrap();
        if index == 0 {
            let mut tx = decode_transaction(&bytes).unwrap();
            for w in &mut tx.witnesses {
                if w.algorithm == AlgorithmId::SLH_DSA_SHAKE_192S {
                    w.signature.fill(0);
                }
            }
            let invalid = seal(&tx.intent, tx.witnesses).unwrap();
            assert_eq!(
                apply(&state, &invalid).unwrap_err(),
                aegis_ledger::LedgerError::Signature
            );
            fs::write(args.output.join("invalid.tx"), invalid).unwrap();
        }
        let start = Instant::now();
        state = apply(&state, &bytes).unwrap().state;
        verify_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        tx_bytes += bytes.len();
        eprintln!("signed_transfer={}/{}", index + 1, args.transfers);
    }
    let metadata = json!({"transfers":args.transfers,"sender":established.treasury.to_string(),
        "recipient":recipient.to_string(),"setup_seconds":setup_seconds,
        "fixture_seconds":started.elapsed().as_secs_f64(),"transfer_bytes":tx_bytes,
        "ml_dsa_sign_ms":lattice_ms,"slh_dsa_sign_ms":hash_ms,"ledger_apply_ms":verify_ms,
        "expected_sender_balance":999_000-args.transfers,"expected_recipient_balance":1_000+args.transfers,
        "expected_nonce":1+args.transfers,"os":std::env::consts::OS,"arch":std::env::consts::ARCH,
        "build_revision":option_env!("AEGIS_BUILD_COMMIT").unwrap_or("unrecorded")});
    fs::write(
        args.output.join("fixture.json"),
        serde_json::to_vec_pretty(&metadata).unwrap(),
    )
    .unwrap();
    println!("fixture_complete transfers={}", args.transfers);
}

fn multi_fixture(
    args: &Args,
    keys: &[Pair],
    established: aegis_ledger::Established,
    started: Instant,
) {
    let mut state = established.state;
    let mut accounts = Vec::new();
    for index in 0..args.accounts as usize {
        let spend = keys[2 + 2 * index].policy(Role::Spend);
        let recovery = keys[3 + 2 * index].policy(Role::Recovery);
        let salt = [0x40 + index as u8; 32];
        let id = derive_account_id(&DEVNET_NETWORK_ID, &salt, &spend, &recovery).unwrap();
        let prepared = prepare(
            &state,
            Draft::CreateAccount {
                funding: established.treasury,
                salt,
                endowment: Amount::new(1_000),
                spend,
                recovery,
                expiry_height: 400,
            },
        )
        .unwrap();
        let (bytes, _) = signed(&prepared, keys);
        fs::write(args.output.join(format!("create-{index:02}.tx")), &bytes).unwrap();
        state = apply(&state, &bytes).unwrap().state;
        accounts.push(id);
    }
    let setup_seconds = started.elapsed().as_secs_f64();
    let mut lattice_ms = Vec::new();
    let mut hash_ms = Vec::new();
    let mut apply_ms = Vec::new();
    let mut transfer_bytes = 0;
    for round in 0..args.transfers {
        for (index, id) in accounts.iter().enumerate() {
            let prepared = prepare(
                &state,
                Draft::Transfer {
                    from: *id,
                    to: established.treasury,
                    amount: Amount::new(1),
                    expiry_height: 400,
                },
            )
            .unwrap();
            let (bytes, samples) = signed(&prepared, keys);
            for (algorithm, ms) in samples {
                if algorithm == AlgorithmId::ML_DSA_65 {
                    lattice_ms.push(ms);
                } else {
                    hash_ms.push(ms);
                }
            }
            fs::write(
                args.output
                    .join(format!("transfer-{round:03}-{index:02}.tx")),
                &bytes,
            )
            .unwrap();
            let time = Instant::now();
            state = apply(&state, &bytes).unwrap().state;
            apply_ms.push(time.elapsed().as_secs_f64() * 1000.0);
            transfer_bytes += bytes.len();
        }
        eprintln!(
            "signed_round={}/{} accounts={}",
            round + 1,
            args.transfers,
            args.accounts
        );
    }
    let expected: Vec<_> = accounts
        .iter()
        .map(|id| {
            json!({"id":id.to_string(),
        "balance":1_000-args.transfers,"nonce":args.transfers})
        })
        .collect();
    let metadata = json!({"accounts":expected,"transfers_per_account":args.transfers,
        "treasury":established.treasury.to_string(),
        "treasury_balance":1_000_000-1_000*args.accounts+args.accounts*args.transfers,
        "treasury_nonce":args.accounts,"setup_seconds":setup_seconds,
        "fixture_seconds":started.elapsed().as_secs_f64(),"transfer_bytes":transfer_bytes,
        "ml_dsa_sign_ms":lattice_ms,"slh_dsa_sign_ms":hash_ms,"ledger_apply_ms":apply_ms,
        "build_revision":option_env!("AEGIS_BUILD_COMMIT").unwrap_or("unrecorded")});
    fs::write(
        args.output.join("fixture.json"),
        serde_json::to_vec_pretty(&metadata).unwrap(),
    )
    .unwrap();
    println!(
        "multi_fixture_complete accounts={} rounds={}",
        args.accounts, args.transfers
    );
}
