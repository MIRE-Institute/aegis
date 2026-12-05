//! Devnet operator CLI.
//!
//! This binary talks to a local ledger directory. It has no peer transport,
//! no RPC, and no verifier-bypass flag. Ledger rejections exit 2.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aegis_crypto::algorithm_info;
use aegis_ledger::{
    apply, establish, link, prepare, seal_prepared, signing_message, Draft, GenesisSpec,
    PreparedTx, Witness,
};
use aegis_policy::Policy;
use aegis_primitives::{
    decode_account, encode_account, AlgorithmId, Amount, Family, HashPair, Role, DEVNET_HRP,
    DEVNET_NETWORK_ID,
};
use aegis_state::{descriptor, FeeSchedule, LedgerState, Status, DEVNET_TIMELOCK};
use aegis_storage::Store;
use aegis_wallet::{generate_and_write, open_vault, OpenedVault};
use clap::{Parser, Subcommand, ValueEnum};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Fail(message)) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
        Err(CliError::Reject(message)) => {
            println!("result: rejected");
            println!("reason: {message}");
            ExitCode::from(2)
        }
    }
}

enum CliError {
    Fail(String),
    Reject(String),
}

#[derive(Parser)]
#[command(
    name = "aegis",
    version,
    about = "Aegis local devnet ledger. Units are valueless. This is not a peer node."
)]
struct Cli {
    #[arg(long)]
    home: PathBuf,
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    Keys {
        #[command(subcommand)]
        cmd: KeysCmd,
    },
    Devnet {
        #[command(subcommand)]
        cmd: DevnetCmd,
    },
    Account {
        #[command(subcommand)]
        cmd: AccountCmd,
    },
    Transfer(TransferArgs),
    Tx {
        #[command(subcommand)]
        cmd: TxCmd,
    },
    Chain {
        #[command(subcommand)]
        cmd: ChainCmd,
    },
}

#[derive(Subcommand)]
enum KeysCmd {
    Generate {
        #[arg(long)]
        name: String,
        #[arg(long)]
        algorithm: AlgoArg,
        #[arg(long)]
        passphrase_file: PathBuf,
    },
}

#[derive(Subcommand)]
enum DevnetCmd {
    Init {
        #[arg(long)]
        allocation: u128,
        #[arg(long)]
        spend_mldsa: String,
        #[arg(long)]
        spend_slh: String,
        #[arg(long)]
        recovery_mldsa: String,
        #[arg(long)]
        recovery_slh: String,
        #[arg(long)]
        passphrase_file: PathBuf,
    },
}

#[derive(Subcommand)]
enum AccountCmd {
    Create {
        #[arg(long)]
        funding: String,
        #[arg(long)]
        endowment: u128,
        #[arg(long)]
        spend_mldsa: String,
        #[arg(long)]
        spend_slh: String,
        #[arg(long)]
        recovery_mldsa: String,
        #[arg(long)]
        recovery_slh: String,
        #[arg(long)]
        funding_mldsa: String,
        #[arg(long)]
        funding_slh: String,
        #[arg(long)]
        passphrase_file: PathBuf,
    },
    Show {
        #[arg(long)]
        address: String,
    },
    List,
    RotateSpend {
        #[arg(long)]
        subject: String,
        #[arg(long)]
        spend_mldsa: String,
        #[arg(long)]
        spend_slh: String,
        #[arg(long)]
        new_mldsa: String,
        #[arg(long)]
        new_slh: String,
        #[arg(long)]
        passphrase_file: PathBuf,
    },
    InitiateRecovery {
        #[arg(long)]
        subject: String,
        #[arg(long)]
        recovery_mldsa: String,
        #[arg(long)]
        recovery_slh: String,
        #[arg(long)]
        new_spend_mldsa: String,
        #[arg(long)]
        new_spend_slh: String,
        #[arg(long)]
        passphrase_file: PathBuf,
    },
    FinalizeRecovery {
        #[arg(long)]
        subject: String,
        #[arg(long)]
        recovery_mldsa: String,
        #[arg(long)]
        recovery_slh: String,
        #[arg(long)]
        new_spend_mldsa: String,
        #[arg(long)]
        new_spend_slh: String,
        #[arg(long)]
        passphrase_file: PathBuf,
    },
    CancelRecovery {
        #[arg(long)]
        subject: String,
        #[arg(long)]
        recovery_mldsa: String,
        #[arg(long)]
        recovery_slh: String,
        #[arg(long)]
        passphrase_file: PathBuf,
    },
}

#[derive(Parser)]
struct TransferArgs {
    #[arg(long)]
    from: String,
    #[arg(long)]
    to: String,
    #[arg(long)]
    amount: u128,
    #[arg(long)]
    spend_mldsa: String,
    #[arg(long)]
    spend_slh: String,
    #[arg(long)]
    passphrase_file: PathBuf,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    no_submit: bool,
    #[arg(long)]
    omit_family: Option<FamilyArg>,
    #[arg(long, default_value_t = 128)]
    expiry_offset: u64,
}

#[derive(Subcommand)]
enum TxCmd {
    Submit {
        #[arg(long)]
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum ChainCmd {
    Status,
    AdvanceHeight {
        #[arg(long)]
        by: u64,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum AlgoArg {
    Mldsa65,
    #[value(name = "slh-shake-192s")]
    SlhShake192s,
}

#[derive(Clone, Copy, ValueEnum)]
enum FamilyArg {
    Mldsa,
    Slh,
}

fn run() -> Result<(), CliError> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Keys { cmd } => keys(&cli.home, cmd),
        Command::Devnet { cmd } => devnet(&cli.home, cmd),
        Command::Account { cmd } => account(&cli.home, cmd),
        Command::Transfer(args) => transfer(&cli.home, args),
        Command::Tx { cmd } => tx(&cli.home, cmd),
        Command::Chain { cmd } => chain(&cli.home, cmd),
    }
}

fn keys(home: &Path, cmd: KeysCmd) -> Result<(), CliError> {
    match cmd {
        KeysCmd::Generate {
            name,
            algorithm,
            passphrase_file,
        } => {
            fs::create_dir_all(home.join("vaults")).map_err(io)?;
            let path = vault_path(home, &name)?;
            if path.exists() {
                return Err(fail("vault already exists"));
            }
            let pass = read_passphrase(&passphrase_file)?;
            let alg = match algorithm {
                AlgoArg::Mldsa65 => AlgorithmId::ML_DSA_65,
                AlgoArg::SlhShake192s => AlgorithmId::SLH_DSA_SHAKE_192S,
            };
            let public = generate_and_write(&path, alg, pass.as_slice()).map_err(show)?;
            println!("result: accepted");
            println!("vault: {name}");
            println!("algorithm: {alg}");
            println!("public_key: {}", aegis_primitives::hex_encode(&public));
            Ok(())
        }
    }
}

fn devnet(home: &Path, cmd: DevnetCmd) -> Result<(), CliError> {
    match cmd {
        DevnetCmd::Init {
            allocation,
            spend_mldsa,
            spend_slh,
            recovery_mldsa,
            recovery_slh,
            passphrase_file,
        } => {
            if home.join("state.bin").exists() {
                return Err(fail("home already has a ledger"));
            }
            let pass = read_passphrase(&passphrase_file)?;
            let names = [spend_mldsa, spend_slh, recovery_mldsa, recovery_slh];
            let vaults = load_named(home, &names, pass.as_slice())?;
            let spend = policy_from(&vaults[0], &vaults[1], Role::Spend)?;
            let recovery = policy_from(&vaults[2], &vaults[3], Role::Recovery)?;
            let salt = aegis_crypto::random_bytes::<32>().map_err(show)?;
            let preimage =
                descriptor(&DEVNET_NETWORK_ID, &salt, &spend, &recovery).map_err(show)?;
            let pops = sign_pops(&vaults, &spend, &recovery, &preimage)?;
            let established = establish(GenesisSpec {
                network_id: DEVNET_NETWORK_ID,
                timelock: DEVNET_TIMELOCK,
                fees: FeeSchedule::ZERO,
                allocation: Amount::new(allocation),
                salt,
                spend,
                recovery,
                pops,
            })
            .map_err(show)?;
            Store::create(home, &established.genesis_bytes, &established.state).map_err(show)?;
            println!("result: accepted");
            println!("network_id: {DEVNET_NETWORK_ID}");
            println!(
                "treasury_address: {}",
                encode_account(DEVNET_HRP, &established.treasury).map_err(show)?
            );
            println!("supply_atomic: {allocation}");
            println!("timelock_blocks: {DEVNET_TIMELOCK}");
            println!("fee_schedule: zero");
            println!("note: devnet units are valueless and must not be described as money");
            println!("note: local height is a harness, not proof of work");
            Ok(())
        }
    }
}

fn account(home: &Path, cmd: AccountCmd) -> Result<(), CliError> {
    match cmd {
        AccountCmd::List => {
            let (_store, _view, state) = open(home)?;
            println!("height: {}", state.height());
            println!("supply_atomic: {}", state.issued_supply().atomic());
            for account in state.accounts() {
                println!(
                    "address: {}",
                    encode_account(DEVNET_HRP, &account.id()).map_err(show)?
                );
                println!("balance_atomic: {}", account.balance().atomic());
                println!("status: {}", status_name(account.status()));
            }
            Ok(())
        }
        AccountCmd::Show { address } => {
            let (_store, _view, state) = open(home)?;
            let id = parse_address(&address)?;
            print_account(&state, id)
        }
        AccountCmd::Create {
            funding,
            endowment,
            spend_mldsa,
            spend_slh,
            recovery_mldsa,
            recovery_slh,
            funding_mldsa,
            funding_slh,
            passphrase_file,
        } => {
            let (store, _view, state) = open(home)?;
            let pass = read_passphrase(&passphrase_file)?;
            let funding_id = parse_address(&funding)?;
            let names = [
                spend_mldsa,
                spend_slh,
                recovery_mldsa,
                recovery_slh,
                funding_mldsa,
                funding_slh,
            ];
            let vaults = load_named(home, &names, pass.as_slice())?;
            let spend = policy_from(&vaults[0], &vaults[1], Role::Spend)?;
            let recovery = policy_from(&vaults[2], &vaults[3], Role::Recovery)?;
            let salt = aegis_crypto::random_bytes::<32>().map_err(show)?;
            let expiry = expiry_at(&state, 128)?;
            let prepared = prepare(
                &state,
                Draft::CreateAccount {
                    funding: funding_id,
                    salt,
                    endowment: Amount::new(endowment),
                    spend,
                    recovery,
                    expiry_height: expiry,
                },
            )
            .map_err(reject)?;
            let bytes = sign_and_seal(&prepared, &vaults, None)?;
            submit(&store, &state, &bytes, funding_id)
        }
        AccountCmd::RotateSpend {
            subject,
            spend_mldsa,
            spend_slh,
            new_mldsa,
            new_slh,
            passphrase_file,
        } => {
            let (store, _view, state) = open(home)?;
            let pass = read_passphrase(&passphrase_file)?;
            let subject_id = parse_address(&subject)?;
            let vaults = load_named(
                home,
                &[spend_mldsa, spend_slh, new_mldsa, new_slh],
                pass.as_slice(),
            )?;
            let new_policy = policy_from(&vaults[2], &vaults[3], Role::Spend)?;
            let prepared = prepare(
                &state,
                Draft::RotateSpend {
                    subject: subject_id,
                    new_policy,
                    expiry_height: expiry_at(&state, 128)?,
                },
            )
            .map_err(reject)?;
            let bytes = sign_and_seal(&prepared, &vaults, None)?;
            submit(&store, &state, &bytes, subject_id)
        }
        AccountCmd::InitiateRecovery {
            subject,
            recovery_mldsa,
            recovery_slh,
            new_spend_mldsa,
            new_spend_slh,
            passphrase_file,
        } => {
            let (store, _view, state) = open(home)?;
            let pass = read_passphrase(&passphrase_file)?;
            let subject_id = parse_address(&subject)?;
            let vaults = load_named(
                home,
                &[recovery_mldsa, recovery_slh, new_spend_mldsa, new_spend_slh],
                pass.as_slice(),
            )?;
            let new_spend = policy_from(&vaults[2], &vaults[3], Role::Spend)?;
            let prepared = prepare(
                &state,
                Draft::InitiateRecovery {
                    subject: subject_id,
                    new_spend,
                    expiry_height: expiry_at(&state, 1440)?,
                },
            )
            .map_err(reject)?;
            let bytes = sign_and_seal(&prepared, &vaults, None)?;
            submit(&store, &state, &bytes, subject_id)
        }
        AccountCmd::FinalizeRecovery {
            subject,
            recovery_mldsa,
            recovery_slh,
            new_spend_mldsa,
            new_spend_slh,
            passphrase_file,
        } => {
            let (store, _view, state) = open(home)?;
            let pass = read_passphrase(&passphrase_file)?;
            let subject_id = parse_address(&subject)?;
            let vaults = load_named(
                home,
                &[recovery_mldsa, recovery_slh, new_spend_mldsa, new_spend_slh],
                pass.as_slice(),
            )?;
            let prepared = prepare(
                &state,
                Draft::FinalizeRecovery {
                    subject: subject_id,
                    expiry_height: expiry_at(&state, 128)?,
                },
            )
            .map_err(reject)?;
            let bytes = sign_and_seal(&prepared, &vaults, None)?;
            submit(&store, &state, &bytes, subject_id)
        }
        AccountCmd::CancelRecovery {
            subject,
            recovery_mldsa,
            recovery_slh,
            passphrase_file,
        } => {
            let (store, _view, state) = open(home)?;
            let pass = read_passphrase(&passphrase_file)?;
            let subject_id = parse_address(&subject)?;
            let vaults = load_named(home, &[recovery_mldsa, recovery_slh], pass.as_slice())?;
            let prepared = prepare(
                &state,
                Draft::CancelRecovery {
                    subject: subject_id,
                    expiry_height: expiry_at(&state, 128)?,
                },
            )
            .map_err(reject)?;
            let bytes = sign_and_seal(&prepared, &vaults, None)?;
            submit(&store, &state, &bytes, subject_id)
        }
    }
}

fn transfer(home: &Path, args: TransferArgs) -> Result<(), CliError> {
    let (store, _view, state) = open(home)?;
    let pass = read_passphrase(&args.passphrase_file)?;
    let from = parse_address(&args.from)?;
    let to = parse_address(&args.to)?;
    let vaults = load_named(home, &[args.spend_mldsa, args.spend_slh], pass.as_slice())?;
    let prepared = prepare(
        &state,
        Draft::Transfer {
            from,
            to,
            amount: Amount::new(args.amount),
            expiry_height: expiry_at(&state, args.expiry_offset)?,
        },
    )
    .map_err(reject)?;
    let omit = args.omit_family.map(|family| match family {
        FamilyArg::Mldsa => Family::Lattice,
        FamilyArg::Slh => Family::Hash,
    });
    let bytes = sign_and_seal(&prepared, &vaults, omit)?;
    if let Some(path) = &args.out {
        fs::write(path, &bytes).map_err(io)?;
        println!("wrote: {}", path.display());
    }
    if args.no_submit {
        println!("result: signed");
        println!("submitted: false");
        return Ok(());
    }
    submit(&store, &state, &bytes, from)
}

fn tx(home: &Path, cmd: TxCmd) -> Result<(), CliError> {
    match cmd {
        TxCmd::Submit { file } => {
            let (store, _view, state) = open(home)?;
            let bytes = fs::read(&file).map_err(io)?;
            let decoded = aegis_ledger::decode_transaction(&bytes).map_err(reject)?;
            submit(&store, &state, &bytes, decoded.intent.subject)
        }
    }
}

fn chain(home: &Path, cmd: ChainCmd) -> Result<(), CliError> {
    match cmd {
        ChainCmd::Status => {
            let (_store, view, state) = open(home)?;
            println!("result: accepted");
            println!("height: {}", state.height());
            println!("supply_atomic: {}", state.issued_supply().atomic());
            println!("timelock_blocks: {}", state.timelock());
            println!("network_id: {}", state.network_id());
            println!("protocol_version: {}", state.protocol_version());
            println!("fee_base: {}", view.fees.base);
            println!("accounts: {}", state.accounts().count());
            println!("note: local ledger, no peer consensus");
            Ok(())
        }
        ChainCmd::AdvanceHeight { by } => {
            let (store, _view, mut state) = open(home)?;
            state.harness_advance_height(by).map_err(show)?;
            store.commit(&state).map_err(show)?;
            println!("result: accepted");
            println!("height: {}", state.height());
            println!("note: local height harness advanced by {by}; this is not proof of work");
            Ok(())
        }
    }
}

fn submit(
    store: &Store,
    state: &LedgerState,
    bytes: &[u8],
    focus: HashPair,
) -> Result<(), CliError> {
    match apply(state, bytes) {
        Ok(outcome) => {
            store.commit(&outcome.state).map_err(show)?;
            println!("result: accepted");
            println!("intent_id: {}", outcome.intent_id);
            println!("witness_id: {}", outcome.witness_id);
            println!("fee_atomic: {}", outcome.fee_charged);
            print_account(&outcome.state, focus)?;
            Ok(())
        }
        Err(err) => Err(CliError::Reject(err.to_string())),
    }
}

fn sign_and_seal(
    prepared: &PreparedTx,
    vaults: &[OpenedVault],
    omit: Option<Family>,
) -> Result<Vec<u8>, CliError> {
    let mut witnesses = Vec::new();
    for required in &prepared.required {
        let info = algorithm_info(required.algorithm).ok_or_else(|| fail("unknown algorithm"))?;
        if omit == Some(info.family) {
            continue;
        }
        let vault = vaults
            .iter()
            .find(|vault| {
                vault.algorithm() == required.algorithm
                    && vault.key_id().ok().as_ref() == Some(&required.key_id)
            })
            .ok_or_else(|| fail(format!("no vault matches key {}", required.key_id)))?;
        let signature = vault
            .sign(&signing_message(required.role, &prepared.intent_bytes))
            .map_err(show)?;
        witnesses.push(Witness {
            role: required.role,
            key_id: required.key_id,
            algorithm: required.algorithm,
            signature,
        });
    }
    seal_prepared(prepared, witnesses).map_err(show)
}

fn sign_pops(
    vaults: &[OpenedVault],
    spend: &Policy,
    recovery: &Policy,
    preimage: &[u8],
) -> Result<Vec<Witness>, CliError> {
    let mut pops = Vec::new();
    for (role, policy) in [(Role::PopSpend, spend), (Role::PopRecovery, recovery)] {
        for key in policy.keys() {
            let vault = vaults
                .iter()
                .find(|vault| vault.key_id().ok().as_ref() == Some(&key.key_id))
                .ok_or_else(|| fail("missing vault for genesis key"))?;
            let signature = vault.sign(&signing_message(role, preimage)).map_err(show)?;
            pops.push(Witness {
                role,
                key_id: key.key_id,
                algorithm: key.algorithm,
                signature,
            });
        }
    }
    Ok(pops)
}

fn policy_from(mldsa: &OpenedVault, slh: &OpenedVault, role: Role) -> Result<Policy, CliError> {
    Policy::seal(
        role,
        vec![
            (mldsa.algorithm(), mldsa.public_key().to_vec()),
            (slh.algorithm(), slh.public_key().to_vec()),
        ],
    )
    .map_err(show)
}

fn load_named(
    home: &Path,
    names: &[String],
    passphrase: &[u8],
) -> Result<Vec<OpenedVault>, CliError> {
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let path = vault_path(home, name)?;
        out.push(open_vault(&path, passphrase).map_err(show)?);
    }
    Ok(out)
}

fn open(home: &Path) -> Result<(Store, aegis_ledger::GenesisView, LedgerState), CliError> {
    let (store, genesis, state) = Store::open(home).map_err(show)?;
    let view = link(&genesis, &state).map_err(show)?;
    Ok((store, view, state))
}

fn print_account(state: &LedgerState, id: HashPair) -> Result<(), CliError> {
    let account = state.account(id).map_err(show)?;
    println!(
        "address: {}",
        encode_account(DEVNET_HRP, &id).map_err(show)?
    );
    println!("account_id: {id}");
    println!("balance_atomic: {}", account.balance().atomic());
    println!("balance_display_8dp: {}", account.balance().display_8dp());
    println!("nonce: {}", account.nonce());
    println!("policy_version: {}", account.policy_version());
    println!("status: {}", status_name(account.status()));
    println!("height: {}", state.height());
    Ok(())
}

fn status_name(status: Status) -> &'static str {
    match status {
        Status::Active => "active",
        Status::Frozen => "frozen",
    }
}

fn expiry_at(state: &LedgerState, offset: u64) -> Result<u64, CliError> {
    state
        .height()
        .checked_add(offset)
        .ok_or_else(|| fail("expiry overflow"))
}

fn parse_address(text: &str) -> Result<HashPair, CliError> {
    decode_account(DEVNET_HRP, text).map_err(show)
}

fn vault_path(home: &Path, name: &str) -> Result<PathBuf, CliError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(fail("vault name must be 1-64 characters of [A-Za-z0-9_-]"));
    }
    Ok(home.join("vaults").join(format!("{name}.vault")))
}

fn read_passphrase(path: &Path) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut bytes = fs::read(path).map_err(io)?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    if bytes.is_empty() {
        return Err(fail("passphrase file is empty"));
    }
    Ok(Zeroizing::new(bytes))
}

fn fail(message: impl Into<String>) -> CliError {
    CliError::Fail(message.into())
}

fn io(err: std::io::Error) -> CliError {
    CliError::Fail(err.to_string())
}

fn show(err: impl ToString) -> CliError {
    CliError::Fail(err.to_string())
}

fn reject(err: impl ToString) -> CliError {
    CliError::Reject(err.to_string())
}
