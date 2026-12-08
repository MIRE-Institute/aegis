//! Devnet operator CLI.
//!
//! Ledger commands talk to a local directory. `net run` is the peer process.
//! It has no verifier-bypass flag. Ledger rejections exit 2.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aegis_chain::Chain;
use aegis_crypto::algorithm_info;
use aegis_ledger::{
    apply, establish, prepare, seal_prepared, signing_message, ConsensusParams, Draft, GenesisSpec,
    PreparedTx, Witness,
};
use aegis_policy::Policy;
use aegis_primitives::{
    decode_account, encode_account, hex_decode, hex_encode, AlgorithmId, Amount, Family, HashPair,
    NetworkId, Role, DEVNET_HRP, DEVNET_NETWORK_ID, TESTNET_HRP, TESTNET_NETWORK_ID,
};
use aegis_state::{descriptor, FeeSchedule, LedgerState, Status, DEVNET_TIMELOCK};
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
    about = "Aegis devnet ledger. Units are valueless. `net run` speaks to peers."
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
    /// Private testnet. Units are valueless. Not a public network and not mainnet.
    Testnet {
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
    Net {
        #[command(subcommand)]
        cmd: NetCmd,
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
        #[arg(long)]
        no_mine: bool,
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
        #[arg(long)]
        no_mine: bool,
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
        #[arg(long)]
        no_mine: bool,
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
        #[arg(long)]
        no_mine: bool,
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
        #[arg(long)]
        no_mine: bool,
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
    no_mine: bool,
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
    Mine {
        #[arg(long, default_value_t = 1)]
        blocks: u64,
    },
}

#[derive(Subcommand)]
enum NetCmd {
    /// Create or print the transport peer id. This key is not an account vault.
    Id,
    /// Copy genesis and the height-0 snapshot into a new home.
    Bootstrap {
        #[arg(long)]
        from: PathBuf,
    },
    /// Listen, dial pinned peers, and serve loopback RPC.
    Run {
        #[arg(long)]
        listen: Option<std::net::SocketAddr>,
        #[arg(long)]
        rpc: Option<std::net::SocketAddr>,
        /// Bind the public RPC on a non-loopback address. Admin routes stay on loopback.
        #[arg(long)]
        rpc_public: bool,
        /// Loopback socket for mine, pause, and metrics. Defaults to the public RPC when that RPC is already loopback.
        #[arg(long)]
        admin: Option<std::net::SocketAddr>,
        #[arg(long)]
        mine: bool,
        #[arg(long)]
        mine_interval_ms: Option<u64>,
        /// `key=value` file. Does not replace a flag that was passed on the command line.
        #[arg(long)]
        config: Option<PathBuf>,
        /// One already-pinned peer, as `host:port,peer-id-hex`.
        #[arg(long)]
        seed: Vec<String>,
        #[arg(long)]
        log_json: bool,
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
        Command::Testnet { cmd } => testnet(&cli.home, cmd),
        Command::Account { cmd } => account(&cli.home, cmd),
        Command::Transfer(args) => transfer(&cli.home, args),
        Command::Tx { cmd } => tx(&cli.home, cmd),
        Command::Chain { cmd } => chain(&cli.home, cmd),
        Command::Net { cmd } => net(&cli.home, cmd),
    }
}

fn net(home: &Path, cmd: NetCmd) -> Result<(), CliError> {
    match cmd {
        NetCmd::Id => {
            let id = aegis_network::peer_identity(home).map_err(show)?;
            println!("peer_id: {id}");
            println!("cert: {}", aegis_network::cert_path(home).display());
            Ok(())
        }
        NetCmd::Bootstrap { from } => {
            aegis_network::bootstrap(&from, home).map_err(show)?;
            println!("result: accepted");
            println!("home: {}", home.display());
            Ok(())
        }
        NetCmd::Run {
            listen,
            rpc,
            rpc_public,
            admin,
            mine,
            mine_interval_ms,
            config,
            seed,
            log_json,
        } => {
            let file = config.as_deref().map(read_config).transpose()?;
            let listen = listen
                .or_else(|| env_addr("AEGIS_LISTEN"))
                .or_else(|| file_addr(file.as_deref(), "listen"))
                .unwrap_or_else(|| "0.0.0.0:7443".parse().unwrap());
            let rpc = rpc
                .or_else(|| env_addr("AEGIS_RPC"))
                .or_else(|| file_addr(file.as_deref(), "rpc"))
                .unwrap_or_else(|| "127.0.0.1:9732".parse().unwrap());
            let admin = admin
                .or_else(|| env_addr("AEGIS_ADMIN"))
                .or_else(|| file_addr(file.as_deref(), "admin"))
                .unwrap_or(rpc);
            let mine = mine
                || std::env::var("AEGIS_MINE").ok().as_deref() == Some("1")
                || file_flag(file.as_deref(), "mine");
            let log_json = log_json
                || std::env::var("AEGIS_LOG").ok().as_deref() == Some("json")
                || file_flag(file.as_deref(), "log_json");
            let mine_interval_ms = mine_interval_ms
                .or_else(|| env_u64("AEGIS_MINE_INTERVAL_MS"))
                .or_else(|| file_u64(file.as_deref(), "mine_interval_ms"))
                .unwrap_or(2_000);
            let mut seeds = Vec::new();
            for item in seed {
                seeds.push(seed_arg(home, &item)?);
            }
            let cfg = aegis_network::NetConfig {
                home: home.to_path_buf(),
                listen,
                rpc,
                rpc_public,
                admin,
                log_json,
                seeds,
                mine,
                mine_interval: std::time::Duration::from_millis(mine_interval_ms),
                shutdown: None,
                bound: None,
            };
            aegis_network::run_blocking(cfg).map_err(show)
        }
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
        DevnetCmd::Init { .. } => init_network(home, cmd, DEVNET_NETWORK_ID, DEVNET_HRP, "devnet"),
    }
}

fn testnet(home: &Path, cmd: DevnetCmd) -> Result<(), CliError> {
    match cmd {
        DevnetCmd::Init { .. } => {
            init_network(home, cmd, TESTNET_NETWORK_ID, TESTNET_HRP, "testnet")
        }
    }
}

fn init_network(
    home: &Path,
    cmd: DevnetCmd,
    network_id: NetworkId,
    hrp: &str,
    label: &str,
) -> Result<(), CliError> {
    let DevnetCmd::Init {
        allocation,
        spend_mldsa,
        spend_slh,
        recovery_mldsa,
        recovery_slh,
        passphrase_file,
    } = cmd;
    if home.join("state.bin").exists() {
        return Err(fail("home already has a ledger"));
    }
    let pass = read_passphrase(&passphrase_file)?;
    let names = [spend_mldsa, spend_slh, recovery_mldsa, recovery_slh];
    let vaults = load_named(home, &names, pass.as_slice())?;
    let spend = policy_from(&vaults[0], &vaults[1], Role::Spend)?;
    let recovery = policy_from(&vaults[2], &vaults[3], Role::Recovery)?;
    let salt = aegis_crypto::random_bytes::<32>().map_err(show)?;
    let preimage = descriptor(&network_id, &salt, &spend, &recovery).map_err(show)?;
    let pops = sign_pops(&vaults, &spend, &recovery, &preimage)?;
    let established = establish(GenesisSpec {
        network_id,
        timelock: DEVNET_TIMELOCK,
        fees: FeeSchedule::ZERO,
        allocation: Amount::new(allocation),
        salt,
        spend,
        recovery,
        pops,
        consensus: ConsensusParams::devnet(),
    })
    .map_err(show)?;
    Chain::initialize(home, &established.genesis_bytes, &established.state).map_err(show)?;
    println!("result: accepted");
    println!("network: {label}");
    println!("network_id: {network_id}");
    println!(
        "treasury_address: {}",
        encode_account(hrp, &established.treasury).map_err(show)?
    );
    println!("supply_atomic: {allocation}");
    println!("timelock_blocks: {DEVNET_TIMELOCK}");
    println!("fee_schedule: zero");
    println!("subsidy_atomic: 0");
    println!("note: {label} units are valueless and must not be described as money");
    println!("note: the proof-of-work target is the maximum; this is not hashpower security and not finality");
    println!(
        "note: a local operator can rewrite this disk; the easy target does not authenticate it"
    );
    Ok(())
}

fn account(home: &Path, cmd: AccountCmd) -> Result<(), CliError> {
    match cmd {
        AccountCmd::List => {
            let chain = open(home)?;
            let state = chain.state();
            println!("height: {}", state.height());
            println!("supply_atomic: {}", state.issued_supply().atomic());
            for account in state.accounts() {
                println!(
                    "address: {}",
                    encode_account(hrp_for(state), &account.id()).map_err(show)?
                );
                println!("balance_atomic: {}", account.balance().atomic());
                println!("status: {}", status_name(account.status()));
            }
            Ok(())
        }
        AccountCmd::Show { address } => {
            let chain = open(home)?;
            let id = parse_address(&address)?;
            print_account(chain.state(), id)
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
            no_mine,
        } => {
            let mut chain = open(home)?;
            let state = chain.state().clone();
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
            finish(&mut chain, home, &bytes, funding_id, !no_mine)
        }
        AccountCmd::RotateSpend {
            subject,
            spend_mldsa,
            spend_slh,
            new_mldsa,
            new_slh,
            passphrase_file,
            no_mine,
        } => {
            let mut chain = open(home)?;
            let state = chain.state().clone();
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
            finish(&mut chain, home, &bytes, subject_id, !no_mine)
        }
        AccountCmd::InitiateRecovery {
            subject,
            recovery_mldsa,
            recovery_slh,
            new_spend_mldsa,
            new_spend_slh,
            passphrase_file,
            no_mine,
        } => {
            let mut chain = open(home)?;
            let state = chain.state().clone();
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
            finish(&mut chain, home, &bytes, subject_id, !no_mine)
        }
        AccountCmd::FinalizeRecovery {
            subject,
            recovery_mldsa,
            recovery_slh,
            new_spend_mldsa,
            new_spend_slh,
            passphrase_file,
            no_mine,
        } => {
            let mut chain = open(home)?;
            let state = chain.state().clone();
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
            finish(&mut chain, home, &bytes, subject_id, !no_mine)
        }
        AccountCmd::CancelRecovery {
            subject,
            recovery_mldsa,
            recovery_slh,
            passphrase_file,
            no_mine,
        } => {
            let mut chain = open(home)?;
            let state = chain.state().clone();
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
            finish(&mut chain, home, &bytes, subject_id, !no_mine)
        }
    }
}

fn transfer(home: &Path, args: TransferArgs) -> Result<(), CliError> {
    let mut chain = open(home)?;
    let state = chain.state().clone();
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
    finish(&mut chain, home, &bytes, from, !args.no_mine)
}

fn tx(home: &Path, cmd: TxCmd) -> Result<(), CliError> {
    match cmd {
        TxCmd::Submit { file } => {
            let mut chain = open(home)?;
            let bytes = fs::read(&file).map_err(io)?;
            let decoded = aegis_ledger::decode_transaction(&bytes).map_err(reject)?;
            finish(&mut chain, home, &bytes, decoded.intent.subject, false)
        }
    }
}

fn chain(home: &Path, cmd: ChainCmd) -> Result<(), CliError> {
    match cmd {
        ChainCmd::Status => {
            let chain = open(home)?;
            let state = chain.state();
            println!("result: accepted");
            println!("height: {}", state.height());
            println!("tip: {}", chain.tip_id());
            println!("work: {}", hex_encode(&chain.work_bytes()));
            println!("target: {}", hex_encode(&chain.displayed_target()));
            println!("supply_atomic: {}", state.issued_supply().atomic());
            println!("timelock_blocks: {}", state.timelock());
            println!("network_id: {}", state.network_id());
            println!("protocol_version: {}", state.protocol_version());
            println!("fee_base: {}", chain.view().fees.base);
            println!("accounts: {}", state.accounts().count());
            println!("note: local ledger, no peer consensus and no finality");
            Ok(())
        }
        ChainCmd::Mine { blocks } => {
            if blocks == 0 {
                return Err(fail("block count is zero"));
            }
            let mut chain = open(home)?;
            for _ in 0..blocks {
                let selected = select_transactions(&chain, home, None)?;
                let outcome = chain
                    .mine(selected.included, chain.state().fee_sink())
                    .map_err(show)?;
                write_pool(home, &selected.kept)?;
                warn_reorg(outcome.reorg_depth);
            }
            print_tip(&chain);
            println!("result: accepted");
            devnet_pow_note();
            Ok(())
        }
    }
}

fn finish(
    chain: &mut Chain,
    home: &Path,
    bytes: &[u8],
    focus: HashPair,
    mine: bool,
) -> Result<(), CliError> {
    if !mine {
        let mut pool = aegis_network::Mempool::default();
        pool.reload(home, chain.state()).map_err(io)?;
        pool.admit_durable(home,chain.state(),bytes).map_err(|err| match err {
            aegis_network::Reject::StorageUnavailable=>fail("pending admission unavailable or uncertain; preserve original signed bytes and reopen before retrying"),
            other=>reject(format!("pending admission: {other:?}")),
        })?;
        let identity = aegis_chain::transaction_identity(bytes).map_err(show)?;
        println!("result: accepted");
        println!("intent_id: {}", identity.intent_id);
        println!("witness_id: {}", identity.transaction_id);
        println!("mined: false");
        Ok(())
    } else {
        let selected = select_transactions(chain, home, Some(bytes))?;
        let outcome = chain
            .mine(selected.included, chain.state().fee_sink())
            .map_err(chain_err)?;
        write_pool(home, &selected.kept)?;
        warn_reorg(outcome.reorg_depth);
        println!("result: accepted");
        println!("block: {}", outcome.id);
        print_tip(chain);
        print_account(chain.state(), focus)?;
        devnet_pow_note();
        Ok(())
    }
}

struct SelectedTxs {
    included: Vec<Vec<u8>>,
    kept: Vec<Vec<u8>>,
}

fn select_transactions(
    chain: &Chain,
    home: &Path,
    extra: Option<&[u8]>,
) -> Result<SelectedTxs, CliError> {
    let mut next = chain.state().clone();
    next.advance_for_block().map_err(show)?;
    let mut included = Vec::new();
    let mut kept = Vec::new();
    let mut remaining = aegis_chain::block_transaction_budget();
    for tx in read_pool(home)? {
        let bytes = tx.len().saturating_add(4);
        if bytes > remaining {
            kept.push(tx);
            continue;
        }
        match apply(&next, &tx) {
            Ok(outcome) => {
                next = outcome.state;
                included.push(tx);
                remaining -= bytes;
            }
            Err(_) => kept.push(tx),
        }
    }
    if let Some(bytes) = extra {
        if bytes.len().saturating_add(4) > remaining {
            return Err(fail(
                "transaction does not fit this block; mine the pending queue first",
            ));
        }
        apply(&next, bytes).map_err(reject)?;
        included.push(bytes.to_vec());
    }
    Ok(SelectedTxs { included, kept })
}

fn read_pool(home: &Path) -> Result<Vec<Vec<u8>>, CliError> {
    aegis_storage::load_pending(home).map_err(show)
}

fn write_pool(home: &Path, txs: &[Vec<u8>]) -> Result<(), CliError> {
    aegis_storage::save_pending(home, txs.iter().map(Vec::as_slice)).map_err(|err| {
        fail(format!(
            "pending commit uncertain; preserve original signed bytes and reopen: {err}"
        ))
    })
}

fn print_tip(chain: &Chain) {
    println!("height: {}", chain.height());
    println!("tip: {}", chain.tip_id());
    println!("work: {}", hex_encode(&chain.work_bytes()));
    println!("target: {}", hex_encode(&chain.displayed_target()));
}

fn warn_reorg(depth: u64) {
    if depth > 100 {
        println!("warning: reorg depth {depth} exceeds 100; fork choice is unchanged");
    }
}

fn devnet_pow_note() {
    println!("note: devnet proof-of-work target is the maximum; this is not hashpower security and not finality");
    println!(
        "note: a local operator can rewrite this disk; the easy target does not authenticate it"
    );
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

fn open(home: &Path) -> Result<Chain, CliError> {
    Chain::open(home).map_err(show)
}

fn print_account(state: &LedgerState, id: HashPair) -> Result<(), CliError> {
    let account = state.account(id).map_err(show)?;
    println!(
        "address: {}",
        encode_account(hrp_for(state), &id).map_err(show)?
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
    decode_account(DEVNET_HRP, text)
        .or_else(|_| decode_account(TESTNET_HRP, text))
        .map_err(show)
}

fn hrp_for(state: &LedgerState) -> &'static str {
    if state.network_id() == TESTNET_NETWORK_ID {
        TESTNET_HRP
    } else {
        DEVNET_HRP
    }
}

fn read_config(path: &Path) -> Result<Vec<(String, String)>, CliError> {
    let text = fs::read_to_string(path).map_err(io)?;
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(fail(format!("bad config line: {line}")));
        };
        out.push((key.trim().to_string(), value.trim().to_string()));
    }
    Ok(out)
}

fn file_get<'a>(file: Option<&'a [(String, String)]>, key: &str) -> Option<&'a str> {
    file.and_then(|rows| {
        rows.iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    })
}

fn env_addr(name: &str) -> Option<std::net::SocketAddr> {
    std::env::var(name).ok().and_then(|text| text.parse().ok())
}

fn file_addr(file: Option<&[(String, String)]>, key: &str) -> Option<std::net::SocketAddr> {
    file_get(file, key).and_then(|text| text.parse().ok())
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|text| text.parse().ok())
}

fn file_u64(file: Option<&[(String, String)]>, key: &str) -> Option<u64> {
    file_get(file, key).and_then(|text| text.parse().ok())
}

fn file_flag(file: Option<&[(String, String)]>, key: &str) -> bool {
    matches!(file_get(file, key), Some("1") | Some("true"))
}

fn seed_arg(home: &Path, text: &str) -> Result<aegis_network::Seed, CliError> {
    let Some((addr, id_hex)) = text.split_once(',') else {
        return Err(fail("seed must be host:port,peer-id-hex"));
    };
    let Some((host, port)) = addr.rsplit_once(':') else {
        return Err(fail("seed address needs a port"));
    };
    let port: u16 = port.parse().map_err(|_| fail("seed port"))?;
    let bytes = hex_decode(id_hex.trim()).map_err(|_| fail("seed peer id"))?;
    let bytes: [u8; 96] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| fail("seed peer id"))?;
    let peer_id = HashPair::from_bytes(bytes);
    let cert_der =
        fs::read(home.join("pins").join(format!("{}.cert", id_hex.trim()))).map_err(io)?;
    Ok(aegis_network::Seed {
        host: host.to_string(),
        port,
        peer_id,
        cert_der,
    })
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

fn chain_err(err: aegis_chain::ChainError) -> CliError {
    match err {
        aegis_chain::ChainError::Ledger(inner) => CliError::Reject(inner.to_string()),
        aegis_chain::ChainError::Consensus(message) => CliError::Reject(message.to_string()),
        other => CliError::Fail(other.to_string()),
    }
}
