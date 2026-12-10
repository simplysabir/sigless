//! One function per CLI command.

use anyhow::{Result, anyhow, bail};
use sigless_program::action::Action;
use sigless_program::hash::WalletSalt;
use solana_address::Address;
use solana_commitment_config::CommitmentConfig;

use crate::amount::format_sol;
use crate::chain::Chain;
use crate::pending::Pending;
use crate::session::{Options, Session, describe, wallet_address};
use crate::wallet_file::{Cluster, WalletFile};

pub fn new_wallet(options: &Options, program_id: Address, cluster: Cluster) -> Result<()> {
    let rpc_url = options
        .rpc_url
        .as_deref()
        .unwrap_or(cluster.default_rpc_url());
    let genesis_hash = Chain::genesis_hash(rpc_url)?;
    check_genesis_hash(cluster, &genesis_hash)?;

    let mut master_seed = [0u8; 32];
    let mut wallet_salt = [0u8; 16];
    getrandom::fill(&mut master_seed)
        .and_then(|()| getrandom::fill(&mut wallet_salt))
        .map_err(|error| anyhow!("could not read random bytes: {error}"))?;
    WalletFile::new(master_seed, wallet_salt, cluster, genesis_hash, program_id)
        .create(&options.wallet_path)?;

    let wallet_address = wallet_address(
        &master_seed,
        &genesis_hash,
        &program_id,
        &WalletSalt(wallet_salt),
    );
    println!("Created {}", options.wallet_path.display());
    println!("Wallet address: {wallet_address}");
    println!("Keep this file secret: it controls the wallet. Next, run `sigless init`.");
    Ok(())
}

pub fn init(options: &Options) -> Result<()> {
    let session = Session::open(options)?;
    if session.wallet(CommitmentConfig::confirmed())?.is_some() {
        bail!("wallet {} is already initialized", session.wallet_address);
    }
    let signature = session.initialize()?;
    println!("Initialized wallet {}", session.wallet_address);
    println!("Transaction: {signature}");
    Ok(())
}

pub fn status(options: &Options) -> Result<()> {
    let session = Session::open(options)?;
    println!("Wallet:     {}", session.wallet_address);
    println!("Cluster:    {}", session.wallet_file.cluster.name());
    println!("Program:    {}", session.program_id);
    println!("Fee payer:  {}", session.chain.fee_payer());
    println!(
        "Balance:    {}",
        format_sol(session.chain.balance(&session.wallet_address)?)
    );

    let Some(snapshot) = session.wallet(CommitmentConfig::confirmed())? else {
        println!("Not initialized yet. Run `sigless init`.");
        return Ok(());
    };
    let index = snapshot.state.current_index;
    let secret = session.secret(index);
    let own_entries = snapshot
        .entries
        .iter()
        .filter(|entry| entry.has_valid_tag(&secret))
        .count();
    println!("Current lock: {index}");
    println!(
        "Entries waiting on chain: {} ({own_entries} made with this wallet's secret)",
        snapshot.entries.len()
    );
    match Pending::load(&session.pending_path)? {
        Some(pending) => println!(
            "Pending action: {} under lock {}, runs until slot {}. Finish it with `sigless resume`.",
            describe(&pending.action),
            pending.index,
            pending.expiry_slot
        ),
        None => println!("Pending action: none"),
    }
    Ok(())
}

pub fn send(options: &Options, recipient: Address, lamports: u64) -> Result<()> {
    let session = Session::open(options)?;
    session.check_transfer_can_succeed(&recipient, lamports)?;
    let pending = session.start(&Action::TransferSol {
        recipient,
        lamports,
    })?;
    session.finish(&pending)
}

pub fn rotate(options: &Options) -> Result<()> {
    let session = Session::open(options)?;
    let pending = session.start(&Action::Rotate)?;
    session.finish(&pending)
}

pub fn resume(options: &Options) -> Result<()> {
    let session = Session::open(options)?;
    match Pending::load(&session.pending_path)? {
        Some(pending) => session.finish(&pending),
        None => session.clear_without_pending(),
    }
}

fn check_genesis_hash(cluster: Cluster, genesis_hash: &[u8; 32]) -> Result<()> {
    let reported = solana_hash::Hash::new_from_array(*genesis_hash).to_string();
    match cluster.known_genesis_hash() {
        Some(known) if known != reported => bail!(
            "the RPC endpoint reports genesis hash {reported}, which is not {}",
            cluster.name()
        ),
        _matches_or_not_fixed => Ok(()),
    }
}
