//! `sigless`: a command-line wallet for sigless.

mod amount;
mod chain;
mod commands;
mod demo;
mod pending;
mod session;
mod wallet_file;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use solana_address::Address;

use crate::amount::parse_sol;
use crate::wallet_file::Cluster;

#[derive(Parser)]
#[command(
    name = "sigless",
    about = "A Solana wallet that spends by revealing a hash secret, with no signature scheme."
)]
struct Cli {
    /// Path of the wallet file.
    #[arg(long, global = true, default_value = "sigless-wallet.json")]
    wallet: PathBuf,

    /// Keypair that pays transaction fees. Defaults to the Solana CLI keypair.
    #[arg(long, global = true)]
    fee_payer: Option<PathBuf>,

    /// RPC URL. Defaults to the public endpoint of the wallet's cluster.
    #[arg(long, global = true)]
    url: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new wallet file with a fresh random master seed.
    New {
        /// Address of the deployed sigless program.
        #[arg(long)]
        program_id: Address,
        #[arg(long, value_enum, default_value_t = Cluster::Devnet)]
        cluster: Cluster,
    },
    /// Create the wallet account on-chain. The fee payer pays its rent.
    Init,
    /// Show the wallet's address, balance, current lock, and any pending action.
    Status,
    /// Send SOL from the wallet: commit, wait for finality, reveal.
    Send {
        /// Recipient address.
        #[arg(long)]
        to: Address,
        /// Amount in SOL, for example 0.25.
        #[arg(long, value_parser = parse_sol)]
        sol: u64,
    },
    /// Move the wallet to its next lock without moving any SOL.
    Rotate,
    /// Finish an action that was interrupted, or clear an expired entry.
    Resume,
    /// Demonstrations.
    #[command(subcommand)]
    Demo(Demo),
}

#[derive(Subcommand)]
enum Demo {
    /// A thief who has seen the secret tries to take the wallet and fails.
    Steal,
    /// Commit two different transfers under one lock and show that only the earlier one runs.
    Double,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let options = session::Options {
        wallet_path: cli.wallet,
        fee_payer_path: cli.fee_payer,
        rpc_url: cli.url,
    };
    match cli.command {
        Command::New {
            program_id,
            cluster,
        } => commands::new_wallet(&options, program_id, cluster),
        Command::Init => commands::init(&options),
        Command::Status => commands::status(&options),
        Command::Send { to, sol } => commands::send(&options, to, sol),
        Command::Rotate => commands::rotate(&options),
        Command::Resume => commands::resume(&options),
        Command::Demo(Demo::Steal) => demo::demo_steal(&options),
        Command::Demo(Demo::Double) => demo::demo_double(&options),
    }
}
