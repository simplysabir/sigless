//! The wallet file: the master seed plus where the wallet lives.
//!
//! ```json
//! {
//!   "master_seed": [32 numbers],
//!   "wallet_salt": [16 numbers],
//!   "cluster": "devnet",
//!   "genesis_hash": "<base58>",
//!   "program_id": "<base58>"
//! }
//! ```
//!
//! The seed is stored as a JSON array of numbers, like Solana CLI keypair
//! files. Anyone who reads this file controls the wallet.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::str::FromStr;

use anyhow::{Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use solana_address::Address;
use solana_hash::Hash;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Cluster {
    Devnet,
    Localnet,
}

impl Cluster {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Devnet => "devnet",
            Self::Localnet => "localnet",
        }
    }

    #[must_use]
    pub fn default_rpc_url(self) -> &'static str {
        match self {
            Self::Devnet => "https://api.devnet.solana.com",
            Self::Localnet => "http://127.0.0.1:8899",
        }
    }

    /// The genesis hash every node of this cluster reports, if it is fixed.
    /// A local test validator makes a new one each time it starts fresh.
    #[must_use]
    pub fn known_genesis_hash(self) -> Option<&'static str> {
        match self {
            Self::Devnet => Some("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"),
            Self::Localnet => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct WalletFile {
    pub master_seed: [u8; 32],
    pub wallet_salt: [u8; 16],
    pub cluster: Cluster,
    /// Mixed into every secret, so one master seed gives unrelated secrets
    /// on each cluster.
    genesis_hash: String,
    program_id: String,
}

impl WalletFile {
    #[must_use]
    pub fn new(
        master_seed: [u8; 32],
        wallet_salt: [u8; 16],
        cluster: Cluster,
        genesis_hash: [u8; 32],
        program_id: Address,
    ) -> Self {
        Self {
            master_seed,
            wallet_salt,
            cluster,
            genesis_hash: Hash::new_from_array(genesis_hash).to_string(),
            program_id: program_id.to_string(),
        }
    }

    pub fn program_id(&self) -> Result<Address> {
        Address::from_str(&self.program_id)
            .with_context(|| format!("`{}` is not a valid program id", self.program_id))
    }

    pub fn genesis_hash(&self) -> Result<[u8; 32]> {
        Hash::from_str(&self.genesis_hash)
            .map(|hash| hash.to_bytes())
            .with_context(|| format!("`{}` is not a valid genesis hash", self.genesis_hash))
    }

    /// Writes a new wallet file readable only by the current user.
    /// Refuses to overwrite an existing file, so a wallet is never lost by accident.
    pub fn create(&self, path: &Path) -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| {
                format!(
                    "could not create {} (does it already exist?)",
                    path.display()
                )
            })?;
        serde_json::to_writer_pretty(&mut file, self)?;
        file.write_all(b"\n")?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| {
            format!(
                "could not open {}. Create a wallet with `sigless new`",
                path.display()
            )
        })?;
        serde_json::from_reader(file)
            .with_context(|| format!("{} is not a valid wallet file", path.display()))
    }
}
