//! Talking to a Solana cluster: reading accounts and sending transactions.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use sigless_program::error::SiglessError;
use sigless_program::wallet::{Entry, WalletState, entries};
use solana_address::Address;
use solana_commitment_config::CommitmentConfig;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::Instruction;
use solana_instruction_error::InstructionError;
use solana_keypair::{Keypair, read_keypair_file};
use solana_message::Message;
use solana_rpc_client::rpc_client::RpcClient;
use solana_signature::Signature;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

/// Solana's size limit for ordinary (legacy) transactions.
const MAX_TRANSACTION_SIZE: usize = 1232;

/// The most compute a transaction can ask for.
const MAX_COMPUTE_UNIT_LIMIT: u32 = 1_400_000;

const RPC_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Chain {
    rpc: RpcClient,
    fee_payer: Keypair,
}

/// A wallet account as read at one commitment level.
pub struct WalletSnapshot {
    pub state: WalletState,
    pub entries: Vec<Entry>,
}

/// How much compute a transaction asks for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ComputeBudget {
    /// 200,000 compute units, with no extra instruction.
    Default,
    /// 1,400,000 compute units, for walking a long entry list.
    Maximum,
}

impl Chain {
    pub fn connect(rpc_url: &str, fee_payer_path: &Path) -> Result<Self> {
        let fee_payer = read_keypair_file(fee_payer_path).map_err(|error| {
            anyhow!(
                "could not read fee payer keypair {}: {error}",
                fee_payer_path.display()
            )
        })?;
        Ok(Self {
            rpc: Self::rpc(rpc_url),
            fee_payer,
        })
    }

    fn rpc(rpc_url: &str) -> RpcClient {
        RpcClient::new_with_timeout_and_commitment(
            rpc_url,
            RPC_TIMEOUT,
            CommitmentConfig::confirmed(),
        )
    }

    /// The genesis hash of the cluster behind `rpc_url`.
    pub fn genesis_hash(rpc_url: &str) -> Result<[u8; 32]> {
        Self::rpc(rpc_url)
            .get_genesis_hash()
            .map(|hash| hash.to_bytes())
            .with_context(|| format!("could not read the genesis hash from {rpc_url}"))
    }

    #[must_use]
    pub fn fee_payer(&self) -> Address {
        self.fee_payer.pubkey()
    }

    pub fn slot(&self, commitment: CommitmentConfig) -> Result<u64> {
        self.rpc
            .get_slot_with_commitment(commitment)
            .context("could not read the current slot")
    }

    pub fn balance(&self, address: &Address) -> Result<u64> {
        self.rpc
            .get_balance(address)
            .with_context(|| format!("could not read the balance of {address}"))
    }

    /// The lowest balance an account of `data_len` bytes may hold.
    pub fn rent_exempt_minimum(&self, data_len: usize) -> Result<u64> {
        self.rpc
            .get_minimum_balance_for_rent_exemption(data_len)
            .context("could not read the rent-exempt minimum")
    }

    /// The wallet's on-chain state and pending entries, or `None` if the
    /// wallet is not initialized. An address that only holds SOL sent to it
    /// early is still owned by the system program and counts as not
    /// initialized.
    pub fn wallet(
        &self,
        program_id: &Address,
        wallet: &Address,
        commitment: CommitmentConfig,
    ) -> Result<Option<WalletSnapshot>> {
        let account = self
            .rpc
            .get_account_with_commitment(wallet, commitment)
            .with_context(|| format!("could not read wallet account {wallet}"))?
            .value;
        account
            .filter(|account| account.owner == *program_id)
            .map(|account| {
                let state = WalletState::read(&account.data)
                    .map_err(|error| anyhow!("{wallet}: {error}"))?;
                let entries = entries(&account.data)
                    .iter()
                    .map(Entry::from_bytes)
                    .collect();
                Ok(WalletSnapshot { state, entries })
            })
            .transpose()
    }

    /// The slot a confirmed transaction landed in.
    pub fn transaction_slot(&self, signature: &Signature) -> Result<u64> {
        let statuses = self
            .rpc
            .get_signature_statuses(&[*signature])
            .context("could not read the transaction status")?;
        statuses
            .value
            .into_iter()
            .next()
            .flatten()
            .map(|status| status.slot)
            .with_context(|| format!("transaction {signature} has no status yet"))
    }

    /// Signs with the fee payer, sends, and waits for confirmation. A program
    /// error comes back with its name and meaning.
    pub fn send(&self, instruction: Instruction, budget: ComputeBudget) -> Result<Signature> {
        let mut instructions = Vec::new();
        if budget == ComputeBudget::Maximum {
            instructions.push(ComputeBudgetInstruction::set_compute_unit_limit(
                MAX_COMPUTE_UNIT_LIMIT,
            ));
        }
        instructions.push(instruction);

        let blockhash = self
            .rpc
            .get_latest_blockhash()
            .context("could not read a recent blockhash")?;
        let message =
            Message::new_with_blockhash(&instructions, Some(&self.fee_payer.pubkey()), &blockhash);

        // A legacy transaction is a one-byte signature count, the signature,
        // then the message.
        let size = 1 + 64 + message.serialize().len();
        if size > MAX_TRANSACTION_SIZE {
            bail!("transaction is {size} bytes, over the {MAX_TRANSACTION_SIZE}-byte limit");
        }

        let transaction = Transaction::new(&[&self.fee_payer], message, blockhash);
        self.rpc
            .send_and_confirm_transaction(&transaction)
            .map_err(|error| match error.get_transaction_error() {
                Some(TransactionError::InstructionError(_, InstructionError::Custom(code))) => {
                    match SiglessError::from_code(code) {
                        Some(program_error) => anyhow!("the program rejected the transaction: {program_error} ({program_error:?})"),
                        None => anyhow!("the transaction failed with custom error {code}"),
                    }
                }
                _other => anyhow!("the transaction failed: {error}"),
            })
    }
}
