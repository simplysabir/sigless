//! End-to-end tests run the compiled program in LiteSVM.
//!
//! Build the program before running these tests:
//!
//! ```text
//! cargo build-sbf --tools-version v1.53 --arch v3 --manifest-path crates/program/Cargo.toml
//! ```
//!
//! `--arch v3` matters: Solana no longer accepts new deployments of older sBPF versions.
//!
//! There is one fee payer in these tests and it sends every transaction,
//! including the thief's. That is fine: the program never looks at who pays.
//! What makes someone the owner or a thief is only when they learned the secret.
//!
//! This module is the test chain and the helpers shared by the test files.

// Each test file uses a different part of this module.
#![allow(dead_code)]

use litesvm::LiteSVM;
use litesvm::types::{FailedTransactionMetadata, TransactionMetadata};
use sigless_program::action::Action;
use sigless_program::error::SiglessError;
use sigless_program::hash::{Lock, Secret, WalletSalt, body_hash, derive_secret, lock_of};
use sigless_program::instruction::{commit_data, initialize_data, reveal_data, scan_data};
use sigless_program::wallet::{
    ENTRY_LEN, Entry, WALLET_HEADER_LEN, WalletState, entries, find_wallet_address,
};
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

pub const PROGRAM_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/deploy/sigless_program.so"
);

/// Solana's limit for ordinary (legacy) transactions. LiteSVM does not
/// enforce it, so every test transaction is checked against it here.
pub const MAX_TRANSACTION_SIZE: usize = 1232;

/// What a transaction gets when it does not ask for a compute budget.
pub const DEFAULT_COMPUTE_UNIT_LIMIT: u32 = 200_000;
/// The most a transaction can ask for.
pub const MAX_COMPUTE_UNIT_LIMIT: u32 = 1_400_000;

/// Tests set the clock themselves, because LiteSVM does not start at slot 0.
pub const START_SLOT: u64 = 100;
pub const EXPIRY_SLOT: u64 = 1_000;
pub const ONE_SOL: u64 = 1_000_000_000;

/// The system program's address is all zeros.
pub const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0; 32]);

pub const MASTER_SEED: [u8; 32] = [0x5a; 32];
pub const GENESIS_HASH: [u8; 32] = [0x5b; 32];
pub const WALLET_SALT: WalletSalt = WalletSalt([0x5e; 16]);

/// The failure is boxed because LiteSVM's failure type is large.
pub type TransactionOutcome = Result<SentTransaction, Box<FailedTransactionMetadata>>;

pub struct SentTransaction {
    pub size: usize,
    pub compute_units: u64,
}

pub struct TestEnvironment {
    pub svm: LiteSVM,
    pub fee_payer: Keypair,
    pub program_id: Address,
    pub wallet: Address,
}

impl TestEnvironment {
    pub fn new() -> Self {
        let program_bytes = std::fs::read(PROGRAM_PATH).unwrap_or_else(|_| {
            panic!("{PROGRAM_PATH} not found. Build it first: cargo build-sbf --tools-version v1.53 --arch v3 --manifest-path crates/program/Cargo.toml")
        });
        let mut svm = LiteSVM::new();
        svm.warp_to_slot(START_SLOT);
        let program_id = Address::new_unique();
        svm.add_program(program_id, &program_bytes).unwrap();

        let fee_payer = Keypair::new();
        svm.airdrop(&fee_payer.pubkey(), 100 * ONE_SOL).unwrap();

        let mut environment = Self {
            svm,
            fee_payer,
            program_id,
            wallet: Address::default(),
        };
        environment.wallet = find_wallet_address(&program_id, &WALLET_SALT, &environment.lock(0)).0;
        environment
    }

    /// A wallet that is initialized and holds `lamports` on top of rent.
    pub fn with_funded_wallet(lamports: u64) -> Self {
        let mut environment = Self::new();
        let first_lock = environment.lock(0);
        environment.initialize(&first_lock).unwrap();
        environment
            .svm
            .airdrop(&environment.wallet, lamports)
            .unwrap();
        environment
    }

    /// The owner's secret for lock number `index`.
    pub fn secret(&self, index: u64) -> Secret {
        derive_secret(
            &MASTER_SEED,
            &GENESIS_HASH,
            &self.program_id,
            &WALLET_SALT,
            index,
        )
    }

    pub fn lock(&self, index: u64) -> Lock {
        lock_of(&self.secret(index))
    }

    pub fn body(&self, index: u64, action: &Action) -> [u8; 32] {
        body_hash(
            &self.secret(index),
            &self.program_id,
            &self.wallet,
            index,
            &action.to_bytes(),
        )
    }

    /// The entry the owner's client makes for `action` under lock `index`.
    pub fn owner_entry(&self, index: u64, action: &Action) -> Entry {
        Entry::new(
            &self.secret(index),
            self.body(index, action),
            self.lock(index + 1),
            EXPIRY_SLOT,
        )
    }

    pub fn send(&mut self, instruction: Instruction) -> TransactionOutcome {
        self.send_all(&[instruction])
    }

    pub fn send_with_compute_limit(
        &mut self,
        instruction: Instruction,
        limit: u32,
    ) -> TransactionOutcome {
        self.send_all(&[
            ComputeBudgetInstruction::set_compute_unit_limit(limit),
            instruction,
        ])
    }

    pub fn send_all(&mut self, instructions: &[Instruction]) -> TransactionOutcome {
        let blockhash = self.svm.latest_blockhash();
        let message =
            Message::new_with_blockhash(instructions, Some(&self.fee_payer.pubkey()), &blockhash);

        // A legacy transaction is a one-byte signature count, the signatures,
        // then the message.
        let size = 1 + 64 + message.serialize().len();
        assert!(
            size <= MAX_TRANSACTION_SIZE,
            "transaction is {size} bytes, over the {MAX_TRANSACTION_SIZE} limit"
        );

        let transaction = Transaction::new(&[&self.fee_payer], message, blockhash);
        let result = self.svm.send_transaction(transaction);
        // A fresh blockhash lets the next test transaction have the same bytes
        // without being rejected as a duplicate.
        self.svm.expire_blockhash();
        result
            .map(|metadata: TransactionMetadata| SentTransaction {
                size,
                compute_units: metadata.compute_units_consumed,
            })
            .map_err(Box::new)
    }

    pub fn initialize(&mut self, first_lock: &Lock) -> TransactionOutcome {
        let instruction = Instruction::new_with_bytes(
            self.program_id,
            &initialize_data(&WALLET_SALT, first_lock),
            vec![
                AccountMeta::new(self.fee_payer.pubkey(), true),
                AccountMeta::new(self.wallet, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            ],
        );
        self.send(instruction)
    }

    pub fn commit_instruction(&self, entry: &Entry) -> Instruction {
        Instruction::new_with_bytes(
            self.program_id,
            &commit_data(&entry.to_bytes()),
            vec![
                AccountMeta::new(self.fee_payer.pubkey(), true),
                AccountMeta::new(self.wallet, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            ],
        )
    }

    pub fn commit(&mut self, entry: &Entry) -> TransactionOutcome {
        self.send(self.commit_instruction(entry))
    }

    /// `Reveal` with raw action bytes and an explicit recipient account.
    pub fn reveal_instruction(
        &self,
        secret: &Secret,
        entry_index: u32,
        action_bytes: &[u8],
        recipient: Option<Address>,
    ) -> Instruction {
        let mut accounts = vec![AccountMeta::new(self.wallet, false)];
        accounts.extend(recipient.map(|recipient| AccountMeta::new(recipient, false)));
        Instruction::new_with_bytes(
            self.program_id,
            &reveal_data(secret, entry_index, action_bytes),
            accounts,
        )
    }

    /// `Reveal` of `action` with the secret of lock `index`.
    pub fn reveal(&mut self, index: u64, entry_index: u32, action: &Action) -> TransactionOutcome {
        let instruction = self.reveal_instruction(
            &self.secret(index),
            entry_index,
            &action.to_bytes(),
            recipient_of(action),
        );
        self.send(instruction)
    }

    pub fn scan_instruction(&self, secret: &Secret, up_to: u32) -> Instruction {
        Instruction::new_with_bytes(
            self.program_id,
            &scan_data(secret, up_to),
            vec![AccountMeta::new(self.wallet, false)],
        )
    }

    pub fn scan(&mut self, index: u64, up_to: u32) -> TransactionOutcome {
        self.send(self.scan_instruction(&self.secret(index), up_to))
    }

    pub fn wallet_state(&self) -> WalletState {
        let account = self.svm.get_account(&self.wallet).unwrap();
        WalletState::read(&account.data).unwrap()
    }

    pub fn wallet_entries(&self) -> Vec<Entry> {
        let account = self.svm.get_account(&self.wallet).unwrap();
        entries(&account.data)
            .iter()
            .map(Entry::from_bytes)
            .collect()
    }

    pub fn balance(&self, address: &Address) -> u64 {
        self.svm
            .get_account(address)
            .map_or(0, |account| account.lamports)
    }

    pub fn rent(&self, account_len: usize) -> u64 {
        self.svm.minimum_balance_for_rent_exemption(account_len)
    }

    /// The rent one entry adds to the wallet account.
    pub fn entry_rent(&self) -> u64 {
        self.rent(WALLET_HEADER_LEN + ENTRY_LEN) - self.rent(WALLET_HEADER_LEN)
    }
}

pub fn transfer(recipient: Address, lamports: u64) -> Action {
    Action::TransferSol {
        recipient,
        lamports,
    }
}

pub fn recipient_of(action: &Action) -> Option<Address> {
    match action {
        Action::TransferSol { recipient, .. } => Some(*recipient),
        Action::Rotate => None,
    }
}

/// An entry made without the secret. `number` makes each one different.
pub fn junk_entry(number: u32) -> Entry {
    let mut tag = [0xa0; 32];
    tag[..4].copy_from_slice(&number.to_le_bytes());
    Entry {
        tag,
        next_lock: Lock([0xa1; 32]),
        expiry_slot: EXPIRY_SLOT,
        body: [0xa2; 32],
    }
}

#[track_caller]
pub fn assert_program_error(result: TransactionOutcome, expected: SiglessError) {
    let Err(failure) = result else {
        panic!("expected {expected:?}, but the transaction succeeded");
    };
    // The instruction index is 1 when a compute budget instruction comes first.
    let TransactionError::InstructionError(_, InstructionError::Custom(code)) = failure.err else {
        panic!("expected {expected:?}, got {:?}", failure.err);
    };
    assert_eq!(SiglessError::from_code(code), Some(expected));
}
