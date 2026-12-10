//! End-to-end tests: the compiled program running in LiteSVM.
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

use litesvm::LiteSVM;
use litesvm::types::{FailedTransactionMetadata, TransactionMetadata};
use sigless_program::action::Action;
use sigless_program::error::SiglessError;
use sigless_program::hash::{Lock, Secret, WalletSalt, body_hash, derive_secret, lock_of};
use sigless_program::instruction::{commit_data, initialize_data, reveal_data, scan_data};
use sigless_program::wallet::{
    ENTRY_LEN, Entry, MAX_ACCOUNT_LEN, WALLET_HEADER_LEN, WalletState, entries, find_wallet_address,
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

const PROGRAM_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/deploy/sigless_program.so"
);

/// Solana's limit for ordinary (legacy) transactions. LiteSVM does not
/// enforce it, so every test transaction is checked against it here.
const MAX_TRANSACTION_SIZE: usize = 1232;

/// What a transaction gets when it does not ask for a compute budget.
const DEFAULT_COMPUTE_UNIT_LIMIT: u32 = 200_000;
/// The most a transaction can ask for.
const MAX_COMPUTE_UNIT_LIMIT: u32 = 1_400_000;

/// Tests set the clock themselves, because LiteSVM does not start at slot 0.
const START_SLOT: u64 = 100;
const EXPIRY_SLOT: u64 = 1_000;
const ONE_SOL: u64 = 1_000_000_000;

/// The system program's address is all zeros.
const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0; 32]);

const MASTER_SEED: [u8; 32] = [0x5a; 32];
const GENESIS_HASH: [u8; 32] = [0x5b; 32];
const WALLET_SALT: WalletSalt = WalletSalt([0x5e; 16]);

/// The failure is boxed because LiteSVM's failure type is large.
type TransactionOutcome = Result<SentTransaction, Box<FailedTransactionMetadata>>;

struct SentTransaction {
    size: usize,
    compute_units: u64,
}

struct TestEnvironment {
    svm: LiteSVM,
    fee_payer: Keypair,
    program_id: Address,
    wallet: Address,
}

impl TestEnvironment {
    fn new() -> Self {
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
    fn with_funded_wallet(lamports: u64) -> Self {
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
    fn secret(&self, index: u64) -> Secret {
        derive_secret(
            &MASTER_SEED,
            &GENESIS_HASH,
            &self.program_id,
            &WALLET_SALT,
            index,
        )
    }

    fn lock(&self, index: u64) -> Lock {
        lock_of(&self.secret(index))
    }

    fn body(&self, index: u64, action: &Action) -> [u8; 32] {
        body_hash(
            &self.secret(index),
            &self.program_id,
            &self.wallet,
            index,
            &action.to_bytes(),
        )
    }

    /// The entry the owner's client makes for `action` under lock `index`.
    fn owner_entry(&self, index: u64, action: &Action) -> Entry {
        Entry::new(
            &self.secret(index),
            self.body(index, action),
            self.lock(index + 1),
            EXPIRY_SLOT,
        )
    }

    fn send(&mut self, instruction: Instruction) -> TransactionOutcome {
        self.send_all(&[instruction])
    }

    fn send_with_compute_limit(
        &mut self,
        instruction: Instruction,
        limit: u32,
    ) -> TransactionOutcome {
        self.send_all(&[
            ComputeBudgetInstruction::set_compute_unit_limit(limit),
            instruction,
        ])
    }

    fn send_all(&mut self, instructions: &[Instruction]) -> TransactionOutcome {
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

    fn initialize(&mut self, first_lock: &Lock) -> TransactionOutcome {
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

    fn commit_instruction(&self, entry: &Entry) -> Instruction {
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

    fn commit(&mut self, entry: &Entry) -> TransactionOutcome {
        self.send(self.commit_instruction(entry))
    }

    /// `Reveal` with raw action bytes and an explicit recipient account.
    fn reveal_instruction(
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
    fn reveal(&mut self, index: u64, entry_index: u32, action: &Action) -> TransactionOutcome {
        let instruction = self.reveal_instruction(
            &self.secret(index),
            entry_index,
            &action.to_bytes(),
            recipient_of(action),
        );
        self.send(instruction)
    }

    fn scan_instruction(&self, secret: &Secret, up_to: u32) -> Instruction {
        Instruction::new_with_bytes(
            self.program_id,
            &scan_data(secret, up_to),
            vec![AccountMeta::new(self.wallet, false)],
        )
    }

    fn scan(&mut self, index: u64, up_to: u32) -> TransactionOutcome {
        self.send(self.scan_instruction(&self.secret(index), up_to))
    }

    fn wallet_state(&self) -> WalletState {
        let account = self.svm.get_account(&self.wallet).unwrap();
        WalletState::read(&account.data).unwrap()
    }

    fn wallet_entries(&self) -> Vec<Entry> {
        let account = self.svm.get_account(&self.wallet).unwrap();
        entries(&account.data)
            .iter()
            .map(Entry::from_bytes)
            .collect()
    }

    fn balance(&self, address: &Address) -> u64 {
        self.svm
            .get_account(address)
            .map_or(0, |account| account.lamports)
    }

    fn rent(&self, account_len: usize) -> u64 {
        self.svm.minimum_balance_for_rent_exemption(account_len)
    }

    /// The rent one entry adds to the wallet account.
    fn entry_rent(&self) -> u64 {
        self.rent(WALLET_HEADER_LEN + ENTRY_LEN) - self.rent(WALLET_HEADER_LEN)
    }
}

fn transfer(recipient: Address, lamports: u64) -> Action {
    Action::TransferSol {
        recipient,
        lamports,
    }
}

fn recipient_of(action: &Action) -> Option<Address> {
    match action {
        Action::TransferSol { recipient, .. } => Some(*recipient),
        Action::Rotate => None,
    }
}

/// An entry made without the secret. `number` makes each one different.
fn junk_entry(number: u32) -> Entry {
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
fn assert_program_error(result: TransactionOutcome, expected: SiglessError) {
    let Err(failure) = result else {
        panic!("expected {expected:?}, but the transaction succeeded");
    };
    // The instruction index is 1 when a compute budget instruction comes first.
    let TransactionError::InstructionError(_, InstructionError::Custom(code)) = failure.err else {
        panic!("expected {expected:?}, got {:?}", failure.err);
    };
    assert_eq!(SiglessError::from_code(code), Some(expected));
}

// ---------------------------------------------------------------- Initialize

#[test]
fn initialize_creates_wallet_at_lock_zero() {
    let mut environment = TestEnvironment::new();
    let first_lock = environment.lock(0);
    environment.initialize(&first_lock).unwrap();

    let state = environment.wallet_state();
    assert_eq!(state.wallet_salt, WALLET_SALT);
    assert_eq!(state.first_lock, first_lock);
    assert_eq!(state.current_lock, first_lock);
    assert_eq!(state.current_index, 0);
    assert_eq!(state.scan_cursor, 0);
    assert_eq!(state.entry_count, 0);
    assert_eq!(
        environment.balance(&environment.wallet),
        environment.rent(WALLET_HEADER_LEN)
    );
}

#[test]
fn initialize_keeps_sol_sent_before_the_wallet_existed() {
    let mut environment = TestEnvironment::new();
    environment
        .svm
        .airdrop(&environment.wallet, 5 * ONE_SOL)
        .unwrap();
    let first_lock = environment.lock(0);
    environment.initialize(&first_lock).unwrap();

    assert_eq!(environment.balance(&environment.wallet), 5 * ONE_SOL);
    assert_eq!(environment.wallet_state().current_lock, first_lock);
}

/// The rent-exempt minimum of an empty account is enough for the address to
/// hold SOL, but less than a wallet needs, so `Initialize` must top it up.
#[test]
fn initialize_tops_up_a_small_prefunded_balance_to_rent() {
    let mut environment = TestEnvironment::new();
    let empty_account_rent = environment.rent(0);
    assert!(empty_account_rent < environment.rent(WALLET_HEADER_LEN));
    environment
        .svm
        .airdrop(&environment.wallet, empty_account_rent)
        .unwrap();
    let first_lock = environment.lock(0);
    environment.initialize(&first_lock).unwrap();

    assert_eq!(
        environment.balance(&environment.wallet),
        environment.rent(WALLET_HEADER_LEN)
    );
}

/// The wallet address commits to the first lock. Initializing someone's
/// address with a different lock must fail, or anyone could take it over.
#[test]
fn initialize_rejects_a_lock_that_does_not_match_the_address() {
    let mut environment = TestEnvironment::new();
    let attacker_lock = Lock([0xee; 32]);
    assert_program_error(
        environment.initialize(&attacker_lock),
        SiglessError::WrongWalletAddress,
    );
}

#[test]
fn initialize_twice_fails() {
    let mut environment = TestEnvironment::new();
    let first_lock = environment.lock(0);
    environment.initialize(&first_lock).unwrap();
    assert_program_error(
        environment.initialize(&first_lock),
        SiglessError::WalletAlreadyInitialized,
    );
}

// -------------------------------------------------------------------- Commit

#[test]
fn commit_appends_the_entry_and_the_payer_funds_its_rent() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    let wallet_balance_before = environment.balance(&environment.wallet);
    let first = junk_entry(1);
    let second = environment.owner_entry(0, &Action::Rotate);

    environment.commit(&first).unwrap();
    environment.commit(&second).unwrap();

    assert_eq!(environment.wallet_entries(), [first, second]);
    let state = environment.wallet_state();
    assert_eq!(state.entry_count, 2);
    assert_eq!(state.scan_cursor, 0);
    assert_eq!(state.current_lock, environment.lock(0));
    assert_eq!(
        environment.balance(&environment.wallet),
        wallet_balance_before + 2 * environment.entry_rent()
    );
}

#[test]
fn commit_to_an_account_that_is_not_a_wallet_fails() {
    let mut environment = TestEnvironment::new();
    assert_program_error(
        environment.commit(&junk_entry(1)),
        SiglessError::WalletNotInitialized,
    );
}

#[test]
fn commit_rejects_an_entry_of_the_wrong_length() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    for length_change in [-1isize, 1] {
        let mut instruction = environment.commit_instruction(&junk_entry(1));
        let new_len = instruction
            .data
            .len()
            .checked_add_signed(length_change)
            .unwrap();
        instruction.data.resize(new_len, 0);
        assert_program_error(
            environment.send(instruction),
            SiglessError::InvalidInstructionData,
        );
    }
}

/// An account cannot grow past 10 MiB. The wallet account is placed directly
/// in the test chain at the largest size that still holds whole entries.
#[test]
fn commit_to_a_full_wallet_fails() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    let max_entries = (MAX_ACCOUNT_LEN - WALLET_HEADER_LEN) / ENTRY_LEN;
    let full_len = WALLET_HEADER_LEN + max_entries * ENTRY_LEN;

    let mut account = environment.svm.get_account(&environment.wallet).unwrap();
    let mut state = WalletState::read(&account.data).unwrap();
    state.entry_count = max_entries as u32;
    account.data.resize(full_len, 0);
    state.write(&mut account.data).unwrap();
    account.lamports = environment.rent(full_len);
    environment
        .svm
        .set_account(environment.wallet, account)
        .unwrap();

    assert_program_error(environment.commit(&junk_entry(1)), SiglessError::WalletFull);
}

// -------------------------------------------------------------------- Reveal

#[test]
fn reveal_transfers_sol_and_moves_to_the_next_lock() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let recipient = Address::new_unique();
    let wallet_balance_before = environment.balance(&environment.wallet);
    let action = transfer(recipient, ONE_SOL);

    let commit = environment
        .commit(&environment.owner_entry(0, &action))
        .unwrap();
    let reveal = environment.reveal(0, 0, &action).unwrap();

    assert_eq!(environment.balance(&recipient), ONE_SOL);
    // The rent paid for the entry stays in the wallet.
    assert_eq!(
        environment.balance(&environment.wallet),
        wallet_balance_before - ONE_SOL + environment.entry_rent()
    );
    let state = environment.wallet_state();
    assert_eq!(state.current_lock, environment.lock(1));
    assert_eq!(state.current_index, 1);
    assert_eq!(state.scan_cursor, 0);
    assert_eq!(state.entry_count, 0);
    assert_eq!(
        environment
            .svm
            .get_account(&environment.wallet)
            .unwrap()
            .data
            .len(),
        WALLET_HEADER_LEN
    );

    println!(
        "commit: {} bytes, {} compute units; reveal (transfer): {} bytes, {} compute units",
        commit.size, commit.compute_units, reveal.size, reveal.compute_units
    );
}

#[test]
fn reveal_rotate_moves_to_the_next_lock_and_moves_no_sol() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    let wallet_balance_before = environment.balance(&environment.wallet);

    environment
        .commit(&environment.owner_entry(0, &Action::Rotate))
        .unwrap();
    let reveal = environment.reveal(0, 0, &Action::Rotate).unwrap();

    assert_eq!(
        environment.balance(&environment.wallet),
        wallet_balance_before + environment.entry_rent()
    );
    assert_eq!(environment.wallet_state().current_lock, environment.lock(1));
    println!(
        "reveal (rotate): {} bytes, {} compute units",
        reveal.size, reveal.compute_units
    );
}

#[test]
fn two_spends_in_a_row_use_two_locks() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let recipient = Address::new_unique();
    let action = transfer(recipient, ONE_SOL);

    for index in 0..2 {
        environment
            .commit(&environment.owner_entry(index, &action))
            .unwrap();
        environment.reveal(index, 0, &action).unwrap();
    }

    assert_eq!(environment.balance(&recipient), 2 * ONE_SOL);
    let state = environment.wallet_state();
    assert_eq!(state.current_lock, environment.lock(2));
    assert_eq!(state.current_index, 2);
}

#[test]
fn reveal_can_spend_everything_above_the_header_rent() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    let recipient = Address::new_unique();
    // The entry's own rent is spendable too, because the entry is removed.
    let action = transfer(recipient, ONE_SOL + environment.entry_rent());

    environment
        .commit(&environment.owner_entry(0, &action))
        .unwrap();
    environment.reveal(0, 0, &action).unwrap();

    assert_eq!(
        environment.balance(&environment.wallet),
        environment.rent(WALLET_HEADER_LEN)
    );
}

#[test]
fn reveal_with_the_wrong_secret_fails() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    environment
        .commit(&environment.owner_entry(0, &Action::Rotate))
        .unwrap();
    // The secret of lock 1 does not open lock 0.
    assert_program_error(
        environment.reveal(1, 0, &Action::Rotate),
        SiglessError::WrongSecret,
    );
}

#[test]
fn reveal_of_an_entry_index_past_the_end_fails() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    assert_program_error(
        environment.reveal(0, 0, &Action::Rotate),
        SiglessError::InvalidEntryIndex,
    );
    environment
        .commit(&environment.owner_entry(0, &Action::Rotate))
        .unwrap();
    assert_program_error(
        environment.reveal(0, 1, &Action::Rotate),
        SiglessError::InvalidEntryIndex,
    );
}

#[test]
fn reveal_of_an_entry_made_without_the_secret_fails() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    environment.commit(&junk_entry(1)).unwrap();
    assert_program_error(
        environment.reveal(0, 0, &Action::Rotate),
        SiglessError::InvalidTag,
    );
}

#[test]
fn reveal_with_a_different_action_than_committed_fails() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let recipient = Address::new_unique();
    environment
        .commit(&environment.owner_entry(0, &transfer(recipient, ONE_SOL)))
        .unwrap();

    let other_amount = transfer(recipient, 2 * ONE_SOL);
    let other_recipient = transfer(Address::new_unique(), ONE_SOL);
    for action in [other_amount, other_recipient, Action::Rotate] {
        assert_program_error(environment.reveal(0, 0, &action), SiglessError::WrongAction);
    }
}

/// The action names the recipient. Passing a different account in the
/// recipient slot must not redirect the money.
#[test]
fn reveal_with_a_different_recipient_account_fails() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let action = transfer(Address::new_unique(), ONE_SOL);
    environment
        .commit(&environment.owner_entry(0, &action))
        .unwrap();

    let instruction = environment.reveal_instruction(
        &environment.secret(0),
        0,
        &action.to_bytes(),
        Some(Address::new_unique()),
    );
    assert_program_error(environment.send(instruction), SiglessError::WrongRecipient);
}

#[test]
fn reveal_of_a_transfer_to_the_wallet_itself_fails() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let action = transfer(environment.wallet, ONE_SOL);
    environment
        .commit(&environment.owner_entry(0, &action))
        .unwrap();
    assert_program_error(
        environment.reveal(0, 0, &action),
        SiglessError::RecipientIsWallet,
    );
}

#[test]
fn reveal_of_a_committed_action_that_is_malformed_fails() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    let secret = environment.secret(0);
    let malformed_action = [9u8];
    let body = body_hash(
        &secret,
        &environment.program_id,
        &environment.wallet,
        0,
        &malformed_action,
    );
    let entry = Entry::new(&secret, body, environment.lock(1), EXPIRY_SLOT);
    environment.commit(&entry).unwrap();

    let instruction = environment.reveal_instruction(&secret, 0, &malformed_action, None);
    assert_program_error(environment.send(instruction), SiglessError::InvalidAction);
}

/// The body hash covers the program, the wallet and the lock index. An entry
/// whose body names a different one of these has a valid tag but must not run.
#[test]
fn reveal_of_an_entry_made_for_another_program_wallet_or_index_fails() {
    for changed_field in ["program", "wallet", "index"] {
        let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
        let secret = environment.secret(0);
        let mut program_id = environment.program_id;
        let mut wallet = environment.wallet;
        let mut index = 0;
        match changed_field {
            "program" => program_id = Address::new_unique(),
            "wallet" => wallet = Address::new_unique(),
            _index => index = 1,
        }
        let body = body_hash(
            &secret,
            &program_id,
            &wallet,
            index,
            &Action::Rotate.to_bytes(),
        );
        let entry = Entry::new(&secret, body, environment.lock(1), EXPIRY_SLOT);
        environment.commit(&entry).unwrap();
        assert_program_error(
            environment.reveal(0, 0, &Action::Rotate),
            SiglessError::WrongAction,
        );
    }
}

#[test]
fn reveal_of_a_transfer_larger_than_the_balance_fails() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    let recipient = Address::new_unique();
    // One lamport more than everything above the header rent.
    let action = transfer(recipient, ONE_SOL + environment.entry_rent() + 1);
    environment
        .commit(&environment.owner_entry(0, &action))
        .unwrap();
    assert_program_error(
        environment.reveal(0, 0, &action),
        SiglessError::InsufficientFunds,
    );
    assert_eq!(environment.balance(&recipient), 0);
    assert_eq!(environment.wallet_state().current_lock, environment.lock(0));
}

/// A used secret opens nothing. Sending the same `Reveal` again, or using the
/// old secret on a new entry, fails.
#[test]
fn a_secret_cannot_be_used_after_its_reveal() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let action = transfer(Address::new_unique(), ONE_SOL);
    environment
        .commit(&environment.owner_entry(0, &action))
        .unwrap();
    environment.reveal(0, 0, &action).unwrap();

    environment
        .commit(&environment.owner_entry(0, &action))
        .unwrap();
    assert_program_error(environment.reveal(0, 0, &action), SiglessError::WrongSecret);
    assert_program_error(environment.scan(0, 1), SiglessError::WrongSecret);
}

/// An exact copy of the owner's entry placed in front of it changes nothing:
/// the copy says the same thing, so revealing it does what the owner wanted.
#[test]
fn an_exact_copy_of_the_owners_entry_runs_the_owners_action() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let recipient = Address::new_unique();
    let action = transfer(recipient, ONE_SOL);
    let entry = environment.owner_entry(0, &action);
    environment.commit(&entry).unwrap();
    environment.commit(&entry).unwrap();

    assert_program_error(
        environment.reveal(0, 1, &action),
        SiglessError::EarlierEntryExists,
    );
    environment.reveal(0, 0, &action).unwrap();
    assert_eq!(environment.balance(&recipient), ONE_SOL);
    assert_eq!(environment.wallet_state().current_lock, environment.lock(1));
}

// ---------------------------------------------------------------------- Scan

#[test]
fn scan_moves_the_cursor_past_junk_and_stops_at_the_owners_entry() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    for number in 0..3 {
        environment.commit(&junk_entry(number)).unwrap();
    }
    environment
        .commit(&environment.owner_entry(0, &Action::Rotate))
        .unwrap();
    environment.commit(&junk_entry(4)).unwrap();

    environment.scan(0, 2).unwrap();
    assert_eq!(environment.wallet_state().scan_cursor, 2);

    // Asked to go to the end, the scan stops at the owner's entry (index 3).
    environment.scan(0, 5).unwrap();
    assert_eq!(environment.wallet_state().scan_cursor, 3);
    environment.scan(0, 5).unwrap();
    assert_eq!(environment.wallet_state().scan_cursor, 3);

    // Entries before the cursor are known junk and can no longer be revealed.
    assert_program_error(
        environment.reveal(0, 2, &Action::Rotate),
        SiglessError::InvalidEntryIndex,
    );
    // The entry after the owner's is still blocked by the owner's.
    assert_program_error(
        environment.reveal(0, 4, &Action::Rotate),
        SiglessError::EarlierEntryExists,
    );
    environment.reveal(0, 3, &Action::Rotate).unwrap();
    let state = environment.wallet_state();
    assert_eq!(state.current_lock, environment.lock(1));
    assert_eq!(state.scan_cursor, 0);
    assert_eq!(state.entry_count, 0);
}

#[test]
fn scan_with_the_wrong_secret_fails() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    environment.commit(&junk_entry(1)).unwrap();
    assert_program_error(environment.scan(1, 1), SiglessError::WrongSecret);
}

#[test]
fn scan_outside_the_pending_range_fails() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    for number in 0..3 {
        environment.commit(&junk_entry(number)).unwrap();
    }
    assert_program_error(environment.scan(0, 4), SiglessError::InvalidEntryIndex);

    environment.scan(0, 2).unwrap();
    assert_program_error(environment.scan(0, 1), SiglessError::InvalidEntryIndex);
}

#[test]
fn reveal_and_scan_reject_malformed_instruction_data() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    let secret = environment.secret(0);

    let mut short_reveal = environment.reveal_instruction(&secret, 0, &[], None);
    short_reveal.data.truncate(36);
    let mut long_scan = environment.scan_instruction(&secret, 0);
    long_scan.data.push(0);
    let unknown_tag = Instruction::new_with_bytes(
        environment.program_id,
        &[9],
        vec![AccountMeta::new(environment.wallet, false)],
    );
    let empty = Instruction::new_with_bytes(
        environment.program_id,
        &[],
        vec![AccountMeta::new(environment.wallet, false)],
    );

    for instruction in [short_reveal, long_scan, unknown_tag, empty] {
        assert_program_error(
            environment.send(instruction),
            SiglessError::InvalidInstructionData,
        );
    }
}

// ------------------------------------------------------------------- Attacks

/// The thief learns the secret from the owner's pending `Reveal`. By then the
/// owner's entry is on chain, so anything the thief commits lands after it.
#[test]
fn attack_thief_sees_the_secret_and_adds_a_later_entry() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let recipient = Address::new_unique();
    let thief = Address::new_unique();
    let owner_action = transfer(recipient, ONE_SOL);
    environment
        .commit(&environment.owner_entry(0, &owner_action))
        .unwrap();

    // The thief now knows secret 0 and makes a perfectly valid entry that
    // pays the thief and hands the wallet to the thief's lock.
    let secret = environment.secret(0);
    let thief_lock = Lock([0x7e; 32]);
    let thief_action = transfer(thief, 3 * ONE_SOL);
    let thief_entry = Entry::new(
        &secret,
        environment.body(0, &thief_action),
        thief_lock,
        EXPIRY_SLOT,
    );
    environment.commit(&thief_entry).unwrap();

    assert_program_error(
        environment.reveal(0, 1, &thief_action),
        SiglessError::EarlierEntryExists,
    );
    // Pointing at the owner's entry with the thief's action fails too.
    assert_program_error(
        environment.reveal(0, 0, &thief_action),
        SiglessError::WrongAction,
    );
    // A scan cannot be used to skip the owner's entry.
    environment.scan(0, 2).unwrap();
    assert_eq!(environment.wallet_state().scan_cursor, 0);
    assert_eq!(environment.balance(&thief), 0);

    // The only `Reveal` that works is the owner's, whoever sends it.
    environment.reveal(0, 0, &owner_action).unwrap();
    assert_eq!(environment.balance(&recipient), ONE_SOL);
    assert_eq!(environment.balance(&thief), 0);
    assert_eq!(environment.wallet_state().current_lock, environment.lock(1));
}

/// The thief sees the owner's `Commit` before it lands, copies its tag onto
/// an entry of their own, and gets that entry in first. The tag covers the
/// whole entry, so the copy is just junk and the owner's entry still runs.
#[test]
fn attack_thief_copies_the_tag_onto_an_earlier_junk_entry() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let recipient = Address::new_unique();
    let thief = Address::new_unique();
    let owner_action = transfer(recipient, ONE_SOL);
    let owner_entry = environment.owner_entry(0, &owner_action);

    // Same tag, but each copy changes one other field.
    let other_lock = Entry {
        next_lock: Lock([0x7e; 32]),
        ..owner_entry
    };
    let other_body = Entry {
        body: [0x7f; 32],
        ..owner_entry
    };
    let other_expiry = Entry {
        expiry_slot: START_SLOT - 1,
        ..owner_entry
    };
    for copy in [other_lock, other_body, other_expiry] {
        environment.commit(&copy).unwrap();
    }
    environment.commit(&owner_entry).unwrap();

    // Once the secret is public the thief still cannot use the copies.
    let thief_action = transfer(thief, 3 * ONE_SOL);
    for copy_index in 0..3 {
        assert_program_error(
            environment.reveal(0, copy_index, &thief_action),
            SiglessError::InvalidTag,
        );
    }

    environment.reveal(0, 3, &owner_action).unwrap();
    assert_eq!(environment.balance(&recipient), ONE_SOL);
    assert_eq!(environment.balance(&thief), 0);
    assert_eq!(environment.wallet_state().current_lock, environment.lock(1));
}

/// The owner commits two different actions under one lock, for example from
/// two devices. The earlier one runs. The later one can never run.
#[test]
fn attack_two_different_commits_only_the_earlier_runs() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let first_recipient = Address::new_unique();
    let second_recipient = Address::new_unique();
    let first_action = transfer(first_recipient, ONE_SOL);
    let second_action = transfer(second_recipient, 2 * ONE_SOL);
    environment
        .commit(&environment.owner_entry(0, &first_action))
        .unwrap();
    environment
        .commit(&environment.owner_entry(0, &second_action))
        .unwrap();

    assert_program_error(
        environment.reveal(0, 1, &second_action),
        SiglessError::EarlierEntryExists,
    );
    environment.reveal(0, 0, &first_action).unwrap();

    assert_eq!(environment.balance(&first_recipient), ONE_SOL);
    assert_eq!(environment.balance(&second_recipient), 0);
    // The second entry is gone, and its secret no longer opens the wallet.
    assert_eq!(environment.wallet_state().entry_count, 0);
    environment
        .commit(&environment.owner_entry(0, &second_action))
        .unwrap();
    assert_program_error(
        environment.reveal(0, 0, &second_action),
        SiglessError::WrongSecret,
    );
    assert_eq!(environment.balance(&second_recipient), 0);
}

/// The owner's `Reveal` is held back until the entry expires. The secret is
/// public the whole time. After expiry anyone can send a `Reveal`, and all it
/// does is move the wallet to the lock the owner chose.
#[test]
fn attack_reveal_after_expiry_rotates_and_moves_nothing() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let recipient = Address::new_unique();
    let thief = Address::new_unique();
    let owner_action = transfer(recipient, ONE_SOL);
    environment
        .commit(&environment.owner_entry(0, &owner_action))
        .unwrap();
    let wallet_balance_before = environment.balance(&environment.wallet);

    environment.svm.warp_to_slot(EXPIRY_SLOT + 1);

    // The thief tries a late entry of their own first. It is still behind
    // the owner's entry.
    let secret = environment.secret(0);
    let thief_action = transfer(thief, 3 * ONE_SOL);
    let thief_entry = Entry::new(
        &secret,
        environment.body(0, &thief_action),
        Lock([0x7e; 32]),
        EXPIRY_SLOT + 1_000,
    );
    environment.commit(&thief_entry).unwrap();
    assert_program_error(
        environment.reveal(0, 1, &thief_action),
        SiglessError::EarlierEntryExists,
    );

    // The expired entry is cleared without the action: empty action bytes and
    // no recipient account.
    let instruction = environment.reveal_instruction(&secret, 0, &[], None);
    environment.send(instruction).unwrap();

    assert_eq!(environment.balance(&recipient), 0);
    assert_eq!(environment.balance(&thief), 0);
    assert_eq!(
        environment.balance(&environment.wallet),
        wallet_balance_before + environment.entry_rent()
    );
    let state = environment.wallet_state();
    assert_eq!(state.current_lock, environment.lock(1));
    assert_eq!(state.current_index, 1);
    assert_eq!(state.entry_count, 0);
}

#[test]
fn reveal_in_the_expiry_slot_itself_still_runs_the_action() {
    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let recipient = Address::new_unique();
    let action = transfer(recipient, ONE_SOL);
    environment
        .commit(&environment.owner_entry(0, &action))
        .unwrap();

    environment.svm.warp_to_slot(EXPIRY_SLOT);
    environment.reveal(0, 0, &action).unwrap();
    assert_eq!(environment.balance(&recipient), ONE_SOL);
}

/// An action that can never succeed keeps the wallet on its lock until the
/// entry expires. Then the wallet moves on and works again.
#[test]
fn a_wallet_stuck_on_an_impossible_action_recovers_after_expiry() {
    let mut environment = TestEnvironment::with_funded_wallet(ONE_SOL);
    let recipient = Address::new_unique();
    let impossible = transfer(recipient, 50 * ONE_SOL);
    environment
        .commit(&environment.owner_entry(0, &impossible))
        .unwrap();
    assert_program_error(
        environment.reveal(0, 0, &impossible),
        SiglessError::InsufficientFunds,
    );

    environment.svm.warp_to_slot(EXPIRY_SLOT + 1);
    environment.reveal(0, 0, &impossible).unwrap();
    assert_eq!(environment.balance(&recipient), 0);
    assert_eq!(environment.wallet_state().current_lock, environment.lock(1));

    let possible = transfer(recipient, ONE_SOL / 2);
    let entry = Entry::new(
        &environment.secret(1),
        environment.body(1, &possible),
        environment.lock(2),
        EXPIRY_SLOT + 1_000,
    );
    environment.commit(&entry).unwrap();
    environment.reveal(1, 0, &possible).unwrap();
    assert_eq!(environment.balance(&recipient), ONE_SOL / 2);
}

/// Someone fills the list with 1,000 junk entries before the owner commits.
/// One `Reveal` cannot check that many entries within the default compute
/// budget, so the owner walks the cursor forward with `Scan` first.
#[test]
fn attack_owner_spends_past_1000_junk_entries_using_scan() {
    const JUNK_ENTRIES: u32 = 1_000;
    const ENTRIES_PER_SCAN: u32 = 250;

    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let recipient = Address::new_unique();
    let wallet_balance_before = environment.balance(&environment.wallet);
    let fee_payer_balance_before = environment.balance(&environment.fee_payer.pubkey());

    for number in 0..JUNK_ENTRIES {
        environment.commit(&junk_entry(number)).unwrap();
    }
    let spam_cost = fee_payer_balance_before - environment.balance(&environment.fee_payer.pubkey());

    let action = transfer(recipient, ONE_SOL);
    environment
        .commit(&environment.owner_entry(0, &action))
        .unwrap();

    // Without a raised compute budget, one `Reveal` runs out of compute.
    let failure = environment
        .reveal(0, JUNK_ENTRIES, &action)
        .err()
        .expect("a reveal over 1,000 entries should not fit the default budget");
    assert_eq!(
        failure.err,
        TransactionError::InstructionError(0, InstructionError::ProgramFailedToComplete)
    );

    let mut scan_compute_units = 0;
    for up_to in (ENTRIES_PER_SCAN..=JUNK_ENTRIES).step_by(ENTRIES_PER_SCAN as usize) {
        let scan = environment.scan(0, up_to).unwrap();
        assert!(scan.compute_units <= u64::from(DEFAULT_COMPUTE_UNIT_LIMIT));
        scan_compute_units += scan.compute_units;
        assert_eq!(environment.wallet_state().scan_cursor, up_to);
    }

    let reveal = environment.reveal(0, JUNK_ENTRIES, &action).unwrap();
    assert_eq!(environment.balance(&recipient), ONE_SOL);
    // Every junk entry's rent is now the owner's.
    assert_eq!(
        environment.balance(&environment.wallet),
        wallet_balance_before - ONE_SOL + u64::from(JUNK_ENTRIES + 1) * environment.entry_rent()
    );
    let state = environment.wallet_state();
    assert_eq!(state.current_lock, environment.lock(1));
    assert_eq!(state.entry_count, 0);

    println!(
        "1,000 junk entries cost the spammer {spam_cost} lamports; \
         scans used {scan_compute_units} compute units in total \
         ({} per entry); the reveal after scanning used {}",
        scan_compute_units / u64::from(JUNK_ENTRIES),
        reveal.compute_units
    );
}

/// With the largest compute budget a transaction can ask for, one `Reveal`
/// can skip 1,000 junk entries by itself. This records how far that goes.
#[test]
fn reveal_with_the_maximum_compute_budget_skips_1000_junk_entries() {
    const JUNK_ENTRIES: u32 = 1_000;

    let mut environment = TestEnvironment::with_funded_wallet(3 * ONE_SOL);
    let recipient = Address::new_unique();
    for number in 0..JUNK_ENTRIES {
        environment.commit(&junk_entry(number)).unwrap();
    }
    let action = transfer(recipient, ONE_SOL);
    environment
        .commit(&environment.owner_entry(0, &action))
        .unwrap();

    let instruction = environment.reveal_instruction(
        &environment.secret(0),
        JUNK_ENTRIES,
        &action.to_bytes(),
        Some(recipient),
    );
    let reveal = environment
        .send_with_compute_limit(instruction, MAX_COMPUTE_UNIT_LIMIT)
        .unwrap();
    assert_eq!(environment.balance(&recipient), ONE_SOL);
    println!(
        "one reveal past 1,000 junk entries: {} compute units",
        reveal.compute_units
    );
}
