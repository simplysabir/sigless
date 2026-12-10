//! What each instruction does and what it rejects, with the compiled program
//! running in LiteSVM. See `common/mod.rs` for how to build the program first.

mod common;

use sigless_program::action::Action;
use sigless_program::error::SiglessError;
use sigless_program::hash::{Lock, body_hash};
use sigless_program::wallet::{ENTRY_LEN, Entry, MAX_ACCOUNT_LEN, WALLET_HEADER_LEN, WalletState};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

use common::*;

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
