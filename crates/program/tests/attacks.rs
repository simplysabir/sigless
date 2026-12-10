//! Ways of trying to break a wallet, each played out against the compiled
//! program in LiteSVM. See `common/mod.rs` for how to build the program first.

mod common;

use sigless_program::error::SiglessError;
use sigless_program::hash::Lock;
use sigless_program::wallet::Entry;
use solana_address::Address;
use solana_instruction_error::InstructionError;
use solana_signer::Signer;
use solana_transaction_error::TransactionError;

use common::*;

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
