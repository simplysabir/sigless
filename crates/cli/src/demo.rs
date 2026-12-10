//! The `sigless demo` commands.

use anyhow::{Context, Result, anyhow, bail};
use sigless_program::action::Action;
use sigless_program::hash::Lock;
use sigless_program::wallet::Entry;
use solana_commitment_config::CommitmentConfig;
use solana_keypair::Keypair;
use solana_signature::Signature;
use solana_signer::Signer;

use crate::amount::format_sol;
use crate::pending::Pending;
use crate::session::{Options, Session};

/// 0.001 SOL. A new recipient account needs at least the rent-exempt minimum
/// of an empty account (about 0.00089 SOL) or the transfer fails.
const DEMO_TRANSFER_LAMPORTS: u64 = 1_000_000;

/// The owner commits a transfer. A thief who has seen the secret then tries
/// to take the wallet, and fails.
pub fn demo_steal(options: &Options) -> Result<()> {
    let session = Session::open(options)?;
    let recipient = Keypair::new().pubkey();
    let thief = Keypair::new().pubkey();
    session.check_transfer_can_succeed(&recipient, DEMO_TRANSFER_LAMPORTS)?;

    let owner_action = Action::TransferSol {
        recipient,
        lamports: DEMO_TRANSFER_LAMPORTS,
    };
    let pending = session.start(&owner_action)?;
    let secret = session.secret(pending.index);
    println!(
        "Owner: commits to sending {} to {recipient}.",
        format_sol(DEMO_TRANSFER_LAMPORTS)
    );
    println!("Commit: {}", session.commit(&session.entry(&pending))?);
    let owner_position = wait_for_first_entry(&session, &pending)?;

    println!();
    println!("The owner now broadcasts the reveal. Suppose a thief sees it before it lands.");
    println!("The thief knows the secret and can make entries that look just like the owner's.");
    let thief_action = Action::TransferSol {
        recipient: thief,
        lamports: DEMO_TRANSFER_LAMPORTS,
    };
    let mut thief_lock = [0u8; 32];
    getrandom::fill(&mut thief_lock)
        .map_err(|error| anyhow!("could not read random bytes: {error}"))?;
    let thief_entry = Entry::new(
        &secret,
        session.body(pending.index, &thief_action.to_bytes()),
        Lock(thief_lock),
        pending.expiry_slot,
    );
    println!("Thief: commits an entry that pays {thief} and hands the wallet to the thief's lock.");
    println!("Commit: {}", session.commit(&thief_entry)?);
    let thief_position = position_of(&session, &thief_entry)?;

    println!("Thief: reveals the secret with the thief's own entry.");
    print_rejection(session.reveal(&secret, thief_position, &thief_action.to_bytes()))?;
    println!("Thief: points at the owner's entry but asks for the thief's transfer.");
    print_rejection(session.reveal(&secret, owner_position, &thief_action.to_bytes()))?;

    println!();
    println!("The only reveal that works is the owner's, whoever sends it.");
    let signature = session.reveal(&secret, owner_position, &pending.action)?;
    Pending::remove(&session.pending_path)?;
    println!("Reveal: {signature}");
    println!(
        "Recipient received {}. Thief received {}.",
        format_sol(session.chain.balance(&recipient)?),
        format_sol(session.chain.balance(&thief)?)
    );
    println!("The wallet is now on lock {}.", pending.index + 1);
    Ok(())
}

/// The owner commits two different transfers under one lock, as a double
/// click or a second device would. Only the earlier one can run.
pub fn demo_double(options: &Options) -> Result<()> {
    let session = Session::open(options)?;
    let first_recipient = Keypair::new().pubkey();
    let second_recipient = Keypair::new().pubkey();
    session.check_transfer_can_succeed(&first_recipient, DEMO_TRANSFER_LAMPORTS)?;

    let first_action = Action::TransferSol {
        recipient: first_recipient,
        lamports: DEMO_TRANSFER_LAMPORTS,
    };
    let second_action = Action::TransferSol {
        recipient: second_recipient,
        lamports: DEMO_TRANSFER_LAMPORTS,
    };
    let pending = session.start(&first_action)?;
    let secret = session.secret(pending.index);
    let second_entry = Entry::new(
        &secret,
        session.body(pending.index, &second_action.to_bytes()),
        session.lock(pending.index + 1),
        pending.expiry_slot,
    );

    println!(
        "Committing two different transfers under lock {}.",
        pending.index
    );
    println!(
        "Commit 1 (to {first_recipient}): {}",
        session.commit(&session.entry(&pending))?
    );
    println!(
        "Commit 2 (to {second_recipient}): {}",
        session.commit(&second_entry)?
    );
    let first_position = wait_for_first_entry(&session, &pending)?;
    let second_position = position_of(&session, &second_entry)?;

    println!();
    println!("Revealing the second transfer first.");
    print_rejection(session.reveal(&secret, second_position, &second_action.to_bytes()))?;
    println!("Revealing the first transfer.");
    let signature = session.reveal(&secret, first_position, &pending.action)?;
    Pending::remove(&session.pending_path)?;
    println!("Reveal: {signature}");
    println!(
        "First recipient received {}. Second recipient received {}.",
        format_sol(session.chain.balance(&first_recipient)?),
        format_sol(session.chain.balance(&second_recipient)?)
    );
    println!(
        "The wallet is now on lock {}. The second commit is gone and nothing was weakened.",
        pending.index + 1
    );
    Ok(())
}

/// Waits for the pending action's commit to be finalized and returns where
/// the earliest entry made with its secret sits in the list.
fn wait_for_first_entry(session: &Session, pending: &Pending) -> Result<usize> {
    let secret = session.secret(pending.index);
    match session.wait_for_finalized_entry(pending.index, &secret)? {
        Some((position, _entry)) => Ok(position),
        None => bail!("the wallet moved to another lock during the demo"),
    }
}

/// Where `entry` sits in the wallet's list right now.
fn position_of(session: &Session, entry: &Entry) -> Result<usize> {
    session
        .snapshot(CommitmentConfig::confirmed())?
        .entries
        .iter()
        .position(|listed| listed == entry)
        .context("the entry is not on chain")
}

/// For demo steps that are meant to fail.
fn print_rejection(result: Result<Signature>) -> Result<()> {
    match result {
        Ok(signature) => bail!("this should have been rejected, but it landed: {signature}"),
        Err(error) => println!("  Rejected: {error}"),
    }
    Ok(())
}
