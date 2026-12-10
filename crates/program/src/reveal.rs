//! `Reveal`: show the secret, run the earliest entry made with it, and move
//! the wallet to its next lock.
//!
//! `Scan`: check a range of entries ahead of `Reveal`, for when the list is
//! too long to check in one transaction.

use pinocchio::error::ProgramError;
use pinocchio::sysvars::Sysvar;
use pinocchio::sysvars::clock::Clock;
use pinocchio::sysvars::rent::Rent;
use pinocchio::{AccountView, Address, ProgramResult, Resize};

use crate::action::Action;
use crate::error::SiglessError;
use crate::hash::{Secret, body_hash, lock_of};
use crate::wallet::{ENTRY_LEN, Entry, WALLET_HEADER_LEN, WalletState, entries};

pub(crate) fn reveal(
    program_id: &Address,
    accounts: &mut [AccountView],
    secret: &Secret,
    entry_index: u32,
    action_bytes: &[u8],
) -> ProgramResult {
    let [wallet_account, action_accounts @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let mut wallet = read_wallet(program_id, wallet_account, secret)?;

    // The borrow of the account data ends with this block, before the
    // account is resized below.
    let entry = {
        let data = wallet_account.try_borrow()?;
        let entries = entries(&data);
        let entry_index = entry_index as usize;
        let start = wallet.scan_cursor as usize;
        if entry_index < start || entry_index >= entries.len() {
            return Err(SiglessError::InvalidEntryIndex.into());
        }
        // The earliest entry made with the secret is the only one that may
        // run. Someone who learns the secret from a pending `Reveal` can only
        // add entries after it.
        if first_valid_entry(entries, secret, start, entry_index).is_some() {
            return Err(SiglessError::EarlierEntryExists.into());
        }
        let entry = Entry::from_bytes(&entries[entry_index]);
        if !entry.has_valid_tag(secret) {
            return Err(SiglessError::InvalidTag.into());
        }
        entry
    };

    // After the expiry slot the action is dead, but the entry still moves
    // the wallet to the next lock. The secret is public by then, so the
    // wallet must not stay on this lock.
    if Clock::get()?.slot <= entry.expiry_slot {
        let body = body_hash(
            secret,
            program_id,
            wallet_account.address(),
            wallet.current_index,
            action_bytes,
        );
        if body != entry.body {
            return Err(SiglessError::WrongAction.into());
        }
        match Action::parse(action_bytes)? {
            Action::TransferSol {
                recipient,
                lamports,
            } => transfer_sol(wallet_account, action_accounts, &recipient, lamports)?,
            Action::Rotate => {}
        }
    }

    wallet.current_lock = entry.next_lock;
    wallet.current_index = wallet
        .current_index
        .checked_add(1)
        .ok_or(SiglessError::IndexExhausted)?;
    wallet.scan_cursor = 0;
    wallet.entry_count = 0;
    wallet_account.resize(WALLET_HEADER_LEN)?;
    wallet.write(&mut wallet_account.try_borrow_mut()?)?;
    Ok(())
}

pub(crate) fn scan(
    program_id: &Address,
    accounts: &mut [AccountView],
    secret: &Secret,
    up_to: u32,
) -> ProgramResult {
    let [wallet_account, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let mut wallet = read_wallet(program_id, wallet_account, secret)?;
    if up_to < wallet.scan_cursor || up_to > wallet.entry_count {
        return Err(SiglessError::InvalidEntryIndex.into());
    }

    let mut data = wallet_account.try_borrow_mut()?;
    let first_valid = first_valid_entry(
        entries(&data),
        secret,
        wallet.scan_cursor as usize,
        up_to as usize,
    );
    // The cursor stops at the first entry made with the secret. It never
    // moves past one, so `Reveal` can trust that everything before the
    // cursor is junk.
    wallet.scan_cursor = first_valid.map_or(up_to, |index| index as u32);
    wallet.write(&mut data)?;
    Ok(())
}

/// Checks the account is a writable wallet whose current lock `secret` opens.
fn read_wallet(
    program_id: &Address,
    wallet_account: &AccountView,
    secret: &Secret,
) -> Result<WalletState, ProgramError> {
    if !wallet_account.owned_by(program_id) {
        return Err(SiglessError::WalletNotInitialized.into());
    }
    if !wallet_account.is_writable() {
        return Err(SiglessError::AccountNotWritable.into());
    }
    let wallet = WalletState::read(&wallet_account.try_borrow()?)?;
    if lock_of(secret) != wallet.current_lock {
        return Err(SiglessError::WrongSecret.into());
    }
    Ok(wallet)
}

/// The index of the first entry in `start..end` whose tag is valid for
/// `secret`. The caller makes sure the range is inside `entries`.
fn first_valid_entry(
    entries: &[[u8; ENTRY_LEN]],
    secret: &Secret,
    start: usize,
    end: usize,
) -> Option<usize> {
    (start..end).find(|index| Entry::from_bytes(&entries[*index]).has_valid_tag(secret))
}

/// Moves lamports from the wallet to the recipient.
///
/// The wallet is owned by this program, so the program can lower its balance
/// directly; no system program call is needed. The wallet must keep the
/// rent-exempt minimum of its header. `Reveal` removes every entry right
/// after this, so the rent that paid for them can be spent.
fn transfer_sol(
    wallet_account: &mut AccountView,
    action_accounts: &mut [AccountView],
    recipient: &Address,
    lamports: u64,
) -> ProgramResult {
    let [recipient_account, ..] = action_accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if recipient_account.address() != recipient {
        return Err(SiglessError::WrongRecipient.into());
    }
    // Paying itself would debit and credit the same account.
    if recipient == wallet_account.address() {
        return Err(SiglessError::RecipientIsWallet.into());
    }
    if !recipient_account.is_writable() {
        return Err(SiglessError::AccountNotWritable.into());
    }

    let rent_exempt_minimum = Rent::get()?.try_minimum_balance(WALLET_HEADER_LEN)?;
    let wallet_balance_after = wallet_account
        .lamports()
        .checked_sub(lamports)
        .filter(|balance| *balance >= rent_exempt_minimum)
        .ok_or(SiglessError::InsufficientFunds)?;
    let recipient_balance_after = recipient_account
        .lamports()
        .checked_add(lamports)
        .ok_or(SiglessError::LamportOverflow)?;

    wallet_account.set_lamports(wallet_balance_after);
    recipient_account.set_lamports(recipient_balance_after);
    Ok(())
}
