//! `Commit`: add one entry to the end of a wallet's pending list.
//!
//! Anyone may commit to any wallet. The program does not check the entry;
//! an entry only matters later, if its tag turns out to be valid for the
//! secret shown in `Reveal`.

use pinocchio::error::ProgramError;
use pinocchio::sysvars::Sysvar;
use pinocchio::sysvars::rent::Rent;
use pinocchio::{AccountView, Address, ProgramResult, Resize};
use pinocchio_system::instructions::Transfer;

use crate::error::SiglessError;
use crate::wallet::{ENTRY_LEN, MAX_ACCOUNT_LEN, WalletState};

pub(crate) fn commit(
    program_id: &Address,
    accounts: &mut [AccountView],
    entry: &[u8; ENTRY_LEN],
) -> ProgramResult {
    let [payer, wallet_account, _system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !wallet_account.owned_by(program_id) {
        return Err(SiglessError::WalletNotInitialized.into());
    }
    if !payer.is_writable() || !wallet_account.is_writable() {
        return Err(SiglessError::AccountNotWritable.into());
    }
    let mut wallet = WalletState::read(&wallet_account.try_borrow()?)?;

    let old_len = wallet_account.data_len();
    let new_len = old_len
        .checked_add(ENTRY_LEN)
        .filter(|new_len| *new_len <= MAX_ACCOUNT_LEN)
        .ok_or(SiglessError::WalletFull)?;
    wallet.entry_count = wallet
        .entry_count
        .checked_add(1)
        .ok_or(SiglessError::WalletFull)?;

    // The payer always pays the rent for the bytes it adds, even if the
    // wallet holds enough SOL to cover it. Otherwise junk entries could tie
    // up the wallet's own balance as rent. The lamports stay in the wallet
    // and become spendable when `Reveal` removes the entries.
    let rent = Rent::get()?;
    let extra_rent = rent
        .try_minimum_balance(new_len)?
        .saturating_sub(rent.try_minimum_balance(old_len)?);
    Transfer {
        from: payer,
        to: wallet_account,
        lamports: extra_rent,
    }
    .invoke()?;

    wallet_account.resize(new_len)?;
    let mut data = wallet_account.try_borrow_mut()?;
    data.get_mut(old_len..)
        .ok_or(SiglessError::WalletNotInitialized)?
        .copy_from_slice(entry);
    wallet.write(&mut data)?;
    Ok(())
}
