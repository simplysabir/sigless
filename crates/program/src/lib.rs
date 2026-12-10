//! The sigless Solana program.
//!
//! A sigless wallet is a PDA owned by this program. It holds SOL and stores a
//! lock: the SHA-256 hash of a secret. There is no signature anywhere. To
//! spend, the owner first posts an entry bound to the secret and the action
//! (`Commit`), waits until that is finalized, then shows the secret and the
//! action (`Reveal`). The program runs the earliest entry made by someone who
//! knew the secret and stores the next lock.
//!
//! Ed25519 is used only by whoever pays the transaction fee. Breaking Ed25519
//! does not give control of a wallet.

// Off-chain builds (tests, the CLI) link the standard library so the crate
// also works as an ordinary host library.
#![cfg_attr(target_os = "solana", no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

#[cfg(feature = "client")]
extern crate alloc;

pub mod action;
mod byte_io;
mod commit;
#[cfg(not(feature = "no-entrypoint"))]
mod entrypoint;
pub mod error;
pub mod hash;
mod initialize;
pub mod instruction;
mod reveal;
pub mod wallet;

use pinocchio::{AccountView, Address, ProgramResult};

use crate::commit::commit;
use crate::initialize::initialize;
use crate::instruction::SiglessInstruction;
use crate::reveal::{reveal, scan};

/// Runs one instruction. The on-chain entrypoint calls this.
pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    match SiglessInstruction::parse(instruction_data)? {
        SiglessInstruction::Initialize {
            wallet_salt,
            first_lock,
        } => initialize(program_id, accounts, wallet_salt, first_lock),
        SiglessInstruction::Commit { entry } => commit(program_id, accounts, entry),
        SiglessInstruction::Reveal {
            secret,
            entry_index,
            action_bytes,
        } => reveal(program_id, accounts, &secret, entry_index, action_bytes),
        SiglessInstruction::Scan { secret, up_to } => scan(program_id, accounts, &secret, up_to),
    }
}
