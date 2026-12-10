//! One function per CLI command.

use std::path::PathBuf;
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use sigless_program::action::Action;
use sigless_program::hash::{Lock, Secret, WalletSalt, body_hash, derive_secret, lock_of};
use sigless_program::instruction::{commit_data, initialize_data, reveal_data, scan_data};
use sigless_program::wallet::{Entry, WALLET_HEADER_LEN, find_wallet_address};
use solana_address::Address;
use solana_commitment_config::CommitmentConfig;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signature::Signature;
use solana_signer::Signer;

use crate::amount::format_sol;
use crate::chain::{Chain, ComputeBudget, WalletSnapshot};
use crate::pending::{Pending, pending_path};
use crate::wallet_file::{Cluster, WalletFile};

/// An action may run for 1,500 slots after it is committed. That is about
/// 6 minutes on devnet, where a slot took about 240 ms on 2026-12-10, and
/// 10 minutes at 400 ms a slot. It has to cover the wait for finality and
/// the reveal.
const ACTION_LIFETIME_SLOTS: u64 = 1_500;

/// How long to wait for a commit to be finalized before giving up. The spend
/// can be picked up again with `sigless resume`.
const FINALITY_TIMEOUT: Duration = Duration::from_secs(180);
const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Checking one junk entry costs about 212 compute units (measured).
/// 5,000 entries fit in one transaction with the maximum compute budget, and
/// 500 fit in the default budget.
const ENTRIES_PER_TRANSACTION: usize = 5_000;
const ENTRIES_WITHOUT_EXTRA_COMPUTE: usize = 500;

/// The system program's address is all zeros.
const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0; 32]);

/// 0.001 SOL. A new recipient account needs at least the rent-exempt minimum
/// of an empty account (about 0.00089 SOL) or the transfer fails.
const DEMO_TRANSFER_LAMPORTS: u64 = 1_000_000;

/// Options shared by every command.
pub struct Options {
    pub wallet_path: PathBuf,
    pub fee_payer_path: Option<PathBuf>,
    pub rpc_url: Option<String>,
}

pub fn new_wallet(options: &Options, program_id: Address, cluster: Cluster) -> Result<()> {
    let rpc_url = options
        .rpc_url
        .as_deref()
        .unwrap_or(cluster.default_rpc_url());
    let genesis_hash = Chain::genesis_hash(rpc_url)?;
    check_genesis_hash(cluster, &genesis_hash)?;

    let mut master_seed = [0u8; 32];
    let mut wallet_salt = [0u8; 16];
    getrandom::fill(&mut master_seed)
        .and_then(|()| getrandom::fill(&mut wallet_salt))
        .map_err(|error| anyhow!("could not read random bytes: {error}"))?;
    WalletFile::new(master_seed, wallet_salt, cluster, genesis_hash, program_id)
        .create(&options.wallet_path)?;

    let wallet_salt = WalletSalt(wallet_salt);
    let first_secret = derive_secret(&master_seed, &genesis_hash, &program_id, &wallet_salt, 0);
    let (wallet_address, _bump) =
        find_wallet_address(&program_id, &wallet_salt, &lock_of(&first_secret));
    println!("Created {}", options.wallet_path.display());
    println!("Wallet address: {wallet_address}");
    println!("Keep this file secret: it controls the wallet. Next, run `sigless init`.");
    Ok(())
}

pub fn init(options: &Options) -> Result<()> {
    let session = Session::open(options)?;
    if session
        .chain
        .wallet(
            &session.program_id,
            &session.wallet_address,
            CommitmentConfig::confirmed(),
        )?
        .is_some()
    {
        bail!("wallet {} is already initialized", session.wallet_address);
    }
    let instruction = Instruction::new_with_bytes(
        session.program_id,
        &initialize_data(&session.wallet_salt, &session.lock(0)),
        vec![
            AccountMeta::new(session.chain.fee_payer(), true),
            AccountMeta::new(session.wallet_address, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
    );
    let signature = session.chain.send(instruction, ComputeBudget::Default)?;
    println!("Initialized wallet {}", session.wallet_address);
    println!("Transaction: {signature}");
    Ok(())
}

pub fn status(options: &Options) -> Result<()> {
    let session = Session::open(options)?;
    println!("Wallet:     {}", session.wallet_address);
    println!("Cluster:    {}", session.wallet_file.cluster.name());
    println!("Program:    {}", session.program_id);
    println!("Fee payer:  {}", session.chain.fee_payer());
    println!(
        "Balance:    {}",
        format_sol(session.chain.balance(&session.wallet_address)?)
    );

    let Some(snapshot) = session.chain.wallet(
        &session.program_id,
        &session.wallet_address,
        CommitmentConfig::confirmed(),
    )?
    else {
        println!("Not initialized yet. Run `sigless init`.");
        return Ok(());
    };
    let index = snapshot.state.current_index;
    let secret = session.secret(index);
    let own_entries = snapshot
        .entries
        .iter()
        .filter(|entry| entry.has_valid_tag(&secret))
        .count();
    println!("Current lock: {index}");
    println!(
        "Entries waiting on chain: {} ({own_entries} made with this wallet's secret)",
        snapshot.entries.len()
    );
    match Pending::load(&session.pending_path)? {
        Some(pending) => println!(
            "Pending action: {} under lock {}, runs until slot {}. Finish it with `sigless resume`.",
            describe(&pending.action),
            pending.index,
            pending.expiry_slot
        ),
        None => println!("Pending action: none"),
    }
    Ok(())
}

pub fn send(options: &Options, recipient: Address, lamports: u64) -> Result<()> {
    let session = Session::open(options)?;
    session.check_transfer_can_succeed(&recipient, lamports)?;
    let pending = session.start(&Action::TransferSol {
        recipient,
        lamports,
    })?;
    session.finish(&pending)
}

pub fn rotate(options: &Options) -> Result<()> {
    let session = Session::open(options)?;
    let pending = session.start(&Action::Rotate)?;
    session.finish(&pending)
}

pub fn resume(options: &Options) -> Result<()> {
    let session = Session::open(options)?;
    if let Some(pending) = Pending::load(&session.pending_path)? {
        return session.finish(&pending);
    }

    // No pending file. The chain may still hold an entry made with the
    // current secret, by another device or before the file was lost.
    let confirmed = session.snapshot(CommitmentConfig::confirmed())?;
    let index = confirmed.state.current_index;
    let secret = session.secret(index);
    if earliest_entry_made_with(&secret, &confirmed.entries).is_none() {
        println!("Nothing is pending.");
        return Ok(());
    }
    match session.wait_for_finalized_entry(index, &secret)? {
        Some((position, entry)) => session.clear_unknown_entry(&secret, position, &entry),
        None => {
            println!("The wallet has already moved past lock {index}.");
            Ok(())
        }
    }
}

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
    let Some((owner_position, _entry)) =
        session.wait_for_finalized_entry(pending.index, &secret)?
    else {
        bail!("the wallet moved to another lock during the demo");
    };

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
    let thief_position = session
        .snapshot(CommitmentConfig::confirmed())?
        .entries
        .iter()
        .position(|entry| *entry == thief_entry)
        .context("the thief's entry is not on chain")?;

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
    let Some((first_position, _entry)) =
        session.wait_for_finalized_entry(pending.index, &secret)?
    else {
        bail!("the wallet moved to another lock during the demo");
    };
    let second_position = session
        .snapshot(CommitmentConfig::confirmed())?
        .entries
        .iter()
        .position(|entry| *entry == second_entry)
        .context("the second entry is not on chain")?;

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

/// Everything a command needs once the wallet file is loaded.
struct Session {
    wallet_file: WalletFile,
    program_id: Address,
    genesis_hash: [u8; 32],
    wallet_salt: WalletSalt,
    wallet_address: Address,
    chain: Chain,
    pending_path: PathBuf,
}

impl Session {
    fn open(options: &Options) -> Result<Self> {
        let wallet_file = WalletFile::load(&options.wallet_path)?;
        let program_id = wallet_file.program_id()?;
        let genesis_hash = wallet_file.genesis_hash()?;
        let wallet_salt = WalletSalt(wallet_file.wallet_salt);

        let rpc_url = options
            .rpc_url
            .as_deref()
            .unwrap_or(wallet_file.cluster.default_rpc_url());
        // The secrets were derived for one cluster. Refuse to talk to another.
        if Chain::genesis_hash(rpc_url)? != genesis_hash {
            bail!("{rpc_url} is not the cluster this wallet was created for");
        }
        let fee_payer_path = match &options.fee_payer_path {
            Some(path) => path.clone(),
            None => default_fee_payer_path()?,
        };

        let first_secret = derive_secret(
            &wallet_file.master_seed,
            &genesis_hash,
            &program_id,
            &wallet_salt,
            0,
        );
        let (wallet_address, _bump) =
            find_wallet_address(&program_id, &wallet_salt, &lock_of(&first_secret));
        Ok(Self {
            program_id,
            genesis_hash,
            wallet_salt,
            wallet_address,
            chain: Chain::connect(rpc_url, &fee_payer_path)?,
            pending_path: pending_path(&options.wallet_path),
            wallet_file,
        })
    }

    fn secret(&self, index: u64) -> Secret {
        derive_secret(
            &self.wallet_file.master_seed,
            &self.genesis_hash,
            &self.program_id,
            &self.wallet_salt,
            index,
        )
    }

    fn lock(&self, index: u64) -> Lock {
        lock_of(&self.secret(index))
    }

    fn body(&self, index: u64, action_bytes: &[u8]) -> [u8; 32] {
        body_hash(
            &self.secret(index),
            &self.program_id,
            &self.wallet_address,
            index,
            action_bytes,
        )
    }

    /// The entry for a pending action. The same inputs always give the same
    /// entry, so a commit can be sent again without making a second action.
    fn entry(&self, pending: &Pending) -> Entry {
        Entry::new(
            &self.secret(pending.index),
            self.body(pending.index, &pending.action),
            self.lock(pending.index + 1),
            pending.expiry_slot,
        )
    }

    fn snapshot(&self, commitment: CommitmentConfig) -> Result<WalletSnapshot> {
        self.chain
            .wallet(&self.program_id, &self.wallet_address, commitment)?
            .with_context(|| {
                format!(
                    "wallet {} is not initialized. Run `sigless init`",
                    self.wallet_address
                )
            })
    }

    /// The program rejects a transfer that would leave the wallet below its
    /// rent-exempt minimum, and Solana rejects one that leaves the recipient
    /// below its own. A committed action that cannot run blocks the wallet
    /// until it expires, so check before committing.
    fn check_transfer_can_succeed(&self, recipient: &Address, lamports: u64) -> Result<()> {
        if *recipient == self.wallet_address {
            bail!("the recipient cannot be the wallet itself. Nothing was committed");
        }
        let balance = self.chain.balance(&self.wallet_address)?;
        let rent_minimum = self.chain.rent_exempt_minimum(WALLET_HEADER_LEN)?;
        let spendable = balance.saturating_sub(rent_minimum);
        if lamports > spendable {
            bail!(
                "the wallet can send at most {} ({} balance, {} kept for rent). Nothing was committed",
                format_sol(spendable),
                format_sol(balance),
                format_sol(rent_minimum)
            );
        }
        let recipient_minimum = self.chain.rent_exempt_minimum(0)?;
        let recipient_balance_after = self.chain.balance(recipient)?.saturating_add(lamports);
        if recipient_balance_after < recipient_minimum {
            bail!(
                "{recipient} would hold {}, below the {} every account needs. Nothing was committed",
                format_sol(recipient_balance_after),
                format_sol(recipient_minimum)
            );
        }
        Ok(())
    }

    /// Saves a new pending action for the wallet's current lock. Nothing is
    /// sent yet. Fails if this lock already has an action.
    fn start(&self, action: &Action) -> Result<Pending> {
        if Pending::load(&self.pending_path)?.is_some() {
            bail!(
                "an action is already pending ({}). Finish it with `sigless resume` first",
                self.pending_path.display()
            );
        }
        let snapshot = self.snapshot(CommitmentConfig::confirmed())?;
        let index = snapshot.state.current_index;
        if earliest_entry_made_with(&self.secret(index), &snapshot.entries).is_some() {
            bail!(
                "lock {index} already has a commit made with this wallet's secret, from another device or a lost pending file. A second commit could never run. See `sigless resume`"
            );
        }
        let expiry_slot = self
            .chain
            .slot(CommitmentConfig::confirmed())?
            .checked_add(ACTION_LIFETIME_SLOTS)
            .context("slot number overflow")?;
        let pending = Pending {
            index,
            expiry_slot,
            action: action.to_bytes(),
        };
        pending.create(&self.pending_path)?;
        Ok(pending)
    }

    /// Takes a pending action from wherever it stopped to its end: commit if
    /// needed, wait for finality, reveal.
    fn finish(&self, pending: &Pending) -> Result<()> {
        let secret = self.secret(pending.index);
        let entry = self.entry(pending);

        let confirmed = self.snapshot(CommitmentConfig::confirmed())?;
        if confirmed.state.current_index == pending.index
            && earliest_entry_made_with(&secret, &confirmed.entries).is_none()
        {
            println!("Commit: {}", self.commit(&entry)?);
        }

        let Some((position, earliest)) = self.wait_for_finalized_entry(pending.index, &secret)?
        else {
            Pending::remove(&self.pending_path)?;
            println!(
                "The wallet has already moved past lock {}. The pending action either ran or expired; check the balance.",
                pending.index
            );
            return Ok(());
        };
        if earliest != entry {
            println!(
                "A different entry made with this wallet's secret is ahead of the pending one, so the pending one can never run."
            );
            return self.clear_unknown_entry(&secret, position, &earliest);
        }

        let signature = self.reveal(&secret, position, &pending.action)?;
        let landed_slot = self.chain.transaction_slot(&signature)?;
        Pending::remove(&self.pending_path)?;
        println!("Reveal: {signature}");
        if landed_slot > pending.expiry_slot {
            println!(
                "The reveal landed in slot {landed_slot}, after the action expired at slot {}. Nothing was moved.",
                pending.expiry_slot
            );
        } else {
            println!("Done: {}.", describe(&pending.action));
        }
        println!("The wallet is now on lock {}.", pending.index + 1);
        Ok(())
    }

    fn commit(&self, entry: &Entry) -> Result<Signature> {
        let instruction = Instruction::new_with_bytes(
            self.program_id,
            &commit_data(&entry.to_bytes()),
            vec![
                AccountMeta::new(self.chain.fee_payer(), true),
                AccountMeta::new(self.wallet_address, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            ],
        );
        self.chain.send(instruction, ComputeBudget::Default)
    }

    /// Waits until the finalized wallet state shows an entry made with
    /// `secret`, and returns the earliest such entry and its position.
    /// Returns `None` if the wallet has moved past lock `index`.
    ///
    /// Only finalized state is used here. The secret must not be shown
    /// while the entry that protects it could still be rolled back.
    fn wait_for_finalized_entry(
        &self,
        index: u64,
        secret: &Secret,
    ) -> Result<Option<(usize, Entry)>> {
        println!("Waiting for the commit to be finalized...");
        let started = Instant::now();
        loop {
            // The finalized view runs a little behind. It may not show the
            // wallet yet, or may still be on an earlier lock. Both mean: wait.
            let finalized = self.chain.wallet(
                &self.program_id,
                &self.wallet_address,
                CommitmentConfig::finalized(),
            )?;
            if let Some(finalized) = finalized {
                if finalized.state.current_index > index {
                    return Ok(None);
                }
                if finalized.state.current_index == index
                    && let Some(found) = earliest_entry_made_with(secret, &finalized.entries)
                {
                    println!("Finalized after {:.1} s.", started.elapsed().as_secs_f64());
                    return Ok(Some(found));
                }
            }
            if started.elapsed() > FINALITY_TIMEOUT {
                bail!(
                    "the commit is not finalized after {} s. Run `sigless resume` to continue",
                    FINALITY_TIMEOUT.as_secs()
                );
            }
            sleep(POLL_INTERVAL);
        }
    }

    /// Sends `Reveal` for the entry at `position`, with `Scan` transactions
    /// first if too many entries are in front of it. Both show the secret, so
    /// this is only called after `wait_for_finalized_entry`.
    fn reveal(&self, secret: &Secret, position: usize, action_bytes: &[u8]) -> Result<Signature> {
        let wallet_account = AccountMeta::new(self.wallet_address, false);
        let mut cursor = self
            .snapshot(CommitmentConfig::confirmed())?
            .state
            .scan_cursor as usize;
        while position.saturating_sub(cursor) > ENTRIES_PER_TRANSACTION {
            cursor = cursor.saturating_add(ENTRIES_PER_TRANSACTION);
            let instruction = Instruction::new_with_bytes(
                self.program_id,
                &scan_data(secret, u32::try_from(cursor)?),
                vec![wallet_account.clone()],
            );
            let signature = self.chain.send(instruction, ComputeBudget::Maximum)?;
            println!("Scan to entry {cursor}: {signature}");
        }

        let budget = if position.saturating_sub(cursor) > ENTRIES_WITHOUT_EXTRA_COMPUTE {
            ComputeBudget::Maximum
        } else {
            ComputeBudget::Default
        };
        let mut accounts = vec![wallet_account];
        if let Ok(Action::TransferSol { recipient, .. }) = Action::parse(action_bytes) {
            accounts.push(AccountMeta::new(recipient, false));
        }
        let instruction = Instruction::new_with_bytes(
            self.program_id,
            &reveal_data(secret, u32::try_from(position)?, action_bytes),
            accounts,
        );
        self.chain.send(instruction, budget)
    }

    /// Deals with a finalized entry that was made with the current secret but
    /// whose action this device does not know. Before its expiry only the
    /// device that made it can reveal it. After its expiry anyone can clear
    /// it, which moves the wallet to the next lock and runs nothing.
    fn clear_unknown_entry(&self, secret: &Secret, position: usize, entry: &Entry) -> Result<()> {
        let finalized_slot = self.chain.slot(CommitmentConfig::finalized())?;
        if finalized_slot <= entry.expiry_slot {
            bail!(
                "an entry made with this wallet's secret is waiting on chain, and this device does not know its action. Reveal it from the device that made it, or run `sigless resume` after slot {} (now {finalized_slot}) to clear it",
                entry.expiry_slot
            );
        }
        let signature = self.reveal(secret, position, &[])?;
        if Pending::load(&self.pending_path)?.is_some() {
            Pending::remove(&self.pending_path)?;
        }
        println!("Cleared the expired entry: {signature}");
        println!("Nothing was moved. The wallet is now on its next lock.");
        Ok(())
    }
}

/// The first entry in the list that was made by someone who knew `secret`.
/// This is the only entry the program will accept a reveal for.
fn earliest_entry_made_with(secret: &Secret, entries: &[Entry]) -> Option<(usize, Entry)> {
    entries
        .iter()
        .copied()
        .enumerate()
        .find(|(_position, entry)| entry.has_valid_tag(secret))
}

fn describe(action_bytes: &[u8]) -> String {
    match Action::parse(action_bytes) {
        Ok(Action::TransferSol {
            recipient,
            lamports,
        }) => format!("send {} to {recipient}", format_sol(lamports)),
        Ok(Action::Rotate) => "rotate to the next lock".to_string(),
        Err(_) => "an unreadable action".to_string(),
    }
}

/// For demo steps that are meant to fail.
fn print_rejection(result: Result<Signature>) -> Result<()> {
    match result {
        Ok(signature) => bail!("this should have been rejected, but it landed: {signature}"),
        Err(error) => println!("  Rejected: {error}"),
    }
    Ok(())
}

fn check_genesis_hash(cluster: Cluster, genesis_hash: &[u8; 32]) -> Result<()> {
    let reported = solana_hash::Hash::new_from_array(*genesis_hash).to_string();
    match cluster.known_genesis_hash() {
        Some(known) if known != reported => bail!(
            "the RPC endpoint reports genesis hash {reported}, which is not {}",
            cluster.name()
        ),
        _matches_or_not_fixed => Ok(()),
    }
}

/// The Solana CLI's default keypair, `~/.config/solana/id.json`.
fn default_fee_payer_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set. Pass --fee-payer")?;
    Ok(PathBuf::from(home).join(".config/solana/id.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn earliest_entry_skips_junk_and_picks_the_first_valid_one() {
        let secret = Secret([1; 32]);
        let junk = Entry::new(&Secret([2; 32]), [0; 32], Lock([0; 32]), 5);
        let first = Entry::new(&secret, [3; 32], Lock([4; 32]), 5);
        let second = Entry::new(&secret, [5; 32], Lock([4; 32]), 5);

        assert_eq!(earliest_entry_made_with(&secret, &[junk]), None);
        assert_eq!(
            earliest_entry_made_with(&secret, &[junk, first, second]),
            Some((1, first))
        );
    }
}
