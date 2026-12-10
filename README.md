<p align="center">
  <img src="assets/banner.svg" alt="sigless: a Solana wallet with no signature scheme" width="100%">
</p>

# sigless

A Solana wallet that spends with **no signature scheme at all**. The wallet stores the SHA-256 hash of a secret. To spend, you first post a small commitment, wait for it to be finalized, then reveal the secret. The order of transactions on the chain does the job a signature normally does.

> **Research project.** Not audited. Runs on devnet. Do not put real money in it.

## Why this exists

Every Solana wallet today is guarded by one Ed25519 key. In theory, a large enough quantum computer could recover that key from its public half. No such machine exists, and nobody knows when one will.

The usual answer is a hash-based signature. [resign](https://github.com/simplysabir/resign) does that: its signature is 2,928 bytes and it gets a little weaker every time one key signs.

sigless tries a different route to the same goal. It has no signature. The only cryptography is SHA-256, the proof of ownership is 32 bytes, and committing twice never weakens anything. The price is two transactions per spend, and a stronger reliance on the chain itself, explained below.

## How it works

The wallet is an account owned by the sigless program. It stores a **lock**: the hash of a secret only you know.

1. **Commit.** You post an *entry*: a hash that is bound to the secret and to the exact action (for example "send 1 SOL to this address"), plus the wallet's next lock. The entry shows neither the secret nor the action. Anyone can pay to post it.
2. **Wait** until the commit is finalized, meaning the chain can no longer undo it.
3. **Reveal.** You post the secret and the action. The program checks the secret against the lock, finds the earliest entry made by someone who knew the secret, runs its action, and stores the next lock.

<p align="center"><img src="assets/diagrams/how-it-works.svg" alt="Step 1, commit: post a sealed entry. Step 2, wait until it is finalized. Step 3, reveal: show the secret, and the program runs the action and stores the next lock." width="100%"></p>

Why a thief who sees your reveal loses: the thief learns the secret only after your entry is finalized. Anything the thief posts lands after yours. The program runs the **earliest** entry made with the secret, and that is yours. All the thief can do with your reveal is send it for you.

<p align="center"><img src="assets/diagrams/earliest-wins.svg" alt="You commit, the commit is finalized, then you reveal. The thief sees the secret, commits their own entry and reveals it, and is rejected because an earlier entry exists." width="100%"></p>

The same rule makes accidents safe. If you commit two different actions under one lock, by a double click or from two devices, the earlier one runs and the other can never run. Nothing gets weaker.

<p align="center"><img src="assets/diagrams/two-commits.svg" alt="Two entries under one lock. The one committed first runs. The one committed second can never run." width="100%"></p>

Each entry also names a last slot. After that slot the action is dead, but revealing the entry still moves the wallet to the next lock. So someone who blocks your reveal can delay a spend, but cannot turn the leaked secret into a theft.

## Prior art

The idea is old and not ours.

- **Guy Fawkes signatures** (Anderson, Bergadano, Crispo, Lee, Manifavas, Needham, 1998) introduced commit-then-reveal with hash chains.
- **Fawkescoin** (Bonneau and Miller, 2014) applied it to a cryptocurrency, with the "earliest transfer wins" rule and tagging. [Paper](https://jbonneau.com/doc/BM14-SPW-fawkescoin.pdf).
- An EVM implementation exists: [quantum-commit-authorization](https://github.com/amarshat/quantum-commit-authorization). It uses a waiting period instead of an earliest-wins rule, so a reveal that is held back long enough can be stolen.
- A formal treatment: [arXiv:2608.18605](https://arxiv.org/abs/2608.18605).

We found no Solana implementation (searched 2026-12-09 and 2026-12-10).

What sigless adds:

- **The tag covers the whole entry.** Nobody can copy your tag onto a junk entry, get it in first, and block you.
- **Only the action expires, never the protection.** A blocked reveal ends in a rotation to your own next lock, not in a wallet anyone can take.
- **An account with a rotating lock**, in the style of resign's key chain, instead of coins.

The first two are new here and have had no outside review.

## What we measured

Measured on devnet on 2026-12-10. LiteSVM gives the same sizes and compute units.

| | resign | sigless |
|---|---|---|
| Proof of ownership | 2,928-byte signature | 105 bytes in the commit, 78 in the reveal (38 for a rotate) |
| Transactions per spend | 1 | 2 |
| Transaction size | 3,291 bytes | 341 (commit) and 313 (reveal). Both fit Solana's old 1,232-byte limit. |
| Compute | 38,250 units | 1,714 (commit) and 1,307 (reveal) |
| Fee | 5,000 lamports | 10,000 lamports |
| Extra wait | none | time to finality. A whole send took 5 to 6 seconds from the CLI. |
| Weakens with reuse | yes, gradually | no |
| Program | 14,176 bytes, no upgrade authority | 23,792 bytes, no upgrade authority |

Other numbers:

- Each junk entry in front of yours costs the reveal about 212 compute units to skip. One transaction can skip about 5,000.
- Each entry adds 104 bytes to the wallet account. Whoever posts it pays the rent for those bytes (267,800 lamports on devnet on 2026-12-10). That rent stays in the wallet and can be spent after the next reveal. So spam is a gift to the wallet owner.
- On devnet the commit was finalized about 0.2 seconds after it was confirmed, and the reveal landed 7 slots after the commit. Most of the 5 to 6 seconds is the CLI waiting for each transaction to confirm. On a local test validator with the older, slower finality the wait was about 15 seconds.

The program is live on devnet: [`Gu26hRvFoKfpJLfGN2nZXFerHjkNm6gFjims9B6Dm5st`](https://explorer.solana.com/address/Gu26hRvFoKfpJLfGN2nZXFerHjkNm6gFjims9B6Dm5st?cluster=devnet). It was deployed with no upgrade authority, so nobody can change it. The deployed bytes are exactly what this repository builds.

## Try it

You need Rust 1.97.1 or newer and a devnet keypair with some SOL at `~/.config/solana/id.json`. It pays fees and entry rent only.

```sh
cargo install sigless --locked

sigless new --program-id Gu26hRvFoKfpJLfGN2nZXFerHjkNm6gFjims9B6Dm5st
sigless init                                   # create the wallet account
solana transfer <WALLET_ADDRESS> 0.1 -u devnet --allow-unfunded-recipient
sigless send --to <ADDRESS> --sol 0.01         # commit, wait for finality, reveal
sigless demo steal                             # a thief who knows the secret tries to take the wallet
sigless demo double                            # two commits under one lock, only the first runs
sigless status
```

Also: `sigless rotate` moves to the next lock without spending, and `sigless resume` finishes a spend that was interrupted.

Before it sends a commit, the CLI writes the action to a small file next to the wallet file (`sigless-wallet.pending.json`). Keep it until the spend is done. If it is lost after the commit lands, the action cannot be revealed, and the wallet has to wait for the entry to expire (1,500 slots) before `sigless resume` can clear it.

## What sigless does not do

- **It depends on finality.** If a finalized block could be undone after your secret is public, the funds could be stolen. A real signature does not have this weakness. Solana's finality rests on validator keys that are not quantum-safe yet.
- **The fee payer is still an Ed25519 key.** It pays fees and rent only and cannot move the wallet's funds.
- **Two transactions and a wait** for every spend.
- **A committed action cannot be cancelled.** It runs, or it expires.
- **Spam can get in the way, and at the extreme can freeze a wallet.** See [SECURITY.md](SECURITY.md).
- **No recovery.** Lose the wallet file, lose the wallet.
- **SOL only.** No SPL tokens and no calls to other programs yet.

More detail in [SECURITY.md](SECURITY.md).

## Repository

| Crate | What it is |
|---|---|
| [`crates/program`](crates/program) | The on-chain program, written with Pinocchio. With the `client` feature it also has the hashing and instruction builders the CLI uses. |
| [`crates/cli`](crates/cli) | The `sigless` command-line wallet. |

## Build and test

```sh
cargo build-sbf --tools-version v1.53 --arch v3 --manifest-path crates/program/Cargo.toml
cargo test --workspace
cargo test -p sigless-program --test instructions -- --nocapture   # prints transaction sizes and compute units
cargo test -p sigless-program --test attacks -- --nocapture        # the attacks, with the cost of spam
```

Each test in [`attacks.rs`](crates/program/tests/attacks.rs) plays out one way of trying to break the wallet.

Solana only accepts new programs built for sBPF v3, and deploying one needs Solana CLI 4.x.

## License

MIT or Apache-2.0, at your option.
