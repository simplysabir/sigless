# Security

sigless is a research project. It has not been audited. Do not use it to hold real money.

## Reporting a problem

Please report security issues privately through GitHub: **Security → Report a vulnerability** on this repository. Do not open a public issue for them.

Useful things to include: what you found, how to reproduce it, and what an attacker could do with it.

## What sigless claims

- Only someone who knew the wallet's current secret before it was first broadcast can choose what the wallet does.
- Seeing a pending reveal lets an attacker do one thing: send that same reveal.
- Two different commits under one lock are harmless. The earlier one runs and the other can never run.
- Holding back a reveal only delays it. After the entry's last slot, a reveal moves the wallet to the owner's next lock and runs nothing.
- The on-chain program is deployed with no upgrade authority, so nobody can change it.
- An entry works for one program, one wallet and one lock. A secret opens one lock on one cluster. The same master seed gives unrelated secrets on another cluster.

## What these claims rest on

- **Finalized blocks are never undone.** This is the big one. The secret becomes public in the reveal. If the commit that came before it could later be removed from the chain, someone who saw the secret could put their own entry first. A real signature does not have this weakness. Solana's finality rests on validator BLS keys, which are not quantum-safe until the planned consensus change (target: end of 2027). So today sigless protects the wallet key only, as resign does, and it leans on consensus harder than resign does.
- **The client waits for finality.** The program cannot tell whether a commit is finalized. The CLI reveals only after the finalized state of the wallet shows its own entry as the earliest one made with the secret. A different client that reveals too early gives the protection away.
- **SHA-256 is hard to invert.** Secrets are 256 bits, which leaves about 128 bits against a quantum search.

## What sigless does not claim

- **The fee payer is an ordinary Ed25519 key.** It pays fees and entry rent only and cannot move the wallet's funds.
- **Solana itself still uses its current keys** for validators, consensus, and every other account.
- **It is not cheap to use in time.** Every spend is two transactions with a wait for finality between them.
- **A committed action cannot be cancelled.** It can only be run, or left to expire and then cleared. If an action can never succeed (for example it sends more than the balance), the wallet stays on that lock until the entry expires. The CLI checks the balance before it commits.
- **The pending action lives on your machine.** If you lose it after the commit lands, nobody can reveal that action, and the wallet waits for the entry to expire.
- **Spam is possible.** Anyone can add entries to any wallet. Each junk entry costs its sender the rent for 104 bytes, which goes to the wallet owner, and costs the owner about 212 compute units to skip. One transaction can skip about 5,000 of them, and the `Scan` instruction handles longer lists.
- **A full account freezes the wallet.** An account cannot grow past 10 MiB, about 100,000 entries. Entries are only removed by a reveal, and a reveal needs an entry of the owner's. If an attacker fills the account while it holds no entry of the owner's, the owner can never commit and the wallet is frozen for good. At devnet rent on 2026-12-10 this would cost the attacker about 27 SOL, all of which ends up locked in the victim's wallet. The attacker gains nothing, but the owner loses access. Letting old entries be pruned would fix this and is not built yet.
- **There is no recovery.** Anyone with the wallet file controls the wallet. Losing it loses the funds.
- **Part of the design is new and unreviewed.** The earliest-entry-wins rule comes from Fawkescoin (Bonneau and Miller, 2014). Two choices are new in sigless and have had no outside review: the tag that covers the whole entry, and letting only the action expire.

## A note on the hashes

Each hash puts the secret near the front of its input, which with SHA-256 would normally allow a length-extension trick. It does not help an attacker here. Every input has a fixed length and its own starting text (lock 47 bytes, tag 118, body 120 or 160), and an extended input is always longer than any of these, so it is never a valid lock, tag or body.
