# Tercio

A Keynesian beauty contest on Solana, where the picks stay secret.

Everyone secretly chooses a number from 1 to 100. The player closest to **two-thirds
of the average** wins the pot. The catch is that you never get to see anyone else's
number — picks are encrypted end to end with [Arcium](https://docs.arcium.com) MPC,
and only the winner is revealed when the game settles.

The name comes from *tercio* — "a third" — since the target is 2/3 of the average.

## How a game plays out

1. **Create** — anyone opens a game with a player count, an entry fee, and a timeout.
2. **Pick** — each player joins by staking the entry fee and submitting one encrypted
   number. The pick is encrypted on the client and never decrypted on chain.
3. **Settle** — once the game is full, anyone can settle it. An MPC circuit computes
   the winner over the encrypted picks and reveals only the winning slot (plus the
   sum, so clients can show the target). Individual picks never leak.
4. **Claim** — the winner takes the pot minus a small platform fee.

If the game never fills before its deadline, it becomes refundable and every player
can withdraw their entry fee.

### The rules that matter

- Closest to `2/3 * average` wins.
- **Duplicates are out.** If two or more players land on the same number, they're all
  disqualified — but their picks still count toward the average. (This is what stops
  people from flooding a single number.)
- **Ties go to whoever joined first.**

All of this runs in integer arithmetic inside the circuit: instead of computing a
fractional target, it minimises `|3*n*pick - 2*sum|` over the eligible players.

## What's public and what isn't

Identities aren't secret — only the numbers are. Player pubkeys, the entry fee, and
the player count are all on chain in the clear. Keeping identities public lets the
circuit stay small: it reveals a *slot index*, and the program maps that back to a
pubkey from the public roster, so pubkeys never have to enter the MPC computation.

## Layout

| Path | What's in it |
|------|--------------|
| `programs/tercio/` | The Anchor program — game lifecycle, escrow, and Arcium callbacks |
| `encrypted-ixs/` | The three Arcis circuits: `init_picks`, `add_pick`, `settle` |
| `tests/tercio.ts` | End-to-end happy-path test against localnet |

## Building and testing

```bash
arcium build
arcium test
```

`arcium test` spins up a local Arcium cluster, deploys the program, and runs the
TypeScript test. The first run does a full key generation; after that, re-run with
`--skip-keygen` (a plain `arcium test` can fail once the keygen artifacts already
exist):

```bash
arcium test --skip-keygen
```

If you change anything circuit-related, `arcium clean` first and then run a full
`arcium test` to regenerate everything from scratch.

### Wallet

Tests and deployment use `test-wallet.json` in the project root (pointed to by
`[provider] wallet` in `Anchor.toml`). It's a throwaway key that's gitignored and
gets airdropped on localnet at the start of the test, so it never touches your
personal `~/.config/solana/id.json`.

Note that `PLATFORM_TREASURY` in the program is currently set to that same test
wallet for convenience — **set it to a real address before deploying anywhere that
matters.**

## Status

v1 covers the full confidential flow end to end on localnet: create → pick (×N) →
settle → claim, with the winner computed entirely over encrypted picks. Private
invite-only games are a v2 idea.
