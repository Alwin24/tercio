# Tercio — Design Document

> A confidential **Keynesian Beauty Contest** game on Solana, built with **Arcium** MPC.
> Players secretly pick a number `1–100`. The player closest to **2/3 of the average** of all picks
> wins the prize pool. Picks stay **encrypted end‑to‑end** — nobody (not even the program, the
> creator, or other players) can see a pick until the game is settled.

---

## 1. Game Rules

1. Any player can **create** a game with parameters:
   - `num_players` — number of players required for the game to run (`2..=MAX_PLAYERS`).
   - `entry_fee` — lamports each player stakes to join.
   - `timeout_duration` — seconds within which the game must fill, else it is refundable.
   - `invite_code` — *v2 only*, for private/invite-only games.
2. Each player **joins by submitting one encrypted pick** in `1..=100`, staking `entry_fee`.
3. Once `num_players` have joined, the game can be **settled**:
   - Compute `target = (2/3) * average(all picks)`.
   - The eligible player whose pick is **closest to `target`** wins.
   - **Duplicate rule:** if two or more players pick the *same* number, **all** of them are
     disqualified (cannot win). Their picks **still count** toward the average (this discourages
     collusion / number-flooding).
   - **Tie-break:** among eligible players equally close to `target`, the **earliest to join**
     (lowest slot index) wins.
4. The **winner** receives the pool minus the platform fee. The **platform** takes a fixed `%` cut.
5. **Timeout:** if `num_players` do not join before the deadline, the game does not run and every
   joined player can **withdraw** their `entry_fee`.

### Worked example
4 players pick `50, 25, 10, 35`. Sum = `120`, average = `30`, `target = 20`.
Distances: `|50-20|=30`, `|25-20|=5`, `|10-20|=10`, `|35-20|=15`. Closest is `25` → that player wins.
If two had both picked `25`, both are disqualified and `35` (distance 15) would win instead.

---

## 2. Why Arcium / what stays private

The whole point is that picks must be hidden **while the game is open** — otherwise a late joiner
could read earlier picks and compute the winning number trivially. Arcium lets us:

- Store each pick **encrypted** on-chain (ciphertext only).
- Run the winner computation **inside an MPC circuit** where picks are transiently decrypted,
  the winner is computed, and **only the winner is revealed** — individual picks never leak.

What is **public** vs **private**:

| Data | Visibility |
|---|---|
| Who is playing (player pubkeys), entry fee, num_players, timeout | Public |
| Each player's number (`1–100`) | **Private** (encrypted, never revealed) |
| The 2/3-average target | Optional reveal at settle (see §7) |
| The winner | Revealed at settle |

> Note: identities are **not** secret — only the *picks* are. This lets us keep the encrypted
> circuit small: the circuit reveals the **winning slot index**, and the on-chain program maps that
> index → player pubkey from a public roster. Pubkeys never need to enter the circuit.

---

## 3. Arcium coding pattern (how this maps to the SDK)

Tercio combines two patterns seen in the Arcium examples (`~/Desktop/code/examples`):

- **Accumulator** (from `voting`): a single MXE-encrypted state struct is stored in an account,
  read back into each computation, updated, re-encrypted, and written back — repeated across many
  transactions. We use this to collect picks one player at a time.
- **Settle/reveal** (from `sealed_bid_auction` `determine_winner`): a final computation reads the
  accumulated encrypted state and `.reveal()`s a result (the winner).

Each Arcium computation involves three pieces:

1. An **encrypted instruction** (circuit) in `encrypted-ixs/src/lib.rs`, marked `#[instruction]`
   inside `#[encrypted] mod circuits`.
2. A **queue** instruction in the program that calls `queue_computation(..)` with `ArgBuilder` args.
3. A **callback** (`#[arcium_callback(encrypted_ix = "...")]`) that receives
   `SignedComputationOutputs<T>`, verifies it, and writes results to accounts / emits events.

Encrypted-state plumbing:
- Persistent state is `Enc<Mxe, T>` — encrypted under the MXE (cluster) key, so it can be re-read by
  later computations. Stored on-chain as `[[u8; 32]; N]` ciphertexts + a `u128` nonce.
- Client-supplied inputs are `Enc<Shared, T>` — encrypted under a shared x25519 secret between the
  player and the MXE; passed as `[u8; 32]` ciphertext + the player's x25519 pubkey + a `u128` nonce.
- To feed stored state back into a circuit, the queue ix uses
  `ArgBuilder::new().plaintext_u128(state_nonce).account(account_key, OFFSET, SIZE)` — the MPC reads
  the ciphertext bytes directly from the account at `OFFSET`.
- The callback writes `o.ciphertexts` and `o.nonce` back to the account.

> **Version:** this repo uses Arcium **0.10.4** (`arcis`, `arcium-anchor`, `arcium-client`,
> `arcium-macros` all `=0.10.4`) with `anchor-lang 1.0.2`. The bundled examples are `0.9.6`; use them
> for *pattern* reference but follow the **scaffold's** exact macro signatures for 0.10.4 (e.g.
> `init_computation_def(ctx.accounts, None)`, `derive_mempool_pda!(mxe_account)` without an error arg,
> `solana_instructions_sysvar::ID`).

---

## 4. Encrypted circuits (`encrypted-ixs/src/lib.rs`)

We need **three** circuits.

```rust
use arcis::*;

#[encrypted]
mod circuits {
    use arcis::*;

    // Max physical slots in the encrypted state. num_players <= MAX_PLAYERS.
    // Keep small — MPC cost and account size scale with this.
    const MAX_PLAYERS: usize = 10;

    /// Accumulated, MXE-encrypted game state: all picks + how many slots are filled.
    /// Empty slots hold 0 and are ignored via the `count` mask.
    pub struct Picks {
        picks: [u8; MAX_PLAYERS],
        count: u8,
    }

    /// A single player's secret submission.
    pub struct Pick {
        pick: u8, // 1..=100
    }

    /// (1) Initialize empty encrypted state when the game is created.
    #[instruction]
    pub fn init_picks() -> Enc<Mxe, Picks> {
        let state = Picks { picks: [0u8; MAX_PLAYERS], count: 0 };
        Mxe::get().from_arcis(state)
    }

    /// (2) Append one player's pick at the next free slot (`count`). Called
    /// once per join. No plaintext slot is needed: we write at the encrypted
    /// `count` via a constant-time select, so the circuit signature is
    /// identical to voting's `vote`. The on-chain `joined` counter stays in
    /// lockstep with the encrypted `count` (see the `in_flight` lock in §5).
    #[instruction]
    pub fn add_pick(
        pick_ctxt: Enc<Shared, Pick>,
        state_ctxt: Enc<Mxe, Picks>,
    ) -> Enc<Mxe, Picks> {
        let p = pick_ctxt.to_arcis();
        let mut state = state_ctxt.to_arcis();

        // Write p.pick into picks[count] without branching on a secret index.
        for i in 0..MAX_PLAYERS {
            let is_target = (i as u8) == state.count;
            state.picks[i] = if is_target { p.pick } else { state.picks[i] };
        }
        state.count += 1;

        state_ctxt.owner.from_arcis(state)
    }

    /// (3) Compute the winner. Reveals only the winning slot index + a `found` flag.
    /// target = (2/3) * (sum / n). To stay integer we compare |3*n*pick - 2*sum|.
    #[instruction]
    pub fn settle(state_ctxt: Enc<Mxe, Picks>) -> WinnerResult {
        let s = state_ctxt.to_arcis();
        let n = s.count;

        // sum of active picks
        let mut sum: u64 = 0;
        for i in 0..MAX_PLAYERS {
            let active = (i as u8) < n;
            sum += if active { s.picks[i] as u64 } else { 0 };
        }

        // eligibility: active AND its value is unique among active picks
        let mut eligible = [false; MAX_PLAYERS];
        for i in 0..MAX_PLAYERS {
            let active_i = (i as u8) < n;
            let mut dup_count: u8 = 0;
            for j in 0..MAX_PLAYERS {
                let active_j = (j as u8) < n;
                let same = active_i && active_j && (s.picks[i] == s.picks[j]);
                dup_count += if same { 1 } else { 0 };
            }
            // dup_count includes self (==1 means unique)
            eligible[i] = active_i && (dup_count == 1);
        }

        // argmin |3*n*pick_i - 2*sum| over eligible i, tie-break lowest i
        let mut best_idx: u8 = 0;
        let mut best_dist: u64 = u64::MAX;
        let mut found = false;
        for i in 0..MAX_PLAYERS {
            let scaled = 3 * (n as u64) * (s.picks[i] as u64);
            let two_sum = 2 * sum;
            let dist = if scaled > two_sum { scaled - two_sum } else { two_sum - scaled };
            let better = eligible[i] && (dist < best_dist);
            best_idx  = if better { i as u8 } else { best_idx };
            best_dist = if better { dist } else { best_dist };
            found = found || eligible[i];
        }

        WinnerResult { winner_slot: best_idx, found }.reveal()
    }

    pub struct WinnerResult {
        winner_slot: u8,
        found: bool,
    }
}
```

> Notes:
> - Arcis loops are **fixed-size** (`MAX_PLAYERS`); inactive slots are masked via `count`, never via
>   data-dependent control flow. All branching uses select (`if cond { a } else { b }`) so it compiles
>   to constant-time MPC.
> - Exact arcis API (e.g. whether `u64::MAX`/`reveal()` on a struct is supported as written) must be
>   confirmed against `arcis 0.10.4` when implementing — treat this as the logical spec.
> - `found == false` means **no eligible winner** (everyone tied). Handle in the program (see §6).

---

## 5. On-chain accounts (`programs/tercio/src/lib.rs`)

### `Game` (PDA: `[b"game", creator, id]`)
```rust
#[account]
#[derive(InitSpace)]
pub struct Game {
    pub bump: u8,
    pub id: u64,
    pub creator: Pubkey,
    pub num_players: u8,             // required to start
    pub entry_fee: u64,              // lamports per player
    pub deadline: i64,               // created_at + timeout_duration
    pub status: GameStatus,
    pub joined: u8,                  // how many have joined so far
    pub players: [Pubkey; MAX_PLAYERS], // public roster; index = slot
    pub winner_slot: u8,             // set on settle
    pub has_winner: bool,            // false => everyone tied => refund path
    pub pot: u64,                    // accumulated lamports held in escrow
    // --- encrypted accumulator (Arcium) ---
    pub enc_picks: [[u8; 32]; MAX_PLAYERS + 1], // ciphertext of Picks { picks, count }
    pub enc_nonce: u128,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, InitSpace)]
pub enum GameStatus {
    Open,        // accepting players, before deadline
    Full,        // num_players reached, ready to settle
    Settling,    // settle computation queued
    Settled,     // winner determined, reward claimable
    Refundable,  // timed out without filling, or no eligible winner
}
```

> **Implemented:** the `Picks` struct serializes to **11 ciphertexts** (10 picks + `count`), so
> `enc_picks: [[u8; 32]; 11]`. It is placed **first** in the `Game` account (right after the 8-byte
> discriminator) so `ENC_PICKS_OFFSET = 8` and `ENC_PICKS_LEN = 32 * 11` are stable regardless of the
> other fields. An `in_flight: bool` lock serialises Arcium computations per game so the on-chain
> `joined` count never drifts from the encrypted `count`. See `programs/tercio/src/lib.rs`.

### `PlayerRecord` (PDA: `[b"player", game, player]`)
Created on join. Prevents double-join, stores the player's slot, tracks payout/refund.
```rust
#[account]
#[derive(InitSpace)]
pub struct PlayerRecord {
    pub bump: u8,
    pub slot: u8,
    pub claimed: bool,   // reward or refund already taken
}
```

### Escrow
Lamports are held by the `Game` PDA itself (`pot`), or a dedicated `[b"vault", game]` PDA. Using the
`Game` PDA is simplest; track the staked total in `pot` and rent-exempt minimum separately.

### Platform config
- `PLATFORM_FEE_BPS` — constant fee in basis points (e.g. `500` = 5%).
- `PLATFORM_TREASURY` — constant `Pubkey` receiving fees. (Or a config PDA for upgradability.)

---

## 6. Instructions & lifecycle

```
create_game ──> [Open] ──player_pick (xN)──> [Full] ──settle_game──> [Settling]
                  │                                                      │
            (deadline passes,                                       settle_callback
             not full)                                                   │
                  ▼                                              has_winner ? │ no
              [Refundable] <──────────────────────────────────────────────┘
                  │                                          [Settled]   [Refundable]
            withdraw (each player)                          claim_reward  withdraw
```

### Comp-def initializers (one-time setup, per circuit)
`init_init_picks_comp_def`, `init_add_pick_comp_def`, `init_settle_comp_def` — each calls
`init_computation_def(..)` (run once after deploy; mirror the scaffold's existing
`init_init_game_comp_def`).

### `create_game(id, num_players, entry_fee, timeout_duration)`
- Validates `2 <= num_players <= MAX_PLAYERS`.
- Inits `Game` PDA: `status=Open`, `deadline = now + timeout_duration`, `joined=0`, `pot=0`.
- Queues `init_picks` → callback writes `enc_picks` + `enc_nonce`.
- Creator does **not** auto-join; they join via `player_pick` like anyone else.

### `player_pick(enc_pick, player_pubkey, nonce, computation_offset)`
- Require `status == Open` and `now < deadline` and `joined < num_players`.
- Require no existing `PlayerRecord` (init it, assign `slot = joined`).
- Transfer `entry_fee` lamports from player → escrow; `pot += entry_fee`.
- Record `players[slot] = player`; `joined += 1`.
- Queue `add_pick` with args: shared pubkey, nonce, encrypted pick, `enc_nonce`,
  `.account(game, ENC_PICKS_OFFSET, ENC_PICKS_SIZE)`, plaintext `slot`.
- **Callback** writes updated `enc_picks` + `enc_nonce`. If `joined == num_players`,
  set `status = Full`.

> Concurrency note: `add_pick` reads-modifies-writes the shared encrypted state, so two picks racing
> on the same `enc_nonce` will conflict. Players must join sequentially (the second tx sees the first
> callback's updated state). The on-chain `joined`/slot assignment is what serializes joins; document
> that clients should await finalization of their `add_pick` before the next join, or the program
> should reject a queue while a prior computation for this game is in-flight (track an
> `in_flight` flag).

### `settle_game(computation_offset)`
- Require `status == Full` (or allow creator to settle early once full).
- Queue `settle` with `.account(game, ENC_PICKS_OFFSET, ENC_PICKS_SIZE)` + `enc_nonce`.
- Set `status = Settling`.
- **`settle_callback`**: read revealed `{ winner_slot, found }`.
  - If `found`: `winner_slot = ws`, `has_winner = true`, `status = Settled`, emit `GameSettled`.
  - If `!found` (all tied → all disqualified): `has_winner = false`, `status = Refundable`.

### `claim_reward()`
- Require `status == Settled`, caller is `players[winner_slot]`, `!record.claimed`.
- `fee = pot * PLATFORM_FEE_BPS / 10_000`; transfer `fee` → `PLATFORM_TREASURY`,
  `pot - fee` → winner. Set `record.claimed = true`.

### `withdraw()` (refund path)
- Allowed when **either**:
  - `status == Open` and `now >= deadline` (timed out, not filled) — lazily flip to `Refundable`; or
  - `status == Refundable`.
- Caller must have a `PlayerRecord`, `!record.claimed`. Refund `entry_fee` from escrow.
  Set `record.claimed = true`. (No platform fee on refunds.)

---

## 7. Privacy / reveal options at settle

Two choices for `settle`'s output — pick per product needs:

1. **Minimal (recommended):** reveal only `{ winner_slot, found }`. Loser picks and the exact target
   stay secret forever. Best privacy.
2. **Transparent:** also reveal `target` (`= 2*sum`, plus `n`, so clients can show `2/3·avg`) and/or
   the winning pick, for a richer UX / verifiability. Leaks aggregate info but not individual losers'
   numbers. Decide before building; it changes `WinnerResult`.

---

## 8. Edge cases & decisions

| Case | Handling |
|---|---|
| Two+ players same number | All disqualified; picks still count toward average (§1.3). |
| **All** players disqualified (everyone tied) | `found = false` → `Refundable`, everyone withdraws. |
| Equidistant eligible players | Lowest slot index (earliest join) wins (§1.4). |
| Not enough players by deadline | `Refundable`; each joined player withdraws `entry_fee`. |
| Player tries to join twice | Blocked by `PlayerRecord` PDA already existing. |
| Pick outside `1..=100` | Cannot be enforced on ciphertext on-chain; **clamp/validate in the circuit** (e.g. treat as disqualified or clamp). Decide and enforce inside arcis. |
| Double claim / double refund | `record.claimed` flag. |
| Rent | `Game`/`PlayerRecord` rent paid by their creators; reclaim on close (optional `close_game`). |

---

## 9. Decisions (locked for v1)

1. **Reveal target?** **Yes** — `settle` also reveals `sum` so clients can show
   `target = 2*sum / (3*num_players)`. (Cheap: one extra revealed `u64`.)
2. **MAX_PLAYERS** = **10**.
3. **Pick range enforcement** — **in the circuit**: a pick outside `1..=100` is treated as
   ineligible to win (cannot be the winner), though it still occupies a slot.
4. **Platform fee** — **constants**: `PLATFORM_FEE_BPS` + `PLATFORM_TREASURY` in the program.
5. **Average basis** — duplicates' picks **count** toward the average. ✔
6. **Settle authorization** — **anyone** may call `settle_game` once the game is `Full`.
7. **No eligible winner** — **refund** all players (`Refundable`). No re-roll in v1.

---

## 10. Build / test workflow

- Circuits compile via the Arcium toolchain into `build/*.arcis` (+ `client_types.json`, used to fix
  ciphertext offsets/sizes).
- Program builds with `arcium build` / `anchor build`.
- Tests (`tests/tercio.ts`) follow the example clients: `getMXEPublicKey` → x25519 keypair →
  `RescueCipher(sharedSecret)` → `cipher.encrypt([pick], nonce)` → call ix with ciphertext + pubkey +
  nonce → `awaitComputationFinalization` → assert events.
- Localnet config already present (`Arcium.toml`, `Anchor.toml`).

---

## 11. Future (v2+)

- `invite_code` for private games (hash stored on-chain; join requires preimage).
- Multi-round games (re-pick on no-winner instead of refund).
- Configurable platform fee & treasury via a governance/config PDA.
- Leaderboards / player stats.
