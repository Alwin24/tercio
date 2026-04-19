use arcis::*;

#[encrypted]
mod circuits {
    use arcis::*;

    // Enforced on-chain as the upper bound on num_players.
    const MAX_PLAYERS: usize = 10;

    // The encrypted game state: each player's pick and how many are filled.
    // Empty slots stay 0 (out of the 1..=100 range) and are masked off by count.
    pub struct Picks {
        picks: [u8; MAX_PLAYERS],
        count: u8,
    }

    // One player's secret pick, expected in 1..=100.
    pub struct Pick {
        pick: u8,
    }

    // Settle result. found == false means nobody was eligible (all picks were
    // duplicated or out of range). sum lets the client recompute the target.
    pub struct WinnerResult {
        winner_slot: u8,
        found: bool,
        sum: u64,
    }

    // Start a new game with empty encrypted state.
    #[instruction]
    pub fn init_picks() -> Enc<Mxe, Picks> {
        let state = Picks {
            picks: [0u8; MAX_PLAYERS],
            count: 0,
        };
        Mxe::get().from_arcis(state)
    }

    // Append a pick at the next free slot (count) and bump the counter.
    #[instruction]
    pub fn add_pick(
        pick_ctxt: Enc<Shared, Pick>,
        state_ctxt: Enc<Mxe, Picks>,
    ) -> Enc<Mxe, Picks> {
        let p = pick_ctxt.to_arcis();
        let mut state = state_ctxt.to_arcis();

        // count is secret, so we can't index directly: scan and select instead.
        for i in 0..MAX_PLAYERS {
            let is_target = (i as u8) == state.count;
            state.picks[i] = if is_target { p.pick } else { state.picks[i] };
        }
        state.count += 1;

        state_ctxt.owner.from_arcis(state)
    }

    // Pick the winner: closest to the target 2/3 of the average. We only reveal
    // the slot, a found flag, and the sum — individual picks stay secret.
    // To stay in integers we minimise |3*n*pick_i - 2*sum| over eligible players.
    #[instruction]
    pub fn settle(state_ctxt: Enc<Mxe, Picks>) -> WinnerResult {
        let s = state_ctxt.to_arcis();
        let n = s.count;

        // Sum of active picks (empty slots are 0, contribute nothing).
        let mut sum: u64 = 0;
        for i in 0..MAX_PLAYERS {
            let active = (i as u8) < n;
            sum += if active { s.picks[i] as u64 } else { 0u64 };
        }

        // Distances are bounded by 3 * MAX_PLAYERS * 100 = 3000, so any value
        // larger than that is a safe "infinity" sentinel.
        let mut best_idx: u8 = 0;
        let mut best_dist: u64 = 1_000_000;
        let mut found: bool = false;

        for i in 0..MAX_PLAYERS {
            let active_i = (i as u8) < n;
            let in_range = (s.picks[i] >= 1) & (s.picks[i] <= 100);

            // Uniqueness: count active picks equal to picks[i] (includes self).
            let mut dup_count: u8 = 0;
            for j in 0..MAX_PLAYERS {
                let active_j = (j as u8) < n;
                let same = active_i & active_j & (s.picks[i] == s.picks[j]);
                dup_count += if same { 1u8 } else { 0u8 };
            }
            let unique = dup_count == 1;
            let eligible = active_i & in_range & unique;

            // |3*n*pick_i - 2*sum|
            let scaled = 3u64 * (n as u64) * (s.picks[i] as u64);
            let two_sum = 2u64 * sum;
            let dist = if scaled > two_sum {
                scaled - two_sum
            } else {
                two_sum - scaled
            };

            // Strict `<` keeps the lowest index on ties (earliest joiner wins).
            let better = eligible & (dist < best_dist);
            best_idx = if better { i as u8 } else { best_idx };
            best_dist = if better { dist } else { best_dist };
            found = found | eligible;
        }

        WinnerResult {
            winner_slot: best_idx,
            found,
            sum,
        }
        .reveal()
    }
}
