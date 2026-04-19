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

    // Start a new game with empty encrypted state.
    #[instruction]
    pub fn init_picks() -> Enc<Mxe, Picks> {
        let state = Picks {
            picks: [0u8; MAX_PLAYERS],
            count: 0,
        };
        Mxe::get().from_arcis(state)
    }
}
