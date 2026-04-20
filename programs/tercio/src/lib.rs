use anchor_lang::prelude::*;
use anchor_lang::system_program::{self, Transfer};
use arcium_anchor::prelude::*;
use arcium_client::idl::arcium::types::CallbackAccount;

const COMP_DEF_OFFSET_INIT_PICKS: u32 = comp_def_offset("init_picks");
const COMP_DEF_OFFSET_ADD_PICK: u32 = comp_def_offset("add_pick");
const COMP_DEF_OFFSET_SETTLE: u32 = comp_def_offset("settle");

declare_id!("6qXT1dMkffJFbhQWYKZ1oKKjRDwWii1gSRrDMswHn8LM");

const GAME_SEED: &[u8] = b"tercio_game";
const PLAYER_SEED: &[u8] = b"tercio_player";

// Keep in sync with MAX_PLAYERS in the circuit.
const MAX_PLAYERS: u8 = 10;

// enc_picks is the first Game field, so it always sits right after the 8-byte
// discriminator. The ciphertext is 11 field elements (10 picks + count).
const ENC_PICKS_OFFSET: u32 = 8;
const ENC_PICKS_LEN: u32 = 32 * 11;

const PLATFORM_FEE_BPS: u64 = 500; // 5%
// TODO: swap for the real treasury before mainnet.
const PLATFORM_TREASURY: Pubkey = pubkey!("4LJq2WUxc78SCRiFq811hmcnmye9Wcbf6PhwcLSoGeoV");

#[arcium_program]
pub mod tercio {
    use super::*;

    // One-time computation-definition setup, run per circuit after deploy.

    pub fn init_init_picks_comp_def(ctx: Context<InitInitPicksCompDef>) -> Result<()> {
        init_comp_def(ctx.accounts, None, None)?;
        Ok(())
    }

    pub fn init_add_pick_comp_def(ctx: Context<InitAddPickCompDef>) -> Result<()> {
        init_comp_def(ctx.accounts, None, None)?;
        Ok(())
    }

    pub fn init_settle_comp_def(ctx: Context<InitSettleCompDef>) -> Result<()> {
        init_comp_def(ctx.accounts, None, None)?;
        Ok(())
    }

    // Create a game and kick off the circuit that zero-initialises its picks.
    pub fn create_game(
        ctx: Context<CreateGame>,
        computation_offset: u64,
        id: u64,
        num_players: u8,
        entry_fee: u64,
        timeout_duration: i64,
    ) -> Result<()> {
        require!(
            num_players >= 2 && num_players <= MAX_PLAYERS,
            ErrorCode::InvalidNumPlayers
        );
        require!(timeout_duration > 0, ErrorCode::InvalidTimeout);

        let now = Clock::get()?.unix_timestamp;
        let game = &mut ctx.accounts.game;
        game.enc_picks = [[0u8; 32]; 11];
        game.enc_nonce = 0;
        game.bump = ctx.bumps.game;
        game.id = id;
        game.creator = ctx.accounts.creator.key();
        game.num_players = num_players;
        game.entry_fee = entry_fee;
        game.deadline = now + timeout_duration;
        game.status = GameStatus::Open;
        game.joined = 0;
        game.in_flight = true; // unlocked once init_picks_callback lands
        game.winner_slot = 0;
        game.has_winner = false;
        game.sum = 0;
        game.pot = 0;
        game.players = [Pubkey::default(); MAX_PLAYERS as usize];

        ctx.accounts.sign_pda_account.bump = ctx.bumps.sign_pda_account;

        let args = ArgBuilder::new().build();

        queue_computation(
            ctx.accounts,
            computation_offset,
            args,
            vec![InitPicksCallback::callback_ix(
                computation_offset,
                &ctx.accounts.mxe_account,
                &[CallbackAccount {
                    pubkey: ctx.accounts.game.key(),
                    is_writable: true,
                }],
            )?],
            1,
            0,
        )?;

        Ok(())
    }

    #[arcium_callback(encrypted_ix = "init_picks")]
    pub fn init_picks_callback(
        ctx: Context<InitPicksCallback>,
        output: SignedComputationOutputs<InitPicksOutput>,
    ) -> Result<()> {
        let o = match output.verify_output(
            &ctx.accounts.cluster_account,
            &ctx.accounts.computation_account,
        ) {
            Ok(InitPicksOutput { field_0 }) => field_0,
            Err(_) => return Err(ErrorCode::AbortedComputation.into()),
        };

        let game = &mut ctx.accounts.game;
        game.enc_picks = o.ciphertexts;
        game.enc_nonce = o.nonce;
        game.in_flight = false;

        emit!(GameCreated {
            game: game.key(),
            creator: game.creator,
            num_players: game.num_players,
            entry_fee: game.entry_fee,
            deadline: game.deadline,
        });

        Ok(())
    }

}

#[account]
#[derive(InitSpace)]
pub struct Game {
    // Encrypted picks accumulator. Must stay first so ENC_PICKS_OFFSET holds.
    pub enc_picks: [[u8; 32]; 11],
    pub enc_nonce: u128,
    pub bump: u8,
    pub id: u64,
    pub creator: Pubkey,
    pub num_players: u8,
    pub entry_fee: u64,
    pub deadline: i64,
    pub status: GameStatus,
    pub joined: u8,
    // Locks out new joins while a computation is pending, keeping `joined` in
    // step with the encrypted `count`.
    pub in_flight: bool,
    pub winner_slot: u8,
    pub has_winner: bool,
    pub sum: u64, // revealed at settle; target = 2*sum / (3*num_players)
    pub pot: u64, // lamports escrowed in this PDA
    pub players: [Pubkey; MAX_PLAYERS as usize],
}

#[account]
#[derive(InitSpace)]
pub struct PlayerRecord {
    pub bump: u8,
    pub slot: u8,
    pub claimed: bool,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, InitSpace)]
pub enum GameStatus {
    Open,
    Full,
    Settling,
    Settled,
    Refundable,
}

// ----- create_game / init_picks -----

#[queue_computation_accounts("init_picks", creator)]
#[derive(Accounts)]
#[instruction(computation_offset: u64, id: u64)]
pub struct CreateGame<'info> {
    #[account(mut)]
    pub creator: Signer<'info>,
    #[account(
        init,
        payer = creator,
        space = 8 + Game::INIT_SPACE,
        seeds = [GAME_SEED, creator.key().as_ref(), id.to_le_bytes().as_ref()],
        bump,
    )]
    pub game: Box<Account<'info, Game>>,
    #[account(
        init_if_needed,
        space = 9,
        payer = creator,
        seeds = [&SIGN_PDA_SEED],
        bump,
        address = derive_sign_pda!(),
    )]
    pub sign_pda_account: Account<'info, ArciumSignerAccount>,
    #[account(address = derive_mxe_pda!())]
    pub mxe_account: Box<Account<'info, MXEAccount>>,
    #[account(mut, address = derive_mempool_pda!(mxe_account, ErrorCode::ClusterNotSet))]
    /// CHECK: mempool_account, checked by the arcium program.
    pub mempool_account: UncheckedAccount<'info>,
    #[account(mut, address = derive_execpool_pda!(mxe_account, ErrorCode::ClusterNotSet))]
    /// CHECK: executing_pool, checked by the arcium program.
    pub executing_pool: UncheckedAccount<'info>,
    #[account(mut, address = derive_comp_pda!(computation_offset, mxe_account, ErrorCode::ClusterNotSet))]
    /// CHECK: computation_account, checked by the arcium program.
    pub computation_account: UncheckedAccount<'info>,
    #[account(address = derive_comp_def_pda!(COMP_DEF_OFFSET_INIT_PICKS))]
    pub comp_def_account: Box<Account<'info, ComputationDefinitionAccount>>,
    #[account(mut, address = derive_cluster_pda!(mxe_account, ErrorCode::ClusterNotSet))]
    pub cluster_account: Box<Account<'info, Cluster>>,
    #[account(mut, address = ARCIUM_FEE_POOL_ACCOUNT_ADDRESS)]
    pub pool_account: Account<'info, FeePool>,
    #[account(mut, address = ARCIUM_CLOCK_ACCOUNT_ADDRESS)]
    pub clock_account: Account<'info, ClockAccount>,
    pub system_program: Program<'info, System>,
    pub arcium_program: Program<'info, Arcium>,
}

#[callback_accounts("init_picks")]
#[derive(Accounts)]
pub struct InitPicksCallback<'info> {
    pub arcium_program: Program<'info, Arcium>,
    #[account(address = derive_comp_def_pda!(COMP_DEF_OFFSET_INIT_PICKS))]
    pub comp_def_account: Account<'info, ComputationDefinitionAccount>,
    #[account(address = derive_mxe_pda!())]
    pub mxe_account: Account<'info, MXEAccount>,
    /// CHECK: computation_account, checked by arcium program via constraints.
    pub computation_account: UncheckedAccount<'info>,
    #[account(address = derive_cluster_pda!(mxe_account, ErrorCode::ClusterNotSet))]
    pub cluster_account: Account<'info, Cluster>,
    #[account(address = ::anchor_lang::solana_program::sysvar::instructions::ID)]
    /// CHECK: instructions_sysvar, checked by the account constraint.
    pub instructions_sysvar: AccountInfo<'info>,
    #[account(mut)]
    pub game: Box<Account<'info, Game>>,
}

#[init_computation_definition_accounts("init_picks", payer)]
#[derive(Accounts)]
pub struct InitInitPicksCompDef<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut, address = derive_mxe_pda!())]
    pub mxe_account: Box<Account<'info, MXEAccount>>,
    #[account(mut)]
    /// CHECK: comp_def_account, checked by arcium program.
    pub comp_def_account: UncheckedAccount<'info>,
    #[account(mut, address = derive_mxe_lut_pda!(mxe_account.lut_offset_slot))]
    /// CHECK: address_lookup_table, checked by arcium program.
    pub address_lookup_table: UncheckedAccount<'info>,
    #[account(address = LUT_PROGRAM_ID)]
    /// CHECK: lut_program is the Address Lookup Table program.
    pub lut_program: UncheckedAccount<'info>,
    pub arcium_program: Program<'info, Arcium>,
    pub system_program: Program<'info, System>,
}

// Events & errors

#[event]
pub struct GameCreated {
    pub game: Pubkey,
    pub creator: Pubkey,
    pub num_players: u8,
    pub entry_fee: u64,
    pub deadline: i64,
}

#[event]
pub struct PickSubmitted {
    pub game: Pubkey,
    pub joined: u8,
    pub num_players: u8,
}

#[event]
pub struct GameSettled {
    pub game: Pubkey,
    pub winner: Pubkey,
    pub winner_slot: u8,
    pub sum: u64,
}

#[event]
pub struct GameNoWinner {
    pub game: Pubkey,
    pub sum: u64,
}

#[event]
pub struct RewardClaimed {
    pub game: Pubkey,
    pub winner: Pubkey,
    pub payout: u64,
    pub fee: u64,
}

#[event]
pub struct Refunded {
    pub game: Pubkey,
    pub player: Pubkey,
    pub amount: u64,
}

#[error_code]
pub enum ErrorCode {
    #[msg("The computation was aborted")]
    AbortedComputation,
    #[msg("Cluster not set")]
    ClusterNotSet,
    #[msg("num_players must be between 2 and MAX_PLAYERS")]
    InvalidNumPlayers,
    #[msg("timeout_duration must be positive")]
    InvalidTimeout,
    #[msg("Game is not open for joining")]
    GameNotOpen,
    #[msg("A computation for this game is still in flight")]
    ComputationInFlight,
    #[msg("Game join window has expired")]
    GameExpired,
    #[msg("Game is already full")]
    GameFull,
    #[msg("Game is not full yet")]
    GameNotFull,
    #[msg("Game has not been settled")]
    NotSettled,
    #[msg("Game has no winner")]
    NoWinner,
    #[msg("Caller is not the winner")]
    NotWinner,
    #[msg("Reward or refund already claimed")]
    AlreadyClaimed,
    #[msg("Game is not refundable")]
    NotRefundable,
    #[msg("Insufficient pot for refund")]
    InsufficientPot,
}
