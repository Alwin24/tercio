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

    // Join the game: stake the entry fee and submit an encrypted pick.
    pub fn player_pick(
        ctx: Context<PlayerPick>,
        computation_offset: u64,
        enc_pick: [u8; 32],
        player_pubkey: [u8; 32],
        nonce: u128,
    ) -> Result<()> {
        let now = Clock::get()?.unix_timestamp;

        {
            let game = &ctx.accounts.game;
            require!(game.status == GameStatus::Open, ErrorCode::GameNotOpen);
            require!(!game.in_flight, ErrorCode::ComputationInFlight);
            require!(now < game.deadline, ErrorCode::GameExpired);
            require!(game.joined < game.num_players, ErrorCode::GameFull);
        }

        // Hold the entry fee in the game PDA until settle/refund.
        let entry_fee = ctx.accounts.game.entry_fee;
        system_program::transfer(
            CpiContext::new(
                ctx.accounts.system_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.player.to_account_info(),
                    to: ctx.accounts.game.to_account_info(),
                },
            ),
            entry_fee,
        )?;

        let slot = ctx.accounts.game.joined;
        let game = &mut ctx.accounts.game;
        game.players[slot as usize] = ctx.accounts.player.key();
        game.joined += 1;
        game.pot += entry_fee;
        game.in_flight = true;

        let record = &mut ctx.accounts.player_record;
        record.bump = ctx.bumps.player_record;
        record.slot = slot;
        record.claimed = false;

        ctx.accounts.sign_pda_account.bump = ctx.bumps.sign_pda_account;

        let state_nonce = game.enc_nonce;
        let game_key = game.key();
        let args = ArgBuilder::new()
            .x25519_pubkey(player_pubkey)
            .plaintext_u128(nonce)
            .encrypted_u8(enc_pick)
            .plaintext_u128(state_nonce)
            .account(game_key, ENC_PICKS_OFFSET, ENC_PICKS_LEN)
            .build();

        queue_computation(
            ctx.accounts,
            computation_offset,
            args,
            vec![AddPickCallback::callback_ix(
                computation_offset,
                &ctx.accounts.mxe_account,
                &[CallbackAccount {
                    pubkey: game_key,
                    is_writable: true,
                }],
            )?],
            1,
            0,
        )?;

        Ok(())
    }

    #[arcium_callback(encrypted_ix = "add_pick")]
    pub fn add_pick_callback(
        ctx: Context<AddPickCallback>,
        output: SignedComputationOutputs<AddPickOutput>,
    ) -> Result<()> {
        let o = match output.verify_output(
            &ctx.accounts.cluster_account,
            &ctx.accounts.computation_account,
        ) {
            Ok(AddPickOutput { field_0 }) => field_0,
            Err(_) => return Err(ErrorCode::AbortedComputation.into()),
        };

        let game = &mut ctx.accounts.game;
        game.enc_picks = o.ciphertexts;
        game.enc_nonce = o.nonce;
        game.in_flight = false;
        if game.joined == game.num_players {
            game.status = GameStatus::Full;
        }

        emit!(PickSubmitted {
            game: game.key(),
            joined: game.joined,
            num_players: game.num_players,
        });

        Ok(())
    }

    // Run the winner computation over the encrypted picks. Anyone can call this.
    pub fn settle_game(ctx: Context<SettleGame>, computation_offset: u64) -> Result<()> {
        {
            let game = &ctx.accounts.game;
            require!(game.status == GameStatus::Full, ErrorCode::GameNotFull);
            require!(!game.in_flight, ErrorCode::ComputationInFlight);
        }

        let game = &mut ctx.accounts.game;
        game.status = GameStatus::Settling;
        ctx.accounts.sign_pda_account.bump = ctx.bumps.sign_pda_account;

        let state_nonce = game.enc_nonce;
        let game_key = game.key();
        let args = ArgBuilder::new()
            .plaintext_u128(state_nonce)
            .account(game_key, ENC_PICKS_OFFSET, ENC_PICKS_LEN)
            .build();

        queue_computation(
            ctx.accounts,
            computation_offset,
            args,
            vec![SettleCallback::callback_ix(
                computation_offset,
                &ctx.accounts.mxe_account,
                &[CallbackAccount {
                    pubkey: game_key,
                    is_writable: true,
                }],
            )?],
            1,
            0,
        )?;

        Ok(())
    }

    #[arcium_callback(encrypted_ix = "settle")]
    pub fn settle_callback(
        ctx: Context<SettleCallback>,
        output: SignedComputationOutputs<SettleOutput>,
    ) -> Result<()> {
        let result = match output.verify_output(
            &ctx.accounts.cluster_account,
            &ctx.accounts.computation_account,
        ) {
            Ok(SettleOutput { field_0 }) => field_0,
            Err(_) => return Err(ErrorCode::AbortedComputation.into()),
        };

        let winner_slot = result.field_0;
        let found = result.field_1;
        let sum = result.field_2;

        let game = &mut ctx.accounts.game;
        game.sum = sum;
        if found {
            game.winner_slot = winner_slot;
            game.has_winner = true;
            game.status = GameStatus::Settled;
            emit!(GameSettled {
                game: game.key(),
                winner: game.players[winner_slot as usize],
                winner_slot,
                sum,
            });
        } else {
            // No eligible player left, so let everyone refund.
            game.has_winner = false;
            game.status = GameStatus::Refundable;
            emit!(GameNoWinner {
                game: game.key(),
                sum,
            });
        }

        Ok(())
    }

    // Winner takes the pot, minus the platform fee.
    pub fn claim_reward(ctx: Context<ClaimReward>) -> Result<()> {
        let game = &ctx.accounts.game;
        require!(game.status == GameStatus::Settled, ErrorCode::NotSettled);
        require!(game.has_winner, ErrorCode::NoWinner);
        require!(
            ctx.accounts.player_record.slot == game.winner_slot,
            ErrorCode::NotWinner
        );
        require!(
            ctx.accounts.winner.key() == game.players[game.winner_slot as usize],
            ErrorCode::NotWinner
        );
        require!(!ctx.accounts.player_record.claimed, ErrorCode::AlreadyClaimed);

        let pot = game.pot;
        let fee = pot.saturating_mul(PLATFORM_FEE_BPS) / 10_000;
        let payout = pot - fee;

        **ctx.accounts.game.to_account_info().try_borrow_mut_lamports()? -= pot;
        **ctx.accounts.winner.to_account_info().try_borrow_mut_lamports()? += payout;
        **ctx.accounts.treasury.to_account_info().try_borrow_mut_lamports()? += fee;

        let game = &mut ctx.accounts.game;
        game.pot = 0;
        ctx.accounts.player_record.claimed = true;

        emit!(RewardClaimed {
            game: game.key(),
            winner: ctx.accounts.winner.key(),
            payout,
            fee,
        });

        Ok(())
    }

    // Refund a player's entry fee when the game never completed.
    pub fn withdraw(ctx: Context<Withdraw>) -> Result<()> {
        let now = Clock::get()?.unix_timestamp;

        {
            let game = &mut ctx.accounts.game;
            // An unfilled game past its deadline becomes refundable on first touch.
            if game.status == GameStatus::Open && now >= game.deadline {
                game.status = GameStatus::Refundable;
            }
            require!(
                game.status == GameStatus::Refundable,
                ErrorCode::NotRefundable
            );
        }

        require!(!ctx.accounts.player_record.claimed, ErrorCode::AlreadyClaimed);

        let refund = ctx.accounts.game.entry_fee;
        require!(ctx.accounts.game.pot >= refund, ErrorCode::InsufficientPot);

        **ctx.accounts.game.to_account_info().try_borrow_mut_lamports()? -= refund;
        **ctx.accounts.player.to_account_info().try_borrow_mut_lamports()? += refund;

        let game = &mut ctx.accounts.game;
        game.pot -= refund;
        ctx.accounts.player_record.claimed = true;

        emit!(Refunded {
            game: game.key(),
            player: ctx.accounts.player.key(),
            amount: refund,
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

// ----- player_pick / add_pick -----

#[queue_computation_accounts("add_pick", player)]
#[derive(Accounts)]
#[instruction(computation_offset: u64)]
pub struct PlayerPick<'info> {
    #[account(mut)]
    pub player: Signer<'info>,
    #[account(mut)]
    pub game: Box<Account<'info, Game>>,
    #[account(
        init,
        payer = player,
        space = 8 + PlayerRecord::INIT_SPACE,
        seeds = [PLAYER_SEED, game.key().as_ref(), player.key().as_ref()],
        bump,
    )]
    pub player_record: Box<Account<'info, PlayerRecord>>,
    #[account(
        init_if_needed,
        space = 9,
        payer = player,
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
    #[account(address = derive_comp_def_pda!(COMP_DEF_OFFSET_ADD_PICK))]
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

#[callback_accounts("add_pick")]
#[derive(Accounts)]
pub struct AddPickCallback<'info> {
    pub arcium_program: Program<'info, Arcium>,
    #[account(address = derive_comp_def_pda!(COMP_DEF_OFFSET_ADD_PICK))]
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

#[init_computation_definition_accounts("add_pick", payer)]
#[derive(Accounts)]
pub struct InitAddPickCompDef<'info> {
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

// ----- settle_game / settle -----

#[queue_computation_accounts("settle", payer)]
#[derive(Accounts)]
#[instruction(computation_offset: u64)]
pub struct SettleGame<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut)]
    pub game: Box<Account<'info, Game>>,
    #[account(
        init_if_needed,
        space = 9,
        payer = payer,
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
    #[account(address = derive_comp_def_pda!(COMP_DEF_OFFSET_SETTLE))]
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

#[callback_accounts("settle")]
#[derive(Accounts)]
pub struct SettleCallback<'info> {
    pub arcium_program: Program<'info, Arcium>,
    #[account(address = derive_comp_def_pda!(COMP_DEF_OFFSET_SETTLE))]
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

#[init_computation_definition_accounts("settle", payer)]
#[derive(Accounts)]
pub struct InitSettleCompDef<'info> {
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

// ----- claim_reward -----

#[derive(Accounts)]
pub struct ClaimReward<'info> {
    #[account(mut)]
    pub winner: Signer<'info>,
    #[account(mut)]
    pub game: Box<Account<'info, Game>>,
    #[account(
        mut,
        seeds = [PLAYER_SEED, game.key().as_ref(), winner.key().as_ref()],
        bump = player_record.bump,
    )]
    pub player_record: Box<Account<'info, PlayerRecord>>,
    #[account(mut, address = PLATFORM_TREASURY)]
    /// CHECK: platform treasury, pinned to a constant address.
    pub treasury: UncheckedAccount<'info>,
}

// ----- withdraw -----

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub player: Signer<'info>,
    #[account(mut)]
    pub game: Box<Account<'info, Game>>,
    #[account(
        mut,
        seeds = [PLAYER_SEED, game.key().as_ref(), player.key().as_ref()],
        bump = player_record.bump,
    )]
    pub player_record: Box<Account<'info, PlayerRecord>>,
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
