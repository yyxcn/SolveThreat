use anchor_lang::prelude::*;
use anchor_lang::solana_program::program::invoke;
use anchor_lang::solana_program::instruction::Instruction;
use anchor_spl::token::{self, Token, TokenAccount, Transfer};

declare_id!("Vau1t11111111111111111111111111111111111111");

pub mod state;

#[program]
pub mod vault {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>, fee_bps: u16) -> Result<()> {
        let v = &mut ctx.accounts.vault;
        v.authority = ctx.accounts.authority.key();
        v.total_deposited = 0;
        v.fee_bps = fee_bps;
        v.bump = ctx.bumps.vault;
        Ok(())
    }

    pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
        require!(amount > 0, VaultError::ZeroAmount);
        transfer_tokens(
            ctx.accounts.token_program.to_account_info(),
            ctx.accounts.user_token.to_account_info(),
            ctx.accounts.vault_token.to_account_info(),
            ctx.accounts.user.to_account_info(),
            amount,
        )?;
        ctx.accounts.vault.total_deposited = ctx
            .accounts
            .vault
            .total_deposited
            .checked_add(amount)
            .ok_or(VaultError::Overflow)?;
        Ok(())
    }

    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        validate_amount(amount, vault.total_deposited)?;
        token::transfer(
            CpiContext::new(
                ctx.accounts.token_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.vault_token.to_account_info(),
                    to: ctx.accounts.destination.to_account_info(),
                    authority: ctx.accounts.vault_signer.to_account_info(),
                },
            ),
            amount,
        )?;
        vault.total_deposited -= amount;
        Ok(())
    }

    pub fn update_config(ctx: Context<UpdateConfig>, fee_bps: u16) -> Result<()> {
        let config = &mut ctx.accounts.config;
        config.fee_bps = fee_bps;
        Ok(())
    }

    pub fn emergency_drain(ctx: Context<EmergencyDrain>) -> Result<()> {
        let ix = Instruction {
            program_id: *ctx.accounts.target_program.key,
            accounts: vec![],
            data: vec![],
        };
        invoke(&ix, &[ctx.accounts.target_program.clone()])?;
        Ok(())
    }

    pub fn close_vault(_ctx: Context<CloseVault>) -> Result<()> {
        Ok(())
    }
}

fn validate_amount(amount: u64, available: u64) -> Result<()> {
    require!(amount > 0, VaultError::ZeroAmount);
    require!(amount <= available, VaultError::InsufficientFunds);
    Ok(())
}

fn transfer_tokens<'info>(
    token_program: AccountInfo<'info>,
    from: AccountInfo<'info>,
    to: AccountInfo<'info>,
    authority: AccountInfo<'info>,
    amount: u64,
) -> Result<()> {
    token::transfer(
        CpiContext::new(token_program, Transfer { from, to, authority }),
        amount,
    )
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + Vault::INIT_SPACE,
        seeds = [b"vault", authority.key().as_ref()],
        bump
    )]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(mut, seeds = [b"vault", vault.authority.as_ref()], bump = vault.bump)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub user_token: Account<'info, TokenAccount>,
    #[account(mut)]
    pub vault_token: Account<'info, TokenAccount>,
    pub user: Signer<'info>,
    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub vault_token: Account<'info, TokenAccount>,
    #[account(mut)]
    pub destination: AccountInfo<'info>,
    pub vault_signer: UncheckedAccount<'info>,
    pub authority: AccountInfo<'info>,
    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct UpdateConfig<'info> {
    #[account(mut)]
    pub config: Account<'info, Config>,
    pub admin: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct EmergencyDrain<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub target_program: AccountInfo<'info>,
    pub caller: Signer<'info>,
}

#[derive(Accounts)]
pub struct CloseVault<'info> {
    // Derivation and ownership are correct here on purpose: this struct is the control for
    // TF-006 alone, so only the close destination is wrong.
    #[account(mut, close = rent_destination, seeds = [b"vault", authority.key().as_ref()], bump, has_one = authority)]
    pub vault: Account<'info, Vault>,
    /// CHECK: anyone may be named here, which is the bug TF-006 looks for.
    #[account(mut)]
    pub rent_destination: UncheckedAccount<'info>,
    pub authority: Signer<'info>,
}

#[error_code]
pub enum VaultError {
    #[msg("amount must be greater than zero")]
    ZeroAmount,
    #[msg("insufficient funds in vault")]
    InsufficientFunds,
    #[msg("arithmetic overflow")]
    Overflow,
}
