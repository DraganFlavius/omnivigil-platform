use anchor_lang::prelude::*;

declare_id!("So11111111111111111111111111111111111111112");

#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Withdraw {
    /// CHECK: skeleton missing signer
    pub authority: AccountInfo<'info>,
    pub vault: AccountInfo<'info>,
}
