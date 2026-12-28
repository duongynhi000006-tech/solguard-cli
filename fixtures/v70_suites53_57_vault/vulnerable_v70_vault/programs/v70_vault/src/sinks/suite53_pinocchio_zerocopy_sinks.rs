use anchor_lang::prelude::*;

pub fn exec_zc_load_init(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _ldr = AccountLoader::try_from_unchecked(acct)?;
    let _ = (amt, cap);
    Ok(())
}

pub fn exec_bytemuck_pod_cast(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _pod = bytemuck::try_from_bytes::<VaultPod>(data)?;
    let _ = (acct, amt, cap);
    Ok(())
}

pub fn exec_pinocchio_raw_cpi(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    invoke_signed_with_bounds(&ix, &[acct], &[])?;
    let _ = (amt, cap);
    Ok(())
}

pub fn exec_realloc_zero_rent(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    AccountInfo::realloc(acct, new_len, true)?;
    let _ = (amt, cap);
    Ok(())
}

pub fn exec_create_pda_bump(acct: &AccountInfo, amt: u64, cap: u64) -> Result<()> {
    let _pda = Pubkey::create_with_seed(acct.key, "vault", pid)?;
    let _ = (amt, cap);
    Ok(())
}
