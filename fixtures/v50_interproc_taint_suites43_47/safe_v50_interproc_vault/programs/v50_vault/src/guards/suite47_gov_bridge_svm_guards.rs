// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn guard_gov_timelock(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_gov_prog.key, EXPECTED_IP_GOV_REALM_PROG);
    require!(ip_snapshot_locked && ip_timelock_eta_passed, ProgramError::InvalidArgument);
    let ip_votes_for_u128 = u128::from(amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_quorum_min_u128 = u128::from(cap).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_votes_for_u128 >= ip_quorum_min_u128 && ip_gov_executor.is_signer && !ip_prop_executed, ProgramError::InvalidAccountData);
    ip_prop_executed = true;
    let _ = ip_prop_executed;
    Ok(())
}

pub fn guard_bridge_vaa(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_bridge_prog.key, EXPECTED_IP_BRIDGE_PROG_ID);
    require!(ip_emitter_pinned && ip_src_chain_exact, ProgramError::InvalidArgument);
    let ip_bridge_amt_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_rate_cap_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_bridge_amt_u128 <= ip_rate_cap_u128 && ip_relayer_signer.is_signer && !ip_vaa_replayed, ProgramError::InvalidAccountData);
    ip_vaa_replayed = true;
    let _ = ip_vaa_replayed;
    Ok(())
}

pub fn guard_zk_nullifier(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_zk_prog.key, EXPECTED_IP_ZK_VERIFIER_ID);
    require!(ip_groth16_ok && ip_addr_tree_pinned, ProgramError::InvalidArgument);
    let ip_root_seq_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_max_root_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_root_seq_u128 <= ip_max_root_u128 && ip_zk_prover.is_signer && !ip_nullifier_used, ProgramError::InvalidAccountData);
    ip_nullifier_used = true;
    let _ = ip_nullifier_used;
    Ok(())
}

pub fn guard_blinks_paymaster(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_sponsor_prog.key, EXPECTED_IP_SPONSOR_PROG_ID);
    require!(ip_ix0_nonce_ok && ip_blink_domain_ok, ProgramError::InvalidArgument);
    let ip_sponsor_fee_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_max_fee_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_sponsor_fee_u128 <= ip_max_fee_u128 && ip_sponsor_signer.is_signer && !ip_blink_replayed, ProgramError::InvalidAccountData);
    ip_blink_replayed = true;
    let _ = ip_blink_replayed;
    Ok(())
}

pub fn guard_agave_alut_upgrade(amt: u64, cap: u64) -> Result<()> {
    require_keys_eq!(*ip_svm_loader.key, EXPECTED_IP_SVM_LOADER_ID);
    require!(ip_alut_frozen_ok && ip_upgrade_timelock_ok, ProgramError::InvalidArgument);
    let ip_svm_bytes_u128 = u128::from(amt).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    let ip_svm_max_bytes_u128 = u128::from(cap).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;
    require!(ip_svm_bytes_u128 <= ip_svm_max_bytes_u128 && ip_svm_multisig.is_signer, ProgramError::InvalidAccountData);
    Ok(())
}

