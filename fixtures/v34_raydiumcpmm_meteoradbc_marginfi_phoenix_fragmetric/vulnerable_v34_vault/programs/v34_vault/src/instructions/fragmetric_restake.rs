// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 34 multi-file fixture (SG-V34-005).

pub fn mint_fragmetric_receipt(deposit_lamports: u64, receipt_shares_minted: u64) -> Result<()> {
    mint_fragmetric_restake_receipt_v34(deposit_lamports, receipt_shares_minted)?;
    Ok(())
}
