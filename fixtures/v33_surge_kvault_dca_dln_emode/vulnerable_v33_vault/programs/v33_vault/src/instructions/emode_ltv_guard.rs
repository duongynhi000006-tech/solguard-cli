// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 33 multi-file fixture (SG-V33-005).

pub fn execute_emode_borrow(collateral_value: u64, borrow_value: u64) -> Result<()> {
    borrow_under_emode_ltv_v33(collateral_value, borrow_value)?;
    Ok(())
}
