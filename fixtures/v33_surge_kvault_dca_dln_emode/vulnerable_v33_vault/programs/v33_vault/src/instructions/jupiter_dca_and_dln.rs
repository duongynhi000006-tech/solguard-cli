// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 33 multi-file fixture (SG-V33-003 & SG-V33-004).

pub fn execute_jupiter_dca_fill(in_amount_per_cycle: u64, fill_out_amount: u64) -> Result<()> {
    fill_jupiter_dca_cycle_v33(in_amount_per_cycle, fill_out_amount)?;
    Ok(())
}

pub fn fulfill_crosschain_dln_order(order_id: [u8; 32], take_amount: u64) -> Result<()> {
    fulfill_debridge_dln_order_v33(order_id, take_amount)?;
    Ok(())
}
