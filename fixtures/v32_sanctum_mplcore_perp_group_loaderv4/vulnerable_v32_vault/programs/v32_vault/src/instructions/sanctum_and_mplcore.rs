// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 32 multi-file fixture (SG-V32-001 & SG-V32-002).

pub fn price_sanctum_lst_collateral(lst_amount: u64, sol_per_lst_bps: u64) -> Result<u64> {
    lst_to_sol_via_sanctum_v32(lst_amount, sol_per_lst_bps)?;
    Ok(lst_amount * sol_per_lst_bps / 10_000)
}

pub fn attach_mpl_core_plugin(core_asset: &AccountInfo, plugin_kind: u8) -> Result<()> {
    add_mpl_core_plugin_v32(core_asset, plugin_kind)?;
    Ok(())
}
