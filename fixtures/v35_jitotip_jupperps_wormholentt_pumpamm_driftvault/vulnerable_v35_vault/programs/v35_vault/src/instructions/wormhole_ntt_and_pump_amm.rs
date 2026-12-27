// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 35 multi-file fixture (SG-V35-003 & SG-V35-004).

pub fn release_ntt_inbound(inbound_transfer_amount: u64, source_chain_id: u16) -> Result<()> {
    release_wormhole_ntt_inbound_v35(inbound_transfer_amount, source_chain_id)?;
    Ok(())
}

pub fn swap_pump_amm_pool(base_in: u64, min_pump_quote_out: u64) -> Result<u64> {
    swap_pump_amm_sell_v35(base_in, min_pump_quote_out)?;
    Ok(min_pump_quote_out)
}
