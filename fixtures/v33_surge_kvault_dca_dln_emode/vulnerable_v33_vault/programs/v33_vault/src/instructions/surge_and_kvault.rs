// SPDX-License-Identifier: Apache-2.0
// Intentionally vulnerable Suite 33 multi-file fixture (SG-V33-001 & SG-V33-002).

pub fn consume_surge_oracle_quote(quote_price: u64, quote_slot: u64) -> Result<u64> {
    consume_switchboard_surge_quote_v33(quote_price, quote_slot)?;
    Ok(quote_price)
}

pub fn rebalance_kvault_reserve(target_alloc_bps: u64, deploy_amount: u64) -> Result<()> {
    rebalance_kamino_kvault_alloc_v33(target_alloc_bps, deploy_amount)?;
    Ok(())
}
