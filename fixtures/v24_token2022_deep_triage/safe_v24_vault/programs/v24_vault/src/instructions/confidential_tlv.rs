// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn decode_ext_header(
    tlv_data: &[u8],
    acct: &PodStateWithExtensions<PodAccount>,
) -> Result<u64> {
    let required_tlv_len = ExtensionType::try_calculate_account_len::<Account>(&[ExtensionType::ConfidentialTransferAccount])?;
    require!(tlv_data.len() >= required_tlv_len, ErrCode::ShortTlv);
    let ext = acct.get_extension::<ConfidentialTransferAccount>()?;
    let _ = parse_confidential_tlv_slice(&tlv_data[..required_tlv_len]);
    Ok(ext.pending_balance_credit_counter.into())
}
