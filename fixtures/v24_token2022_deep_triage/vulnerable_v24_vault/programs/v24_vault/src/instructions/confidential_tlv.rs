// SPDX-License-Identifier: Apache-2.0
use anchor_lang::prelude::*;

pub fn decode_ext_header(tlv_data: &[u8]) -> Result<u64> {
    let raw = parse_confidential_tlv_slice(&tlv_data[165..197]);
    Ok(u64::from_le_bytes(raw[..8].try_into().unwrap()))
}
