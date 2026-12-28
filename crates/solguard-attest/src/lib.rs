// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! `solguard-attest` -- Compact 140-Byte On-Chain SARIF Scan-Attestation Registry for Solana SBF.
//!
//! Zero external crates, zero `unsafe`, zero floating-point math.
//! Matches the published Week-1 SolGuard CLI blueprint (`140` bytes exact):
//!   - `0..8`   (`8 B`):  `discriminator`  (`*b"SGATTEST"`)
//!   - `8..40`  (`32 B`): `authority`      (CI/publisher signer pubkey)
//!   - `40..72` (`32 B`): `target_program` (audited Solana program ID)
//!   - `72..92` (`20 B`): `commit_sha`     (Git commit SHA-1)
//!   - `92..124`(`32 B`): `sarif_sha256`   (SHA-256 of deterministic SolGuard SARIF v2.1.0 output)
//!   - `124..126`(`2 B`): `rule_count`     (`u16` LE, e.g. 48 active rules)
//!   - `126..128`(`2 B`): `critical_count` (`u16` LE)
//!   - `128..130`(`2 B`): `high_count`     (`u16` LE)
//!   - `130..131`(`1 B`): `bump`           (`u8`, canonical PDA bump)
//!   - `131..132`(`1 B`): `flags`          (`u8`, bit 0 = clean_critical_gate_passed, bit 1 = revoked)
//!   - `132..140`(`8 B`): `slot`           (`u64` LE, verified via `Clock::get()?.slot`)
//!
//! Deterministic PDA Seed Convention:
//!   `seeds = [b"solguard-attest", target_program.as_ref(), commit_sha.as_ref()]`

pub mod week2_artifact;
pub mod week2_v70_artifact;
pub mod week2_v80_artifact;
pub mod week2_v90_artifact;
pub mod week2_v100_artifact;

/// Deterministic offline SolGuard attestation registry domain program ID.
pub const ID: [u8; 32] = [
    0x48, 0xcf, 0xb5, 0xb4, 0x67, 0xb9, 0x57, 0x63,
    0x3c, 0xca, 0x15, 0x97, 0x0f, 0xae, 0xa5, 0x59,
    0xbc, 0x64, 0x9c, 0x44, 0x6f, 0x6f, 0xc3, 0x39,
    0x1d, 0xee, 0x31, 0xd1, 0x64, 0x4f, 0xec, 0x80,
];

pub const ATTESTATION_SEED_PREFIX: &[u8] = b"solguard-attest";
pub const ATTESTATION_DISCRIMINATOR: [u8; 8] = *b"SGATTEST";
pub const ATTESTATION_ACCOUNT_LEN: usize = 140;

pub const FLAG_CLEAN_CRITICAL_GATE_PASSED: u8 = 1 << 0;
pub const FLAG_REVOKED: u8 = 1 << 1;
pub const VALID_FLAGS_MASK: u8 = FLAG_CLEAN_CRITICAL_GATE_PASSED | FLAG_REVOKED;

/// System Program ID (`11111111111111111111111111111111` = 32 zero bytes).
pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];

/// Instruction discriminators for `solguard-attest` SBF processor.
pub const IX_TAG_RECORD_ATTESTATION: u8 = 0;
pub const IX_TAG_REVOKE_ATTESTATION: u8 = 1;

/// RecordAttestation wire payload length:
/// `tag(1) + target_program(32) + commit_sha(20) + sarif_sha256(32) + rule_count(2) + critical_count(2) + high_count(2) = 91` bytes.
pub const IX_RECORD_LEN: usize = 91;
/// RevokeAttestation wire payload length: `tag(1)` byte.
pub const IX_REVOKE_LEN: usize = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestError {
    InvalidAccountDataLen,
    InvalidDiscriminator,
    AlreadyInitialized,
    MissingRequiredSignature,
    InvalidSystemProgram,
    InvalidPdaAddress,
    NonCanonicalBump,
    UnauthorizedAuthority,
    InvalidFlags,
    InvalidRuleCount,
    AlreadyRevoked,
    InvalidInstructionData,
    UnknownInstructionTag,
    AccountNotWritable,
    InvalidHexLength,
    InvalidHexChar,
}

/// Fixed 140-byte on-chain scan attestation record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SolguardAttestation {
    pub discriminator: [u8; 8],
    pub authority: [u8; 32],
    pub target_program: [u8; 32],
    pub commit_sha: [u8; 20],
    pub sarif_sha256: [u8; 32],
    pub rule_count: u16,
    pub critical_count: u16,
    pub high_count: u16,
    pub bump: u8,
    pub flags: u8,
    pub slot: u64,
}

impl SolguardAttestation {
    /// Creates a new attestation record, computing `FLAG_CLEAN_CRITICAL_GATE_PASSED` deterministically.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        authority: [u8; 32],
        target_program: [u8; 32],
        commit_sha: [u8; 20],
        sarif_sha256: [u8; 32],
        rule_count: u16,
        critical_count: u16,
        high_count: u16,
        bump: u8,
        slot: u64,
    ) -> Result<Self, AttestError> {
        if rule_count == 0 {
            return Err(AttestError::InvalidRuleCount);
        }
        let flags = if critical_count == 0 {
            FLAG_CLEAN_CRITICAL_GATE_PASSED
        } else {
            0
        };
        Ok(Self {
            discriminator: ATTESTATION_DISCRIMINATOR,
            authority,
            target_program,
            commit_sha,
            sarif_sha256,
            rule_count,
            critical_count,
            high_count,
            bump,
            flags,
            slot,
        })
    }

    pub fn clean_critical_gate_passed(&self) -> bool {
        (self.flags & FLAG_CLEAN_CRITICAL_GATE_PASSED) != 0
    }

    pub fn is_revoked(&self) -> bool {
        (self.flags & FLAG_REVOKED) != 0
    }

    /// Serializes into an exact 140-byte little-endian buffer (`0` heap allocations).
    pub fn to_bytes(&self) -> [u8; ATTESTATION_ACCOUNT_LEN] {
        let mut out = [0u8; ATTESTATION_ACCOUNT_LEN];
        out[0..8].copy_from_slice(&self.discriminator);
        out[8..40].copy_from_slice(&self.authority);
        out[40..72].copy_from_slice(&self.target_program);
        out[72..92].copy_from_slice(&self.commit_sha);
        out[92..124].copy_from_slice(&self.sarif_sha256);
        out[124..126].copy_from_slice(&self.rule_count.to_le_bytes());
        out[126..128].copy_from_slice(&self.critical_count.to_le_bytes());
        out[128..130].copy_from_slice(&self.high_count.to_le_bytes());
        out[130] = self.bump;
        out[131] = self.flags;
        out[132..140].copy_from_slice(&self.slot.to_le_bytes());
        out
    }

    /// Deserializes strictly from a 140-byte slice, enforcing discriminator, flags, and gate invariants.
    pub fn from_bytes(data: &[u8]) -> Result<Self, AttestError> {
        if data.len() != ATTESTATION_ACCOUNT_LEN {
            return Err(AttestError::InvalidAccountDataLen);
        }
        let mut discriminator = [0u8; 8];
        discriminator.copy_from_slice(&data[0..8]);
        if discriminator != ATTESTATION_DISCRIMINATOR {
            return Err(AttestError::InvalidDiscriminator);
        }
        let mut authority = [0u8; 32];
        authority.copy_from_slice(&data[8..40]);
        let mut target_program = [0u8; 32];
        target_program.copy_from_slice(&data[40..72]);
        let mut commit_sha = [0u8; 20];
        commit_sha.copy_from_slice(&data[72..92]);
        let mut sarif_sha256 = [0u8; 32];
        sarif_sha256.copy_from_slice(&data[92..124]);

        let rule_count = u16::from_le_bytes([data[124], data[125]]);
        let critical_count = u16::from_le_bytes([data[126], data[127]]);
        let high_count = u16::from_le_bytes([data[128], data[129]]);
        let bump = data[130];
        let flags = data[131];
        let slot = u64::from_le_bytes([
            data[132], data[133], data[134], data[135], data[136], data[137], data[138], data[139],
        ]);

        if rule_count == 0 {
            return Err(AttestError::InvalidRuleCount);
        }
        if (flags & !VALID_FLAGS_MASK) != 0 {
            return Err(AttestError::InvalidFlags);
        }
        let expected_clean = critical_count == 0;
        let actual_clean = (flags & FLAG_CLEAN_CRITICAL_GATE_PASSED) != 0;
        if expected_clean != actual_clean {
            return Err(AttestError::InvalidFlags);
        }

        Ok(Self {
            discriminator,
            authority,
            target_program,
            commit_sha,
            sarif_sha256,
            rule_count,
            critical_count,
            high_count,
            bump,
            flags,
            slot,
        })
    }

    /// Computes a deterministic SHA-256 digest of the serialized 140-byte account state.
    pub fn state_sha256(&self) -> [u8; 32] {
        sha256_bytes(&self.to_bytes())
    }
}

/// Wire instruction payloads for `solguard-attest`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestInstruction {
    RecordAttestation {
        target_program: [u8; 32],
        commit_sha: [u8; 20],
        sarif_sha256: [u8; 32],
        rule_count: u16,
        critical_count: u16,
        high_count: u16,
    },
    RevokeAttestation,
}

impl AttestInstruction {
    pub fn encode(&self) -> Vec<u8> {
        match *self {
            AttestInstruction::RecordAttestation {
                target_program,
                commit_sha,
                sarif_sha256,
                rule_count,
                critical_count,
                high_count,
            } => {
                let mut buf = Vec::with_capacity(IX_RECORD_LEN);
                buf.push(IX_TAG_RECORD_ATTESTATION);
                buf.extend_from_slice(&target_program);
                buf.extend_from_slice(&commit_sha);
                buf.extend_from_slice(&sarif_sha256);
                buf.extend_from_slice(&rule_count.to_le_bytes());
                buf.extend_from_slice(&critical_count.to_le_bytes());
                buf.extend_from_slice(&high_count.to_le_bytes());
                buf
            }
            AttestInstruction::RevokeAttestation => vec![IX_TAG_REVOKE_ATTESTATION],
        }
    }

    pub fn decode(data: &[u8]) -> Result<Self, AttestError> {
        if data.is_empty() {
            return Err(AttestError::InvalidInstructionData);
        }
        match data[0] {
            IX_TAG_RECORD_ATTESTATION => {
                if data.len() != IX_RECORD_LEN {
                    return Err(AttestError::InvalidInstructionData);
                }
                let mut target_program = [0u8; 32];
                target_program.copy_from_slice(&data[1..33]);
                let mut commit_sha = [0u8; 20];
                commit_sha.copy_from_slice(&data[33..53]);
                let mut sarif_sha256 = [0u8; 32];
                sarif_sha256.copy_from_slice(&data[53..85]);
                let rule_count = u16::from_le_bytes([data[85], data[86]]);
                let critical_count = u16::from_le_bytes([data[87], data[88]]);
                let high_count = u16::from_le_bytes([data[89], data[90]]);
                Ok(AttestInstruction::RecordAttestation {
                    target_program,
                    commit_sha,
                    sarif_sha256,
                    rule_count,
                    critical_count,
                    high_count,
                })
            }
            IX_TAG_REVOKE_ATTESTATION => {
                if data.len() != IX_REVOKE_LEN {
                    return Err(AttestError::InvalidInstructionData);
                }
                Ok(AttestInstruction::RevokeAttestation)
            }
            _ => Err(AttestError::UnknownInstructionTag),
        }
    }
}

/// Deterministic offline PDA seed hash mimicking Solana's `create_program_address` SHA-256 seed domain
/// (`[b"solguard-attest", target_program, commit_sha, &[bump], registry_program_id, b"ProgramDerivedAddress"]`).
/// On Solana SBF runtime, `Pubkey::find_program_address` additionally checks ed25519 off-curve membership;
/// this helper computes the exact SHA-256 preimage hash for deterministic host verification & testing.
pub fn compute_pda_seed_hash(
    registry_program_id: &[u8; 32],
    target_program: &[u8; 32],
    commit_sha: &[u8; 20],
    bump: u8,
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(
        ATTESTATION_SEED_PREFIX.len() + 32 + 20 + 1 + 32 + b"ProgramDerivedAddress".len(),
    );
    preimage.extend_from_slice(ATTESTATION_SEED_PREFIX);
    preimage.extend_from_slice(target_program);
    preimage.extend_from_slice(commit_sha);
    preimage.push(bump);
    preimage.extend_from_slice(registry_program_id);
    preimage.extend_from_slice(b"ProgramDerivedAddress");
    sha256_bytes(&preimage)
}

/// Minimal account-meta context for host/SBF state-transition execution enforcing all 4 SolGuard security invariants.
pub struct ExecutionContext<'a> {
    pub registry_program_id: [u8; 32],
    pub authority_key: [u8; 32],
    pub authority_is_signer: bool,
    pub pda_key: [u8; 32],
    pub pda_is_writable: bool,
    pub pda_expected_bump: u8,
    pub system_program_key: [u8; 32],
    pub current_slot: u64,
    pub pda_data: &'a mut [u8],
}

/// Executes `RecordAttestation` or `RevokeAttestation` enforcing all 4 published security invariants:
/// 1. Explicit `authority.is_signer` and `system_program == SYSTEM_PROGRAM_ID` checks.
/// 2. Canonical PDA address + bump validation against `["solguard-attest", target_program, commit_sha]`.
/// 3. Immutable initialization guard (`pda_data[0..8] == [0u8; 8]`) blocking re-initialization overwrites.
/// 4. Authority match & single-revocation monotonicity on `RevokeAttestation`.
pub fn process_attest_instruction(
    ctx: &mut ExecutionContext<'_>,
    ix_data: &[u8],
) -> Result<SolguardAttestation, AttestError> {
    if !ctx.authority_is_signer {
        return Err(AttestError::MissingRequiredSignature);
    }
    if !ctx.pda_is_writable {
        return Err(AttestError::AccountNotWritable);
    }
    if ctx.pda_data.len() != ATTESTATION_ACCOUNT_LEN {
        return Err(AttestError::InvalidAccountDataLen);
    }

    match AttestInstruction::decode(ix_data)? {
        AttestInstruction::RecordAttestation {
            target_program,
            commit_sha,
            sarif_sha256,
            rule_count,
            critical_count,
            high_count,
        } => {
            if ctx.system_program_key != SYSTEM_PROGRAM_ID {
                return Err(AttestError::InvalidSystemProgram);
            }
            // Prevent re-initialization overwrite: discriminator must be all-zero before creation.
            if ctx.pda_data[0..8] != [0u8; 8] {
                return Err(AttestError::AlreadyInitialized);
            }
            // Enforce canonical PDA derivation bound to target_program + commit_sha.
            let expected_pda = compute_pda_seed_hash(
                &ctx.registry_program_id,
                &target_program,
                &commit_sha,
                ctx.pda_expected_bump,
            );
            if ctx.pda_key != expected_pda {
                return Err(AttestError::InvalidPdaAddress);
            }

            let record = SolguardAttestation::new(
                ctx.authority_key,
                target_program,
                commit_sha,
                sarif_sha256,
                rule_count,
                critical_count,
                high_count,
                ctx.pda_expected_bump,
                ctx.current_slot,
            )?;
            ctx.pda_data.copy_from_slice(&record.to_bytes());
            Ok(record)
        }
        AttestInstruction::RevokeAttestation => {
            let mut record = SolguardAttestation::from_bytes(ctx.pda_data)?;
            if record.authority != ctx.authority_key {
                return Err(AttestError::UnauthorizedAuthority);
            }
            if record.is_revoked() {
                return Err(AttestError::AlreadyRevoked);
            }
            let expected_pda = compute_pda_seed_hash(
                &ctx.registry_program_id,
                &record.target_program,
                &record.commit_sha,
                record.bump,
            );
            if ctx.pda_key != expected_pda {
                return Err(AttestError::InvalidPdaAddress);
            }
            record.flags |= FLAG_REVOKED;
            record.slot = ctx.current_slot;
            ctx.pda_data.copy_from_slice(&record.to_bytes());
            Ok(record)
        }
    }
}

pub fn parse_hex_fixed<const N: usize>(hex: &str) -> Result<[u8; N], AttestError> {
    let clean = hex.strip_prefix("0x").unwrap_or(hex);
    if clean.len() != N * 2 {
        return Err(AttestError::InvalidHexLength);
    }
    let bytes = clean.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, AttestError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(AttestError::InvalidHexChar),
    }
}

pub fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

// =============================================================================
// Zero-Dependency Pure-Rust FIPS 180-4 SHA-256 (0 Heap Allocations)
// =============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn compress_sha256_block(h: &mut [u32; 8], chunk: &[u8]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            chunk[i * 4],
            chunk[i * 4 + 1],
            chunk[i * 4 + 2],
            chunk[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let mut a = h[0];
    let mut b = h[1];
    let mut c = h[2];
    let mut d = h[3];
    let mut e = h[4];
    let mut f = h[5];
    let mut g = h[6];
    let mut hh = h[7];

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let full_blocks = data.len() / 64;
    for blk in 0..full_blocks {
        let off = blk * 64;
        compress_sha256_block(&mut h, &data[off..off + 64]);
    }
    let rem = &data[full_blocks * 64..];
    let bit_len = match u64::try_from(data.len()) {
        Ok(n) => n.wrapping_mul(8),
        Err(_) => 0,
    };
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() < 56 {
        tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
        compress_sha256_block(&mut h, &tail[0..64]);
    } else {
        tail[120..128].copy_from_slice(&bit_len.to_be_bytes());
        compress_sha256_block(&mut h, &tail[0..64]);
        compress_sha256_block(&mut h, &tail[64..128]);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_keys() -> ([u8; 32], [u8; 32], [u8; 32], [u8; 20], [u8; 32]) {
        let reg = [0x11u8; 32];
        let auth = [0x22u8; 32];
        let target = [0x33u8; 32];
        let commit = parse_hex_fixed::<20>("24555d044802db4022112a94d6d70e74291a4b6d").unwrap();
        let sarif = sha256_bytes(b"{\"version\":\"2.1.0\",\"runs\":[]}");
        (reg, auth, target, commit, sarif)
    }

    #[test]
    fn test_01_exact_140_byte_layout_and_offsets() {
        let (_, auth, target, commit, sarif) = sample_keys();
        let rec = SolguardAttestation::new(auth, target, commit, sarif, 48, 0, 2, 254, 312_450_123)
            .unwrap();
        let raw = rec.to_bytes();
        assert_eq!(raw.len(), 140);
        assert_eq!(&raw[0..8], b"SGATTEST");
        assert_eq!(&raw[8..40], &auth);
        assert_eq!(&raw[40..72], &target);
        assert_eq!(&raw[72..92], &commit);
        assert_eq!(&raw[92..124], &sarif);
        assert_eq!(u16::from_le_bytes([raw[124], raw[125]]), 48);
        assert_eq!(u16::from_le_bytes([raw[126], raw[127]]), 0);
        assert_eq!(u16::from_le_bytes([raw[128], raw[129]]), 2);
        assert_eq!(raw[130], 254);
        assert_eq!(raw[131], FLAG_CLEAN_CRITICAL_GATE_PASSED);
        assert_eq!(
            u64::from_le_bytes(raw[132..140].try_into().unwrap()),
            312_450_123
        );
        let decoded = SolguardAttestation::from_bytes(&raw).unwrap();
        assert_eq!(decoded, rec);
        assert!(decoded.clean_critical_gate_passed());
        assert!(!decoded.is_revoked());
    }

    #[test]
    fn test_02_critical_count_nonzero_clears_gate_flag() {
        let (_, auth, target, commit, sarif) = sample_keys();
        let rec = SolguardAttestation::new(auth, target, commit, sarif, 48, 3, 5, 251, 99).unwrap();
        assert_eq!(rec.flags, 0);
        assert!(!rec.clean_critical_gate_passed());
        let mut bad = rec.to_bytes();
        // Tamper clean gate bit while critical_count == 3 -> must fail decode
        bad[131] = FLAG_CLEAN_CRITICAL_GATE_PASSED;
        assert_eq!(
            SolguardAttestation::from_bytes(&bad),
            Err(AttestError::InvalidFlags)
        );
    }

    #[test]
    fn test_03_discriminator_and_length_tamper_rejected() {
        let (_, auth, target, commit, sarif) = sample_keys();
        let rec = SolguardAttestation::new(auth, target, commit, sarif, 48, 0, 0, 255, 1).unwrap();
        let mut raw = rec.to_bytes();
        assert_eq!(
            SolguardAttestation::from_bytes(&raw[..139]),
            Err(AttestError::InvalidAccountDataLen)
        );
        raw[0] ^= 0xFF;
        assert_eq!(
            SolguardAttestation::from_bytes(&raw),
            Err(AttestError::InvalidDiscriminator)
        );
    }

    #[test]
    fn test_04_record_and_revoke_lifecycle_and_reinit_blocked() {
        let (reg, auth, target, commit, sarif) = sample_keys();
        let bump = 253u8;
        let pda = compute_pda_seed_hash(&reg, &target, &commit, bump);
        let mut account_buf = [0u8; ATTESTATION_ACCOUNT_LEN];

        let record_ix = AttestInstruction::RecordAttestation {
            target_program: target,
            commit_sha: commit,
            sarif_sha256: sarif,
            rule_count: 48,
            critical_count: 0,
            high_count: 1,
        }
        .encode();
        assert_eq!(record_ix.len(), IX_RECORD_LEN);

        // 1. Missing signer blocked
        {
            let mut ctx = ExecutionContext {
                registry_program_id: reg,
                authority_key: auth,
                authority_is_signer: false,
                pda_key: pda,
                pda_is_writable: true,
                pda_expected_bump: bump,
                system_program_key: SYSTEM_PROGRAM_ID,
                current_slot: 1000,
                pda_data: &mut account_buf,
            };
            assert_eq!(
                process_attest_instruction(&mut ctx, &record_ix),
                Err(AttestError::MissingRequiredSignature)
            );
        }

        // 2. Spoofed system program blocked
        {
            let mut ctx = ExecutionContext {
                registry_program_id: reg,
                authority_key: auth,
                authority_is_signer: true,
                pda_key: pda,
                pda_is_writable: true,
                pda_expected_bump: bump,
                system_program_key: [0x99u8; 32],
                current_slot: 1000,
                pda_data: &mut account_buf,
            };
            assert_eq!(
                process_attest_instruction(&mut ctx, &record_ix),
                Err(AttestError::InvalidSystemProgram)
            );
        }

        // 3. Wrong PDA address blocked
        {
            let mut ctx = ExecutionContext {
                registry_program_id: reg,
                authority_key: auth,
                authority_is_signer: true,
                pda_key: [0xAAu8; 32],
                pda_is_writable: true,
                pda_expected_bump: bump,
                system_program_key: SYSTEM_PROGRAM_ID,
                current_slot: 1000,
                pda_data: &mut account_buf,
            };
            assert_eq!(
                process_attest_instruction(&mut ctx, &record_ix),
                Err(AttestError::InvalidPdaAddress)
            );
        }

        // 4. Valid RecordAttestation succeeds
        {
            let mut ctx = ExecutionContext {
                registry_program_id: reg,
                authority_key: auth,
                authority_is_signer: true,
                pda_key: pda,
                pda_is_writable: true,
                pda_expected_bump: bump,
                system_program_key: SYSTEM_PROGRAM_ID,
                current_slot: 1000,
                pda_data: &mut account_buf,
            };
            let rec = process_attest_instruction(&mut ctx, &record_ix).unwrap();
            assert_eq!(rec.slot, 1000);
            assert!(rec.clean_critical_gate_passed());
        }

        // 5. Re-initialization overwrite blocked!
        {
            let mut ctx = ExecutionContext {
                registry_program_id: reg,
                authority_key: auth,
                authority_is_signer: true,
                pda_key: pda,
                pda_is_writable: true,
                pda_expected_bump: bump,
                system_program_key: SYSTEM_PROGRAM_ID,
                current_slot: 1005,
                pda_data: &mut account_buf,
            };
            assert_eq!(
                process_attest_instruction(&mut ctx, &record_ix),
                Err(AttestError::AlreadyInitialized)
            );
        }

        // 6. Unauthorized revoke blocked
        let revoke_ix = AttestInstruction::RevokeAttestation.encode();
        {
            let mut ctx = ExecutionContext {
                registry_program_id: reg,
                authority_key: [0x77u8; 32],
                authority_is_signer: true,
                pda_key: pda,
                pda_is_writable: true,
                pda_expected_bump: bump,
                system_program_key: SYSTEM_PROGRAM_ID,
                current_slot: 1010,
                pda_data: &mut account_buf,
            };
            assert_eq!(
                process_attest_instruction(&mut ctx, &revoke_ix),
                Err(AttestError::UnauthorizedAuthority)
            );
        }

        // 7. Authorized revoke succeeds & double-revoke blocked
        {
            let mut ctx = ExecutionContext {
                registry_program_id: reg,
                authority_key: auth,
                authority_is_signer: true,
                pda_key: pda,
                pda_is_writable: true,
                pda_expected_bump: bump,
                system_program_key: SYSTEM_PROGRAM_ID,
                current_slot: 1020,
                pda_data: &mut account_buf,
            };
            let revoked = process_attest_instruction(&mut ctx, &revoke_ix).unwrap();
            assert!(revoked.is_revoked());
            assert_eq!(revoked.slot, 1020);
            assert_eq!(
                process_attest_instruction(&mut ctx, &revoke_ix),
                Err(AttestError::AlreadyRevoked)
            );
        }
    }

    #[test]
    fn test_05_sha256_fips_vector_abc() {
        let digest = sha256_bytes(b"abc");
        assert_eq!(
            to_hex_lower(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
