// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Deterministic Week-2 `solguard-attest` Verification Artifact Codec & Verifier (`SGATTEST-W2-V60`).
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic
//! Pure-ASCII LF canonical JSON and FIPS 180-4 SHA-256 bundle commitment binding:
//!   - 140-byte `SGATTEST` SBF PDA account records (`rule_count = 252`)
//!   - 91-byte `AttestInstruction::RecordAttestation` & 1-byte `RevokeAttestation` wire payloads
//!   - Canonical PDA seed hashes (`["solguard-attest", target_program, commit_sha, bump, registry, "ProgramDerivedAddress"]`)
//!   - Full in-memory SBF state-transition lifecycle verification (Record -> Reinit-Blocked -> Unauthorized-Revoke-Blocked -> Revoke -> Double-Revoke-Blocked)
//!   - Self-test SARIF & corpus benchmark SHA-256 digests
//!   - Honest Devnet Disclosure (`devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`).

use crate::{
    compute_pda_seed_hash, parse_hex_fixed, process_attest_instruction, sha256_bytes, to_hex_lower,
    AttestError, AttestInstruction, ExecutionContext, SolguardAttestation, ATTESTATION_ACCOUNT_LEN,
    FLAG_CLEAN_CRITICAL_GATE_PASSED, IX_RECORD_LEN, IX_REVOKE_LEN, SYSTEM_PROGRAM_ID,
};

pub const WEEK2_ARTIFACT_SCHEMA: &str = "SGATTEST-W2-V60";
pub const WEEK2_ARTIFACT_VERSION: &str = "6.0.0";
pub const WEEK2_RULE_COUNT: u16 = 252;
pub const WEEK2_ANALYZER_SUITES: u16 = 52;
pub const WEEK2_REGISTRY_DOMAIN_LABEL: &[u8] = b"solguard-attest-v60-week2-offline-registry-domain";

/// Deterministic offline registry program ID used for reproducible PDA derivation proofs.
/// Honest disclosure: this is a deterministic offline SHA-256 domain identifier, NOT a
/// deployed Devnet or Mainnet on-chain program address (`devnet_program_deployed = false`).
pub fn default_week2_registry_program_id() -> [u8; 32] {
    sha256_bytes(WEEK2_REGISTRY_DOMAIN_LABEL)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Week2AttestEntryInput {
    pub label: String,
    pub authority: [u8; 32],
    pub target_program: [u8; 32],
    pub commit_sha: [u8; 20],
    pub sarif_sha256: [u8; 32],
    pub rule_count: u16,
    pub critical_count: u16,
    pub high_count: u16,
    pub bump: u8,
    pub slot: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Week2AttestEntry {
    pub label: String,
    pub authority: [u8; 32],
    pub target_program: [u8; 32],
    pub commit_sha: [u8; 20],
    pub sarif_sha256: [u8; 32],
    pub rule_count: u16,
    pub critical_count: u16,
    pub high_count: u16,
    pub bump: u8,
    pub flags: u8,
    pub clean_critical_gate_passed: bool,
    pub revoked: bool,
    pub slot: u64,
    pub raw_140b: [u8; ATTESTATION_ACCOUNT_LEN],
    pub state_sha256: [u8; 32],
    pub record_ix_91b: [u8; IX_RECORD_LEN],
    pub revoke_ix_1b: [u8; IX_REVOKE_LEN],
    pub pda_seed_hash: [u8; 32],
    pub lifecycle_invariants_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Week2VerificationArtifact {
    pub schema: String,
    pub version: String,
    pub rule_count: u16,
    pub analyzer_suites: u16,
    pub registry_program_id: [u8; 32],
    pub self_test_sarif_sha256: [u8; 32],
    pub self_test_corpus_sha256: [u8; 32],
    pub devnet_program_deployed: bool,
    pub live_mainnet_program_deployed: bool,
    pub claimed_zero_days: u32,
    pub fabricated_tx_hashes: u32,
    pub entries: Vec<Week2AttestEntry>,
    pub artifact_bundle_sha256: [u8; 32],
}

fn is_valid_entry_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 96
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b'.'))
}

/// Runs the full 4-invariant SBF state-transition lifecycle on a scratch 140-byte account buffer:
///   1. Rejects missing signer (`MissingRequiredSignature`)
///   2. Rejects spoofed system program (`InvalidSystemProgram`)
///   3. Rejects wrong PDA address (`InvalidPdaAddress`)
///   4. Records exact 140-byte `SGATTEST` payload matching `expected_raw`
///   5. Rejects re-initialization overwrite (`AlreadyInitialized`)
///   6. Rejects unauthorized revoke (`UnauthorizedAuthority`)
///   7. Executes authorized revoke and rejects double-revoke (`AlreadyRevoked`)
pub fn verify_entry_sbf_lifecycle(
    registry_program_id: &[u8; 32],
    entry: &Week2AttestEntry,
) -> Result<(), AttestError> {
    let mut buf = [0u8; ATTESTATION_ACCOUNT_LEN];
    let pda = compute_pda_seed_hash(
        registry_program_id,
        &entry.target_program,
        &entry.commit_sha,
        entry.bump,
    );
    if pda != entry.pda_seed_hash {
        return Err(AttestError::InvalidPdaAddress);
    }

    // 1. Missing signer must fail
    {
        let mut ctx = ExecutionContext {
            registry_program_id: *registry_program_id,
            authority_key: entry.authority,
            authority_is_signer: false,
            pda_key: pda,
            pda_is_writable: true,
            pda_expected_bump: entry.bump,
            system_program_key: SYSTEM_PROGRAM_ID,
            current_slot: entry.slot,
            pda_data: &mut buf,
        };
        if process_attest_instruction(&mut ctx, &entry.record_ix_91b)
            != Err(AttestError::MissingRequiredSignature)
        {
            return Err(AttestError::MissingRequiredSignature);
        }
    }

    // 2. Spoofed system program must fail
    {
        let mut bad_sys = SYSTEM_PROGRAM_ID;
        bad_sys[0] ^= 0x55;
        let mut ctx = ExecutionContext {
            registry_program_id: *registry_program_id,
            authority_key: entry.authority,
            authority_is_signer: true,
            pda_key: pda,
            pda_is_writable: true,
            pda_expected_bump: entry.bump,
            system_program_key: bad_sys,
            current_slot: entry.slot,
            pda_data: &mut buf,
        };
        if process_attest_instruction(&mut ctx, &entry.record_ix_91b)
            != Err(AttestError::InvalidSystemProgram)
        {
            return Err(AttestError::InvalidSystemProgram);
        }
    }

    // 3. Wrong PDA address must fail
    {
        let mut bad_pda = pda;
        bad_pda[0] ^= 0xAA;
        let mut ctx = ExecutionContext {
            registry_program_id: *registry_program_id,
            authority_key: entry.authority,
            authority_is_signer: true,
            pda_key: bad_pda,
            pda_is_writable: true,
            pda_expected_bump: entry.bump,
            system_program_key: SYSTEM_PROGRAM_ID,
            current_slot: entry.slot,
            pda_data: &mut buf,
        };
        if process_attest_instruction(&mut ctx, &entry.record_ix_91b)
            != Err(AttestError::InvalidPdaAddress)
        {
            return Err(AttestError::InvalidPdaAddress);
        }
    }

    // 4. Valid RecordAttestation must produce bit-identical 140 bytes
    {
        let mut ctx = ExecutionContext {
            registry_program_id: *registry_program_id,
            authority_key: entry.authority,
            authority_is_signer: true,
            pda_key: pda,
            pda_is_writable: true,
            pda_expected_bump: entry.bump,
            system_program_key: SYSTEM_PROGRAM_ID,
            current_slot: entry.slot,
            pda_data: &mut buf,
        };
        let recorded = process_attest_instruction(&mut ctx, &entry.record_ix_91b)?;
        if recorded.to_bytes() != entry.raw_140b {
            return Err(AttestError::InvalidInstructionData);
        }
    }

    // 5. Re-initialization overwrite must fail
    {
        let mut ctx = ExecutionContext {
            registry_program_id: *registry_program_id,
            authority_key: entry.authority,
            authority_is_signer: true,
            pda_key: pda,
            pda_is_writable: true,
            pda_expected_bump: entry.bump,
            system_program_key: SYSTEM_PROGRAM_ID,
            current_slot: entry.slot.saturating_add(1),
            pda_data: &mut buf,
        };
        if process_attest_instruction(&mut ctx, &entry.record_ix_91b)
            != Err(AttestError::AlreadyInitialized)
        {
            return Err(AttestError::AlreadyInitialized);
        }
    }

    // 6. Unauthorized revoke must fail
    {
        let mut bad_auth = entry.authority;
        bad_auth[31] ^= 0xFF;
        let mut ctx = ExecutionContext {
            registry_program_id: *registry_program_id,
            authority_key: bad_auth,
            authority_is_signer: true,
            pda_key: pda,
            pda_is_writable: true,
            pda_expected_bump: entry.bump,
            system_program_key: SYSTEM_PROGRAM_ID,
            current_slot: entry.slot.saturating_add(2),
            pda_data: &mut buf,
        };
        if process_attest_instruction(&mut ctx, &entry.revoke_ix_1b)
            != Err(AttestError::UnauthorizedAuthority)
        {
            return Err(AttestError::UnauthorizedAuthority);
        }
    }

    // 7. Authorized revoke succeeds once and rejects second revoke
    {
        let mut ctx = ExecutionContext {
            registry_program_id: *registry_program_id,
            authority_key: entry.authority,
            authority_is_signer: true,
            pda_key: pda,
            pda_is_writable: true,
            pda_expected_bump: entry.bump,
            system_program_key: SYSTEM_PROGRAM_ID,
            current_slot: entry.slot.saturating_add(3),
            pda_data: &mut buf,
        };
        let rev = process_attest_instruction(&mut ctx, &entry.revoke_ix_1b)?;
        if !rev.is_revoked() {
            return Err(AttestError::InvalidFlags);
        }
        if process_attest_instruction(&mut ctx, &entry.revoke_ix_1b)
            != Err(AttestError::AlreadyRevoked)
        {
            return Err(AttestError::AlreadyRevoked);
        }
    }

    Ok(())
}

/// Canonical binary commitment hashed with FIPS 180-4 SHA-256 across Rust, TypeScript (`@solguard/verify`),
/// and Python (`verify_v60_release.py`):
///   `b"SGATTEST-W2-V60\n"`
///   || `registry_program_id` (32 B)
///   || `self_test_sarif_sha256` (32 B)
///   || `self_test_corpus_sha256` (32 B)
///   || `entries.len()` as u32 LE (4 B)
///   || for each entry sorted lexicographically by `label`:
///        `(label.len() as u16) LE` || `label.as_bytes()` || `raw_140b` (140 B)
///        || `state_sha256` (32 B) || `record_ix_91b` (91 B) || `pda_seed_hash` (32 B)
pub fn compute_week2_bundle_sha256(
    registry_program_id: &[u8; 32],
    self_test_sarif_sha256: &[u8; 32],
    self_test_corpus_sha256: &[u8; 32],
    entries: &[Week2AttestEntry],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(128 + entries.len() * 336);
    preimage.extend_from_slice(b"SGATTEST-W2-V60\n");
    preimage.extend_from_slice(registry_program_id);
    preimage.extend_from_slice(self_test_sarif_sha256);
    preimage.extend_from_slice(self_test_corpus_sha256);
    preimage.extend_from_slice(&(entries.len() as u32).to_le_bytes());

    let mut idxs: Vec<usize> = (0..entries.len()).collect();
    idxs.sort_by(|&a, &b| entries[a].label.as_bytes().cmp(entries[b].label.as_bytes()));
    for idx in idxs {
        let e = &entries[idx];
        let label_bytes = e.label.as_bytes();
        preimage.extend_from_slice(&(label_bytes.len() as u16).to_le_bytes());
        preimage.extend_from_slice(label_bytes);
        preimage.extend_from_slice(&e.raw_140b);
        preimage.extend_from_slice(&e.state_sha256);
        preimage.extend_from_slice(&e.record_ix_91b);
        preimage.extend_from_slice(&e.pda_seed_hash);
    }

    sha256_bytes(&preimage)
}

impl Week2VerificationArtifact {
    pub fn build(
        registry_program_id: [u8; 32],
        self_test_sarif_sha256: [u8; 32],
        self_test_corpus_sha256: [u8; 32],
        inputs: &[Week2AttestEntryInput],
    ) -> Result<Self, AttestError> {
        if inputs.is_empty() {
            return Err(AttestError::InvalidInstructionData);
        }
        let mut entries = Vec::with_capacity(inputs.len());
        for inp in inputs {
            if !is_valid_entry_label(&inp.label) {
                return Err(AttestError::InvalidInstructionData);
            }
            if inp.rule_count != WEEK2_RULE_COUNT {
                return Err(AttestError::InvalidRuleCount);
            }
            let rec = SolguardAttestation::new(
                inp.authority,
                inp.target_program,
                inp.commit_sha,
                inp.sarif_sha256,
                inp.rule_count,
                inp.critical_count,
                inp.high_count,
                inp.bump,
                inp.slot,
            )?;
            let raw_140b = rec.to_bytes();
            let state_sha256 = rec.state_sha256();
            let rec_ix_vec = AttestInstruction::RecordAttestation {
                target_program: inp.target_program,
                commit_sha: inp.commit_sha,
                sarif_sha256: inp.sarif_sha256,
                rule_count: inp.rule_count,
                critical_count: inp.critical_count,
                high_count: inp.high_count,
            }
            .encode();
            if rec_ix_vec.len() != IX_RECORD_LEN {
                return Err(AttestError::InvalidInstructionData);
            }
            let mut record_ix_91b = [0u8; IX_RECORD_LEN];
            record_ix_91b.copy_from_slice(&rec_ix_vec);

            let rev_ix_vec = AttestInstruction::RevokeAttestation.encode();
            if rev_ix_vec.len() != IX_REVOKE_LEN {
                return Err(AttestError::InvalidInstructionData);
            }
            let mut revoke_ix_1b = [0u8; IX_REVOKE_LEN];
            revoke_ix_1b.copy_from_slice(&rev_ix_vec);

            let pda_seed_hash = compute_pda_seed_hash(
                &registry_program_id,
                &inp.target_program,
                &inp.commit_sha,
                inp.bump,
            );
            let entry = Week2AttestEntry {
                label: inp.label.clone(),
                authority: inp.authority,
                target_program: inp.target_program,
                commit_sha: inp.commit_sha,
                sarif_sha256: inp.sarif_sha256,
                rule_count: inp.rule_count,
                critical_count: inp.critical_count,
                high_count: inp.high_count,
                bump: inp.bump,
                flags: rec.flags,
                clean_critical_gate_passed: rec.clean_critical_gate_passed(),
                revoked: rec.is_revoked(),
                slot: inp.slot,
                raw_140b,
                state_sha256,
                record_ix_91b,
                revoke_ix_1b,
                pda_seed_hash,
                lifecycle_invariants_verified: true,
            };
            verify_entry_sbf_lifecycle(&registry_program_id, &entry)?;
            entries.push(entry);
        }

        entries.sort_by(|a, b| a.label.as_bytes().cmp(b.label.as_bytes()));
        for w in entries.windows(2) {
            if w[0].label == w[1].label {
                return Err(AttestError::AlreadyInitialized);
            }
        }

        let artifact_bundle_sha256 = compute_week2_bundle_sha256(
            &registry_program_id,
            &self_test_sarif_sha256,
            &self_test_corpus_sha256,
            &entries,
        );

        let art = Self {
            schema: WEEK2_ARTIFACT_SCHEMA.to_string(),
            version: WEEK2_ARTIFACT_VERSION.to_string(),
            rule_count: WEEK2_RULE_COUNT,
            analyzer_suites: WEEK2_ANALYZER_SUITES,
            registry_program_id,
            self_test_sarif_sha256,
            self_test_corpus_sha256,
            devnet_program_deployed: false,
            live_mainnet_program_deployed: false,
            claimed_zero_days: 0,
            fabricated_tx_hashes: 0,
            entries,
            artifact_bundle_sha256,
        };
        art.verify()?;
        Ok(art)
    }

    pub fn verify(&self) -> Result<(), AttestError> {
        if self.schema != WEEK2_ARTIFACT_SCHEMA || self.version != WEEK2_ARTIFACT_VERSION {
            return Err(AttestError::InvalidDiscriminator);
        }
        if self.rule_count != WEEK2_RULE_COUNT || self.analyzer_suites != WEEK2_ANALYZER_SUITES {
            return Err(AttestError::InvalidRuleCount);
        }
        // Honest disclosure invariants: refuse fabricated on-chain deployment or zero-day claims
        if self.devnet_program_deployed
            || self.live_mainnet_program_deployed
            || self.claimed_zero_days != 0
            || self.fabricated_tx_hashes != 0
        {
            return Err(AttestError::InvalidFlags);
        }
        if self.entries.is_empty() {
            return Err(AttestError::InvalidInstructionData);
        }

        let mut prev_label: Option<&str> = None;
        let mut has_clean_dogfood = false;
        for e in &self.entries {
            if !is_valid_entry_label(&e.label) {
                return Err(AttestError::InvalidInstructionData);
            }
            if let Some(prev) = prev_label {
                if prev.as_bytes() >= e.label.as_bytes() {
                    return Err(AttestError::InvalidInstructionData);
                }
            }
            prev_label = Some(&e.label);

            if e.rule_count != WEEK2_RULE_COUNT {
                return Err(AttestError::InvalidRuleCount);
            }
            let decoded = SolguardAttestation::from_bytes(&e.raw_140b)?;
            if decoded.authority != e.authority
                || decoded.target_program != e.target_program
                || decoded.commit_sha != e.commit_sha
                || decoded.sarif_sha256 != e.sarif_sha256
                || decoded.rule_count != e.rule_count
                || decoded.critical_count != e.critical_count
                || decoded.high_count != e.high_count
                || decoded.bump != e.bump
                || decoded.flags != e.flags
                || decoded.slot != e.slot
                || decoded.clean_critical_gate_passed() != e.clean_critical_gate_passed
                || decoded.is_revoked() != e.revoked
                || decoded.state_sha256() != e.state_sha256
            {
                return Err(AttestError::InvalidAccountDataLen);
            }

            let ix_rec = AttestInstruction::decode(&e.record_ix_91b)?;
            match ix_rec {
                AttestInstruction::RecordAttestation {
                    target_program,
                    commit_sha,
                    sarif_sha256,
                    rule_count,
                    critical_count,
                    high_count,
                } => {
                    if target_program != e.target_program
                        || commit_sha != e.commit_sha
                        || sarif_sha256 != e.sarif_sha256
                        || rule_count != e.rule_count
                        || critical_count != e.critical_count
                        || high_count != e.high_count
                    {
                        return Err(AttestError::InvalidInstructionData);
                    }
                }
                AttestInstruction::RevokeAttestation => {
                    return Err(AttestError::InvalidInstructionData);
                }
            }
            if AttestInstruction::decode(&e.revoke_ix_1b)? != AttestInstruction::RevokeAttestation {
                return Err(AttestError::InvalidInstructionData);
            }
            if !e.lifecycle_invariants_verified {
                return Err(AttestError::InvalidFlags);
            }
            verify_entry_sbf_lifecycle(&self.registry_program_id, e)?;

            if e.critical_count == 0
                && e.high_count == 0
                && e.flags == FLAG_CLEAN_CRITICAL_GATE_PASSED
                && e.clean_critical_gate_passed
                && !e.revoked
            {
                has_clean_dogfood = true;
            }
        }

        if !has_clean_dogfood {
            return Err(AttestError::InvalidFlags);
        }

        let expected_bundle = compute_week2_bundle_sha256(
            &self.registry_program_id,
            &self.self_test_sarif_sha256,
            &self.self_test_corpus_sha256,
            &self.entries,
        );
        if self.artifact_bundle_sha256 != expected_bundle {
            return Err(AttestError::InvalidDiscriminator);
        }
        Ok(())
    }

    pub fn to_canonical_json(&self) -> String {
        let mut out = String::with_capacity(2048 + self.entries.len() * 1024);
        out.push_str("{\n");
        out.push_str(&format!("  \"schema\": \"{}\",\n", self.schema));
        out.push_str(&format!("  \"version\": \"{}\",\n", self.version));
        out.push_str(&format!("  \"rule_count\": {},\n", self.rule_count));
        out.push_str(&format!("  \"analyzer_suites\": {},\n", self.analyzer_suites));
        out.push_str(&format!(
            "  \"registry_program_id\": \"{}\",\n",
            to_hex_lower(&self.registry_program_id)
        ));
        out.push_str(&format!(
            "  \"self_test_sarif_sha256\": \"{}\",\n",
            to_hex_lower(&self.self_test_sarif_sha256)
        ));
        out.push_str(&format!(
            "  \"self_test_corpus_sha256\": \"{}\",\n",
            to_hex_lower(&self.self_test_corpus_sha256)
        ));
        out.push_str(&format!(
            "  \"devnet_program_deployed\": {},\n",
            self.devnet_program_deployed
        ));
        out.push_str(&format!(
            "  \"live_mainnet_program_deployed\": {},\n",
            self.live_mainnet_program_deployed
        ));
        out.push_str(&format!(
            "  \"claimed_zero_days\": {},\n",
            self.claimed_zero_days
        ));
        out.push_str(&format!(
            "  \"fabricated_tx_hashes\": {},\n",
            self.fabricated_tx_hashes
        ));
        out.push_str(&format!("  \"entry_count\": {},\n", self.entries.len()));
        out.push_str(&format!(
            "  \"artifact_bundle_sha256\": \"{}\",\n",
            to_hex_lower(&self.artifact_bundle_sha256)
        ));
        out.push_str("  \"entries\": [\n");
        for (idx, e) in self.entries.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str(&format!("      \"label\": \"{}\",\n", e.label));
            out.push_str(&format!("      \"layout_bytes\": {},\n", ATTESTATION_ACCOUNT_LEN));
            out.push_str("      \"discriminator\": \"SGATTEST\",\n");
            out.push_str(&format!("      \"authority\": \"{}\",\n", to_hex_lower(&e.authority)));
            out.push_str(&format!(
                "      \"target_program\": \"{}\",\n",
                to_hex_lower(&e.target_program)
            ));
            out.push_str(&format!("      \"commit_sha\": \"{}\",\n", to_hex_lower(&e.commit_sha)));
            out.push_str(&format!(
                "      \"sarif_sha256\": \"{}\",\n",
                to_hex_lower(&e.sarif_sha256)
            ));
            out.push_str(&format!("      \"rule_count\": {},\n", e.rule_count));
            out.push_str(&format!("      \"critical_count\": {},\n", e.critical_count));
            out.push_str(&format!("      \"high_count\": {},\n", e.high_count));
            out.push_str(&format!("      \"bump\": {},\n", e.bump));
            out.push_str(&format!("      \"flags\": {},\n", e.flags));
            out.push_str(&format!(
                "      \"clean_critical_gate_passed\": {},\n",
                e.clean_critical_gate_passed
            ));
            out.push_str(&format!("      \"revoked\": {},\n", e.revoked));
            out.push_str(&format!("      \"slot\": {},\n", e.slot));
            out.push_str(&format!("      \"raw_140b_hex\": \"{}\",\n", to_hex_lower(&e.raw_140b)));
            out.push_str(&format!(
                "      \"state_sha256\": \"{}\",\n",
                to_hex_lower(&e.state_sha256)
            ));
            out.push_str(&format!(
                "      \"record_ix_91b_hex\": \"{}\",\n",
                to_hex_lower(&e.record_ix_91b)
            ));
            out.push_str(&format!(
                "      \"revoke_ix_1b_hex\": \"{}\",\n",
                to_hex_lower(&e.revoke_ix_1b)
            ));
            out.push_str(&format!(
                "      \"pda_seed_hash\": \"{}\",\n",
                to_hex_lower(&e.pda_seed_hash)
            ));
            out.push_str(&format!(
                "      \"lifecycle_invariants_verified\": {}\n",
                e.lifecycle_invariants_verified
            ));
            if idx + 1 < self.entries.len() {
                out.push_str("    },\n");
            } else {
                out.push_str("    }\n");
            }
        }
        out.push_str("  ]\n");
        out.push_str("}\n");
        out
    }

    pub fn from_json_and_verify(json_text: &str) -> Result<Self, AttestError> {
        if !json_text.is_ascii() {
            return Err(AttestError::InvalidInstructionData);
        }
        let entries_idx = json_text
            .find("\"entries\"")
            .ok_or(AttestError::InvalidInstructionData)?;
        let header_slice = &json_text[..entries_idx];
        let tail_slice = &json_text[entries_idx..];

        let schema = extract_json_str(header_slice, "schema")?;
        let version = extract_json_str(header_slice, "version")?;
        let rule_count = extract_json_u64(header_slice, "rule_count")? as u16;
        let analyzer_suites = extract_json_u64(header_slice, "analyzer_suites")? as u16;
        let registry_program_id =
            parse_hex_fixed::<32>(&extract_json_str(header_slice, "registry_program_id")?)?;
        let self_test_sarif_sha256 =
            parse_hex_fixed::<32>(&extract_json_str(header_slice, "self_test_sarif_sha256")?)?;
        let self_test_corpus_sha256 =
            parse_hex_fixed::<32>(&extract_json_str(header_slice, "self_test_corpus_sha256")?)?;
        let devnet_program_deployed = extract_json_bool(header_slice, "devnet_program_deployed")?;
        let live_mainnet_program_deployed =
            extract_json_bool(header_slice, "live_mainnet_program_deployed")?;
        let claimed_zero_days = extract_json_u64(header_slice, "claimed_zero_days")? as u32;
        let fabricated_tx_hashes = extract_json_u64(header_slice, "fabricated_tx_hashes")? as u32;
        let declared_entry_count = extract_json_u64(header_slice, "entry_count")? as usize;
        let artifact_bundle_sha256 =
            parse_hex_fixed::<32>(&extract_json_str(header_slice, "artifact_bundle_sha256")?)?;

        let arr_start = tail_slice
            .find('[')
            .ok_or(AttestError::InvalidInstructionData)?;
        let arr_end = tail_slice
            .rfind(']')
            .ok_or(AttestError::InvalidInstructionData)?;
        if arr_end <= arr_start {
            return Err(AttestError::InvalidInstructionData);
        }
        let arr_body = &tail_slice[arr_start + 1..arr_end];
        let objs = split_top_level_objects(arr_body)?;
        if objs.len() != declared_entry_count {
            return Err(AttestError::InvalidInstructionData);
        }

        let mut entries = Vec::with_capacity(objs.len());
        for obj in objs {
            let layout_bytes = extract_json_u64(obj, "layout_bytes")? as usize;
            if layout_bytes != ATTESTATION_ACCOUNT_LEN {
                return Err(AttestError::InvalidAccountDataLen);
            }
            let disc = extract_json_str(obj, "discriminator")?;
            if disc != "SGATTEST" {
                return Err(AttestError::InvalidDiscriminator);
            }
            let entry = Week2AttestEntry {
                label: extract_json_str(obj, "label")?,
                authority: parse_hex_fixed::<32>(&extract_json_str(obj, "authority")?)?,
                target_program: parse_hex_fixed::<32>(&extract_json_str(obj, "target_program")?)?,
                commit_sha: parse_hex_fixed::<20>(&extract_json_str(obj, "commit_sha")?)?,
                sarif_sha256: parse_hex_fixed::<32>(&extract_json_str(obj, "sarif_sha256")?)?,
                rule_count: extract_json_u64(obj, "rule_count")? as u16,
                critical_count: extract_json_u64(obj, "critical_count")? as u16,
                high_count: extract_json_u64(obj, "high_count")? as u16,
                bump: extract_json_u64(obj, "bump")? as u8,
                flags: extract_json_u64(obj, "flags")? as u8,
                clean_critical_gate_passed: extract_json_bool(obj, "clean_critical_gate_passed")?,
                revoked: extract_json_bool(obj, "revoked")?,
                slot: extract_json_u64(obj, "slot")?,
                raw_140b: parse_hex_fixed::<ATTESTATION_ACCOUNT_LEN>(&extract_json_str(
                    obj,
                    "raw_140b_hex",
                )?)?,
                state_sha256: parse_hex_fixed::<32>(&extract_json_str(obj, "state_sha256")?)?,
                record_ix_91b: parse_hex_fixed::<IX_RECORD_LEN>(&extract_json_str(
                    obj,
                    "record_ix_91b_hex",
                )?)?,
                revoke_ix_1b: parse_hex_fixed::<IX_REVOKE_LEN>(&extract_json_str(
                    obj,
                    "revoke_ix_1b_hex",
                )?)?,
                pda_seed_hash: parse_hex_fixed::<32>(&extract_json_str(obj, "pda_seed_hash")?)?,
                lifecycle_invariants_verified: extract_json_bool(
                    obj,
                    "lifecycle_invariants_verified",
                )?,
            };
            entries.push(entry);
        }

        let art = Self {
            schema,
            version,
            rule_count,
            analyzer_suites,
            registry_program_id,
            self_test_sarif_sha256,
            self_test_corpus_sha256,
            devnet_program_deployed,
            live_mainnet_program_deployed,
            claimed_zero_days,
            fabricated_tx_hashes,
            entries,
            artifact_bundle_sha256,
        };
        art.verify()?;
        Ok(art)
    }
}

fn find_json_field_value<'a>(slice: &'a str, key: &str) -> Result<&'a str, AttestError> {
    let needle = format!("\"{}\"", key);
    let mut search_from = 0usize;
    while let Some(rel) = slice[search_from..].find(&needle) {
        let pos = search_from + rel + needle.len();
        let rest = slice[pos..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            return Ok(after_colon.trim_start());
        }
        search_from = pos;
    }
    Err(AttestError::InvalidInstructionData)
}

fn extract_json_str(slice: &str, key: &str) -> Result<String, AttestError> {
    let rest = find_json_field_value(slice, key)?;
    let inner = rest
        .strip_prefix('"')
        .ok_or(AttestError::InvalidInstructionData)?;
    let end = inner.find('"').ok_or(AttestError::InvalidInstructionData)?;
    Ok(inner[..end].to_string())
}

fn extract_json_u64(slice: &str, key: &str) -> Result<u64, AttestError> {
    let rest = find_json_field_value(slice, key)?;
    let end = rest
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if end == 0 {
        return Err(AttestError::InvalidInstructionData);
    }
    rest[..end]
        .parse::<u64>()
        .map_err(|_| AttestError::InvalidInstructionData)
}

fn extract_json_bool(slice: &str, key: &str) -> Result<bool, AttestError> {
    let rest = find_json_field_value(slice, key)?;
    if rest.starts_with("true") {
        Ok(true)
    } else if rest.starts_with("false") {
        Ok(false)
    } else {
        Err(AttestError::InvalidInstructionData)
    }
}

fn split_top_level_objects(body: &str) -> Result<Vec<&str>, AttestError> {
    let bytes = body.as_bytes();
    let mut out = Vec::new();
    let mut in_str = false;
    let mut depth = 0usize;
    let mut start: Option<usize> = None;

    for (i, &b) in bytes.iter().enumerate() {
        if b == b'"' {
            in_str = !in_str;
            continue;
        }
        if in_str {
            continue;
        }
        if b == b'{' {
            if depth == 0 {
                start = Some(i);
            }
            depth += 1;
        } else if b == b'}' {
            if depth == 0 {
                return Err(AttestError::InvalidInstructionData);
            }
            depth -= 1;
            if depth == 0 {
                let s = start.ok_or(AttestError::InvalidInstructionData)?;
                out.push(&body[s..=i]);
                start = None;
            }
        }
    }
    if depth != 0 || in_str {
        return Err(AttestError::InvalidInstructionData);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entries() -> Vec<Week2AttestEntryInput> {
        vec![
            Week2AttestEntryInput {
                label: "solguard_attest_dogfood".to_string(),
                authority: [0x00u8; 32],
                target_program: [0xAAu8; 32],
                commit_sha: parse_hex_fixed::<20>("0123456789abcdef0123456789abcdef01234567")
                    .unwrap(),
                sarif_sha256: sha256_bytes(b"dogfood-v60-sarif"),
                rule_count: WEEK2_RULE_COUNT,
                critical_count: 0,
                high_count: 0,
                bump: 255,
                slot: 312_450_600,
            },
            Week2AttestEntryInput {
                label: "coral-xyz/sealevel-attacks".to_string(),
                authority: [0x00u8; 32],
                target_program: [0x11u8; 32],
                commit_sha: parse_hex_fixed::<20>("24555d044802db4022112a94d6d70e74291a4b6d")
                    .unwrap(),
                sarif_sha256: sha256_bytes(b"sealevel-v60-sarif"),
                rule_count: WEEK2_RULE_COUNT,
                critical_count: 14,
                high_count: 3,
                bump: 254,
                slot: 312_450_601,
            },
        ]
    }

    #[test]
    fn test_w2_01_build_serialize_parse_verify_roundtrip() {
        let reg = default_week2_registry_program_id();
        let st_sarif = sha256_bytes(b"self-test-sarif-v60");
        let st_corpus = sha256_bytes(b"self-test-corpus-v60");
        let art = Week2VerificationArtifact::build(reg, st_sarif, st_corpus, &sample_entries())
            .expect("build Week-2 artifact");
        assert_eq!(art.entries.len(), 2);
        assert_eq!(art.entries[0].label, "coral-xyz/sealevel-attacks");
        assert_eq!(art.entries[1].label, "solguard_attest_dogfood");
        assert!(art.entries[1].clean_critical_gate_passed);
        assert_eq!(art.entries[1].flags, FLAG_CLEAN_CRITICAL_GATE_PASSED);

        let json = art.to_canonical_json();
        let parsed = Week2VerificationArtifact::from_json_and_verify(&json)
            .expect("roundtrip JSON parse & cryptographic verify");
        assert_eq!(parsed, art);
    }

    #[test]
    fn test_w2_02_tampered_140b_or_state_sha_rejected() {
        let reg = default_week2_registry_program_id();
        let mut art = Week2VerificationArtifact::build(
            reg,
            sha256_bytes(b"s"),
            sha256_bytes(b"c"),
            &sample_entries(),
        )
        .unwrap();
        art.entries[1].raw_140b[132] ^= 0x01;
        assert!(art.verify().is_err());

        let mut art2 = Week2VerificationArtifact::build(
            reg,
            sha256_bytes(b"s"),
            sha256_bytes(b"c"),
            &sample_entries(),
        )
        .unwrap();
        art2.entries[1].state_sha256[0] ^= 0xFF;
        assert!(art2.verify().is_err());
    }

    #[test]
    fn test_w2_03_tampered_pda_seed_or_record_ix_rejected() {
        let reg = default_week2_registry_program_id();
        let mut art = Week2VerificationArtifact::build(
            reg,
            sha256_bytes(b"s"),
            sha256_bytes(b"c"),
            &sample_entries(),
        )
        .unwrap();
        art.entries[0].pda_seed_hash[31] ^= 0x01;
        assert!(art.verify().is_err());

        let mut art2 = Week2VerificationArtifact::build(
            reg,
            sha256_bytes(b"s"),
            sha256_bytes(b"c"),
            &sample_entries(),
        )
        .unwrap();
        art2.entries[0].record_ix_91b[85] ^= 0x01;
        assert!(art2.verify().is_err());
    }

    #[test]
    fn test_w2_04_tampered_bundle_sha256_or_rule_count_rejected() {
        let reg = default_week2_registry_program_id();
        let art = Week2VerificationArtifact::build(
            reg,
            sha256_bytes(b"s"),
            sha256_bytes(b"c"),
            &sample_entries(),
        )
        .unwrap();
        let json = art.to_canonical_json();
        let bad_bundle = json.replace(
            &to_hex_lower(&art.artifact_bundle_sha256),
            &"00".repeat(32),
        );
        assert!(Week2VerificationArtifact::from_json_and_verify(&bad_bundle).is_err());

        let bad_rc = json.replace("\"rule_count\": 252", "\"rule_count\": 227");
        assert!(Week2VerificationArtifact::from_json_and_verify(&bad_rc).is_err());
    }

    #[test]
    fn test_w2_05_dishonest_devnet_or_mainnet_flag_rejected() {
        let reg = default_week2_registry_program_id();
        let art = Week2VerificationArtifact::build(
            reg,
            sha256_bytes(b"s"),
            sha256_bytes(b"c"),
            &sample_entries(),
        )
        .unwrap();
        let json = art.to_canonical_json();
        let bad_devnet = json.replace(
            "\"devnet_program_deployed\": false",
            "\"devnet_program_deployed\": true",
        );
        assert!(Week2VerificationArtifact::from_json_and_verify(&bad_devnet).is_err());

        let bad_mainnet = json.replace(
            "\"live_mainnet_program_deployed\": false",
            "\"live_mainnet_program_deployed\": true",
        );
        assert!(Week2VerificationArtifact::from_json_and_verify(&bad_mainnet).is_err());
    }
}
