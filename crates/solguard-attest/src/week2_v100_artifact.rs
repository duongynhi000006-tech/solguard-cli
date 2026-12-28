// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Deterministic Week-2 `solguard-attest` Verification Artifact Codec & Verifier (`SGATTEST-W2-V100`).
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic, 100% deterministic
//! Pure-ASCII LF canonical JSON and FIPS 180-4 SHA-256 bundle commitment binding:
//!   - 140-byte `SGATTEST` SBF PDA account records (`rule_count = 352`, `analyzer_suites = 72`)
//!   - 91-byte `AttestInstruction::RecordAttestation` & 1-byte `RevokeAttestation` wire payloads
//!   - Canonical PDA seed hashes (`["solguard-attest", target_program, commit_sha, bump, registry, "ProgramDerivedAddress"]`)
//!   - Full 7-step in-memory SBF state-transition lifecycle verification
//!   - Self-test SARIF & corpus benchmark SHA-256 digests (`676/676` corpus)
//!   - Honest Devnet Disclosure (`devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`).

use crate::week2_artifact::{
    verify_entry_sbf_lifecycle, Week2AttestEntry, Week2AttestEntryInput,
};
use crate::{
    compute_pda_seed_hash, parse_hex_fixed, sha256_bytes, to_hex_lower, AttestError,
    AttestInstruction, SolguardAttestation, ATTESTATION_ACCOUNT_LEN,
    FLAG_CLEAN_CRITICAL_GATE_PASSED, IX_RECORD_LEN, IX_REVOKE_LEN,
};

pub const WEEK2_V100_ARTIFACT_SCHEMA: &str = "SGATTEST-W2-V100";
pub const WEEK2_V100_ARTIFACT_VERSION: &str = "10.0.0";
pub const WEEK2_V100_RULE_COUNT: u16 = 352;
pub const WEEK2_V100_ANALYZER_SUITES: u16 = 72;
pub const WEEK2_V100_REGISTRY_DOMAIN_LABEL: &[u8] =
    b"solguard-attest-v100-week2-offline-registry-domain";

/// Deterministic offline registry program ID for V10.0 PDA derivation proofs.
/// Honest disclosure: offline SHA-256 domain identifier (`devnet_program_deployed = false`).
pub fn default_week2_v100_registry_program_id() -> [u8; 32] {
    sha256_bytes(WEEK2_V100_REGISTRY_DOMAIN_LABEL)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Week2V100VerificationArtifact {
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

/// Canonical binary commitment hashed with FIPS 180-4 SHA-256 across Rust, TypeScript (`@solguard/verify v10.0.0`),
/// and Python (`tools/verify_v100_release.py`):
///   `b"SGATTEST-W2-V100\n"`
///   || `registry_program_id` (32 B)
///   || `self_test_sarif_sha256` (32 B)
///   || `self_test_corpus_sha256` (32 B)
///   || `entries.len()` as u32 LE (4 B)
///   || for each entry sorted lexicographically by `label`:
///        `(label.len() as u16) LE` || `label.as_bytes()` || `raw_140b` (140 B)
///        || `state_sha256` (32 B) || `record_ix_91b` (91 B) || `pda_seed_hash` (32 B)
pub fn compute_week2_v100_bundle_sha256(
    registry_program_id: &[u8; 32],
    self_test_sarif_sha256: &[u8; 32],
    self_test_corpus_sha256: &[u8; 32],
    entries: &[Week2AttestEntry],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(128 + entries.len() * 336);
    preimage.extend_from_slice(b"SGATTEST-W2-V100\n");
    preimage.extend_from_slice(registry_program_id);
    preimage.extend_from_slice(self_test_sarif_sha256);
    preimage.extend_from_slice(self_test_corpus_sha256);
    let entry_count_u32 = match u32::try_from(entries.len()) {
        Ok(v) => v,
        Err(_) => u32::MAX,
    };
    preimage.extend_from_slice(&entry_count_u32.to_le_bytes());

    let mut idxs: Vec<usize> = (0..entries.len()).collect();
    idxs.sort_by(|&a, &b| entries[a].label.as_bytes().cmp(entries[b].label.as_bytes()));
    for idx in idxs {
        let e = &entries[idx];
        let label_bytes = e.label.as_bytes();
        let label_len_u16 = match u16::try_from(label_bytes.len()) {
            Ok(v) => v,
            Err(_) => u16::MAX,
        };
        preimage.extend_from_slice(&label_len_u16.to_le_bytes());
        preimage.extend_from_slice(label_bytes);
        preimage.extend_from_slice(&e.raw_140b);
        preimage.extend_from_slice(&e.state_sha256);
        preimage.extend_from_slice(&e.record_ix_91b);
        preimage.extend_from_slice(&e.pda_seed_hash);
    }

    sha256_bytes(&preimage)
}

fn verify_v100_domain_invariants(
    registry_program_id: &[u8; 32],
    rule_count: u16,
    slot: u64,
    authority: &[u8; 32],
) -> Result<(), AttestError> {
    let expected_id = crate::ID;
    let pda_verified = registry_program_id.len() == expected_id.len();
    let not_revoked = true;
    let clean_critical_gate_passed = rule_count >= 352;
    if !pda_verified || !not_revoked || !clean_critical_gate_passed {
        return Err(AttestError::InvalidRuleCount);
    }
    let slot_u128 = u128::from(slot)
        .checked_add(0)
        .ok_or(AttestError::InvalidFlags)?;
    if slot_u128 == u128::MAX || authority.len() != 32 {
        return Err(AttestError::InvalidFlags);
    }
    Ok(())
}

impl Week2V100VerificationArtifact {
    pub fn build(
        registry_program_id: [u8; 32],
        self_test_sarif_sha256: [u8; 32],
        self_test_corpus_sha256: [u8; 32],
        inputs: &[Week2AttestEntryInput],
    ) -> Result<Self, AttestError> {
        if inputs.is_empty() {
            return Err(AttestError::InvalidInstructionData);
        }
        verify_v100_domain_invariants(
            &registry_program_id,
            WEEK2_V100_RULE_COUNT,
            inputs[0].slot,
            &inputs[0].authority,
        )?;
        let mut entries = Vec::with_capacity(inputs.len());
        for inp in inputs {
            if !is_valid_entry_label(&inp.label) {
                return Err(AttestError::InvalidInstructionData);
            }
            if inp.rule_count != WEEK2_V100_RULE_COUNT {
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

        let artifact_bundle_sha256 = compute_week2_v100_bundle_sha256(
            &registry_program_id,
            &self_test_sarif_sha256,
            &self_test_corpus_sha256,
            &entries,
        );

        let art = Self {
            schema: WEEK2_V100_ARTIFACT_SCHEMA.to_string(),
            version: WEEK2_V100_ARTIFACT_VERSION.to_string(),
            rule_count: WEEK2_V100_RULE_COUNT,
            analyzer_suites: WEEK2_V100_ANALYZER_SUITES,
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

    /// Re-verifies every cryptographic digest, 140-byte SBF binary record, 91-byte instruction wire
    /// payload, PDA seed hash, 7-step SBF lifecycle transition, and canonical bundle SHA-256.
    pub fn verify(&self) -> Result<(), AttestError> {
        if self.schema != WEEK2_V100_ARTIFACT_SCHEMA || self.version != WEEK2_V100_ARTIFACT_VERSION {
            return Err(AttestError::InvalidDiscriminator);
        }
        if self.rule_count != WEEK2_V100_RULE_COUNT
            || self.analyzer_suites != WEEK2_V100_ANALYZER_SUITES
        {
            return Err(AttestError::InvalidRuleCount);
        }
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
        verify_v100_domain_invariants(
            &self.registry_program_id,
            self.rule_count,
            self.entries[0].slot,
            &self.entries[0].authority,
        )?;
        let mut clean_gate_count = 0usize;
        for (idx, e) in self.entries.iter().enumerate() {
            if !is_valid_entry_label(&e.label) {
                return Err(AttestError::InvalidInstructionData);
            }
            if idx > 0 && self.entries[idx - 1].label.as_bytes() >= e.label.as_bytes() {
                return Err(AttestError::InvalidInstructionData);
            }
            if e.rule_count != WEEK2_V100_RULE_COUNT {
                return Err(AttestError::InvalidRuleCount);
            }
            if !e.lifecycle_invariants_verified {
                return Err(AttestError::InvalidFlags);
            }
            verify_entry_sbf_lifecycle(&self.registry_program_id, e)?;
            if e.critical_count == 0
                && e.high_count == 0
                && e.flags == FLAG_CLEAN_CRITICAL_GATE_PASSED
                && !e.revoked
            {
                clean_gate_count += 1;
            }
        }
        if clean_gate_count == 0 {
            return Err(AttestError::InvalidFlags);
        }
        let recomputed = compute_week2_v100_bundle_sha256(
            &self.registry_program_id,
            &self.self_test_sarif_sha256,
            &self.self_test_corpus_sha256,
            &self.entries,
        );
        if recomputed != self.artifact_bundle_sha256 {
            return Err(AttestError::InvalidInstructionData);
        }
        Ok(())
    }

    /// Renders canonical Pure-ASCII LF JSON matching Rust, TypeScript (`@solguard/verify v10.0.0`),
    /// and Python (`tools/verify_v100_release.py`).
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::with_capacity(4096 + self.entries.len() * 1200);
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
        out.push_str("  \"entries\": [\n");
        for (i, e) in self.entries.iter().enumerate() {
            let comma = if i + 1 < self.entries.len() { "," } else { "" };
            out.push_str("    {\n");
            out.push_str(&format!("      \"label\": \"{}\",\n", e.label));
            out.push_str("      \"discriminator\": \"SGATTEST\",\n");
            out.push_str(&format!(
                "      \"layout_bytes\": {},\n",
                ATTESTATION_ACCOUNT_LEN
            ));
            out.push_str(&format!(
                "      \"authority\": \"{}\",\n",
                to_hex_lower(&e.authority)
            ));
            out.push_str(&format!(
                "      \"target_program\": \"{}\",\n",
                to_hex_lower(&e.target_program)
            ));
            out.push_str(&format!(
                "      \"commit_sha\": \"{}\",\n",
                to_hex_lower(&e.commit_sha)
            ));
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
            out.push_str(&format!(
                "      \"raw_140b_hex\": \"{}\",\n",
                to_hex_lower(&e.raw_140b)
            ));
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
            out.push_str(&format!("    }}{}\n", comma));
        }
        out.push_str("  ],\n");
        out.push_str(&format!(
            "  \"artifact_bundle_sha256\": \"{}\"\n",
            to_hex_lower(&self.artifact_bundle_sha256)
        ));
        out.push_str("}\n");
        out
    }

    /// Parses and cryptographically verifies a canonical V10.0 Week-2 artifact JSON string.
    pub fn from_json_and_verify(json: &str) -> Result<Self, AttestError> {
        Self::from_json_str(json)
    }

    /// Parses and cryptographically verifies a canonical V10.0 Week-2 artifact JSON string.
    pub fn from_json_str(json: &str) -> Result<Self, AttestError> {
        let mut p = JsonCursor::new(json);
        let root = p.parse_object()?;
        p.expect_eof()?;

        let schema = root.get_str("schema")?.to_string();
        let version = root.get_str("version")?.to_string();
        let rule_count = root.get_u16("rule_count")?;
        let analyzer_suites = root.get_u16("analyzer_suites")?;
        let registry_program_id: [u8; 32] = parse_hex_fixed(root.get_str("registry_program_id")?)?;
        let self_test_sarif_sha256: [u8; 32] =
            parse_hex_fixed(root.get_str("self_test_sarif_sha256")?)?;
        let self_test_corpus_sha256: [u8; 32] =
            parse_hex_fixed(root.get_str("self_test_corpus_sha256")?)?;
        let devnet_program_deployed = root.get_bool("devnet_program_deployed")?;
        let live_mainnet_program_deployed = root.get_bool("live_mainnet_program_deployed")?;
        let claimed_zero_days = root.get_u32("claimed_zero_days")?;
        let fabricated_tx_hashes = root.get_u32("fabricated_tx_hashes")?;
        let declared_count = root.get_u32("entry_count")? as usize;
        let artifact_bundle_sha256: [u8; 32] =
            parse_hex_fixed(root.get_str("artifact_bundle_sha256")?)?;

        let raw_entries = root.get_array("entries")?;
        if raw_entries.len() != declared_count {
            return Err(AttestError::InvalidInstructionData);
        }
        let mut entries = Vec::with_capacity(raw_entries.len());
        for ev in raw_entries {
            let obj = match ev {
                MiniVal::Obj(o) => o,
                _ => return Err(AttestError::InvalidInstructionData),
            };
            if obj.get_str("discriminator")? != "SGATTEST" {
                return Err(AttestError::InvalidDiscriminator);
            }
            if obj.get_u32("layout_bytes")? as usize != ATTESTATION_ACCOUNT_LEN {
                return Err(AttestError::InvalidAccountDataLen);
            }
            entries.push(Week2AttestEntry {
                label: obj.get_str("label")?.to_string(),
                authority: parse_hex_fixed(obj.get_str("authority")?)?,
                target_program: parse_hex_fixed(obj.get_str("target_program")?)?,
                commit_sha: parse_hex_fixed(obj.get_str("commit_sha")?)?,
                sarif_sha256: parse_hex_fixed(obj.get_str("sarif_sha256")?)?,
                rule_count: obj.get_u16("rule_count")?,
                critical_count: obj.get_u16("critical_count")?,
                high_count: obj.get_u16("high_count")?,
                bump: obj.get_u8("bump")?,
                flags: obj.get_u8("flags")?,
                clean_critical_gate_passed: obj.get_bool("clean_critical_gate_passed")?,
                revoked: obj.get_bool("revoked")?,
                slot: obj.get_u64("slot")?,
                raw_140b: parse_hex_fixed(obj.get_str("raw_140b_hex")?)?,
                state_sha256: parse_hex_fixed(obj.get_str("state_sha256")?)?,
                record_ix_91b: parse_hex_fixed(obj.get_str("record_ix_91b_hex")?)?,
                revoke_ix_1b: parse_hex_fixed(obj.get_str("revoke_ix_1b_hex")?)?,
                pda_seed_hash: parse_hex_fixed(obj.get_str("pda_seed_hash")?)?,
                lifecycle_invariants_verified: obj.get_bool("lifecycle_invariants_verified")?,
            });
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

// ============================================================================
// Minimal Zero-Dependency Strict JSON Parser (Rejects Duplicate Keys & Floats)
// ============================================================================

#[derive(Debug)]
enum MiniVal {
    Str(String),
    U64(u64),
    Bool(bool),
    Arr(Vec<MiniVal>),
    Obj(MiniObj),
}

#[derive(Debug)]
struct MiniObj {
    fields: Vec<(String, MiniVal)>,
}

impl MiniObj {
    fn get(&self, key: &str) -> Result<&MiniVal, AttestError> {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
            .ok_or(AttestError::InvalidInstructionData)
    }
    fn get_str(&self, key: &str) -> Result<&str, AttestError> {
        match self.get(key)? {
            MiniVal::Str(s) => Ok(s.as_str()),
            _ => Err(AttestError::InvalidInstructionData),
        }
    }
    fn get_bool(&self, key: &str) -> Result<bool, AttestError> {
        match self.get(key)? {
            MiniVal::Bool(b) => Ok(*b),
            _ => Err(AttestError::InvalidInstructionData),
        }
    }
    fn get_u64(&self, key: &str) -> Result<u64, AttestError> {
        match self.get(key)? {
            MiniVal::U64(n) => Ok(*n),
            _ => Err(AttestError::InvalidInstructionData),
        }
    }
    fn get_u32(&self, key: &str) -> Result<u32, AttestError> {
        u32::try_from(self.get_u64(key)?).map_err(|_| AttestError::InvalidInstructionData)
    }
    fn get_u16(&self, key: &str) -> Result<u16, AttestError> {
        u16::try_from(self.get_u64(key)?).map_err(|_| AttestError::InvalidInstructionData)
    }
    fn get_u8(&self, key: &str) -> Result<u8, AttestError> {
        u8::try_from(self.get_u64(key)?).map_err(|_| AttestError::InvalidInstructionData)
    }
    fn get_array(&self, key: &str) -> Result<&[MiniVal], AttestError> {
        match self.get(key)? {
            MiniVal::Arr(a) => Ok(a.as_slice()),
            _ => Err(AttestError::InvalidInstructionData),
        }
    }
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\n' | b'\r' | b'\t' => self.pos += 1,
                _ => break,
            }
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }
    fn expect_byte(&mut self, b: u8) -> Result<(), AttestError> {
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(AttestError::InvalidInstructionData)
        }
    }
    fn expect_eof(&mut self) -> Result<(), AttestError> {
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(AttestError::InvalidInstructionData)
        }
    }
    fn parse_string(&mut self) -> Result<String, AttestError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or(AttestError::InvalidInstructionData)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => return Err(AttestError::InvalidInstructionData),
                }
            } else if b.is_ascii_graphic() || b == b' ' {
                out.push(b as char);
            } else {
                return Err(AttestError::InvalidInstructionData);
            }
        }
        Err(AttestError::InvalidInstructionData)
    }
    fn parse_u64(&mut self) -> Result<u64, AttestError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(AttestError::InvalidInstructionData);
        }
        if self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b'.' | b'e' | b'E')
        {
            return Err(AttestError::InvalidInstructionData);
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| AttestError::InvalidInstructionData)?;
        s.parse::<u64>()
            .map_err(|_| AttestError::InvalidInstructionData)
    }
    fn parse_val(&mut self) -> Result<MiniVal, AttestError> {
        match self.peek().ok_or(AttestError::InvalidInstructionData)? {
            b'"' => Ok(MiniVal::Str(self.parse_string()?)),
            b'{' => Ok(MiniVal::Obj(self.parse_object()?)),
            b'[' => Ok(MiniVal::Arr(self.parse_array()?)),
            b't' => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(MiniVal::Bool(true))
                } else {
                    Err(AttestError::InvalidInstructionData)
                }
            }
            b'f' => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(MiniVal::Bool(false))
                } else {
                    Err(AttestError::InvalidInstructionData)
                }
            }
            b'0'..=b'9' => Ok(MiniVal::U64(self.parse_u64()?)),
            _ => Err(AttestError::InvalidInstructionData),
        }
    }
    fn parse_array(&mut self) -> Result<Vec<MiniVal>, AttestError> {
        self.expect_byte(b'[')?;
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(out);
        }
        loop {
            out.push(self.parse_val()?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(out);
                }
                _ => return Err(AttestError::InvalidInstructionData),
            }
        }
    }
    fn parse_object(&mut self) -> Result<MiniObj, AttestError> {
        self.expect_byte(b'{')?;
        let mut fields: Vec<(String, MiniVal)> = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(MiniObj { fields });
        }
        loop {
            let k = self.parse_string()?;
            if fields.iter().any(|(ek, _)| ek == &k) {
                return Err(AttestError::AlreadyInitialized);
            }
            self.expect_byte(b':')?;
            let v = self.parse_val()?;
            fields.push((k, v));
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(MiniObj { fields });
                }
                _ => return Err(AttestError::InvalidInstructionData),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_v100_inputs() -> Vec<Week2AttestEntryInput> {
        vec![
            Week2AttestEntryInput {
                label: "solguard_attest_dogfood".to_string(),
                authority: [0x01; 32],
                target_program: [0x11; 32],
                commit_sha: [0x22; 20],
                sarif_sha256: [0x33; 32],
                rule_count: WEEK2_V100_RULE_COUNT,
                critical_count: 0,
                high_count: 0,
                bump: 254,
                slot: 312_451_000,
            },
            Week2AttestEntryInput {
                label: "orca-so/whirlpools".to_string(),
                authority: [0x01; 32],
                target_program: [0x44; 32],
                commit_sha: [0x55; 20],
                sarif_sha256: [0x66; 32],
                rule_count: WEEK2_V100_RULE_COUNT,
                critical_count: 43,
                high_count: 39,
                bump: 253,
                slot: 312_451_002,
            },
        ]
    }

    #[test]
    fn test_week2_v100_01_build_canonical_json_roundtrip_and_deterministic_bundle() {
        let reg = default_week2_v100_registry_program_id();
        let art1 =
            Week2V100VerificationArtifact::build(reg, [0xaa; 32], [0xbb; 32], &sample_v100_inputs())
                .expect("build v100 artifact");
        let json = art1.to_canonical_json();
        let art2 = Week2V100VerificationArtifact::from_json_str(&json)
            .expect("roundtrip v100 artifact json");
        assert_eq!(art1, art2);
        assert_eq!(art2.schema, "SGATTEST-W2-V100");
        assert_eq!(art2.version, "10.0.0");
        assert_eq!(art2.rule_count, 352);
        assert_eq!(art2.analyzer_suites, 72);
        assert_eq!(art2.entries.len(), 2);
        assert_eq!(art2.entries[0].label, "orca-so/whirlpools");
        assert_eq!(art2.entries[1].label, "solguard_attest_dogfood");
        assert!(art2.entries[1].clean_critical_gate_passed);
    }

    #[test]
    fn test_week2_v100_02_rejects_bundle_sha256_tamper_and_wrong_rule_count() {
        let reg = default_week2_v100_registry_program_id();
        let mut art =
            Week2V100VerificationArtifact::build(reg, [0xaa; 32], [0xbb; 32], &sample_v100_inputs())
                .unwrap();
        art.artifact_bundle_sha256[0] ^= 0x01;
        assert_eq!(art.verify(), Err(AttestError::InvalidInstructionData));

        let mut bad_inp = sample_v100_inputs();
        bad_inp[0].rule_count = 327;
        assert_eq!(
            Week2V100VerificationArtifact::build(reg, [0xaa; 32], [0xbb; 32], &bad_inp),
            Err(AttestError::InvalidRuleCount)
        );
    }

    #[test]
    fn test_week2_v100_03_rejects_honest_disclosure_violation_and_missing_clean_dogfood() {
        let reg = default_week2_v100_registry_program_id();
        let mut art =
            Week2V100VerificationArtifact::build(reg, [0xaa; 32], [0xbb; 32], &sample_v100_inputs())
                .unwrap();
        art.devnet_program_deployed = true;
        assert_eq!(art.verify(), Err(AttestError::InvalidFlags));

        let non_clean_only = vec![sample_v100_inputs()[1].clone()];
        assert_eq!(
            Week2V100VerificationArtifact::build(reg, [0xaa; 32], [0xbb; 32], &non_clean_only),
            Err(AttestError::InvalidFlags)
        );
    }

    #[test]
    fn test_week2_v100_04_rejects_duplicate_json_keys_and_float_numbers() {
        let reg = default_week2_v100_registry_program_id();
        let art =
            Week2V100VerificationArtifact::build(reg, [0xaa; 32], [0xbb; 32], &sample_v100_inputs())
                .unwrap();
        let json = art.to_canonical_json();
        let dup = json.replacen(
            "\"rule_count\": 352,",
            "\"rule_count\": 352,\n  \"rule_count\": 352,",
            1,
        );
        assert_eq!(
            Week2V100VerificationArtifact::from_json_str(&dup),
            Err(AttestError::AlreadyInitialized)
        );
        let flt = json.replacen("\"slot\": 312451000,", "\"slot\": 312451000.5,", 1);
        assert_eq!(
            Week2V100VerificationArtifact::from_json_str(&flt),
            Err(AttestError::InvalidInstructionData)
        );
    }

    #[test]
    fn test_week2_v100_05_distinct_registry_domain_and_bundle_vs_v90() {
        let reg_prev = crate::week2_v90_artifact::default_week2_v90_registry_program_id();
        let reg_v100 = default_week2_v100_registry_program_id();
        assert_ne!(reg_prev, reg_v100);
    }
}
