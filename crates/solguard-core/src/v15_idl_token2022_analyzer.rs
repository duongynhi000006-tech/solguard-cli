// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Analyzer 15: SolGuard v1.5.0 Anchor IDL Cross-Verification, Writable `remaining_accounts`
//! CPI Escalation, Token-2022 Extension Security, Account Revival & `sysvar::instructions`
//! Introspection Spoofing (`SG-V15-001..005`).
//!
//! Includes a deterministic, pure-stdlib RFC-8259 recursive-descent JSON parser (`JsonValue`,
//! `MAX_JSON_DEPTH = 64`) supporting BOTH Anchor `<= 0.29` (`isSigner`/`isMut`) and Anchor
//! `0.30+` (`signer`/`writable`, nested composite `accounts`) IDL specifications.
//!
//! Zero external crates, zero `unsafe`, zero floating-point arithmetic.

use crate::solana_ir::{
    build_finding, contains_ident, find_ident_offsets, line_col_of_offset, AnalyzerCategory,
    Finding, ParsedField, ParsedFunction, ParsedSource, ParsedStruct, RuleDescriptor, Severity,
};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_JSON_DEPTH: usize = 64;

pub const RULE_V15_ANCHOR_IDL_DRIFT: RuleDescriptor = RuleDescriptor {
    id: "SG-V15-001",
    name: "AnchorIdlPrivilegeDrift",
    category: AnalyzerCategory::AnchorIdlAndToken2022Hardening,
    default_severity: Severity::Critical,
    cwe: "CWE-863",
    short_description: "Rust `#[derive(Accounts)]` struct diverges from Anchor `idl.json` (`isSigner`/`signer` or `isMut`/`writable`) privilege metadata.",
    remediation: "Regenerate `idl.json` via `anchor build` and enforce exact parity between Rust `Signer<'info>` / `#[account(mut)]` constraints and published Anchor IDL flags.",
};

pub const RULE_V15_REMAINING_WRITABLE_CPI: RuleDescriptor = RuleDescriptor {
    id: "SG-V15-002",
    name: "RemainingAccountsWritableCpiEscalation",
    category: AnalyzerCategory::AnchorIdlAndToken2022Hardening,
    default_severity: Severity::Critical,
    cwe: "CWE-269",
    short_description: "Unchecked `remaining_accounts` entry is promoted to a writable `AccountMeta::new` CPI target or directly mutably borrowed without owner/key/allowlist guards.",
    remediation: "Validate `acc.owner`, allowlist expected pubkeys with `require_keys_eq!`, reject unexpected `acc.is_writable`, and prefer `AccountMeta::new_readonly` unless mutation is explicitly authorized.",
};

pub const RULE_V15_T22_EXTENSION_GUARD: RuleDescriptor = RuleDescriptor {
    id: "SG-V15-003",
    name: "Token2022ExtensionUnguardedMintAcceptance",
    category: AnalyzerCategory::AnchorIdlAndToken2022Hardening,
    default_severity: Severity::Critical,
    cwe: "CWE-284",
    short_description: "Token-2022 mint inspection or custody onboarding omits explicit guards for one or more critical extensions (`PermanentDelegate`, `TransferHook`, `TransferFeeConfig`).",
    remediation: "Unpack `Mint` via `StateWithExtensions`/`PodStateWithExtensions`, iterate `get_extension_types()`, and explicitly reject or handle `PermanentDelegate`, `TransferHook`, and `TransferFeeConfig`.",
};

pub const RULE_V15_CLOSE_REVIVAL_DISCRIMINATOR: RuleDescriptor = RuleDescriptor {
    id: "SG-V15-004",
    name: "CloseAccountRevivalWithoutDiscriminatorWipe",
    category: AnalyzerCategory::AnchorIdlAndToken2022Hardening,
    default_severity: Severity::Critical,
    cwe: "CWE-416",
    short_description: "Account zero-lamport drain or close path leaves the 8-byte account discriminator intact, enabling same-transaction refund revival or reinitialization.",
    remediation: "Overwrite the 8-byte discriminator with `CLOSED_ACCOUNT_DISCRIMINATOR` (`[255u8; 8]`), zero/realloc data to 0, reassign owner to `system_program::ID`, and drain lamports (or use Anchor `#[account(mut, close = recipient)]`).",
};

pub const RULE_V15_SYSVAR_INSTRUCTIONS_SPOOF: RuleDescriptor = RuleDescriptor {
    id: "SG-V15-005",
    name: "SysvarInstructionsIntrospectionSpoofing",
    category: AnalyzerCategory::AnchorIdlAndToken2022Hardening,
    default_severity: Severity::Critical,
    cwe: "CWE-345",
    short_description: "Instruction introspection calls legacy unchecked `load_instruction_at`/`load_current_index` or inspects introspected instruction `.data`/`.accounts` without verifying `program_id`.",
    remediation: "Use `load_instruction_at_checked` / `load_current_index_checked`, pin the sysvar to `sysvar::instructions::ID`, and strictly assert `ix.program_id == EXPECTED_PROGRAM_ID` before parsing instruction data.",
};

pub const V15_IDL_TOKEN2022_RULES: &[RuleDescriptor] = &[
    RULE_V15_ANCHOR_IDL_DRIFT,
    RULE_V15_REMAINING_WRITABLE_CPI,
    RULE_V15_T22_EXTENSION_GUARD,
    RULE_V15_CLOSE_REVIVAL_DISCRIMINATOR,
    RULE_V15_SYSVAR_INSTRUCTIONS_SPOOF,
];

// ============================================================================
// Pure-Stdlib RFC-8259 Recursive-Descent JSON Parser (0 External Crates)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Number(n) => n.parse::<i64>().ok(),
            _ => None,
        }
    }

    pub fn as_number_str(&self) -> Option<&str> {
        match self {
            JsonValue::Number(n) => Some(n.as_str()),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonError {
    UnexpectedEof(usize),
    UnexpectedToken(usize, String),
    InvalidEscape(usize),
    InvalidUnicode(usize),
    InvalidNumber(usize),
    DepthExceeded(usize),
    TrailingData(usize),
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, JsonError> {
        self.skip_ws();
        let b = self.peek().ok_or(JsonError::UnexpectedEof(self.pos))?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(JsonError::UnexpectedToken(
                self.pos,
                format!("0x{:02x}", other),
            )),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, JsonError> {
        if self.bytes.len().saturating_sub(self.pos) < lit.len() {
            return Err(JsonError::UnexpectedEof(self.pos));
        }
        if &self.bytes[self.pos..self.pos + lit.len()] == lit {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(JsonError::UnexpectedToken(
                self.pos,
                String::from_utf8_lossy(lit).to_string(),
            ))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        if self.bytes.len().saturating_sub(self.pos) < 4 {
            return Err(JsonError::InvalidUnicode(self.pos));
        }
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(JsonError::InvalidUnicode(self.pos)),
            };
            val = (val << 4) | digit;
            self.pos += 1;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        if self.peek() != Some(b'"') {
            return Err(JsonError::UnexpectedToken(self.pos, "\"".to_string()));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let chunk_start = self.pos;
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            if self.pos > chunk_start {
                // Stopping exclusively on ASCII delimiters (< 0x80) guarantees valid UTF-8 boundaries.
                out.push_str(&self.src[chunk_start..self.pos]);
            }
            if self.pos >= self.bytes.len() {
                return Err(JsonError::UnexpectedEof(self.pos));
            }
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.peek().ok_or(JsonError::UnexpectedEof(self.pos))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let u1 = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&u1) {
                            if self.bytes.len().saturating_sub(self.pos) < 2
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err(JsonError::InvalidUnicode(self.pos));
                            }
                            self.pos += 2;
                            let u2 = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&u2) {
                                return Err(JsonError::InvalidUnicode(self.pos));
                            }
                            let cp = 0x10000
                                + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or(JsonError::InvalidUnicode(self.pos))?;
                            out.push(ch);
                        } else {
                            let ch = char::from_u32(u1 as u32)
                                .ok_or(JsonError::InvalidUnicode(self.pos))?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(JsonError::InvalidEscape(self.pos)),
                }
                continue;
            }
            return Err(JsonError::UnexpectedToken(
                self.pos,
                format!("control 0x{:02x}", b),
            ));
        }
        Err(JsonError::UnexpectedEof(self.pos))
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JsonError::InvalidNumber(self.pos)),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber(self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber(self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| JsonError::InvalidNumber(start))?
            .to_string();
        Ok(JsonValue::Number(s))
    }

    fn parse_array(&mut self) -> Result<JsonValue, JsonError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthExceeded(self.pos));
        }
        self.pos += 1; // skip '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let v = self.parse_value()?;
            items.push(v);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                Some(other) => {
                    return Err(JsonError::UnexpectedToken(
                        self.pos,
                        format!("0x{:02x}", other),
                    ));
                }
                None => return Err(JsonError::UnexpectedEof(self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, JsonError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthExceeded(self.pos));
        }
        self.pos += 1; // skip '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(JsonError::UnexpectedToken(self.pos, ":".to_string()));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                Some(other) => {
                    return Err(JsonError::UnexpectedToken(
                        self.pos,
                        format!("0x{:02x}", other),
                    ));
                }
                None => return Err(JsonError::UnexpectedEof(self.pos)),
            }
        }
    }
}

pub fn parse_json(src: &str) -> Result<JsonValue, JsonError> {
    let mut p = JsonParser::new(src);
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(JsonError::TrailingData(p.pos));
    }
    Ok(val)
}

// ============================================================================
// Anchor IDL Parser (<= 0.29 `isMut`/`isSigner` AND 0.30+ `writable`/`signer`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorIdlAccountSpec {
    pub name: String,
    pub path: String,
    pub is_mut: bool,
    pub is_signer: bool,
    pub is_pda: bool,
    pub is_optional: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorIdlInstruction {
    pub name: String,
    pub accounts: Vec<AnchorIdlAccountSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorIdlDoc {
    pub source_uri: String,
    pub program_name: String,
    pub spec_generation: &'static str,
    pub instructions: Vec<AnchorIdlInstruction>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdlCrossCheckReport {
    pub idl_files_parsed: usize,
    pub instructions_checked: usize,
    pub accounts_checked: usize,
    pub findings: Vec<Finding>,
}

fn flatten_idl_accounts(
    arr: &[JsonValue],
    prefix: &str,
    out: &mut Vec<AnchorIdlAccountSpec>,
    saw_v30: &mut bool,
    depth: usize,
) {
    if depth > 16 {
        return;
    }
    for item in arr {
        let obj = match item.as_object() {
            Some(m) => m,
            None => continue,
        };
        let name = match obj.get("name").and_then(|v| v.as_str()) {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => continue,
        };
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{}.{}", prefix, name)
        };
        if let Some(nested) = obj.get("accounts").and_then(|v| v.as_array()) {
            flatten_idl_accounts(nested, &path, out, saw_v30, depth + 1);
            continue;
        }
        let is_mut = if let Some(b) = obj.get("writable").and_then(|v| v.as_bool()) {
            *saw_v30 = true;
            b
        } else {
            obj.get("isMut").and_then(|v| v.as_bool()).unwrap_or(false)
        };
        let is_signer = if let Some(b) = obj.get("signer").and_then(|v| v.as_bool()) {
            *saw_v30 = true;
            b
        } else {
            obj.get("isSigner")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        };
        let is_pda = obj.contains_key("pda");
        let is_optional = obj
            .get("optional")
            .or_else(|| obj.get("isOptional"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        out.push(AnchorIdlAccountSpec {
            name,
            path,
            is_mut,
            is_signer,
            is_pda,
            is_optional,
        });
    }
}

/// Parses an Anchor IDL JSON document (both `<= 0.29` and `0.30+` formats).
/// Returns `None` if the JSON is not a valid Anchor IDL (missing `instructions` array).
pub fn parse_anchor_idl(source_uri: &str, raw_json: &str) -> Option<AnchorIdlDoc> {
    let root = parse_json(raw_json).ok()?;
    let obj = root.as_object()?;
    let ix_arr = obj.get("instructions")?.as_array()?;
    let mut saw_v30 = obj
        .get("metadata")
        .and_then(|m| m.get("spec"))
        .and_then(|s| s.as_str())
        .is_some();

    let program_name = obj
        .get("metadata")
        .and_then(|m| m.get("name"))
        .and_then(|s| s.as_str())
        .or_else(|| obj.get("name").and_then(|s| s.as_str()))
        .unwrap_or("unknown_anchor_program")
        .to_string();

    let mut instructions = Vec::new();
    for ix in ix_arr {
        let ix_obj = match ix.as_object() {
            Some(m) => m,
            None => continue,
        };
        let ix_name = match ix_obj.get("name").and_then(|v| v.as_str()) {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => continue,
        };
        let mut accounts = Vec::new();
        if let Some(acc_arr) = ix_obj.get("accounts").and_then(|v| v.as_array()) {
            flatten_idl_accounts(acc_arr, "", &mut accounts, &mut saw_v30, 0);
        }
        instructions.push(AnchorIdlInstruction {
            name: ix_name,
            accounts,
        });
    }

    if instructions.is_empty() {
        return None;
    }

    Some(AnchorIdlDoc {
        source_uri: source_uri.to_string(),
        program_name,
        spec_generation: if saw_v30 {
            "anchor-0.30+"
        } else {
            "anchor-0.29"
        },
        instructions,
    })
}

fn normalize_ident(name: &str) -> String {
    name.chars()
        .filter(|c| *c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn is_leaf_anchor_account_type(ty: &str) -> bool {
    let t = ty.replace(' ', "");
    t.contains("Account<")
        || t.contains("AccountInfo<")
        || t.contains("UncheckedAccount<")
        || t.contains("Signer<")
        || t.contains("Program<")
        || t.contains("Sysvar<")
        || t.contains("InterfaceAccount<")
        || t.contains("Interface<")
        || t.contains("AccountLoader<")
        || t.contains("SystemAccount<")
        || t.contains("TokenAccount")
        || t.contains("Mint")
        || t == "AccountInfo"
        || t == "Signer"
}

fn account_attr_tokens(field: &ParsedField) -> Vec<String> {
    let mut tokens = Vec::new();
    for attr in &field.attrs {
        let trimmed = attr.trim();
        let inner = if let Some(rest) = trimmed.strip_prefix("#[account(") {
            rest.strip_suffix(")]").unwrap_or(rest)
        } else {
            continue;
        };
        // Split top-level comma-separated items inside #[account(...)]
        let mut depth = 0i32;
        let mut start = 0usize;
        let bytes = inner.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            match b {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' if depth > 0 => depth -= 1,
                b',' if depth == 0 => {
                    let part = inner[start..i].trim();
                    if !part.is_empty() {
                        tokens.push(part.to_string());
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
        let tail = inner[start..].trim();
        if !tail.is_empty() {
            tokens.push(tail.to_string());
        }
    }
    tokens
}

fn rust_field_privileges(st: &ParsedStruct, field: &ParsedField) -> (bool, bool) {
    let ty_norm = field.ty.replace(' ', "");
    let attrs = account_attr_tokens(field);

    let mut is_signer = ty_norm.contains("Signer<") || ty_norm == "Signer";
    let mut is_mut = false;
    let mut has_init = false;
    let mut has_seeds = false;

    for tok in &attrs {
        let compact: String = tok.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if compact == "mut" {
            is_mut = true;
        } else if compact == "signer" {
            is_signer = true;
        } else if compact == "init" || compact == "init_if_needed" {
            is_mut = true;
            has_init = true;
        } else if compact.starts_with("close=") || compact.starts_with("realloc=") {
            is_mut = true;
        } else if compact.starts_with("seeds=") {
            has_seeds = true;
        }
    }

    // In Anchor, `#[account(init, payer = ..., space = ...)]` WITHOUT `seeds = [...]`
    // creates a keypair account that signs the creation transaction.
    if has_init && !has_seeds {
        is_signer = true;
    }

    // If another field in the same struct lists this field as `payer = <name>` or `close = <name>`,
    // Anchor requires it to be writable.
    if !is_mut {
        for other in &st.fields {
            if other.name == field.name {
                continue;
            }
            for tok in account_attr_tokens(other) {
                let compact: String = tok.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                if compact == format!("payer={}", field.name)
                    || compact == format!("close={}", field.name)
                {
                    is_mut = true;
                }
            }
        }
    }

    (is_signer, is_mut)
}

fn extract_context_struct_name(signature: &str) -> Option<String> {
    let idx = signature.find("Context<")?;
    let rest = &signature[idx + "Context<".len()..];
    let mut depth = 1i32;
    let mut end = 0usize;
    for (pos, ch) in rest.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => {
                depth -= 1;
                if depth == 0 {
                    end = pos;
                    break;
                }
            }
            _ => {}
        }
    }
    let inside = &rest[..end];
    let last_arg = inside.rsplit(',').next()?.trim();
    let struct_name = last_arg
        .split('<')
        .next()
        .unwrap_or(last_arg)
        .trim()
        .trim_start_matches('&')
        .trim();
    if struct_name.is_empty() {
        None
    } else {
        Some(struct_name.to_string())
    }
}

/// Cross-verifies all parsed Anchor IDL documents against all `#[derive(Accounts)]` structs
/// in the workspace (Rule `SG-V15-001`).
pub fn analyze_anchor_idl_workspace(
    parsed_files: &[ParsedSource],
    idl_docs: &[(String, String)],
) -> IdlCrossCheckReport {
    let mut report = IdlCrossCheckReport::default();
    if idl_docs.is_empty() || parsed_files.is_empty() {
        return report;
    }

    // Index all #[derive(Accounts)] structs across workspace
    let mut accounts_structs: BTreeMap<String, (&ParsedSource, &ParsedStruct)> = BTreeMap::new();
    let mut norm_struct_map: BTreeMap<String, String> = BTreeMap::new();
    let mut fn_to_struct: BTreeMap<String, String> = BTreeMap::new();

    for ps in parsed_files {
        for st in &ps.structs {
            if st.is_accounts_derive {
                accounts_structs.insert(st.name.clone(), (ps, st));
                norm_struct_map.insert(normalize_ident(&st.name), st.name.clone());
            }
        }
        for func in &ps.functions {
            if let Some(sname) = extract_context_struct_name(&func.signature) {
                fn_to_struct.insert(normalize_ident(&func.name), sname);
            }
        }
    }

    if accounts_structs.is_empty() {
        return report;
    }

    let mut emitted_keys: BTreeSet<(String, usize, String)> = BTreeSet::new();

    for (idl_uri, idl_raw) in idl_docs {
        let doc = match parse_anchor_idl(idl_uri, idl_raw) {
            Some(d) => d,
            None => continue,
        };
        report.idl_files_parsed += 1;

        for ix in &doc.instructions {
            let ix_norm = normalize_ident(&ix.name);
            let target_struct_name = fn_to_struct
                .get(&ix_norm)
                .or_else(|| norm_struct_map.get(&ix_norm));
            let (ps, st) = match target_struct_name.and_then(|n| accounts_structs.get(n)) {
                Some(pair) => *pair,
                None => continue,
            };
            report.instructions_checked += 1;

            // Build normalized field lookup for this #[derive(Accounts)] struct
            let mut field_by_norm: BTreeMap<String, &ParsedField> = BTreeMap::new();
            for field in &st.fields {
                if is_leaf_anchor_account_type(&field.ty) {
                    field_by_norm.insert(normalize_ident(&field.name), field);
                }
            }

            for idl_acc in &ix.accounts {
                let acc_norm = normalize_ident(&idl_acc.name);
                let field = match field_by_norm.get(&acc_norm) {
                    Some(f) => *f,
                    None => continue,
                };
                report.accounts_checked += 1;

                let (rust_is_signer, rust_is_mut) = rust_field_privileges(st, field);
                let mut drifts: Vec<String> = Vec::new();
                if idl_acc.is_signer != rust_is_signer {
                    drifts.push(format!(
                        "signer drift (IDL {}={}, Rust signer={})",
                        if doc.spec_generation == "anchor-0.30+" {
                            "signer"
                        } else {
                            "isSigner"
                        },
                        idl_acc.is_signer,
                        rust_is_signer
                    ));
                }
                if idl_acc.is_mut != rust_is_mut {
                    drifts.push(format!(
                        "mutability drift (IDL {}={}, Rust mut={})",
                        if doc.spec_generation == "anchor-0.30+" {
                            "writable"
                        } else {
                            "isMut"
                        },
                        idl_acc.is_mut,
                        rust_is_mut
                    ));
                }

                if !drifts.is_empty() {
                    let sym = format!("{}::{}", st.name, field.name);
                    let dedup_key = (ps.file_uri.clone(), field.line, sym.clone());
                    if emitted_keys.insert(dedup_key) {
                        report.findings.push(build_finding(
                            &RULE_V15_ANCHOR_IDL_DRIFT,
                            &ps.file_uri,
                            field.line,
                            1,
                            &sym,
                            format!(
                                "Anchor IDL `{}` ({}, instruction `{}`) disagrees with Rust account `{}.{}`: {}.",
                                doc.source_uri,
                                doc.spec_generation,
                                ix.name,
                                st.name,
                                field.name,
                                drifts.join("; ")
                            ),
                            ps.line_snippet(field.line),
                        ));
                    }
                }
            }
        }
    }

    report
}

/// Extracts an embedded `const ANCHOR_IDL_JSON: &str = r#"{...}"#;` literal if present
/// (enables single-file `--scan-file` and built-in corpus verification of `SG-V15-001`).
fn extract_embedded_anchor_idl(code_no_comments: &str) -> Option<String> {
    let idx = code_no_comments.find("ANCHOR_IDL_JSON")?;
    let rest = &code_no_comments[idx + "ANCHOR_IDL_JSON".len()..];
    let eq = rest.find('=')?;
    let rhs = rest[eq + 1..].trim_start();
    if let Some(after_r) = rhs.strip_prefix('r') {
        let mut hashes = 0usize;
        let bytes = after_r.as_bytes();
        while hashes < bytes.len() && bytes[hashes] == b'#' {
            hashes += 1;
        }
        if hashes < bytes.len() && bytes[hashes] == b'"' {
            let content = &after_r[hashes + 1..];
            let mut end_pat = String::with_capacity(1 + hashes);
            end_pat.push('"');
            for _ in 0..hashes {
                end_pat.push('#');
            }
            let end_idx = content.find(&end_pat)?;
            return Some(content[..end_idx].to_string());
        }
    } else if let Some(after_q) = rhs.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = after_q.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next()? {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            } else if ch == '"' {
                return Some(out);
            } else {
                out.push(ch);
            }
        }
    }
    None
}

/// Convenience helper for pairing one Rust source file with one external Anchor `idl.json`.
pub fn analyze_rust_with_anchor_idl(
    rs_uri: &str,
    rs_src: &str,
    idl_uri: &str,
    idl_json: &str,
) -> Vec<Finding> {
    let parsed = ParsedSource::parse(rs_uri, rs_src);
    let mut findings = analyze_v15_single_file(&parsed);
    let idl_rep = analyze_anchor_idl_workspace(
        &[parsed],
        &[(idl_uri.to_string(), idl_json.to_string())],
    );
    findings.extend(idl_rep.findings);
    findings
}

// ============================================================================
// Rules SG-V15-002..005 (Single-File Intraprocedural Hardening Checks)
// ============================================================================

fn has_remaining_accounts_writable_guard(func_body: &str, module_code: &str) -> bool {
    let check_src = |s: &str| {
        s.contains(".owner ==")
            || s.contains(".owner !=")
            || s.contains("owner() ==")
            || s.contains("owner() !=")
            || contains_ident(s, "is_owned_by")
            || s.contains("require_keys_eq!")
            || s.contains("!acc.is_writable")
            || s.contains("is_writable") && (s.contains("return Err") || s.contains("require!("))
            || contains_ident(s, "allowlist")
            || contains_ident(s, "whitelist")
            || s.contains("ALLOWED_")
            || contains_ident(s, "assert_allowed_remaining")
            || contains_ident(s, "verify_remaining_pools")
            || contains_ident(s, "validate_remaining")
            || contains_ident(s, "expected_owner")
    };
    check_src(func_body) || check_src(module_code)
}

fn check_v15_002_remaining_writable_cpi(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    if !contains_ident(body, "remaining_accounts") {
        return;
    }

    // Strictly targets writable AccountMeta::new(...) construction or direct mutable borrows
    // on remaining_accounts entries (orthogonal to SG-CPI-003 plain forwarding).
    let has_writable_meta = body.contains("AccountMeta::new(");
    let has_direct_mut_borrow = body.contains("try_borrow_mut_lamports")
        || body.contains("try_borrow_mut_data")
        || body.contains("lamports.borrow_mut()")
        || body.contains("data.borrow_mut()");

    if !(has_writable_meta || has_direct_mut_borrow) {
        return;
    }
    if has_remaining_accounts_writable_guard(body, &parsed.code_clean) {
        return;
    }

    let trigger_off = body
        .find("AccountMeta::new(")
        .or_else(|| body.find("try_borrow_mut_lamports"))
        .or_else(|| body.find("try_borrow_mut_data"))
        .or_else(|| body.find("lamports.borrow_mut()"))
        .or_else(|| body.find("data.borrow_mut()"))
        .unwrap_or(0);
    let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + trigger_off);
    let detail = if has_writable_meta {
        "constructs writable `AccountMeta::new(...)` entries from unvalidated `remaining_accounts` into CPI"
    } else {
        "mutably borrows data/lamports on unvalidated `remaining_accounts`"
    };
    findings.push(build_finding(
        &RULE_V15_REMAINING_WRITABLE_CPI,
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` {} without verifying account owner, pubkey allowlist, or writability constraints.",
            func.name, detail
        ),
        parsed.line_snippet(line),
    ));
}

fn missing_t22_core_extensions(code: &str) -> Vec<&'static str> {
    let mut missing = Vec::new();
    let has_perm_delegate = code.contains("PermanentDelegate") || code.contains("permanent_delegate");
    let has_transfer_hook = code.contains("TransferHook") || code.contains("transfer_hook");
    let has_transfer_fee = code.contains("TransferFeeConfig")
        || code.contains("TransferFee")
        || code.contains("transfer_fee");
    if !has_perm_delegate {
        missing.push("PermanentDelegate");
    }
    if !has_transfer_hook {
        missing.push("TransferHook");
    }
    if !has_transfer_fee {
        missing.push("TransferFeeConfig");
    }
    missing
}

fn is_t22_mint_onboarding_fn(fn_lower: &str) -> bool {
    fn_lower.starts_with("register_") && fn_lower.contains("mint")
        || fn_lower.starts_with("whitelist_") && fn_lower.contains("mint")
        || fn_lower.starts_with("accept_") && fn_lower.contains("mint")
        || fn_lower.starts_with("add_supported_") && fn_lower.contains("mint")
        || fn_lower.contains("onboard_t22")
        || fn_lower.contains("configure_t22")
        || fn_lower.contains("init_t22_pool")
        || fn_lower.contains("create_t22_reserve")
        || fn_lower.contains("validate_t22_mint")
}

fn check_v15_003_t22_extension_guard(parsed: &ParsedSource, findings: &mut Vec<Finding>) {
    // Only evaluate files that actually use Token-2022 / ExtensionType / PodStateWithExtensions
    let mod_code = &parsed.code_clean;
    let uses_t22_ext_api = parsed.is_token_2022
        || mod_code.contains("ExtensionType::")
        || mod_code.contains("PodStateWithExtensions")
        || contains_ident(mod_code, "get_extension_types");
    if !uses_t22_ext_api {
        return;
    }

    // Skip reference Token-2022 program internal implementation files (not third-party custody apps)
    if parsed.file_uri.contains("extension/")
        && (parsed.file_uri.contains("program/src/") || parsed.file_uri.contains("interface/src/"))
    {
        return;
    }

    let missing = missing_t22_core_extensions(mod_code);
    if missing.is_empty() {
        return;
    }

    for func in &parsed.functions {
        let body = &func.body_clean;
        let fn_lower = func.name.to_ascii_lowercase();

        // Path A: Explicit extension-list / PodStateWithExtensions mint inspection missing 1+ of the 3 hazards
        let inspects_ext_list = (contains_ident(body, "get_extension_types")
            || body.contains("PodStateWithExtensions")
            || body.contains("ExtensionType::"))
            && (body.contains("Mint") || body.contains("mint") || fn_lower.contains("mint"));

        // Path B: Dedicated Token-2022 mint registration/onboarding handler accepting InterfaceAccount<Mint>
        let onboards_t22_mint = is_t22_mint_onboarding_fn(&fn_lower)
            && (body.contains("mint")
                || parsed
                    .context_struct_for_fn(func)
                    .map(|st| {
                        st.fields.iter().any(|f| {
                            f.ty.contains("InterfaceAccount")
                                && (f.ty.contains("Mint") || f.name.contains("mint"))
                        })
                    })
                    .unwrap_or(false));

        if !inspects_ext_list && !onboards_t22_mint {
            continue;
        }

        let trigger_off = body
            .find("get_extension_types")
            .or_else(|| body.find("PodStateWithExtensions"))
            .or_else(|| body.find("ExtensionType::"))
            .unwrap_or(0);
        let (line, col) =
            line_col_of_offset(&parsed.code_clean, func.body_byte_offset + trigger_off);
        findings.push(build_finding(
            &RULE_V15_T22_EXTENSION_GUARD,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Token-2022 mint handler `{}` omits explicit guard(s) for critical extension(s): {}.",
                func.name,
                missing.join(", ")
            ),
            parsed.line_snippet(line),
        ));
    }
}

fn has_discriminator_wipe(body: &str, ctx_struct: Option<&ParsedStruct>) -> bool {
    if let Some(st) = ctx_struct {
        if st.fields.iter().any(|f| {
            f.attrs
                .iter()
                .any(|a| a.contains("close =") || a.contains("close="))
        }) {
            return true;
        }
    }
    let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    body.contains("CLOSED_ACCOUNT_DISCRIMINATOR")
        || compact.contains("[255u8;8]")
        || compact.contains("[255;8]")
        || compact.contains("[0xff;8]")
        || compact.contains("[0xFF;8]")
        || compact.contains("[0xffu8;8]")
        || compact.contains("[0xFFu8;8]")
        || body.contains(".fill(0)")
        || body.contains("realloc(0")
        || body.contains("resize(0")
}

fn zeroes_lamports_directly(body: &str) -> bool {
    let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    compact.contains("lamports.borrow_mut()=0")
        || compact.contains("try_borrow_mut_lamports()?=0")
        || compact.contains("set_lamports(0)")
        || compact.contains("lamports_mut()=0")
}

fn is_legacy_close_fn_name(fn_lower: &str) -> bool {
    fn_lower.contains("close")
        || fn_lower.contains("destroy")
        || fn_lower.contains("reclaim")
        || fn_lower.contains("shutdown")
        || fn_lower.contains("teardown")
        || fn_lower.contains("purge")
}

fn is_settlement_zero_lamport_fn_name(fn_lower: &str) -> bool {
    fn_lower.contains("settle")
        || fn_lower.contains("finalize")
        || fn_lower.contains("redeem")
        || fn_lower.contains("withdraw_all")
        || fn_lower.contains("liquidate")
        || fn_lower.contains("unwind")
        || fn_lower.contains("cancel")
        || fn_lower.contains("exit_")
        || fn_lower.contains("drain")
        || fn_lower.contains("sweep")
}

fn check_v15_004_close_revival(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;
    let fn_lower = func.name.to_ascii_lowercase();
    let ctx_struct = parsed.context_struct_for_fn(func);
    if has_discriminator_wipe(body, ctx_struct) {
        return;
    }

    let zeroes = zeroes_lamports_directly(body);
    let drains_sub = body.contains("sub_lamports(");
    let has_assign_sys =
        body.contains(".assign(&system_program::ID)") || body.contains(".assign(&System::id())");
    let has_spl_close_cpi = body.contains("token::close_account(")
        || body.contains("token_interface::close_account(")
        || body.contains("spl_token::instruction::close_account(");

    let is_zero_byte_marker_flag_only =
        body.contains("_flag.assign(") && !body.contains("try_borrow_mut_data") && !body.contains("data.borrow_mut");

    // Surface A: assign(&system_program::ID) (on a data-bearing account, excluding zero-byte marker PDAs)
    // OR SPL close_account paired with manual state lamport drain, without wiping the 8-byte discriminator.
    let surface_a = (has_assign_sys && (zeroes || drains_sub) && !is_zero_byte_marker_flag_only)
        || (has_spl_close_cpi && (zeroes || drains_sub));

    // Surface B: non-close-named settlement/finalize/redeem/withdraw_all handler zeroes lamports
    // without discriminator wipe (orthogonal to SG-MEM-002 which only checks close/destroy/etc.).
    let surface_b = !is_legacy_close_fn_name(&fn_lower)
        && is_settlement_zero_lamport_fn_name(&fn_lower)
        && zeroes;

    if !(surface_a || surface_b) {
        return;
    }

    let trigger_off = body
        .find("set_lamports(0)")
        .or_else(|| body.find("borrow_mut()"))
        .or_else(|| body.find("sub_lamports("))
        .or_else(|| body.find("assign("))
        .unwrap_or(0);
    let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + trigger_off);
    findings.push(build_finding(
        &RULE_V15_CLOSE_REVIVAL_DISCRIMINATOR,
        &parsed.file_uri,
        line,
        col,
        &func.name,
        format!(
            "Function `{}` drains account lamports to zero without writing `CLOSED_ACCOUNT_DISCRIMINATOR` (`[255u8; 8]`), risking same-tx revival/reinitialization.",
            func.name
        ),
        parsed.line_snippet(line),
    ));
}

fn has_verified_instructions_sysvar_pin(parsed: &ParsedSource, func: &ParsedFunction) -> bool {
    let body = &func.body_clean;
    if body.contains("sysvar::instructions::ID")
        || body.contains("sysvar::instructions::id()")
        || body.contains("sysvar::instructions::check_id")
        || contains_ident(body, "INSTRUCTIONS_ID")
    {
        return true;
    }
    if let Some(st) = parsed.context_struct_for_fn(func) {
        for f in &st.fields {
            let joined = f.attrs.join(" ");
            if joined.contains("sysvar::instructions::ID")
                || joined.contains("sysvar::instructions::id()")
                || joined.contains("INSTRUCTIONS_ID")
                || f.ty.contains("Sysvar<")
            {
                return true;
            }
        }
    }
    false
}

fn check_v15_005_sysvar_instructions_spoof(
    parsed: &ParsedSource,
    func: &ParsedFunction,
    findings: &mut Vec<Finding>,
) {
    let body = &func.body_clean;

    // Surface A: Deprecated unchecked `load_instruction_at(` or `load_current_index(`
    // (missing `_checked` suffix allows forged account injection).
    let unchecked_load_pos = find_ident_offsets(body, "load_instruction_at")
        .into_iter()
        .find(|&pos| body[pos + "load_instruction_at".len()..].trim_start().starts_with('('));
    let unchecked_idx_pos = find_ident_offsets(body, "load_current_index")
        .into_iter()
        .find(|&pos| body[pos + "load_current_index".len()..].trim_start().starts_with('('));

    if let Some(off) = unchecked_load_pos.or(unchecked_idx_pos) {
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + off);
        findings.push(build_finding(
            &RULE_V15_SYSVAR_INSTRUCTIONS_SPOOF,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Function `{}` calls deprecated unchecked `sysvar::instructions` loader (`load_instruction_at`/`load_current_index`), allowing spoofed sysvar account injection.",
                func.name
            ),
            parsed.line_snippet(line),
        ));
        return;
    }

    // Surface B: Checked loader on an address-pinned instructions sysvar (orthogonal to SG-CPI-006 V26)
    // that reads `.data` or `.accounts` from the loaded instruction WITHOUT validating `.program_id`!
    let checked_load_pos = body
        .find("load_instruction_at_checked(")
        .or_else(|| body.find("get_instruction_relative("));
    let Some(load_off) = checked_load_pos else {
        return;
    };

    // Orthogonal to SG-CPI-006 (fires only when sysvar pin exists so SG-CPI-006 would not flag it)
    // and orthogonal to SG-MSE-002 (Ed25519/Secp256k1 precompile introspection).
    if !has_verified_instructions_sysvar_pin(parsed, func) {
        return;
    }
    if body.contains("ed25519_program") || body.contains("secp256k1_program") {
        return;
    }

    let body_no_ctx_accounts = body.replace("ctx.accounts", "");
    let inspects_ix_payload = body.contains(".data") || body_no_ctx_accounts.contains(".accounts");
    let verifies_ix_program_id = body.contains(".program_id")
        || body.contains("program_id ==")
        || body.contains("program_id !=")
        || body.contains("require_keys_eq!")
        || body.contains("check_id(");

    if inspects_ix_payload && !verifies_ix_program_id {
        let (line, col) = line_col_of_offset(&parsed.code_clean, func.body_byte_offset + load_off);
        findings.push(build_finding(
            &RULE_V15_SYSVAR_INSTRUCTIONS_SPOOF,
            &parsed.file_uri,
            line,
            col,
            &func.name,
            format!(
                "Function `{}` introspects instruction `.data`/`.accounts` via `sysvar::instructions` without verifying the loaded instruction's `program_id`.",
                func.name
            ),
            parsed.line_snippet(line),
        ));
    }
}

/// Runs Suite 15 single-file rules (`SG-V15-002..005` plus embedded `ANCHOR_IDL_JSON` `SG-V15-001`).
pub fn analyze_v15_single_file(parsed: &ParsedSource) -> Vec<Finding> {
    let mut findings = Vec::new();

    if let Some(embedded_idl) = extract_embedded_anchor_idl(&parsed.code_no_comments) {
        let rep = analyze_anchor_idl_workspace(
            std::slice::from_ref(parsed),
            &[("embedded:ANCHOR_IDL_JSON".to_string(), embedded_idl)],
        );
        findings.extend(rep.findings);
    }

    for func in &parsed.functions {
        check_v15_002_remaining_writable_cpi(parsed, func, &mut findings);
        check_v15_004_close_revival(parsed, func, &mut findings);
        check_v15_005_sysvar_instructions_spoof(parsed, func, &mut findings);
    }
    check_v15_003_t22_extension_guard(parsed, &mut findings);

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v15_01_pure_stdlib_json_parser_rfc8259_and_depth_guard() {
        let doc = r#"{
            "name": "vault_app",
            "version": "0.1.0",
            "escaped": "line1\n\t\"quote\"\\u0041\u0042\uD83D\uDE80",
            "nums": [0, -42, 3.14159, 1e10],
            "flags": [true, false, null],
            "nested": {"a": {"b": 7}}
        }"#;
        let v = parse_json(doc).expect("valid JSON");
        assert_eq!(v.get("name").and_then(|x| x.as_str()), Some("vault_app"));
        assert_eq!(
            v.get("escaped").and_then(|x| x.as_str()),
            Some("line1\n\t\"quote\"\\u0041B\u{1F680}")
        );
        assert_eq!(
            v.get("nested")
                .and_then(|x| x.get("a"))
                .and_then(|x| x.get("b"))
                .and_then(|x| x.as_i64()),
            Some(7)
        );
        assert!(parse_json("{\"a\":1} trailing").is_err());
        assert!(parse_json("[01]").is_err());

        // Depth limit guard against malicious deeply nested JSON
        let deep = format!("{}{}", "[".repeat(MAX_JSON_DEPTH + 4), "]".repeat(MAX_JSON_DEPTH + 4));
        assert!(matches!(parse_json(&deep), Err(JsonError::DepthExceeded(_))));
    }

    #[test]
    fn test_v15_02_anchor_idl_v029_and_v030_drift_detected_and_clean_passes() {
        let rs_vuln = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct WithdrawFunds<'info> {
    /// CHECK: missing Signer in Rust while IDL declares signer=true
    pub admin_authority: UncheckedAccount<'info>,
    #[account(mut)]
    pub vault_state: Account<'info, VaultState>,
}
pub fn withdraw_funds(ctx: Context<WithdrawFunds>, amount: u64) -> Result<()> {
    let _ = (ctx, amount);
    Ok(())
}
"#;
        // Anchor 0.29 format (isSigner/isMut)
        let idl_029 = r#"{
            "version": "0.1.0",
            "name": "vault",
            "instructions": [{
                "name": "withdrawFunds",
                "accounts": [
                    { "name": "adminAuthority", "isMut": false, "isSigner": true },
                    { "name": "vaultState", "isMut": false, "isSigner": false }
                ],
                "args": []
            }]
        }"#;
        let f_029 = analyze_rust_with_anchor_idl("vault.rs", rs_vuln, "idl/vault_029.json", idl_029);
        assert_eq!(f_029.len(), 2, "expected both signer and mut drift: {:?}", f_029);
        assert!(f_029.iter().all(|f| f.rule_id == "SG-V15-001"));

        // Anchor 0.30+ format (signer/writable + nested composite accounts)
        let idl_030 = r#"{
            "address": "11111111111111111111111111111111",
            "metadata": { "name": "vault", "version": "0.2.0", "spec": "0.1.0" },
            "instructions": [{
                "name": "withdraw_funds",
                "accounts": [
                    { "name": "authGroup", "accounts": [
                        { "name": "admin_authority", "writable": false, "signer": true }
                    ]},
                    { "name": "vault_state", "writable": true, "signer": false }
                ],
                "args": []
            }]
        }"#;
        let f_030 = analyze_rust_with_anchor_idl("vault.rs", rs_vuln, "idl/vault_030.json", idl_030);
        assert_eq!(f_030.len(), 1, "expected exact signer drift in v0.30 IDL: {:?}", f_030);
        assert!(f_030[0].message.contains("anchor-0.30+"));

        // Clean synced Rust + Anchor 0.30+ IDL -> 0 findings
        let rs_clean = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct WithdrawFunds<'info> {
    pub admin_authority: Signer<'info>,
    #[account(mut)]
    pub vault_state: Account<'info, VaultState>,
}
pub fn withdraw_funds(ctx: Context<WithdrawFunds>, amount: u64) -> Result<()> {
    let _ = (ctx, amount);
    Ok(())
}
"#;
        let f_clean =
            analyze_rust_with_anchor_idl("vault.rs", rs_clean, "idl/vault_030.json", idl_030);
        assert_eq!(f_clean.len(), 0, "unexpected FP on synced IDL: {:?}", f_clean);
    }

    #[test]
    fn test_v15_03_remaining_accounts_writable_cpi_escalation_and_safe() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn dispatch_batch(ctx: Context<Batch>, data: Vec<u8>) -> Result<()> {
    let mut metas = Vec::new();
    for acc in ctx.remaining_accounts {
        metas.push(AccountMeta::new(*acc.key, false));
    }
    let ix = Instruction { program_id: ctx.accounts.target.key(), accounts: metas, data };
    invoke(&ix, ctx.remaining_accounts)?;
    Ok(())
}
"#;
        let f = analyze_v15_single_file(&ParsedSource::parse("batch.rs", vuln));
        assert_eq!(f.len(), 1, "f={:?}", f);
        assert_eq!(f[0].rule_id, "SG-V15-002");

        let safe = r#"
use anchor_lang::prelude::*;
pub fn dispatch_batch_safe(ctx: Context<Batch>, data: Vec<u8>) -> Result<()> {
    let mut metas = Vec::new();
    for acc in ctx.remaining_accounts {
        require!(acc.owner == &EXPECTED_POOL_OWNER, ErrCode::BadOwner);
        require!(!acc.is_writable, ErrCode::UnexpectedWritable);
        metas.push(AccountMeta::new_readonly(*acc.key, false));
    }
    let ix = Instruction { program_id: ctx.accounts.target.key(), accounts: metas, data };
    invoke(&ix, ctx.remaining_accounts)?;
    Ok(())
}
"#;
        let fs = analyze_v15_single_file(&ParsedSource::parse("batch_safe.rs", safe));
        assert_eq!(fs.len(), 0, "unexpected FP: {:?}", fs);
    }

    #[test]
    fn test_v15_04_t22_partial_extension_check_caught_and_full_triple_guard_clean() {
        let vuln = r#"
use anchor_lang::prelude::*;
use spl_token_2022::extension::{BaseStateWithExtensions, ExtensionType, PodStateWithExtensions};
pub fn validate_t22_mint(mint_data: &[u8]) -> Result<()> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    for ext in mint.get_extension_types()? {
        if matches!(ext, ExtensionType::TransferFeeConfig) {
            return Err(ErrCode::FeeNotAllowed.into());
        }
    }
    Ok(())
}
"#;
        let f = analyze_v15_single_file(&ParsedSource::parse("t22_partial.rs", vuln));
        assert_eq!(f.len(), 1, "f={:?}", f);
        assert_eq!(f[0].rule_id, "SG-V15-003");
        assert!(f[0].message.contains("PermanentDelegate"));
        assert!(f[0].message.contains("TransferHook"));

        let safe = r#"
use anchor_lang::prelude::*;
use spl_token_2022::extension::{BaseStateWithExtensions, ExtensionType, PodStateWithExtensions};
pub fn validate_t22_mint_safe(mint_data: &[u8]) -> Result<()> {
    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;
    for ext in mint.get_extension_types()? {
        if matches!(
            ext,
            ExtensionType::PermanentDelegate
                | ExtensionType::TransferHook
                | ExtensionType::TransferFeeConfig
        ) {
            return Err(ErrCode::UnsupportedExtension.into());
        }
    }
    Ok(())
}
"#;
        let fs = analyze_v15_single_file(&ParsedSource::parse("t22_safe.rs", safe));
        assert_eq!(fs.len(), 0, "unexpected FP: {:?}", fs);
    }

    #[test]
    fn test_v15_05_close_revival_without_discriminator_wipe_and_safe() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn settle_escrow_vault(escrow: &AccountInfo, dest: &AccountInfo) -> Result<()> {
    let lamports = escrow.lamports();
    **dest.lamports.borrow_mut() += lamports;
    **escrow.lamports.borrow_mut() = 0;
    escrow.assign(&system_program::ID);
    Ok(())
}
"#;
        let f = analyze_v15_single_file(&ParsedSource::parse("revival.rs", vuln));
        assert_eq!(f.len(), 1, "f={:?}", f);
        assert_eq!(f[0].rule_id, "SG-V15-004");

        let safe = r#"
use anchor_lang::prelude::*;
pub fn settle_escrow_vault_safe(escrow: &AccountInfo, dest: &AccountInfo) -> Result<()> {
    let mut data = escrow.try_borrow_mut_data()?;
    data[..8].copy_from_slice(&CLOSED_ACCOUNT_DISCRIMINATOR);
    let lamports = escrow.lamports();
    **dest.lamports.borrow_mut() += lamports;
    **escrow.lamports.borrow_mut() = 0;
    escrow.assign(&system_program::ID);
    Ok(())
}
"#;
        let fs = analyze_v15_single_file(&ParsedSource::parse("revival_safe.rs", safe));
        assert_eq!(fs.len(), 0, "unexpected FP: {:?}", fs);
    }

    #[test]
    fn test_v15_06_sysvar_instructions_introspection_spoofing_and_safe() {
        let vuln_unchecked = r#"
use anchor_lang::prelude::*;
use solana_program::sysvar::instructions::load_instruction_at;
pub fn check_preceding_ix(ix_sysvar: &AccountInfo) -> Result<()> {
    let ix = load_instruction_at(0, ix_sysvar)?;
    let _tag = ix.data[0];
    Ok(())
}
"#;
        let f1 = analyze_v15_single_file(&ParsedSource::parse("spoof1.rs", vuln_unchecked));
        assert_eq!(f1.len(), 1, "f1={:?}", f1);
        assert_eq!(f1[0].rule_id, "SG-V15-005");

        let vuln_no_prog = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct CheckAuthIx<'info> {
    /// CHECK: address pinned to instructions sysvar
    #[account(address = sysvar::instructions::ID)]
    pub ix_sysvar: UncheckedAccount<'info>,
}
pub fn verify_sibling_ix(ctx: Context<CheckAuthIx>) -> Result<()> {
    let ix = load_instruction_at_checked(0, &ctx.accounts.ix_sysvar)?;
    require!(ix.data[0] == 7, ErrCode::BadTag);
    Ok(())
}
"#;
        let f2 = analyze_v15_single_file(&ParsedSource::parse("spoof2.rs", vuln_no_prog));
        assert_eq!(f2.len(), 1, "f2={:?}", f2);
        assert_eq!(f2[0].rule_id, "SG-V15-005");

        let safe = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct CheckAuthIx<'info> {
    /// CHECK: address pinned to instructions sysvar
    #[account(address = sysvar::instructions::ID)]
    pub ix_sysvar: UncheckedAccount<'info>,
}
pub fn verify_sibling_ix_safe(ctx: Context<CheckAuthIx>) -> Result<()> {
    let ix = load_instruction_at_checked(0, &ctx.accounts.ix_sysvar)?;
    require_keys_eq!(ix.program_id, EXPECTED_VERIFIER_ID);
    require!(ix.data[0] == 7, ErrCode::BadTag);
    Ok(())
}
"#;
        let fs = analyze_v15_single_file(&ParsedSource::parse("spoof_safe.rs", safe));
        assert_eq!(fs.len(), 0, "unexpected FP: {:?}", fs);
    }

    #[test]
    fn test_v15_07_anchor_idl_non_pda_init_is_signer_and_payer_is_mut_zero_fp() {
        let rs = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct CreateAccount<'info> {
    #[account(init, payer = payer, space = 8 + 64)]
    pub fresh_state: Account<'info, State>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}
pub fn create_account(ctx: Context<CreateAccount>) -> Result<()> {
    let _ = ctx;
    Ok(())
}
"#;
        let idl = r#"{
            "metadata": { "name": "app", "spec": "0.1.0" },
            "instructions": [{
                "name": "create_account",
                "accounts": [
                    { "name": "fresh_state", "writable": true, "signer": true },
                    { "name": "payer", "writable": true, "signer": true },
                    { "name": "system_program", "writable": false, "signer": false }
                ]
            }]
        }"#;
        let f = analyze_rust_with_anchor_idl("create.rs", rs, "idl/app.json", idl);
        assert_eq!(f.len(), 0, "non-PDA init account must match signer=true in IDL: {:?}", f);
    }

    #[test]
    fn test_v15_08_anchor_idl_pda_init_with_seeds_not_signer() {
        let rs = r#"
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct InitVaultPda<'info> {
    #[account(init, seeds = [b"vault", payer.key().as_ref()], bump, payer = payer, space = 8 + 64)]
    pub vault_pda: Account<'info, VaultState>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}
pub fn init_vault_pda(ctx: Context<InitVaultPda>) -> Result<()> {
    let _ = ctx;
    Ok(())
}
"#;
        let idl_ok = r#"{
            "metadata": { "name": "app", "spec": "0.1.0" },
            "instructions": [{
                "name": "init_vault_pda",
                "accounts": [
                    { "name": "vault_pda", "writable": true, "signer": false, "pda": {"seeds": []} },
                    { "name": "payer", "writable": true, "signer": true },
                    { "name": "system_program", "writable": false, "signer": false }
                ]
            }]
        }"#;
        let f = analyze_rust_with_anchor_idl("pda.rs", rs, "idl/pda.json", idl_ok);
        assert_eq!(f.len(), 0, "PDA init with seeds must match signer=false: {:?}", f);
    }

    #[test]
    fn test_v15_09_remaining_accounts_direct_mut_borrow_detected() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn drain_extra(ctx: Context<Drain>) -> Result<()> {
    for acc in ctx.remaining_accounts {
        let mut lam = acc.try_borrow_mut_lamports()?;
        **lam = 0;
    }
    Ok(())
}
"#;
        let f = analyze_v15_single_file(&ParsedSource::parse("drain.rs", vuln));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-V15-002");
    }

    #[test]
    fn test_v15_10_t22_mint_onboarding_handler_unguarded_detected() {
        let vuln = r#"
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{Mint, TokenInterface};
#[derive(Accounts)]
pub struct RegisterVaultMint<'info> {
    pub admin: Signer<'info>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn register_vault_mint(ctx: Context<RegisterVaultMint>) -> Result<()> {
    let _m = &ctx.accounts.mint;
    Ok(())
}
"#;
        let f = analyze_v15_single_file(&ParsedSource::parse("onboard.rs", vuln));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-V15-003");
        assert!(f[0].message.contains("PermanentDelegate"));
        assert!(f[0].message.contains("TransferHook"));
        assert!(f[0].message.contains("TransferFeeConfig"));
    }

    #[test]
    fn test_v15_11_spl_close_account_plus_state_drain_revival_detected() {
        let vuln = r#"
use anchor_lang::prelude::*;
pub fn close_vault_and_state(ctx: Context<CloseAll>) -> Result<()> {
    token::close_account(cpi_ctx)?;
    ctx.accounts.state.sub_lamports(1000)?;
    Ok(())
}
"#;
        let f = analyze_v15_single_file(&ParsedSource::parse("spl_close.rs", vuln));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "SG-V15-004");
    }

    #[test]
    fn test_v15_12_json_parser_rejects_malformed_inputs_fail_closed() {
        assert!(parse_json("").is_err());
        assert!(parse_json("{\"unterminated").is_err());
        assert!(parse_json("{\"bad_esc\":\"\\x41\"}").is_err());
        assert!(parse_json("{\"bad_surrogate\":\"\\uD800\"}").is_err());
        assert!(parse_json("[1, 2,]").is_err());
        assert!(parse_json("{\"a\": true,}").is_err());
        assert!(parse_anchor_idl("not_idl.json", "{\"foo\": 1}").is_none());
    }
}
