#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v2.3.0 -- Deterministic Telemetry, 107-Rule / 23-Suite Catalog,
Suite 23 CPI Return-Data Program-ID Spoofing, Versioned-Tx ALT Mutable-Authority /
Deactivation Spoof, Durable Nonce Advance Ordering / Authority Bypass, Token-2022
Transfer-Hook Reentrancy & ExtraAccountMetaList PDA Spoof, and Shared-PDA Anchor
init_if_needed Revival / Dust-Seeding DoS Fixtures, Machine-Applicable OASIS SARIF
2.1.0 results[].fixes[] & --emit-patch (5-Suite Real GNU patch -p1 5 -> 0) Inspector,
Native --sarif-diff PR Gate, LSP 3.17 Excerpts & 82-Vector 140-Byte SGATTEST Builder.

Builds or verifies `docs/data/v23_benchmark_and_vectors.json` directly from pinned
SolGuard v2.3.0 upstream telemetry (`benchmarks/real_oss_6repo_benchmark_v23.json`,
`crates/solguard-core/src/v23_alt_return_data_nonce_and_transfer_hook_analyzer.rs`,
`crates/solguard-core/src/v18_sarif_fixes_and_patch.rs`,
`crates/solguard-core/src/bin/solguard_v23_cli.rs`, `action.yml`,
`BENCHMARK_V23_REPORT.md`, `scripts/verify_v23_release.py`, `LICENSE`), pinned v2.2.0
workbench metadata (`docs/data/v22_benchmark_and_vectors.json`), and verbatim
`@solguard/verify`. 100% Pure Python 3 stdlib only, zero unsafe writes, zero assert,
zero bare except.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import os
import posixpath
import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

STAGE_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA_PATH = STAGE_ROOT / "docs" / "data" / "v23_benchmark_and_vectors.json"
DEFAULT_VERIFY_MJS = STAGE_ROOT / "docs" / "lib" / "solguard-verify.mjs"

LIVE_REPO_BASELINE_COMMIT = "16950ec80dc314b34e70e87cf2bd6ea13398dd32"
LIVE_REPO_BASELINE_COMMIT_SHORT = "16950ec8"
LIVE_CORE_BASELINE_COMMIT_SHORT = "2cc4d167"
CORE_RELEASE_TAG = "v2.3.0"

PINNED_V23_BENCH_SHA256 = "61f6bf5af7fbe5a3b5bead04212d37953d2750075e8380c60d4b6ef62ed8c98c"
PINNED_V23_ANALYZER_RS_SHA256 = "56e5ef577567c27cfe1a89787394517781f3954041a21d0dc286c9d3d93a5906"
PINNED_V23_FIXES_RS_SHA256 = "866727ad2f1c06197b5771b05304325c5fbc0ef8a5942888c08d8662295985de"
PINNED_V23_CLI_RS_SHA256 = "df8a2c02c08cf630c549c17f338b9b333131de1a63f723f34a7c2b08138a1098"
PINNED_V23_ACTION_YML_SHA256 = "31d50da261ccdd0e1c185b1a7a590e7910823aafa5912227096504d9427631b5"
PINNED_V23_REPORT_MD_SHA256 = "28495238ed54343140c7075b25c77a0d2e26dbecef0a6063bd567c6193f3bb33"
PINNED_V23_VERIFY_PY_SHA256 = "ec052066e59f1d7414ddcd46a4118ac89be27280c708989a6407f4581ae82734"
PINNED_V22_PAGES_DATA_SHA256 = "123094b5bd21ccbea42683793c2e92565264951a9506bec0cc36b13f2bb4b266"
PINNED_V22_BENCH_SHA256 = "405f0d4c95f8a508c0a1b05695f77a29109b9bef633999678a163f0f68c8c473"
PINNED_V21_BENCH_SHA256 = "71e5ef74f55b031aef3a18003957322d0063041f56365fe03d874ed89d40ba08"
PINNED_V20_BENCH_SHA256 = "4a7ccf072cce319a18dadd980fc1f382be50203ef1ea600d8225411b90928761"
PINNED_V19_BENCH_SHA256 = "144e767f4a084a74fa2aa3180f59f9034bebd7cecc84ac6d05e03132aaf2db2a"
PINNED_V18_BENCH_SHA256 = "7dc93695a431d50e1ebf563beb961b55b4c0710bb7f5632e92d7e8a82bfa22a4"
PINNED_V17_BENCH_SHA256 = "cc0ab25fe31d7f3cb424f33b37904845ceec1324135c3329f50f10c168c681f"
PINNED_V16_BENCH_SHA256 = "b14ff3c8df120d655c8d99717389cf6145a23fa438d59b50f2a130c16cfb2480"
PINNED_V15_BENCH_SHA256 = "fad89cab254505df6ebba5dcbb2ff5012852fbfcf1fa9d7b266834a18cdfbab5"
PINNED_V14_BENCH_SHA256 = "c6d65c9d97b98a6683180d846b2f058604a7d46f313f7e170b940f5838047750"
PINNED_V13_BENCH_SHA256 = "96dd71127d8832429d53c8bc5ffe5d720589b6781e6b2ff4ebec8b2723fee300"
PINNED_V12_BENCH_SHA256 = "cde0143472b870560de91fdb8217c4342d0959eba2699dc742e910cf0cb935ed"
PINNED_VERIFY_MJS_SHA256 = "0527eba43d91c7770162d4d7daed627926d998a0f01ea9ccb9a84f0bd1e7eb82"
PINNED_ATTEST_RS_SHA256 = "42627d3a88efeda11bde1b3b0e66f6e7b51c874f2bd62a503f33ed7d15a857a7"
PINNED_LICENSE_SHA256 = "df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df"
EXPECTED_DEVNET_PUBKEY = "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm"

PRODUCT_DEMO_150S_URL = "https://youtu.be/Y7F8NCtf-t8"
FOUNDER_PITCH_115S_URL = "https://youtu.be/-sfSrBUHJcA"

FORBIDDEN_OUT_TOKENS = (
    "kag" + "gle",
    "tok" + "en",
    "sec" + "ret",
    "k" + "ey",
    "e" + "nv",
    "cr" + "ed",
    "pass" + "wd",
)

FORBIDDEN_PAID_GPU_ENV_KEYS = (
    "VAST_API_" + "KEY",
    "RUNPOD_API_" + "KEY",
    "LAMBDA_API_" + "KEY",
    "CLOUD_GPU_SPEND_USD",
    "ALLOW_PAID_GPU",
    "PAID_GPU",
)

PROTECTED_SYS_PREFIXES = (
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/root",
    "/run",
    "/var",
    "/opt",
)

PROTECTED_INPUT_PREFIXES = (
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/root",
    "/run",
    "/var",
)

SUITE23_DIFF_LAB: List[Dict[str, str]] = [
    {
        "title": "56. Unvalidated CPI Return-Data Program-ID Spoofing (sol_get_return_data)",
        "rule": "SG-V23-001",
        "vulnerable": (
            "pub fn settle_quote_via_return_data(buf: &mut [u8; 32], ret_pid: &mut Pubkey) -> Result<u64> {\n"
            "    // BUG: reads CPI return data without asserting *ret_pid == EXPECTED_CALLEE_ID!\n"
            "    let len = sol_get_return_data(buf.as_mut_ptr(), 32, ret_pid);\n"
            "    require!(len >= 8, ErrCode::EmptyReturn);\n"
            "    Ok(u64::from_le_bytes(buf[..8].try_into().unwrap()))\n"
            "}"
        ),
        "recommended": (
            "pub fn settle_quote_via_return_data(buf: &mut [u8; 32], ret_pid: &mut Pubkey) -> Result<u64> {\n"
            "    let len = sol_get_return_data(buf.as_mut_ptr(), 32, ret_pid);\n"
            "    require_keys_eq!(*ret_pid, EXPECTED_CALLEE_ID, ErrCode::SpoofedReturnProgram);\n"
            "    require!(len >= 8, ErrCode::EmptyReturn);\n"
            "    Ok(u64::from_le_bytes(buf[..8].try_into().unwrap()))\n"
            "}"
        ),
    },
    {
        "title": "57. Versioned-Tx Address Lookup Table Mutable Authority or Deactivation Spoof",
        "rule": "SG-V23-002",
        "vulnerable": (
            "pub fn resolve_alt_keys(lookup: &MessageAddressTableLookup, loaded: &LoadedAddresses) -> Result<usize> {\n"
            "    // BUG: trusts ALT lookup without checking frozen authority, active deactivation_slot, or expected key!\n"
            "    let _ = lookup.account_key;\n"
            "    Ok(loaded.writable.len() + loaded.readonly.len())\n"
            "}"
        ),
        "recommended": (
            "pub fn resolve_alt_keys(\n"
            "    table: &LookupTableMeta,\n"
            "    lookup: &MessageAddressTableLookup,\n"
            "    loaded: &LoadedAddresses,\n"
            "    expected_alt_keys: &[Pubkey],\n"
            ") -> Result<usize> {\n"
            "    require!(table.authority.is_none(), ErrCode::MutableAltAuthority);\n"
            "    require!(table.deactivation_slot == u64::MAX, ErrCode::DeactivatingAlt);\n"
            "    require_keys_eq!(lookup.account_key, expected_alt_keys[0], ErrCode::UnexpectedAlt);\n"
            "    Ok(loaded.writable.len() + loaded.readonly.len())\n"
            "}"
        ),
    },
    {
        "title": "58. Durable Nonce Advance Ordering, Owner, or Authority Signer Bypass",
        "rule": "SG-V23-003",
        "vulnerable": (
            "pub fn execute_durable_nonce_tx(ctx: Context<NonceCtx>) -> Result<()> {\n"
            "    // BUG: omits system_program::ID owner, nonce_authority signer/key pin, and ix-0 check!\n"
            "    let ix = advance_nonce_account(ctx.accounts.nonce_account.key, ctx.accounts.nonce_authority.key);\n"
            "    let _ = ix;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn execute_durable_nonce_tx(ctx: Context<NonceCtx>) -> Result<()> {\n"
            "    require_keys_eq!(*ctx.accounts.nonce_account.owner, system_program::ID, ErrCode::InvalidNonceOwner);\n"
            "    require!(ctx.accounts.nonce_authority.is_signer, ErrCode::MissingNonceSigner);\n"
            "    require_keys_eq!(nonce_data.authority, ctx.accounts.nonce_authority.key(), ErrCode::NonceAuthorityMismatch);\n"
            "    require!(load_current_index_checked(&ctx.accounts.instructions_sysvar)? == 0, ErrCode::NonceMustBeFirstIx);\n"
            "    let ix = advance_nonce_account(ctx.accounts.nonce_account.key, ctx.accounts.nonce_authority.key);\n"
            "    let _ = ix;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "59. Token-2022 Transfer-Hook Interface Reentrancy or ExtraAccountMetaList PDA Spoof",
        "rule": "SG-V23-004",
        "vulnerable": (
            "pub fn dispatch_hook_cpi<'info>(hook_program: &AccountInfo<'info>, accounts: &[AccountInfo<'info>], amount: u64) -> Result<()> {\n"
            "    // BUG: dispatches TransferHookInstruction::Execute without reentrancy lock or ExtraAccountMetaList PDA pin!\n"
            "    let ix_data = TransferHookInstruction::Execute { amount }.pack();\n"
            "    execute_transfer_hook_cpi(hook_program.key, &ix_data, accounts)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn dispatch_hook_cpi<'info>(ctx: Context<HookExecCtx<'info>>, accounts: &[AccountInfo<'info>], amount: u64) -> Result<()> {\n"
            "    require!(!ctx.accounts.vault.reentrancy_guard, ErrCode::ReentrancyDetected);\n"
            "    ctx.accounts.vault.reentrancy_guard = true;\n"
            "    let expected_meta = get_extra_account_metas_address(&ctx.accounts.mint.key(), &ctx.accounts.hook_program.key());\n"
            "    require_keys_eq!(ctx.accounts.extra_metas.key(), expected_meta, ErrCode::SpoofedExtraMetaList);\n"
            "    let ix_data = TransferHookInstruction::Execute { amount }.pack();\n"
            "    execute_transfer_hook_cpi(ctx.accounts.hook_program.key, &ix_data, accounts)?;\n"
            "    ctx.accounts.vault.reentrancy_guard = false;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "60. Shared-PDA Anchor init_if_needed Account Revival or Dust-Seeding DoS",
        "rule": "SG-V23-005",
        "vulnerable": (
            "#[derive(Accounts)]\n"
            "pub struct SharedPoolInit<'info> {\n"
            "    // BUG: shared init_if_needed PDA omits authority re-verification and !is_closed revival guard!\n"
            "    #[account(init_if_needed, payer = admin, space = 8 + 128, seeds = [b\"global_pool\"], bump)]\n"
            "    pub pool: Account<'info, GlobalPool>,\n"
            "    #[account(mut)]\n"
            "    pub admin: Signer<'info>,\n"
            "    pub system_program: Program<'info, System>,\n"
            "}"
        ),
        "recommended": (
            "pub fn init_or_update_pool(ctx: Context<SharedPoolInit>, fee_bps: u16) -> Result<()> {\n"
            "    require!(!ctx.accounts.pool.is_closed, ErrCode::RevivedClosedPool);\n"
            "    if !ctx.accounts.pool.is_initialized {\n"
            "        ctx.accounts.pool.is_initialized = true;\n"
            "        ctx.accounts.pool.authority = ctx.accounts.admin.key();\n"
            "    } else {\n"
            "        require_keys_eq!(ctx.accounts.pool.authority, ctx.accounts.admin.key(), ErrCode::UnauthorizedAdmin);\n"
            "    }\n"
            "    ctx.accounts.pool.fee_bps = fee_bps;\n"
            "    Ok(())\n"
            "}"
        ),
    },
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def check_zero_paid_gpu_env() -> Optional[str]:
    for key in FORBIDDEN_PAID_GPU_ENV_KEYS:
        val = os.environ.get(key, "").strip()
        if val and val.lower() not in ("0", "false", "no", "off"):
            return f"Paid GPU environment variable '{key}' is forbidden ($0 policy)"
    return None


def _norm_lexical_posix(raw: str) -> str:
    collapsed = re.sub(r"^/+", "/", raw.replace("\\", "/"))
    if collapsed.startswith("/"):
        return posixpath.normpath(collapsed)
    abs_norm = re.sub(r"^/+", "/", os.path.abspath(raw).replace("\\", "/"))
    return posixpath.normpath(abs_norm)


def _check_protected_prefix(posix_path: str, label: str, raw: str) -> None:
    norm = re.sub(r"^/+", "/", posix_path)
    for pref in PROTECTED_SYS_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            raise ValueError(f"{label} into protected system prefix '{pref}' is forbidden: {raw}")


def _check_no_symlinks_prefix(path: Path) -> None:
    abs_p = Path(os.path.abspath(str(path)))
    cur: Optional[Path] = None
    for part in abs_p.parts:
        cur = Path(part) if cur is None else (cur / part)
        try:
            st = os.lstat(str(cur))
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ValueError(f"Inaccessible or forbidden path component '{cur}': {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Symlink ancestor or target forbidden: {cur}")


def _check_writable_parent(candidate: Path, raw: str) -> None:
    probe = candidate.parent
    while not probe.exists():
        parent = probe.parent
        if parent == probe:
            break
        probe = parent
    if not probe.is_dir():
        raise ValueError(f"Output parent ancestor is not a directory ({probe}): {raw}")
    if not os.access(str(probe), os.W_OK | os.X_OK):
        raise ValueError(f"Output parent directory is not writable ({probe}): {raw}")
    if candidate.exists() and not os.access(str(candidate), os.W_OK):
        raise ValueError(f"Existing output file is not writable: {raw}")


def validate_safe_out_path(raw: str, stage_root: Path) -> Path:
    if not raw or not raw.strip() or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ValueError("Empty or control-character output path")

    lex_raw_posix = _norm_lexical_posix(raw)
    _check_protected_prefix(lex_raw_posix, "Lexical output", raw)

    p = Path(re.sub(r"^/+", "/", raw.strip()))
    if ".." in p.parts:
        raise ValueError(f"Path traversal forbidden: {raw}")

    for part in p.parts:
        seg = part.lower()
        for bad in FORBIDDEN_OUT_TOKENS:
            if bad in seg:
                raise ValueError(f"Sensitive token '{bad}' forbidden in output path segment '{seg}': {raw}")

    lex_abs_posix = _norm_lexical_posix(os.path.abspath(str(p)))
    _check_protected_prefix(lex_abs_posix, "Writing", raw)

    _check_no_symlinks_prefix(p)
    try:
        candidate = p.resolve()
    except OSError as exc:
        raise ValueError(f"Cannot resolve output path '{raw}': {exc}") from exc

    if candidate.exists() and candidate.is_dir():
        raise ValueError(f"Output path must be a file, not a directory: {raw}")

    for part in candidate.parts:
        seg = part.lower()
        for bad in FORBIDDEN_OUT_TOKENS:
            if bad in seg:
                raise ValueError(f"Sensitive token '{bad}' forbidden in resolved path segment '{seg}': {candidate}")

    _check_protected_prefix(candidate.as_posix(), "Resolved output", raw)

    root_res = stage_root.resolve()
    try:
        candidate.relative_to(root_res)
        in_stage = True
    except ValueError:
        in_stage = False
    if in_stage:
        raise ValueError(f"Writing report inside immutable stage tree is forbidden: {raw}")

    _check_writable_parent(candidate, raw)
    return candidate


def validate_safe_input_path(raw: str, label: str, expect_dir: bool = True) -> Path:
    if not raw or not raw.strip() or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ValueError(f"Empty or control-character {label} path")

    lex_raw_posix = _norm_lexical_posix(raw)
    for pref in PROTECTED_INPUT_PREFIXES:
        if lex_raw_posix == pref or lex_raw_posix.startswith(pref + "/"):
            raise ValueError(f"Reading {label} from protected prefix '{pref}' is forbidden: {raw}")

    p = Path(re.sub(r"^/+", "/", raw.strip()))
    if ".." in p.parts:
        raise ValueError(f"Path traversal forbidden in {label}: {raw}")

    lex_abs_posix = _norm_lexical_posix(os.path.abspath(str(p)))
    for pref in PROTECTED_INPUT_PREFIXES:
        if lex_abs_posix == pref or lex_abs_posix.startswith(pref + "/"):
            raise ValueError(f"Reading {label} from protected prefix '{pref}' is forbidden: {raw}")

    _check_no_symlinks_prefix(p)
    try:
        resolved = p.resolve()
    except OSError as exc:
        raise ValueError(f"Cannot resolve {label} path '{raw}': {exc}") from exc

    res_posix = re.sub(r"^/+", "/", resolved.as_posix())
    for pref in PROTECTED_INPUT_PREFIXES:
        if res_posix == pref or res_posix.startswith(pref + "/"):
            raise ValueError(f"Resolved {label} inside protected prefix '{pref}' is forbidden: {raw}")

    if expect_dir:
        if not resolved.is_dir():
            raise ValueError(f"{label} directory not found: {raw}")
        if not os.access(str(resolved), os.R_OK | os.X_OK):
            raise ValueError(f"{label} directory is not readable: {raw}")
    else:
        if not resolved.is_file():
            raise ValueError(f"{label} file not found: {raw}")
        if not os.access(str(resolved), os.R_OK):
            raise ValueError(f"{label} file is not readable: {raw}")
    return resolved


def validate_safe_out_dir(
    raw: str,
    label: str,
    stage_root: Path,
    allow_in_stage: bool = False,
) -> Path:
    if not raw or not raw.strip() or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ValueError(f"Empty or control-character {label} path")

    p = Path(re.sub(r"^/+", "/", raw.strip()))
    if ".." in p.parts:
        raise ValueError(f"Path traversal forbidden in {label}: {raw}")

    lex_raw_posix = _norm_lexical_posix(raw)
    for pref in PROTECTED_INPUT_PREFIXES:
        if lex_raw_posix == pref or lex_raw_posix.startswith(pref + "/"):
            raise ValueError(f"Writing {label} into protected prefix '{pref}' is forbidden: {raw}")
    if not allow_in_stage:
        _check_protected_prefix(lex_raw_posix, f"Lexical {label}", raw)

    _check_no_symlinks_prefix(p)
    try:
        candidate = p.resolve()
    except OSError as exc:
        raise ValueError(f"Cannot resolve {label} path '{raw}': {exc}") from exc

    res_posix = re.sub(r"^/+", "/", candidate.as_posix())
    for pref in PROTECTED_INPUT_PREFIXES:
        if res_posix == pref or res_posix.startswith(pref + "/"):
            raise ValueError(f"Resolved {label} into protected prefix '{pref}' is forbidden: {raw}")

    root_res = stage_root.resolve()
    try:
        candidate.relative_to(root_res)
        in_stage = True
    except ValueError:
        in_stage = False

    if not in_stage:
        _check_protected_prefix(res_posix, f"Resolved {label}", raw)
        for part in candidate.parts:
            seg = part.lower()
            for bad in FORBIDDEN_OUT_TOKENS:
                if bad in seg:
                    raise ValueError(f"Sensitive token '{bad}' forbidden in {label} segment '{seg}': {candidate}")
    elif not allow_in_stage:
        raise ValueError(f"Writing {label} inside immutable stage tree is forbidden: {raw}")

    if candidate.exists() and not candidate.is_dir():
        raise ValueError(f"{label} must be a directory, not a file: {raw}")

    probe = candidate if candidate.exists() else candidate.parent
    while not probe.exists():
        parent = probe.parent
        if parent == probe:
            break
        probe = parent
    if not probe.is_dir():
        raise ValueError(f"{label} parent ancestor is not a directory ({probe}): {raw}")
    if not os.access(str(probe), os.W_OK | os.X_OK):
        raise ValueError(f"{label} parent directory is not writable ({probe}): {raw}")
    return candidate


def parse_suite23_rules_from_rs(rs_text: str) -> List[Dict[str, str]]:
    pattern = re.compile(
        r"pub const RULE_V23_[A-Z0-9_]+:\s*RuleDescriptor\s*=\s*RuleDescriptor\s*\{(.*?)\};",
        re.DOTALL,
    )
    rules: List[Dict[str, str]] = []
    sev_map = {
        "Severity::Critical": "CRITICAL",
        "Severity::High": "HIGH",
        "Severity::Medium": "MEDIUM",
        "Severity::Low": "LOW",
    }
    for m in pattern.finditer(rs_text):
        body = m.group(1)

        def grab_str(field: str) -> str:
            fm = re.search(rf'{field}:\s*"((?:[^"\\]|\\.)*)"', body)
            if not fm:
                raise ValueError(f"Missing string field {field} in Suite 23 RuleDescriptor")
            return fm.group(1).replace('\\"', '"')

        sev_m = re.search(r"default_severity:\s*(Severity::[A-Za-z]+)", body)
        if not sev_m or sev_m.group(1) not in sev_map:
            raise ValueError("Missing or unknown default_severity in Suite 23 RuleDescriptor")

        rules.append(
            {
                "id": grab_str("id"),
                "name": grab_str("name"),
                "category": "ALT_RETURN_DATA_NONCE_AND_TRANSFER_HOOK",
                "severity": sev_map[sev_m.group(1)],
                "cwe": grab_str("cwe"),
                "short_description": grab_str("short_description"),
                "remediation": grab_str("remediation"),
                "source_file": "v23_alt_return_data_nonce_and_transfer_hook_analyzer.rs",
            }
        )
    if len(rules) != 5:
        raise ValueError(f"Expected exactly 5 Suite 23 rules, parsed {len(rules)}")
    return rules


def verify_140b_receipt_dict(rec: Dict[str, Any], label: str, expected_rule_count: int) -> List[str]:
    errs: List[str] = []
    raw_hex = rec.get("raw_140b_hex", "")
    if not isinstance(raw_hex, str) or len(raw_hex) != 280:
        return [f"{label}: raw_140b_hex must be 280 hex chars"]
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError as exc:
        return [f"{label}: invalid hex ({exc})"]
    if len(raw) != 140:
        errs.append(f"{label}: decoded byte len {len(raw)} != 140")
    if raw[0:8] != b"SGATTEST":
        errs.append(f"{label}: bad discriminator {raw[0:8]!r}")
    state_sha = hashlib.sha256(raw).hexdigest()
    if state_sha != rec.get("state_sha256"):
        errs.append(f"{label}: state_sha256 mismatch ({state_sha} != {rec.get('state_sha256')})")
    if raw[8:40].hex() != rec.get("authority"):
        errs.append(f"{label}: authority mismatch")
    if raw[40:72].hex() != rec.get("target_program"):
        errs.append(f"{label}: target_program mismatch")
    if raw[72:92].hex() != rec.get("commit_sha"):
        errs.append(f"{label}: commit_sha mismatch")
    if raw[92:124].hex() != rec.get("sarif_sha256"):
        errs.append(f"{label}: sarif_sha256 mismatch")
    rule_count = int.from_bytes(raw[124:126], "little")
    crit_count = int.from_bytes(raw[126:128], "little")
    high_count = int.from_bytes(raw[128:130], "little")
    bump = raw[130]
    flags = raw[131]
    slot = int.from_bytes(raw[132:140], "little")
    if rule_count != expected_rule_count or rule_count != rec.get("rule_count"):
        errs.append(f"{label}: rule_count mismatch ({rule_count} != {expected_rule_count})")
    if crit_count != rec.get("critical_count") or high_count != rec.get("high_count"):
        errs.append(f"{label}: critical/high mismatch")
    if bump != rec.get("bump") or flags != rec.get("flags") or slot != rec.get("slot"):
        errs.append(f"{label}: bump/flags/slot mismatch")
    clean_expected = crit_count == 0
    if bool(flags & 0x01) != clean_expected or rec.get("clean_critical_gate_passed") != clean_expected:
        errs.append(f"{label}: clean_critical_gate_passed flag invariant violated")
    return errs


def verify_workbench_data(data: Dict[str, Any]) -> Tuple[bool, List[str]]:
    errs: List[str] = []
    if data.get("schema") != "solguard.v23.pages_workbench_manifest":
        errs.append(f"Unexpected schema: {data.get('schema')}")
    if data.get("version") != "2.3.0":
        errs.append(f"Unexpected version: {data.get('version')}")
    if data.get("analyzer_suites") != 23:
        errs.append(f"Expected 23 analyzer suites, got {data.get('analyzer_suites')}")
    if data.get("rules_count") != 107:
        errs.append(f"Expected 107 rules_count, got {data.get('rules_count')}")
    if data.get("core_release_tag") != CORE_RELEASE_TAG:
        errs.append("core_release_tag mismatch")
    if data.get("live_repo_baseline_commit") != LIVE_REPO_BASELINE_COMMIT:
        errs.append("live_repo_baseline_commit mismatch")

    pins = data.get("pins", {})
    for key, exp in (
        ("v23_benchmark_json_sha256", PINNED_V23_BENCH_SHA256),
        ("v23_analyzer_rs_sha256", PINNED_V23_ANALYZER_RS_SHA256),
        ("v23_fixes_rs_sha256", PINNED_V23_FIXES_RS_SHA256),
        ("v23_cli_rs_sha256", PINNED_V23_CLI_RS_SHA256),
        ("v23_action_yml_sha256", PINNED_V23_ACTION_YML_SHA256),
        ("v23_report_md_sha256", PINNED_V23_REPORT_MD_SHA256),
        ("v23_verify_py_sha256", PINNED_V23_VERIFY_PY_SHA256),
        ("v22_pages_data_json_sha256", PINNED_V22_PAGES_DATA_SHA256),
        ("v22_benchmark_json_sha256", PINNED_V22_BENCH_SHA256),
        ("v21_benchmark_json_sha256", PINNED_V21_BENCH_SHA256),
        ("v20_benchmark_json_sha256", PINNED_V20_BENCH_SHA256),
        ("v19_benchmark_json_sha256", PINNED_V19_BENCH_SHA256),
        ("v18_benchmark_json_sha256", PINNED_V18_BENCH_SHA256),
        ("v17_benchmark_json_sha256", PINNED_V17_BENCH_SHA256),
        ("v16_benchmark_json_sha256", PINNED_V16_BENCH_SHA256),
        ("v15_benchmark_json_sha256", PINNED_V15_BENCH_SHA256),
        ("v14_benchmark_json_sha256", PINNED_V14_BENCH_SHA256),
        ("v13_benchmark_json_sha256", PINNED_V13_BENCH_SHA256),
        ("v12_benchmark_json_sha256", PINNED_V12_BENCH_SHA256),
        ("solguard_verify_mjs_sha256", PINNED_VERIFY_MJS_SHA256),
        ("attest_rs_sha256", PINNED_ATTEST_RS_SHA256),
        ("license_sha256", PINNED_LICENSE_SHA256),
    ):
        if pins.get(key) != exp:
            errs.append(f"Pin mismatch for {key}: {pins.get(key)} != {exp}")

    vids = data.get("video_links", {})
    if vids.get("product_demo_150s_url") != PRODUCT_DEMO_150S_URL:
        errs.append("product_demo_150s_url mismatch")
    if vids.get("founder_pitch_115s_url") != FOUNDER_PITCH_115S_URL:
        errs.append("founder_pitch_115s_url mismatch")

    ct = data.get("corpus_totals", {})
    if ct.get("repositories_scanned") != 6:
        errs.append("Expected 6 repositories_scanned")
    if (
        ct.get("total_rs_files") != 1049
        or ct.get("total_prod_files") != 708
        or ct.get("total_loc") != 402710
        or ct.get("total_prod_loc") != 231127
    ):
        errs.append("Corpus file/LOC totals mismatch")
    if ct.get("total_crashes") != 0:
        errs.append("Expected 0 crashes")
    if ct.get("total_raw_findings") != 1470 or ct.get("total_prod_findings") != 482:
        errs.append("Corpus raw (1470) / prod (482) findings totals mismatch")
    if (
        ct.get("total_v21_baseline_prod_findings") != 466
        or ct.get("total_v22_baseline_prod_findings") != 481
        or ct.get("total_v23_suite23_prod_findings") != 1
    ):
        errs.append("v2.1..v2.3 baseline/delta mismatch (expected 466 -> 481 + 1 = 482)")
    if ct.get("total_v22_baseline_prod_findings", 0) + ct.get("total_v23_suite23_prod_findings", 0) != ct.get("total_prod_findings"):
        errs.append("481 + 1 = 482 identity failed")
    if (
        ct.get("total_prod_sarif_fixes") != 258
        or ct.get("total_prod_patch_hunks") != 230
        or ct.get("total_prod_patch_files") != 86
    ):
        errs.append("v2.3 remediation totals mismatch (expected 258 fixes, 230 hunks, 86 files)")
    if ct.get("total_prod_wall_sec", 99.0) >= 10.0 or ct.get("total_raw_wall_sec", 99.0) >= 15.0:
        errs.append("Wall time exceeded budget")

    repos = data.get("repositories", [])
    if len(repos) != 6:
        errs.append(f"Expected 6 repositories entries, got {len(repos)}")
    else:
        sum_v22 = sum(r["v22_prod_findings"] for r in repos)
        sum_s23 = sum(r["suite23_prod_delta"] for r in repos)
        sum_prod = sum(r["prod_findings"] for r in repos)
        sum_raw = sum(r["raw_findings"] for r in repos)
        sum_files = sum(r["raw_files"] for r in repos)
        sum_prod_files = sum(r["prod_files"] for r in repos)
        sum_prod_loc = sum(r["prod_loc"] for r in repos)
        sum_fixes = sum(r["v23_sarif_fixes"] for r in repos)
        sum_hunks = sum(r["v23_patch_hunks"] for r in repos)
        sum_pfiles = sum(r["v23_patch_files"] for r in repos)
        all_dry_run = all(r.get("v23_patch_dry_run_ok") is True for r in repos)

        if sum_v22 != 481 or sum_s23 != 1 or sum_prod != 482 or sum_v22 + sum_s23 != sum_prod:
            errs.append(f"Per-repo sum mismatch: v22={sum_v22}, s23={sum_s23}, prod={sum_prod}")
        if sum_raw != 1470 or sum_files != 1049 or sum_prod_files != 708 or sum_prod_loc != 231127:
            errs.append(f"Per-repo raw/files/loc mismatch: raw={sum_raw}, files={sum_files}/{sum_prod_files}, prod_loc={sum_prod_loc}")
        if (sum_fixes, sum_hunks, sum_pfiles) != (258, 230, 86) or not all_dry_run:
            errs.append(f"Per-repo remediation sum mismatch: {(sum_fixes, sum_hunks, sum_pfiles, all_dry_run)}")

        by_id = {r["id"]: r for r in repos}
        for rid, exp_p, exp_d, exp_fx, exp_hk, exp_pf in (
            ("sealevel_attacks", 16, 0, 7, 7, 7),
            ("orca_whirlpools", 75, 0, 35, 30, 13),
            ("token_2022", 67, 1, 37, 36, 11),
            ("drift_protocol_v2", 166, 0, 91, 86, 14),
            ("kamino_klend", 130, 0, 67, 50, 26),
            ("marinade_liquid_staking", 28, 0, 21, 21, 15),
        ):
            rr = by_id.get(rid, {})
            if (
                rr.get("prod_findings") != exp_p
                or rr.get("suite23_prod_delta") != exp_d
                or rr.get("v23_sarif_fixes") != exp_fx
                or rr.get("v23_patch_hunks") != exp_hk
                or rr.get("v23_patch_files") != exp_pf
            ):
                errs.append(f"Repo {rid} v2.3 mismatch: got {rr}")

    qa = data.get("quality_gates", {})
    if qa.get("cargo_tests_passed") != 397 or qa.get("cargo_tests_core") != 392 or qa.get("cargo_tests_attest") != 5:
        errs.append("Cargo test counts must be 397 (392 core + 5 attest)")
    if qa.get("ts_sdk_tests_passed") != 5 or qa.get("sgattest_vectors_total") != 82:
        errs.append("TS SDK test count (5) or SGATTEST vector count (82) mismatch")
    if qa.get("action_bash_negatives_blocked") != 22:
        errs.append("action_bash_negatives_blocked must be 22")
    if qa.get("dogfood_attest_findings") != 0 or qa.get("dogfood_attest_loc") != 772:
        errs.append("Dogfood attest scan must be 0 findings, 772 LOC")

    st = data.get("self_test", {})
    if st.get("fixtures") != 186 or st.get("tp") != 99 or st.get("tn") != 87 or st.get("fp") != 0 or st.get("fn") != 0:
        errs.append("Self-test corpus counts must be 186 (99 TP, 87 TN, 0 FP, 0 FN)")

    v23f = data.get("v23_multi_file_fixtures", {})
    v23v = v23f.get("vulnerable_v23_vault", {})
    if (
        v23v.get("total_findings") != 5
        or v23v.get("v18_remediation", {}).get("sarif_fixes") != 5
        or v23v.get("v18_remediation", {}).get("patch_hunks") != 4
        or v23v.get("v18_remediation", {}).get("patch_files") != 3
        or v23v.get("patch_dry_run_ok") is not True
        or v23v.get("patch_apply_ok") is not True
        or v23v.get("post_patch_total_findings") != 0
    ):
        errs.append("vulnerable_v23_vault fixture mismatch (must verify real patch -p1 5 -> 0)")
    if v23f.get("safe_v23_vault", {}).get("total_findings") != 0:
        errs.append("safe_v23_vault fixture mismatch")

    sd_samples = data.get("sarif_diff_pr_gate_samples", [])
    if len(sd_samples) != 3:
        errs.append(f"Expected 3 --sarif-diff PR gate scenarios, got {len(sd_samples)}")
    else:
        sd_by_id = {s.get("id"): s for s in sd_samples}
        if sd_by_id.get("legacy_debt", {}).get("exit_code") != 0:
            errs.append("sarif-diff legacy_debt must exit 0")
        if sd_by_id.get("suite23_regression", {}).get("exit_code") != 1:
            errs.append("sarif-diff suite23_regression must exit 1")
        if sd_by_id.get("full_remediation", {}).get("exit_code") != 0:
            errs.append("sarif-diff full_remediation must exit 0")

    patch_samples = data.get("v23_patch_inspector_samples", [])
    if len(patch_samples) != 3:
        errs.append(f"Expected 3 v23_patch_inspector_samples, got {len(patch_samples)}")

    rules = data.get("rules", [])
    if len(rules) != 107 or len({r.get("id") for r in rules}) != 107:
        errs.append(f"Expected 107 unique rules, got {len(rules)}")
    for prefix, exp_cnt in (
        ("SG-V23-", 5),
        ("SG-V22-", 5),
        ("SG-V21-", 5),
        ("SG-V20-", 5),
        ("SG-V19-", 5),
        ("SG-V18-", 5),
        ("SG-V17-", 5),
        ("SG-V16-", 5),
        ("SG-V15-", 5),
        ("SG-V14-", 6),
        ("SG-V13-", 8),
    ):
        actual_cnt = len([r for r in rules if str(r.get("id", "")).startswith(prefix)])
        if actual_cnt != exp_cnt:
            errs.append(f"Expected {exp_cnt} {prefix}* rules, got {actual_cnt}")
    cats = {r.get("category") for r in rules}
    if len(cats) != 23 or "ALT_RETURN_DATA_NONCE_AND_TRANSFER_HOOK" not in cats:
        errs.append(f"Expected 23 rule categories including ALT_RETURN_DATA_NONCE_AND_TRANSFER_HOOK, got {len(cats)}")

    expected_s23_meta = {
        "SG-V23-001": ("UnvalidatedCpiReturnDataProgramIdSpoofing", "CRITICAL", "CWE-345"),
        "SG-V23-002": ("AddressLookupTableMutableAuthorityOrDeactivationSpoof", "CRITICAL", "CWE-345"),
        "SG-V23-003": ("DurableNonceAdvanceOrderingOrAuthorityBypass", "HIGH", "CWE-362"),
        "SG-V23-004": ("Token2022TransferHookReentrancyOrExtraAccountMetaSpoof", "CRITICAL", "CWE-841"),
        "SG-V23-005": ("AnchorInitIfNeededRevivalOrDustSeedingDos", "HIGH", "CWE-665"),
    }
    by_rule_id = {r.get("id"): r for r in rules}
    for rid, (rname, rsev, rcwe) in expected_s23_meta.items():
        r_obj = by_rule_id.get(rid, {})
        if (r_obj.get("name"), r_obj.get("severity"), r_obj.get("cwe")) != (rname, rsev, rcwe):
            errs.append(f"Suite 23 canonical rule metadata mismatch for {rid}: got {r_obj}")

    sealevel_matrix = data.get("sealevel_matrix", [])
    if len(sealevel_matrix) != 11:
        errs.append(f"Expected 11 Sealevel matrix rows, got {len(sealevel_matrix)}")
    for row in sealevel_matrix:
        if not row.get("insecure") or row.get("recommended"):
            errs.append(f"Sealevel matrix row invariant broken: {row.get('class')}")

    diff_lab = data.get("diff_lab", [])
    if len(diff_lab) != 60:
        errs.append(f"Expected 60 Diff Lab entries (55 inherited + 5 Suite 23), got {len(diff_lab)}")

    sarif_lsp = data.get("sarif_lsp_samples", [])
    if len(sarif_lsp) != 4:
        errs.append(f"Expected 4 SARIF/LSP inspector presets, got {len(sarif_lsp)}")

    presets = data.get("attestation_presets", [])
    if len(presets) != 82:
        errs.append(f"Expected 82 attestation presets (11*7 v1.3..v2.3 + 5 v1.2), got {len(presets)}")
    counts_by_rel = {
        "v2.3": 0, "v2.2": 0, "v2.1": 0, "v2.0": 0, "v1.9": 0, "v1.8": 0,
        "v1.7": 0, "v1.6": 0, "v1.5": 0, "v1.4": 0, "v1.3": 0, "v1.2": 0,
    }
    exp_rc_by_rel = {
        "v2.3": 107, "v2.2": 102, "v2.1": 97, "v2.0": 92, "v1.9": 87, "v1.8": 82,
        "v1.7": 77, "v1.6": 72, "v1.5": 67, "v1.4": 62, "v1.3": 56, "v1.2": 48,
    }
    seen_preset_ids: set[str] = set()
    for p in presets:
        pid = str(p.get("id", ""))
        rel = str(p.get("release", ""))
        if not pid or pid in seen_preset_ids:
            errs.append(f"Duplicate or empty preset id: {pid}")
        seen_preset_ids.add(pid)
        if rel not in counts_by_rel:
            errs.append(f"Unknown release tag '{rel}' on preset {pid}")
            continue
        counts_by_rel[rel] += 1
        errs.extend(verify_140b_receipt_dict(p.get("receipt", {}), pid, exp_rc_by_rel[rel]))
    if counts_by_rel != {
        "v2.3": 7, "v2.2": 7, "v2.1": 7, "v2.0": 7, "v1.9": 7, "v1.8": 7,
        "v1.7": 7, "v1.6": 7, "v1.5": 7, "v1.4": 7, "v1.3": 7, "v1.2": 5,
    }:
        errs.append(f"Preset distribution by release mismatch: {counts_by_rel}")

    disc = data.get("honest_devnet_disclosure", {})
    if disc.get("devnet_program_deployed") is not False or disc.get("live_mainnet_program_deployed") is not False:
        errs.append("devnet/mainnet deployed flags must both be false")
    if disc.get("ephemeral_devnet_deployer_pubkey") != EXPECTED_DEVNET_PUBKEY:
        errs.append("ephemeral_devnet_deployer_pubkey mismatch")

    return (len(errs) == 0, errs)


def build_from_upstream(v23_stage: Path, v22_pages_stage: Path) -> Dict[str, Any]:
    v23_bench_path = v23_stage / "benchmarks" / "real_oss_6repo_benchmark_v23.json"
    v23_rs_path = v23_stage / "crates" / "solguard-core" / "src" / "v23_alt_return_data_nonce_and_transfer_hook_analyzer.rs"
    v23_fixes_rs_path = v23_stage / "crates" / "solguard-core" / "src" / "v18_sarif_fixes_and_patch.rs"
    v23_cli_rs_path = v23_stage / "crates" / "solguard-core" / "src" / "bin" / "solguard_v23_cli.rs"
    v23_action_path = v23_stage / "action.yml"
    v23_report_path = v23_stage / "BENCHMARK_V23_REPORT.md"
    v23_verify_py_path = v23_stage / "scripts" / "verify_v23_release.py"
    attest_rs_path = v23_stage / "crates" / "solguard-attest" / "src" / "lib.rs"
    verify_mjs_path = v23_stage / "packages" / "solguard-verify-ts" / "src" / "index.mjs"
    license_path = v23_stage / "LICENSE"
    v22_pages_data_path = v22_pages_stage / "docs" / "data" / "v22_benchmark_and_vectors.json"

    for p, exp_sha in (
        (v23_bench_path, PINNED_V23_BENCH_SHA256),
        (v23_rs_path, PINNED_V23_ANALYZER_RS_SHA256),
        (v23_fixes_rs_path, PINNED_V23_FIXES_RS_SHA256),
        (v23_cli_rs_path, PINNED_V23_CLI_RS_SHA256),
        (v23_action_path, PINNED_V23_ACTION_YML_SHA256),
        (v23_report_path, PINNED_V23_REPORT_MD_SHA256),
        (v23_verify_py_path, PINNED_V23_VERIFY_PY_SHA256),
        (attest_rs_path, PINNED_ATTEST_RS_SHA256),
        (verify_mjs_path, PINNED_VERIFY_MJS_SHA256),
        (license_path, PINNED_LICENSE_SHA256),
        (v22_pages_data_path, PINNED_V22_PAGES_DATA_SHA256),
    ):
        actual = sha256_file(p)
        if actual != exp_sha:
            raise RuntimeError(f"Upstream pin mismatch for {p.name}: {actual} != {exp_sha}")

    v23_bench = json.loads(v23_bench_path.read_text(encoding="utf-8"))
    v22_pages = json.loads(v22_pages_data_path.read_text(encoding="utf-8"))
    suite23_rules = parse_suite23_rules_from_rs(v23_rs_path.read_text(encoding="utf-8"))

    all_rules = sorted(
        list(v22_pages["rules"]) + suite23_rules,
        key=lambda r: r["id"],
    )

    repos_v23 = v23_bench["repositories"]
    v22_by_id = {r["id"]: r for r in v22_pages["repositories"]}

    slv = repos_v23["sealevel_attacks"]
    wh = repos_v23["orca_whirlpools"]
    t22 = repos_v23["token_2022"]
    drf = repos_v23["drift_protocol_v2"]
    kam = repos_v23["kamino_klend"]
    mar = repos_v23["marinade_liquid_staking"]

    def make_repo_row(
        rid: str,
        short_name: str,
        repo_slug: str,
        rec: Dict[str, Any],
        suite23_note: str,
    ) -> Dict[str, Any]:
        prev = v22_by_id[rid]
        sc = rec["exclude_tests_scan"]
        rem = sc["v18_remediation"]
        v23t = sc["v23_alt_return_data_nonce_hook"]
        commit_full = rec["commit_sha"]
        return {
            "id": rid,
            "short_name": short_name,
            "repo": repo_slug,
            "commit": commit_full,
            "commit_short": commit_full[:8],
            "raw_files": int(rec["prod_files_discovered"]),
            "prod_files": int(rec["prod_files_scanned"]),
            "total_loc": int(prev["total_loc"]),
            "prod_loc": int(rec["prod_total_loc"]),
            "raw_findings": int(rec["raw_total_findings"]),
            "prod_findings": int(rec["prod_total_findings"]),
            "noise_reduction_pct": float(rec["noise_reduction_pct"]),
            "raw_wall_ms": float(rec["raw_wall_ms"]),
            "prod_wall_ms": float(rec["prod_wall_ms"]),
            "v22_prod_findings": int(prev["prod_findings"]),
            "suite23_prod_delta": int(rec["prod_total_findings"]) - int(prev["prod_findings"]),
            "v23_sarif_fixes": int(rem["sarif_fixes"]),
            "v23_patch_hunks": int(rem["patch_hunks"]),
            "v23_patch_files": int(rem["patch_files"]),
            "v23_patch_sha256": str(rem["patch_sha256"]),
            "v23_patch_dry_run_ok": bool(sc["patch_dry_run_ok"]),
            "v23_return_data_sites": int(v23t["return_data_sites"]),
            "v23_alt_lookup_sites": int(v23t["alt_lookup_sites"]),
            "v23_durable_nonce_sites": int(v23t["durable_nonce_sites"]),
            "v23_transfer_hook_iface_sites": int(v23t["transfer_hook_iface_sites"]),
            "v23_shared_init_if_needed_sites": int(v23t["shared_init_if_needed_sites"]),
            "sarif_sha256": str(sc["sarif_sha256"]),
            "lsp_sha256": str(sc["lsp_sha256"]),
            "suite23_note": suite23_note,
        }

    repo_rows = [
        make_repo_row("sealevel_attacks", "Sealevel Attacks", "coral-xyz/sealevel-attacks", slv, "11/11 insecure, 0/11 rec FP | 0 Suite 23 FP"),
        make_repo_row("orca_whirlpools", "Orca Whirlpools", "orca-so/whirlpools", wh, "0 Suite 23 FP (exact v2.2 parity)"),
        make_repo_row("token_2022", "Token-2022", "solana-program/token-2022", t22, "SG-V23-003 x1: rust-legacy/token.rs:639"),
        make_repo_row("drift_protocol_v2", "Drift v2", "drift-labs/protocol-v2", drf, "0 Suite 23 FP (exact v2.2 parity)"),
        make_repo_row("kamino_klend", "Kamino klend", "kamino-finance/klend", kam, "0 Suite 23 FP (exact v2.2 parity)"),
        make_repo_row("marinade_liquid_staking", "Marinade", "marinade-finance/liquid-staking-program", mar, "0 Marinade Suite 14..23 FP"),
    ]

    hist = v23_bench["historical_sgattest_reference_vectors"]
    dog_v23 = v23_bench["solguard_attest_dogfood_scan"]
    v23_fx_raw = v23_bench["v23_multi_file_fixtures"]
    v22_fx_raw = v23_bench["v22_multi_file_fixtures"]
    v21_fx_raw = v23_bench["v21_multi_file_fixtures"]
    v20_fx_raw = v23_bench["v20_multi_file_fixtures"]
    v19_fx_raw = v23_bench["v19_multi_file_fixtures"]

    def make_preset(
        pid: str, release: str, short_label: str, repo_title: str, kind: str, receipt: Dict[str, Any]
    ) -> Dict[str, Any]:
        rc = receipt["rule_count"]
        cc = receipt["critical_count"]
        hc = receipt["high_count"]
        fl = receipt["flags"]
        pass_tag = " PASS" if fl & 0x01 else ""
        return {
            "id": pid,
            "release": release,
            "short_label": short_label,
            "label": f"[{release}] {repo_title} ({rc} rules, {cc}C/{hc}H, flags=0x{fl:02x}{pass_tag})",
            "kind": kind,
            "receipt": receipt,
        }

    presets: List[Dict[str, Any]] = [
        # 7x v2.3 (107 rules) -- Whirlpools first (critical > 0 so all 3 tamper buttons work immediately)
        make_preset("v23_orca_whirlpools", "v2.3", "v2.3 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", wh["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v23_solguard_attest_dogfood", "v2.3", "v2.3 solguard-attest (PASS)", "crates/solguard-attest Dogfood Clean", "dogfood_clean", dog_v23["attestation_140b"]),
        make_preset("v23_sealevel_attacks", "v2.3", "v2.3 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", slv["attestation_140b"]),
        make_preset("v23_token_2022", "v2.3", "v2.3 Token-2022", "solana-program/token-2022 @23050008", "oss_repo", t22["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v23_drift_protocol_v2", "v2.3", "v2.3 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", drf["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v23_kamino_klend", "v2.3", "v2.3 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", kam["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v23_marinade_liquid_staking", "v2.3", "v2.3 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", mar["exclude_tests_scan"]["attestation_140b"]),
    ]

    for rel_tag, hist_key in (
        ("v2.2", "v22_rule_count_102"),
        ("v2.1", "v21_rule_count_97"),
        ("v2.0", "v20_rule_count_92"),
        ("v1.9", "v19_rule_count_87"),
        ("v1.8", "v18_rule_count_82"),
        ("v1.7", "v17_rule_count_77"),
        ("v1.6", "v16_rule_count_72"),
        ("v1.5", "v15_rule_count_67"),
        ("v1.4", "v14_rule_count_62"),
        ("v1.3", "v13_rule_count_56"),
    ):
        h = hist[hist_key]
        pfx = rel_tag.replace(".", "")
        presets.extend(
            [
                make_preset(f"{pfx}_orca_whirlpools", rel_tag, f"{rel_tag} Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", h["orca_whirlpools"]),
                make_preset(f"{pfx}_solguard_attest_dogfood", rel_tag, f"{rel_tag} solguard-attest (PASS)", "crates/solguard-attest Dogfood Clean", "dogfood_clean", h["solguard_attest_dogfood"]),
                make_preset(f"{pfx}_sealevel_attacks", rel_tag, f"{rel_tag} Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", h["sealevel_attacks"]),
                make_preset(f"{pfx}_token_2022", rel_tag, f"{rel_tag} Token-2022", "solana-program/token-2022 @23050008", "oss_repo", h["token_2022"]),
                make_preset(f"{pfx}_drift_protocol_v2", rel_tag, f"{rel_tag} Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", h["drift_protocol_v2"]),
                make_preset(f"{pfx}_kamino_klend", rel_tag, f"{rel_tag} Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", h["kamino_klend"]),
                make_preset(f"{pfx}_marinade_liquid_staking", rel_tag, f"{rel_tag} Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", h["marinade_liquid_staking"]),
            ]
        )
    h12 = hist["v12_rule_count_48"]
    presets.extend(
        [
            make_preset("v12_orca_whirlpools", "v1.2", "v1.2 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", h12["orca_whirlpools"]),
            make_preset("v12_sealevel_attacks", "v1.2", "v1.2 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", h12["sealevel_attacks"]),
            make_preset("v12_drift_protocol_v2", "v1.2", "v1.2 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", h12["drift_protocol_v2"]),
            make_preset("v12_kamino_klend", "v1.2", "v1.2 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", h12["kamino_klend"]),
            make_preset("v12_marinade_liquid_staking", "v1.2", "v1.2 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", h12["marinade_liquid_staking"]),
        ]
    )

    v23_vuln = v23_fx_raw["vulnerable"]
    v23_safe = v23_fx_raw["safe"]
    t22_prod = t22["exclude_tests_scan"]
    drf_prod = drf["exclude_tests_scan"]

    v23_patch_inspector_samples = [
        {
            "id": "v23_suite23_fixture",
            "title": "Suite 23 Fixture: vulnerable_v23_vault (5/5 fixes[], 4 Hunks / 3 Files, real patch -p1 5 -> 0 PASS)",
            "sarif_fixes": v23_vuln["v18_remediation"]["sarif_fixes"],
            "patch_hunks": v23_vuln["v18_remediation"]["patch_hunks"],
            "patch_files": v23_vuln["v18_remediation"]["patch_files"],
            "patch_sha256": v23_vuln["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": v23_vuln["patch_dry_run_ok"],
            "patch_apply_5_to_0": v23_vuln["patch_apply_ok"] and v23_vuln["post_patch_total_findings"] == 0,
            "command": "solguard-v23-cli --scan-dir fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault --sarif-out head.sarif.json --emit-patch v23.patch --fail-on none && patch -p1 < v23.patch # rescan: 5 -> 0 findings!",
            "unified_diff_excerpt": (
                "--- a/programs/v23_vault/src/instructions/durable_nonce.rs\n"
                "+++ b/programs/v23_vault/src/instructions/durable_nonce.rs\n"
                "@@ -2,7 +2,11 @@\n"
                "+    require_keys_eq!(*nonce_account.owner, system_program::ID);\n"
                "+    require!(nonce_authority.is_signer, ProgramError::MissingRequiredSignature);\n"
                "+    require_keys_eq!(nonce_data.authority, *nonce_authority.key);\n"
                "+    require!(load_current_index_checked(ix_sysvar)? == 0, ProgramError::InvalidInstructionData);\n"
                "     let ix = advance_nonce_account(ctx.accounts.nonce_account.key, ctx.accounts.nonce_authority.key);\n"
                "--- a/programs/v23_vault/src/instructions/return_data_and_alt.rs\n"
                "+++ b/programs/v23_vault/src/instructions/return_data_and_alt.rs\n"
                "@@ -4,10 +4,13 @@\n"
                "     let len = sol_get_return_data(buf.as_mut_ptr(), 32, ret_pid);\n"
                "+    require_keys_eq!(*ret_pid, expected_callee_id);\n"
                " pub fn resolve_alt_keys(lookup: &MessageAddressTableLookup, loaded: &LoadedAddresses) -> Result<usize> {\n"
                "+    require!(meta.authority.is_none() && meta.deactivation_slot == u64::MAX, ProgramError::InvalidAccountData);\n"
                "+    require_keys_eq!(lookup.account_key, expected_alt_key);\n"
                "--- a/programs/v23_vault/src/instructions/transfer_hook_and_init.rs\n"
                "+++ b/programs/v23_vault/src/instructions/transfer_hook_and_init.rs\n"
                "@@ -4,10 +4,12 @@\n"
                "+    require!(!*reentrancy_guard, ProgramError::InvalidAccountData);\n"
                "+    require_keys_eq!(*extra_metas.key, get_extra_account_metas_address(mint.key, hook_program.key));\n"
                "     execute_transfer_hook_cpi(hook_program.key, &ix_data, accounts)?;\n"
                "-    #[account(init_if_needed, payer = admin, space = 8 + 128, seeds = [b\"global_pool\"], bump)]\n"
                "+    #[account(init_if_needed, payer = admin, space = 8 + 128, seeds = [b\"global_pool\"], bump, has_one = authority, constraint = !escrow.is_closed)]\n"
                "# Real GNU patch -p1 applied cleanly (rc=0) -> immediate rescan: 5 -> 0 findings!"
            ),
            "sarif_fixes_excerpt": {
                "schema": "oasis-sarif-2.1.0",
                "ruleId": "SG-V23-001",
                "patchSha256": v23_vuln["v18_remediation"]["patch_sha256"],
                "patchDryRunPass": True,
                "patchApplyPass": True,
                "postPatchTotalFindings": 0,
                "fixesCount": v23_vuln["v18_remediation"]["sarif_fixes"],
                "sampleFix": {
                    "description": {
                        "text": "Verify returned CPI program_id against pinned expected_callee_id (require_keys_eq!) in settle_quote_via_return_data (SG-V23-001)."
                    },
                    "artifactChanges": [
                        {
                            "artifactLocation": {
                                "uri": "programs/v23_vault/src/instructions/return_data_and_alt.rs"
                            },
                            "replacements": [
                                {
                                    "deletedRegion": {"startLine": 5, "startColumn": 1, "endLine": 5, "endColumn": 65},
                                    "insertedContent": {
                                        "text": "    let len = sol_get_return_data(buf.as_mut_ptr(), 32, ret_pid);\n    require_keys_eq!(*ret_pid, expected_callee_id);"
                                    },
                                }
                            ],
                        }
                    ],
                },
            },
        },
        {
            "id": "v23_token_2022_patch",
            "title": "Live Token-2022 @23050008 (+1 Suite 23 SG-V23-003; 37 fixes[], 36 Hunks / 11 Files, patch -p1 PASS)",
            "sarif_fixes": t22_prod["v18_remediation"]["sarif_fixes"],
            "patch_hunks": t22_prod["v18_remediation"]["patch_hunks"],
            "patch_files": t22_prod["v18_remediation"]["patch_files"],
            "patch_sha256": t22_prod["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": t22_prod["patch_dry_run_ok"],
            "command": "solguard-v23-cli --scan-dir solana-program/token-2022 --exclude-tests --sarif-out token2022.sarif.json --emit-patch token2022.patch --fail-on none && patch --dry-run -p1 < token2022.patch",
            "unified_diff_excerpt": (
                "# Verified real GNU patch --dry-run -p1 PASS inside isolated read-only Linux sandbox\n"
                f"# Repository: solana-program/token-2022 @23050008 (165 prod files, 55,566 prod LOC, {t22['prod_wall_ms']:.2f} ms)\n"
                "# Emitted: 37 OASIS SARIF 2.1.0 results[].fixes[] -> 36 unified-diff hunks across 11 files\n"
                "# Suite 23 Delta: +1 (SG-V23-003 at clients/rust-legacy/src/token.rs:639 add_transaction_instructions)\n"
                f"# Deterministic patch_sha256: {t22_prod['v18_remediation']['patch_sha256']}\n"
                "# Note: Heuristic static audit candidate (client-side helper, not claimed zero-day)."
            ),
            "sarif_fixes_excerpt": {
                "repository": "solana-program/token-2022 @23050008",
                "prodFindings": t22_prod["total_findings"],
                "suite23Delta": {"SG-V23-003": 1},
                "v23AltReturnDataNonceHook": t22_prod["v23_alt_return_data_nonce_hook"],
                "sarifFixesTotal": t22_prod["v18_remediation"]["sarif_fixes"],
                "patchFiles": t22_prod["v18_remediation"]["patch_files"],
                "patchHunks": t22_prod["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": t22_prod["patch_dry_run_ok"],
                "patchSha256": t22_prod["v18_remediation"]["patch_sha256"],
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
        },
        {
            "id": "v23_drift_v2_patch",
            "title": "Live Drift Protocol v2 @13e8e9b8 (91 SARIF fixes[], 86 Hunks / 14 Files, 0 Suite 23 FP, patch -p1 PASS)",
            "sarif_fixes": drf_prod["v18_remediation"]["sarif_fixes"],
            "patch_hunks": drf_prod["v18_remediation"]["patch_hunks"],
            "patch_files": drf_prod["v18_remediation"]["patch_files"],
            "patch_sha256": drf_prod["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": drf_prod["patch_dry_run_ok"],
            "command": "solguard-v23-cli --scan-dir drift-labs/protocol-v2 --exclude-tests --sarif-out drift.sarif.json --emit-patch drift.patch --fail-on none && patch --dry-run -p1 < drift.patch",
            "unified_diff_excerpt": (
                "# Verified real GNU patch --dry-run -p1 PASS inside isolated read-only Linux sandbox\n"
                f"# Repository: drift-labs/protocol-v2 @13e8e9b8 (137 prod files, 77,140 prod LOC, {drf['prod_wall_ms']:.2f} ms)\n"
                "# Emitted: 91 OASIS SARIF 2.1.0 results[].fixes[] -> 86 unified-diff hunks across 14 files\n"
                "# Suite 23 Delta: +0 (166 prod candidates bit-exact vs v2.2.0)\n"
                f"# Deterministic patch_sha256: {drf_prod['v18_remediation']['patch_sha256']}\n"
                "# Note: Heuristic static audit candidates -- not claimed zero-day vulnerabilities."
            ),
            "sarif_fixes_excerpt": {
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "prodFindings": drf_prod["total_findings"],
                "suite23Delta": {},
                "v23AltReturnDataNonceHook": drf_prod["v23_alt_return_data_nonce_hook"],
                "sarifFixesTotal": drf_prod["v18_remediation"]["sarif_fixes"],
                "patchFiles": drf_prod["v18_remediation"]["patch_files"],
                "patchHunks": drf_prod["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": drf_prod["patch_dry_run_ok"],
                "patchSha256": drf_prod["v18_remediation"]["patch_sha256"],
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
        },
    ]

    sarif_lsp_samples = [
        {
            "id": "v23_vuln_fixture",
            "title": "Suite 23 Vulnerable Return-Data / ALT / Nonce / Hook / init_if_needed Vault (5/5 + 5->0 patch)",
            "sarif_sha256": v23_vuln["sarif_sha256"],
            "lsp_sha256": v23_vuln["lsp_sha256"],
            "sarif_rules": 107,
            "sarif_results": v23_vuln["total_findings"],
            "sarif_fixes": v23_vuln["v18_remediation"]["sarif_fixes"],
            "lsp_documents": v23_vuln["files_scanned"],
            "lsp_diagnostics": v23_vuln["total_findings"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "2.3.0", "rulesCount": 107}},
                "sha256": v23_vuln["sarif_sha256"],
                "resultsCount": v23_vuln["total_findings"],
                "fixesCount": v23_vuln["v18_remediation"]["sarif_fixes"],
                "patchHunks": v23_vuln["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": v23_vuln["patch_dry_run_ok"],
                "patchApplyPass": v23_vuln["patch_apply_ok"],
                "postPatchTotalFindings": v23_vuln["post_patch_total_findings"],
                "bySeverity": v23_vuln["by_severity"],
                "sampleResult": {
                    "ruleId": "SG-V23-001",
                    "level": "error",
                    "properties": {
                        "suite": "ALT_RETURN_DATA_NONCE_AND_TRANSFER_HOOK",
                        "cwe": "CWE-345",
                        "tags": ["security", "solana", "return-data", "alt", "durable-nonce", "transfer-hook", "external/cwe/cwe-345"],
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": "programs/v23_vault/src/instructions/return_data_and_alt.rs"
                                },
                                "region": {"startLine": 5, "startColumn": 1},
                            }
                        }
                    ],
                },
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "source": "solguard",
                "sha256": v23_vuln["lsp_sha256"],
                "documentsCount": v23_vuln["files_scanned"],
                "diagnosticsCount": v23_vuln["total_findings"],
                "sampleDiagnostic": {
                    "range": {"start": {"line": 4, "character": 0}, "end": {"line": 4, "character": 65}},
                    "severity": 1,
                    "code": "SG-V23-001",
                    "source": "solguard",
                    "message": "UnvalidatedCpiReturnDataProgramIdSpoofing: settle_quote_via_return_data omits pinned ret_pid == expected_callee_id check",
                    "data": {"cwe": "CWE-345", "suite": "ALT_RETURN_DATA_NONCE_AND_TRANSFER_HOOK"},
                },
            },
        },
        {
            "id": "v23_safe_fixture",
            "title": "Suite 23 Hardened Return-Data / ALT / Nonce / Hook / init_if_needed Vault (0 Findings / 0 FP Clean Gate)",
            "sarif_sha256": v23_safe["sarif_sha256"],
            "lsp_sha256": v23_safe["sarif_sha256"],
            "sarif_rules": 107,
            "sarif_results": 0,
            "sarif_fixes": 0,
            "lsp_documents": 0,
            "lsp_diagnostics": 0,
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "2.3.0", "rulesCount": 107}},
                "sha256": v23_safe["sarif_sha256"],
                "resultsCount": 0,
                "fixesCount": 0,
                "status": "CLEAN_GATE_PASS (0 findings across 3 hardened Suite 23 files / 63 LOC, 5 Suite 23 sites verified)",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "source": "solguard",
                "sha256": v23_safe["sarif_sha256"],
                "documentsCount": 0,
                "diagnosticsCount": 0,
                "diagnosticsByDocument": [],
            },
        },
        {
            "id": "v23_token_2022",
            "title": "Live Token-2022 (+1 Suite 23: SG-V23-003 rust-legacy/token.rs:639; 37 fixes[] / 36 hunks PASS)",
            "sarif_sha256": t22_prod["sarif_sha256"],
            "lsp_sha256": t22_prod["lsp_sha256"],
            "sarif_rules": 107,
            "sarif_results": t22_prod["total_findings"],
            "sarif_fixes": t22_prod["v18_remediation"]["sarif_fixes"],
            "lsp_documents": t22_prod["v18_remediation"]["patch_files"],
            "lsp_diagnostics": t22_prod["total_findings"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "repository": "solana-program/token-2022 @23050008",
                "sha256": t22_prod["sarif_sha256"],
                "rulesCount": 107,
                "resultsCount": t22_prod["total_findings"],
                "v23AltReturnDataNonceHook": t22_prod["v23_alt_return_data_nonce_hook"],
                "v18Remediation": t22_prod["v18_remediation"],
                "patchDryRunPass": t22_prod["patch_dry_run_ok"],
                "suite23Breakdown": {"SG-V23-003": 1},
                "note": "Heuristic static audit candidate (client-side transaction helper) -- not a claimed zero-day",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "repository": "solana-program/token-2022 @23050008",
                "sha256": t22_prod["lsp_sha256"],
                "diagnosticsCount": t22_prod["total_findings"],
                "prodWallMs": t22["prod_wall_ms"],
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
        },
        {
            "id": "v23_drift_v2",
            "title": "Live Drift Protocol v2 (0 Suite 23 FP; 91 fixes[] / 86 hunks PASS across 14 files)",
            "sarif_sha256": drf_prod["sarif_sha256"],
            "lsp_sha256": drf_prod["lsp_sha256"],
            "sarif_rules": 107,
            "sarif_results": drf_prod["total_findings"],
            "sarif_fixes": drf_prod["v18_remediation"]["sarif_fixes"],
            "lsp_documents": drf_prod["v18_remediation"]["patch_files"],
            "lsp_diagnostics": drf_prod["total_findings"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "sha256": drf_prod["sarif_sha256"],
                "rulesCount": 107,
                "resultsCount": drf_prod["total_findings"],
                "v23AltReturnDataNonceHook": drf_prod["v23_alt_return_data_nonce_hook"],
                "v18Remediation": drf_prod["v18_remediation"],
                "patchDryRunPass": drf_prod["patch_dry_run_ok"],
                "suite23Breakdown": {},
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "sha256": drf_prod["lsp_sha256"],
                "diagnosticsCount": drf_prod["total_findings"],
                "prodWallMs": drf["prod_wall_ms"],
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
        },
    ]

    sd_gate = v23_bench["sarif_diff_pr_gate"]
    v23_sarif_sha = v23_vuln["sarif_sha256"]
    sarif_diff_pr_gate_samples = [
        {
            "id": "legacy_debt",
            "label": "1. Legacy Debt Unchanged (rc=0 PASS)",
            "command": "solguard-v23-cli --sarif-diff base_vuln.sarif head_vuln.sarif --fail-on critical",
            "exit_code": int(sd_gate["legacy_exit_code"]),
            "gate_passed": True,
            "new_count": 0,
            "fixed_count": 0,
            "unchanged_count": 5,
            "gate_breaching_new_count": 0,
            "wall_ms": float(v23_safe["wall_ms"]),
            "diff_sha256": v23_sarif_sha,
            "json_output": {
                "schema": "solguard.v16.sarif_diff_report",
                "gate_fail_on": "CRITICAL",
                "gate_passed": True,
                "exit_code": 0,
                "new_count": 0,
                "fixed_count": 0,
                "unchanged_count": 5,
                "gate_breaching_new_count": 0,
                "verdict": "PASS -- 0 newly introduced regressions (5 legacy baseline findings unchanged)",
            },
            "markdown_output": (
                "### SolGuard v2.3.0 Semantic SARIF Diff PR Gate: PASS (exit 0)\n\n"
                f"- **Gate Policy**: `--fail-on critical` | **Baseline SARIF**: `{v23_sarif_sha[:16]}...`\n"
                "- **New Findings**: `0` (`0` gate-breaching) | **Fixed**: `0` | **Unchanged Legacy Debt**: `5`\n"
                "- **Result**: PR approved without alert fatigue on pre-existing audit backlog.\n"
            ),
        },
        {
            "id": "suite23_regression",
            "label": "2. Suite 23 Regression Introduced (rc=1 BLOCKED)",
            "command": "solguard-v23-cli --sarif-diff base_safe.sarif head_vuln.sarif --fail-on critical",
            "exit_code": int(sd_gate["regression_exit_code"]),
            "gate_passed": False,
            "new_count": 5,
            "fixed_count": 0,
            "unchanged_count": 0,
            "gate_breaching_new_count": 3,
            "wall_ms": float(v23_vuln["wall_ms"]),
            "diff_sha256": v23_sarif_sha,
            "json_output": {
                "schema": "solguard.v16.sarif_diff_report",
                "gate_fail_on": "CRITICAL",
                "gate_passed": False,
                "exit_code": 1,
                "new_count": 5,
                "new_by_severity": {"CRITICAL": 3, "HIGH": 2},
                "gate_breaching_new_count": 3,
                "new_rules": ["SG-V23-001", "SG-V23-002", "SG-V23-003", "SG-V23-004", "SG-V23-005"],
                "verdict": "BLOCKED -- 3 newly introduced CRITICAL Suite 23 regressions exceed --fail-on critical",
            },
            "markdown_output": (
                "### SolGuard v2.3.0 Semantic SARIF Diff PR Gate: BLOCKED (exit 1)\n\n"
                f"- **Gate Policy**: `--fail-on critical` | **Head SARIF**: `{v23_sarif_sha[:16]}...`\n"
                "- **New Findings**: `5` (`3` CRITICAL / `2` HIGH -> **`3` gate-breaching**)\n"
                "- **Blocking CRITICAL Rules**: `SG-V23-001` (CPI Return-Data Program-ID Spoof, CWE-345), `SG-V23-002` (ALT Mutable Authority / Deactivation Spoof, CWE-345), `SG-V23-004` (Token-2022 Transfer-Hook Reentrancy / ExtraAccountMetaList Spoof, CWE-841)\n"
                "- **Additional HIGH**: `SG-V23-003` (Durable Nonce Advance Ordering / Authority Bypass, CWE-362), `SG-V23-005` (Anchor `init_if_needed` Revival / Dust DoS, CWE-665)\n"
            ),
        },
        {
            "id": "full_remediation",
            "label": "3. Full Remediation Fixed (rc=0 PASS)",
            "command": "solguard-v23-cli --sarif-diff base_vuln.sarif head_safe.sarif --fail-on any",
            "exit_code": int(sd_gate["remediation_exit_code"]),
            "gate_passed": True,
            "new_count": 0,
            "fixed_count": 5,
            "unchanged_count": 0,
            "gate_breaching_new_count": 0,
            "wall_ms": float(v23_safe["wall_ms"]),
            "diff_sha256": v23_safe["sarif_sha256"],
            "json_output": {
                "schema": "solguard.v16.sarif_diff_report",
                "gate_fail_on": "ANY",
                "gate_passed": True,
                "exit_code": 0,
                "new_count": 0,
                "fixed_count": 5,
                "unchanged_count": 0,
                "gate_breaching_new_count": 0,
                "verdict": "PASS -- all 5 Suite 23 findings remediated via real patch -p1 (5 -> 0) with 0 new regressions",
            },
            "markdown_output": (
                "### SolGuard v2.3.0 Semantic SARIF Diff PR Gate: PASS (exit 0)\n\n"
                f"- **Gate Policy**: `--fail-on any` | **Remediated SARIF**: `{v23_safe['sarif_sha256'][:16]}...`\n"
                "- **New Findings**: `0` | **Fixed Findings**: `5` (`SG-V23-001..005` remediated via real `patch -p1` `5 -> 0`) | **Unchanged**: `0`\n"
                "- **Result**: Clean remediation verified with zero regressions.\n"
            ),
        },
    ]

    raw_wall_ms = round(sum(r["raw_wall_ms"] for r in repo_rows), 2)
    prod_wall_ms = round(sum(r["prod_wall_ms"] for r in repo_rows), 2)
    prod_wall_sec = round(prod_wall_ms / 1000.0, 2)
    raw_wall_sec = round(raw_wall_ms / 1000.0, 2)
    prod_loc_total = int(v23_bench["corpus_totals"]["total_loc"])
    raw_loc_total = sum(r["total_loc"] for r in repo_rows)
    throughput_prod_loc = int(round(prod_loc_total / (prod_wall_ms / 1000.0)))
    throughput_files = round(708.0 / (prod_wall_ms / 1000.0), 1)

    ct_out: Dict[str, Any] = {
        "repositories_scanned": 6,
        "total_rs_files": sum(r["raw_files"] for r in repo_rows),
        "total_prod_files": int(v23_bench["corpus_totals"]["total_rs_files"]),
        "total_loc": raw_loc_total,
        "total_prod_loc": prod_loc_total,
        "total_crashes": int(v23_bench["corpus_totals"]["total_crashes"]),
        "total_raw_findings": int(v23_bench["corpus_totals"]["total_raw_findings"]),
        "total_prod_findings": int(v23_bench["corpus_totals"]["total_prod_findings"]),
        "corpus_noise_reduction_pct": float(v23_bench["corpus_totals"]["corpus_noise_reduction_pct"]),
        "total_v21_baseline_prod_findings": 466,
        "total_v22_baseline_prod_findings": int(v23_bench["corpus_totals"]["total_v22_baseline_prod_findings"]),
        "total_v23_suite23_prod_findings": int(v23_bench["corpus_totals"]["total_v23_suite23_prod_findings"]),
        "total_prod_sarif_fixes": int(v23_bench["corpus_totals"]["total_prod_sarif_fixes"]),
        "total_prod_patch_hunks": int(v23_bench["corpus_totals"]["total_prod_patch_hunks"]),
        "total_prod_patch_files": int(v23_bench["corpus_totals"]["total_prod_patch_files"]),
        "all_6_repos_patch_dry_run_ok": bool(v23_bench["corpus_totals"]["all_6_repos_patch_dry_run_ok"]),
        "total_raw_wall_ms": raw_wall_ms,
        "total_prod_wall_ms": prod_wall_ms,
        "total_raw_wall_sec": raw_wall_sec,
        "total_prod_wall_sec": prod_wall_sec,
        "throughput_loc_per_sec": throughput_prod_loc,
        "throughput_files_per_sec": throughput_files,
        "v23_return_data_sites": sum(r["v23_return_data_sites"] for r in repo_rows),
        "v23_alt_lookup_sites": sum(r["v23_alt_lookup_sites"] for r in repo_rows),
        "v23_durable_nonce_sites": sum(r["v23_durable_nonce_sites"] for r in repo_rows),
        "v23_transfer_hook_iface_sites": sum(r["v23_transfer_hook_iface_sites"] for r in repo_rows),
        "v23_shared_init_if_needed_sites": sum(r["v23_shared_init_if_needed_sites"] for r in repo_rows),
    }

    slv_rec = v23_bench["sealevel_attacks_recall"]

    out: Dict[str, Any] = {
        "schema": "solguard.v23.pages_workbench_manifest",
        "tool": "SolGuard-CLI",
        "version": "2.3.0",
        "core_release_tag": CORE_RELEASE_TAG,
        "live_repo_baseline_commit": LIVE_REPO_BASELINE_COMMIT,
        "live_repo_baseline_commit_short": LIVE_REPO_BASELINE_COMMIT_SHORT,
        "live_core_baseline_commit_short": LIVE_CORE_BASELINE_COMMIT_SHORT,
        "license": "Apache-2.0",
        "competition": "Colosseum Eternal Hackathon (Project #18310)",
        "project_url": "https://colosseum.com/arena/projects/solguard-cli",
        "repository_url": "https://github.com/duongynhi000006-tech/solguard-cli",
        "live_pages_url": "https://duongynhi000006-tech.github.io/solguard-cli/",
        "video_links": {
            "product_demo_150s_url": PRODUCT_DEMO_150S_URL,
            "founder_pitch_115s_url": FOUNDER_PITCH_115S_URL,
        },
        "analyzer_suites": 23,
        "rules_count": 107,
        "pins": {
            "v23_benchmark_json_sha256": PINNED_V23_BENCH_SHA256,
            "v23_analyzer_rs_sha256": PINNED_V23_ANALYZER_RS_SHA256,
            "v23_fixes_rs_sha256": PINNED_V23_FIXES_RS_SHA256,
            "v23_cli_rs_sha256": PINNED_V23_CLI_RS_SHA256,
            "v23_action_yml_sha256": PINNED_V23_ACTION_YML_SHA256,
            "v23_report_md_sha256": PINNED_V23_REPORT_MD_SHA256,
            "v23_verify_py_sha256": PINNED_V23_VERIFY_PY_SHA256,
            "v22_pages_data_json_sha256": PINNED_V22_PAGES_DATA_SHA256,
            "v22_benchmark_json_sha256": PINNED_V22_BENCH_SHA256,
            "v21_benchmark_json_sha256": PINNED_V21_BENCH_SHA256,
            "v20_benchmark_json_sha256": PINNED_V20_BENCH_SHA256,
            "v19_benchmark_json_sha256": PINNED_V19_BENCH_SHA256,
            "v18_benchmark_json_sha256": PINNED_V18_BENCH_SHA256,
            "v17_benchmark_json_sha256": PINNED_V17_BENCH_SHA256,
            "v16_benchmark_json_sha256": PINNED_V16_BENCH_SHA256,
            "v15_benchmark_json_sha256": PINNED_V15_BENCH_SHA256,
            "v14_benchmark_json_sha256": PINNED_V14_BENCH_SHA256,
            "v13_benchmark_json_sha256": PINNED_V13_BENCH_SHA256,
            "v12_benchmark_json_sha256": PINNED_V12_BENCH_SHA256,
            "solguard_verify_mjs_sha256": PINNED_VERIFY_MJS_SHA256,
            "attest_rs_sha256": PINNED_ATTEST_RS_SHA256,
            "license_sha256": PINNED_LICENSE_SHA256,
        },
        "quality_gates": {
            "cargo_tests_passed": int(v23_bench["cargo_test_passed"]),
            "cargo_tests_core": 392,
            "cargo_tests_attest": 5,
            "ts_sdk_tests_passed": 5,
            "sgattest_vectors_total": int(v23_bench["attestation_vectors_total"]),
            "action_bash_negatives_blocked": 22,
            "external_crates": int(v23_bench["external_crates"]),
            "npm_runtime_deps": 0,
            "forbid_unsafe_code": bool(v23_bench["forbid_unsafe_code"]),
            "dogfood_attest_findings": int(dog_v23["total_findings"]),
            "dogfood_attest_loc": int(dog_v23["total_loc"]),
            "dogfood_state_sha256": str(dog_v23["attestation_140b"]["state_sha256"]),
        },
        "self_test": v23_bench["self_test"],
        "corpus_totals": ct_out,
        "interprocedural_multi_file_fixtures": v22_pages["interprocedural_multi_file_fixtures"],
        "v15_multi_file_fixtures": v22_pages["v15_multi_file_fixtures"],
        "v16_multi_file_fixtures": v22_pages["v16_multi_file_fixtures"],
        "v17_multi_file_fixtures": v22_pages["v17_multi_file_fixtures"],
        "v18_multi_file_fixtures": v22_pages["v18_multi_file_fixtures"],
        "v19_multi_file_fixtures": {
            "vulnerable_cpi_anchor_v031_vault": v19_fx_raw["vulnerable"],
            "safe_cpi_anchor_v031_vault": v19_fx_raw["safe"],
        },
        "v20_multi_file_fixtures": {
            "vulnerable_v20_vault": v20_fx_raw["vulnerable"],
            "safe_v20_vault": v20_fx_raw["safe"],
        },
        "v21_multi_file_fixtures": {
            "vulnerable_v21_vault": v21_fx_raw["vulnerable"],
            "safe_v21_vault": v21_fx_raw["safe"],
        },
        "v22_multi_file_fixtures": {
            "vulnerable_v22_vault": v22_fx_raw["vulnerable"],
            "safe_v22_vault": v22_fx_raw["safe"],
        },
        "v23_multi_file_fixtures": {
            "vulnerable_v23_vault": v23_vuln,
            "safe_v23_vault": v23_safe,
        },
        "suite23_real_oss_findings": v23_bench["suite23_real_oss_findings"],
        "v23_patch_inspector_samples": v23_patch_inspector_samples,
        "sarif_diff_pr_gate_samples": sarif_diff_pr_gate_samples,
        "sarif_lsp_samples": sarif_lsp_samples,
        "sealevel_summary": {
            "commit": slv["commit_sha"],
            "commit_short": slv["commit_sha"][:8],
            "insecure_classes_caught": int(slv_rec["insecure_categories_detected"]),
            "insecure_classes_total": int(slv_rec["insecure_categories_total"]),
            "recommended_false_positives": int(slv_rec["recommended_false_positives"]),
            "secure_flagged": 2,
        },
        "repositories": repo_rows,
        "sealevel_matrix": v22_pages["sealevel_matrix"],
        "rules": all_rules,
        "diff_lab": list(v22_pages["diff_lab"]) + SUITE23_DIFF_LAB,
        "attestation_presets": presets,
        "honest_devnet_disclosure": {
            "devnet_program_deployed": False,
            "live_mainnet_program_deployed": False,
            "ephemeral_devnet_deployer_pubkey": EXPECTED_DEVNET_PUBKEY,
            "note": (
                "All 397/397 offline Cargo tests (392 core + 5 attest), 5/5 @solguard/verify TS/ESM tests across "
                "82/82 SGATTEST vectors, 186/186 self-test corpus (100.00% P/R, TP=99, TN=87, FP=0, FN=0), "
                "6-repo 1,049-file benchmarks (481 + 1 = 482 prod candidates in 4.05s, -67.21% noise cut, "
                "258 SARIF fixes[] / 230 patch hunks across 86 files with 6/6 patch --dry-run -p1 PASS plus "
                "Suites 19, 20, 21, 22 & 23 real patch -p1 5 -> 0 finding elimination, 0 Marinade Suite 14..23 FP, "
                "11/11 Sealevel insecure/ recall with 0/11 recommended/ FP), native --sarif-diff PR gate (rc=0/1/0), "
                "action.yml 22/22 adversarial bash negatives blocked rc=2, and dogfood crates/solguard-attest scan "
                "(0 findings, 772 LOC, flags=0x01, rule_count=107) are verified offline. "
                "Live Solana Devnet deployment awaits free Devnet SOL faucet funding to ephemeral pubkey "
                "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm (cluster requestAirdrop returned HTTP 410 Gone; 0 fabricated TX hashes)."
            ),
        },
    }

    ok, errs = verify_workbench_data(out)
    if not ok:
        raise RuntimeError(f"Built v2.3 data failed invariants: {errs}")
    return out


def main(argv: Optional[List[str]] = None) -> int:
    env_err = check_zero_paid_gpu_env()
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="Build or verify SolGuard v2.3.0 GitHub Pages data manifest.")
    parser.add_argument("--verify-only", action="store_true", help="Verify existing docs/data/v23_benchmark_and_vectors.json without writes.")
    parser.add_argument("--v23-stage", type=str, default="", help="Read-only path to SolGuard v2.3.0 Core stage.")
    parser.add_argument("--v22-pages-stage", type=str, default="", help="Read-only path to pinned SolGuard v2.2.0 Pages/Deck stage.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path to emit verification summary JSON.")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    if args.out_json:
        try:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
            return 2

    try:
        if args.verify_only:
            data = json.loads(DEFAULT_DATA_PATH.read_text(encoding="utf-8"))
            ok, errs = verify_workbench_data(data)
            mjs_sha = sha256_file(DEFAULT_VERIFY_MJS)
            if mjs_sha != PINNED_VERIFY_MJS_SHA256:
                ok = False
                errs.append(f"docs/lib/solguard-verify.mjs SHA-256 mismatch: {mjs_sha}")
            report = {
                "status": "SOLGUARD_V23_PAGES_DATA_VERIFIED" if ok else "VERIFICATION_FAILED",
                "ok": ok,
                "version": data.get("version"),
                "rules": len(data.get("rules", [])),
                "analyzer_suites": data.get("analyzer_suites"),
                "repositories": len(data.get("repositories", [])),
                "attestation_presets": len(data.get("attestation_presets", [])),
                "diff_lab": len(data.get("diff_lab", [])),
                "patch_inspector_samples": len(data.get("v23_patch_inspector_samples", [])),
                "sarif_diff_scenarios": len(data.get("sarif_diff_pr_gate_samples", [])),
                "sarif_lsp_samples": len(data.get("sarif_lsp_samples", [])),
                "data_sha256": sha256_file(DEFAULT_DATA_PATH),
                "verify_mjs_sha256": mjs_sha,
                "errors": errs,
            }
            rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
            if out_path is not None:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(rendered, encoding="ascii", newline="\n")
            print(rendered, end="")
            return 0 if ok else 2

        if not args.v23_stage or not args.v22_pages_stage:
            print("Error: --v23-stage and --v22-pages-stage are required unless --verify-only is set.", file=sys.stderr)
            return 2

        v23_stage_p = validate_safe_input_path(args.v23_stage, "v23-stage", expect_dir=True)
        v22_pages_p = validate_safe_input_path(args.v22_pages_stage, "v22-pages-stage", expect_dir=True)
        built = build_from_upstream(v23_stage_p, v22_pages_p)
        rendered = json.dumps(built, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="ascii", newline="\n")
            print(
                json.dumps(
                    {
                        "ok": True,
                        "written": str(out_path),
                        "sha256": sha256_file(out_path),
                        "bytes": len(rendered.encode("ascii")),
                    },
                    sort_keys=True,
                )
            )
            return 0

        DEFAULT_DATA_PATH.parent.mkdir(parents=True, exist_ok=True)
        DEFAULT_DATA_PATH.write_text(rendered, encoding="ascii", newline="\n")
        os.chmod(DEFAULT_DATA_PATH, 0o644)
        print(
            json.dumps(
                {
                    "ok": True,
                    "written": str(DEFAULT_DATA_PATH),
                    "sha256": sha256_file(DEFAULT_DATA_PATH),
                    "bytes": len(rendered.encode("ascii")),
                },
                sort_keys=True,
            )
        )
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
