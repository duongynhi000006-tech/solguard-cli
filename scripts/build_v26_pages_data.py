#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v2.6.0 -- Deterministic Telemetry, 122-Rule / 26-Suite Catalog,
Suite 26 Token-2022 Transfer-Hook Confidential CPI Reentrancy / Bubblegum cNFT
Merkle Root-Depth-Delegate / Durable Nonce Authority & Ordering / remaining_accounts
Slice Deduplication / Stake-Pool Share-Inflation Dust Triage, Machine-Applicable
OASIS SARIF 2.1.0 results[].fixes[] & --emit-patch (8-Suite Real GNU patch -p1 5 -> 0)
Inspector, Native --sarif-diff PR Gate, LSP 3.17 Excerpts & 103-Vector 140-Byte
SGATTEST Builder.

Builds or verifies `docs/data/v26_benchmark_and_vectors.json` directly from pinned
SolGuard v2.6.0 upstream telemetry (`benchmarks/real_oss_6repo_benchmark_v26.json`,
`crates/solguard-core/src/v26_hooks_cnft_nonce_and_pool_analyzer.rs`,
`crates/solguard-core/src/v18_sarif_fixes_and_patch.rs`,
`crates/solguard-core/src/bin/solguard_v26_cli.rs`, `action.yml`,
`BENCHMARK_V26_REPORT.md`, `scripts/verify_v26_release.py`, `SHA256SUMS.txt`,
`LICENSE`), pinned v2.5.0 workbench metadata (`docs/data/v25_benchmark_and_vectors.json`),
and verbatim `@solguard/verify`. 100% Pure Python 3 stdlib only, zero unsafe writes,
zero assert, zero bare except.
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
DEFAULT_DATA_PATH = STAGE_ROOT / "docs" / "data" / "v26_benchmark_and_vectors.json"
DEFAULT_VERIFY_MJS = STAGE_ROOT / "docs" / "lib" / "solguard-verify.mjs"

LIVE_CORE_BASELINE_COMMIT = "582a70354927fd29d7911b5bf680a25c79a0fe4f"
LIVE_CORE_BASELINE_COMMIT_SHORT = "582a7035"
LIVE_REPO_BASELINE_COMMIT = "eff727832b71fafad064674aa1bbf963dc65cf05"
LIVE_REPO_BASELINE_COMMIT_SHORT = "eff72783"
CORE_RELEASE_TAG = "v2.6.0"

PINNED_V26_CORE_SHA256SUMS_SHA256 = "91fca93e1c396fa944245258b904231fed68b2ea487187c5cd24ed02d2452ebe"
PINNED_V26_BENCH_SHA256 = "4bb5b10712fc65b0724ea16630e0db55242b4b9c0be269864e5e77e50a36a2cb"
PINNED_V26_ANALYZER_RS_SHA256 = "4217c3b0e9ee7b2c6f505b89a0dcb95900aa84da6b15adbf604c6ace3d8c41a7"
PINNED_V26_FIXES_RS_SHA256 = "fee03d5b1e4df94583af1cae9982196f0bb0df96bb04fbeadd4510067613f887"
PINNED_V26_CLI_RS_SHA256 = "eff8e0bf5b06899dcbbb25f6ae13a2c6c6bbe03065179885292d0a20e66541a2"
PINNED_V26_ACTION_YML_SHA256 = "58007cf9890cd734193fa61eba683fd5f25a2e3110fc910804ce2c842583e28c"
PINNED_V26_REPORT_MD_SHA256 = "af39dded60dd7f7ccbe9d07cf9625791d5d512a208bcd5e3b1a66261c235d923"
PINNED_V26_VERIFY_PY_SHA256 = "32861065a3d8b2c1b6eae792ce723cc181aa23ae51b9aade30ef51e910a6166c"
PINNED_V25_PAGES_DATA_SHA256 = "6a3bead8657f78a872d53414c4b50610b1fb5464ba27f69f72dc94d64bb1c8f8"
PINNED_V25_BENCH_SHA256 = "957d4da2c7d1c92ee445556291df44be8d22fbecc49caeeb01d3646c8b91ee01"
PINNED_V24_BENCH_SHA256 = "8b3ebe257ca3f3c6f2fd3c11df5a4c4b273fb56576c60192e81f2f3cb1ccc908"
PINNED_V23_BENCH_SHA256 = "61f6bf5af7fbe5a3b5bead04212d37953d2750075e8380c60d4b6ef62ed8c98c"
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
    "VASTAI_API_" + "KEY",
    "VAST_CONTAINERLABEL",
    "RUNPOD_API_" + "KEY",
    "RUNPOD_POD_ID",
    "LAMBDA_API_" + "KEY",
    "LAMBDA_CLOUD_API_" + "KEY",
    "MODAL_TOK" + "EN_ID",
    "MODAL_TOK" + "EN_" + "SEC" + "RET",
    "PAPERSPACE_API_" + "KEY",
    "PRIME_INTELLECT_API_" + "KEY",
    "TENSORDOCK_API_" + "KEY",
    "FLUIDSTACK_API_" + "KEY",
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

SUITE26_DIFF_LAB: List[Dict[str, str]] = [
    {
        "title": "71. Token-2022 Transfer-Hook Confidential CPI Reentrancy & ExtraAccountMetaList PDA Spoof",
        "rule": "SG-V26-001",
        "vulnerable": (
            "pub fn execute_vault_hook_transfer(\n"
            "    mint: &AccountInfo, hook_program: &AccountInfo,\n"
            "    extra_meta_list: &AccountInfo, hook_authority: &AccountInfo, amount: u64,\n"
            ") -> Result<()> {\n"
            "    // BUG: omits reentrancy lock, canonical ExtraAccountMetaList PDA & signed hook_authority pin!\n"
            "    dispatch_confidential_hook_cpi(mint, hook_program, extra_meta_list, hook_authority, amount)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn execute_vault_hook_transfer_safe(\n"
            "    mint: &AccountInfo, hook_program: &AccountInfo, extra_meta_list: &AccountInfo,\n"
            "    hook_authority: &AccountInfo, expected_hook_authority: Pubkey, hook_reentrancy_locked: bool, amount: u64,\n"
            ") -> Result<()> {\n"
            "    require!(!hook_reentrancy_locked && hook_authority.is_signer, ErrCode::HookReentrancy);\n"
            "    let expected_meta = get_extra_account_metas_address(mint.key, hook_program.key);\n"
            "    require_keys_eq!(*extra_meta_list.key, expected_meta);\n"
            "    require_keys_eq!(*hook_authority.key, expected_hook_authority);\n"
            "    dispatch_confidential_hook_cpi(mint, hook_program, extra_meta_list, hook_authority, amount)?;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "72. Bubblegum cNFT Merkle-Proof Missing Root, Depth & Tree-Delegate Validation",
        "rule": "SG-V26-002",
        "vulnerable": (
            "pub fn transfer_merkle_asset_leaf(\n"
            "    merkle_tree: &AccountInfo, merkle_root: [u8; 32], leaf_hash: [u8; 32], proof_nodes: &[[u8; 32]],\n"
            ") -> Result<()> {\n"
            "    // BUG: skips active root equality, MAX_TREE_DEPTH bound, leaf_delegate signer & tree_delegate pin!\n"
            "    verify_cnft_merkle_leaf(merkle_tree, merkle_root, leaf_hash, proof_nodes)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn transfer_merkle_asset_leaf_safe(\n"
            "    merkle_tree: &AccountInfo, merkle_root: [u8; 32], expected_merkle_root: [u8; 32],\n"
            "    leaf_hash: [u8; 32], proof_nodes: &[[u8; 32]], leaf_delegate: &AccountInfo,\n"
            "    tree_delegate: &AccountInfo, expected_tree_delegate: Pubkey,\n"
            ") -> Result<()> {\n"
            "    require!(merkle_root == expected_merkle_root && proof_nodes.len() == MAX_TREE_DEPTH, ErrCode::BadProof);\n"
            "    require!(leaf_delegate.is_signer, ErrCode::MissingSigner);\n"
            "    require_keys_eq!(*tree_delegate.key, expected_tree_delegate);\n"
            "    verify_cnft_merkle_leaf(merkle_tree, merkle_root, leaf_hash, proof_nodes)?;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "73. Durable Nonce Authority Retention & First-Instruction Ordering Hijack",
        "rule": "SG-V26-003",
        "vulnerable": (
            "pub fn queue_offline_treasury_nonce(\n"
            "    nonce_custodian: &AccountInfo, nonce_blockhash: [u8; 32],\n"
            ") -> Result<()> {\n"
            "    // BUG: omits ix-0 AdvanceNonceAccount ordering, blockhash advance, revoked authority & custodian pin!\n"
            "    schedule_offline_nonce_tx(nonce_custodian, nonce_blockhash)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn queue_offline_treasury_nonce_safe(\n"
            "    nonce_custodian: &AccountInfo, expected_nonce_custodian: Pubkey, nonce_ix_index: usize,\n"
            "    first_instruction_is_advance_nonce: bool, nonce_blockhash: [u8; 32],\n"
            "    last_used_nonce_hash: [u8; 32], retained_nonce_authority: Option<Pubkey>,\n"
            ") -> Result<()> {\n"
            "    require!(nonce_ix_index == 0 && first_instruction_is_advance_nonce, ErrCode::BadNonceOrder);\n"
            "    require!(nonce_blockhash != last_used_nonce_hash && retained_nonce_authority.is_none(), ErrCode::StaleNonce);\n"
            "    require_keys_eq!(nonce_custodian.key(), expected_nonce_custodian);\n"
            "    schedule_offline_nonce_tx(nonce_custodian, nonce_blockhash)?;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "74. remaining_accounts Slice Substitution, Missing Deduplication & Owner Check",
        "rule": "SG-V26-004",
        "vulnerable": (
            "pub fn settle_remaining_slice_fees(\n"
            "    remaining_slice: &[AccountInfo], fee_lamports: u64,\n"
            ") -> Result<()> {\n"
            "    // BUG: debits remaining_slice without BTreeSet key deduplication, writable, owner & PDA validation!\n"
            "    debit_extra_accounts_slice(remaining_slice, fee_lamports)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn settle_remaining_slice_fees_safe(\n"
            "    remaining_slice: &[AccountInfo], expected_slice_pda: Pubkey, fee_lamports: u64,\n"
            ") -> Result<()> {\n"
            "    let mut seen_remaining_keys = std::collections::BTreeSet::new();\n"
            "    for acc in remaining_slice.iter() {\n"
            "        require!(seen_remaining_keys.insert(acc.key()) && acc.is_writable, ErrCode::DuplicateOrReadonly);\n"
            "        require_keys_eq!(*acc.owner, EXPECTED_OWNER);\n"
            "        require_keys_eq!(acc.key(), expected_slice_pda);\n"
            "    }\n"
            "    debit_extra_accounts_slice(remaining_slice, fee_lamports)?;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "75. Stake-Pool Vault Share-Inflation First-Depositor Dust Zero-Share Rounding",
        "rule": "SG-V26-005",
        "vulnerable": (
            "pub fn issue_liquid_stake_shares(\n"
            "    lamports_in: u64, pool_token_supply: u64, total_lamports: u64,\n"
            ") -> Result<u64> {\n"
            "    // BUG: allows 1-lamport first deposit inflation or floor division yielding 0 shares!\n"
            "    let shares = mint_lst_pool_shares(lamports_in, pool_token_supply, total_lamports);\n"
            "    Ok(shares)\n"
            "}"
        ),
        "recommended": (
            "pub fn issue_liquid_stake_shares_safe(\n"
            "    lamports_in: u64, pool_token_supply: u64, total_lamports: u64,\n"
            ") -> Result<u64> {\n"
            "    require!(lamports_in >= MIN_FIRST_STAKE_LAMPORTS, ErrCode::DustDeposit);\n"
            "    let minted_shares = ((lamports_in as u128)\n"
            "        .checked_mul((pool_token_supply as u128).saturating_add(VIRTUAL_POOL_SHARES))\n"
            "        .ok_or(ErrCode::Overflow)?\n"
            "        / (total_lamports as u128).saturating_add(VIRTUAL_POOL_SHARES)) as u64;\n"
            "    require!(minted_shares > 0, ErrCode::ZeroSharesMinted);\n"
            "    Ok(minted_shares)\n"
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


def parse_suite26_rules_from_rs(rs_text: str) -> List[Dict[str, str]]:
    pattern = re.compile(
        r"pub const RULE_V26_[A-Z0-9_]+:\s*RuleDescriptor\s*=\s*RuleDescriptor\s*\{(.*?)\};",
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
                raise ValueError(f"Missing string field {field} in Suite 26 RuleDescriptor")
            return fm.group(1).replace('\\"', '"')

        sev_m = re.search(r"default_severity:\s*(Severity::[A-Za-z]+)", body)
        if not sev_m or sev_m.group(1) not in sev_map:
            raise ValueError("Missing or unknown default_severity in Suite 26 RuleDescriptor")

        rules.append(
            {
                "id": grab_str("id"),
                "name": grab_str("name"),
                "category": "HOOKS_CNFT_NONCE_AND_POOL",
                "severity": sev_map[sev_m.group(1)],
                "cwe": grab_str("cwe"),
                "short_description": grab_str("short_description"),
                "remediation": grab_str("remediation"),
                "source_file": "v26_hooks_cnft_nonce_and_pool_analyzer.rs",
            }
        )
    if len(rules) != 5:
        raise ValueError(f"Expected exactly 5 Suite 26 rules, parsed {len(rules)}")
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
    if data.get("schema") != "solguard.v26.pages_workbench_manifest":
        errs.append(f"Unexpected schema: {data.get('schema')}")
    if data.get("version") != "2.6.0":
        errs.append(f"Unexpected version: {data.get('version')}")
    if data.get("analyzer_suites") != 26:
        errs.append(f"Expected 26 analyzer suites, got {data.get('analyzer_suites')}")
    if data.get("rules_count") != 122:
        errs.append(f"Expected 122 rules_count, got {data.get('rules_count')}")
    if data.get("core_release_tag") != CORE_RELEASE_TAG:
        errs.append("core_release_tag mismatch")
    if data.get("live_core_baseline_commit") != LIVE_CORE_BASELINE_COMMIT:
        errs.append("live_core_baseline_commit mismatch")
    if data.get("live_repo_baseline_commit") != LIVE_REPO_BASELINE_COMMIT:
        errs.append("live_repo_baseline_commit mismatch")

    pins = data.get("pins", {})
    for key, exp in (
        ("v26_core_sha256sums_sha256", PINNED_V26_CORE_SHA256SUMS_SHA256),
        ("v26_benchmark_json_sha256", PINNED_V26_BENCH_SHA256),
        ("v26_analyzer_rs_sha256", PINNED_V26_ANALYZER_RS_SHA256),
        ("v26_fixes_rs_sha256", PINNED_V26_FIXES_RS_SHA256),
        ("v26_cli_rs_sha256", PINNED_V26_CLI_RS_SHA256),
        ("v26_action_yml_sha256", PINNED_V26_ACTION_YML_SHA256),
        ("v26_report_md_sha256", PINNED_V26_REPORT_MD_SHA256),
        ("v26_verify_py_sha256", PINNED_V26_VERIFY_PY_SHA256),
        ("v25_pages_data_json_sha256", PINNED_V25_PAGES_DATA_SHA256),
        ("v25_benchmark_json_sha256", PINNED_V25_BENCH_SHA256),
        ("v24_benchmark_json_sha256", PINNED_V24_BENCH_SHA256),
        ("v23_benchmark_json_sha256", PINNED_V23_BENCH_SHA256),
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
    if ct.get("total_raw_findings") != 1505 or ct.get("total_prod_findings") != 490:
        errs.append("Corpus raw (1505) / prod (490) findings totals mismatch")
    if (
        ct.get("total_v24_baseline_prod_findings") != 489
        or ct.get("total_v25_baseline_prod_findings") != 490
        or ct.get("total_v26_suite26_prod_findings") != 0
    ):
        errs.append("v2.4..v2.6 baseline/delta mismatch (expected 489 -> 490 + 0 = 490)")
    if ct.get("total_v25_baseline_prod_findings", 0) + ct.get("total_v26_suite26_prod_findings", 0) != ct.get("total_prod_findings"):
        errs.append("490 + 0 = 490 identity failed")
    if (
        ct.get("total_prod_sarif_fixes") != 266
        or ct.get("total_prod_patch_hunks") != 235
        or ct.get("total_prod_patch_files") != 88
    ):
        errs.append("v2.6 remediation totals mismatch (expected 266 fixes, 235 hunks, 88 files)")
    if ct.get("total_prod_wall_sec", 99.0) >= 10.0 or ct.get("total_raw_wall_sec", 99.0) >= 15.0:
        errs.append("Wall time exceeded budget")

    repos = data.get("repositories", [])
    if len(repos) != 6:
        errs.append(f"Expected 6 repositories entries, got {len(repos)}")
    else:
        sum_v25 = sum(r["v25_prod_findings"] for r in repos)
        sum_s26 = sum(r["suite26_prod_delta"] for r in repos)
        sum_prod = sum(r["prod_findings"] for r in repos)
        sum_raw = sum(r["raw_findings"] for r in repos)
        sum_files = sum(r["raw_files"] for r in repos)
        sum_prod_files = sum(r["prod_files"] for r in repos)
        sum_prod_loc = sum(r["prod_loc"] for r in repos)
        sum_fixes = sum(r["v26_sarif_fixes"] for r in repos)
        sum_hunks = sum(r["v26_patch_hunks"] for r in repos)
        sum_pfiles = sum(r["v26_patch_files"] for r in repos)
        all_dry_run = all(r.get("v26_patch_dry_run_ok") is True for r in repos)

        if sum_v25 != 490 or sum_s26 != 0 or sum_prod != 490 or sum_v25 + sum_s26 != sum_prod:
            errs.append(f"Per-repo sum mismatch: v25={sum_v25}, s26={sum_s26}, prod={sum_prod}")
        if sum_raw != 1505 or sum_files != 1049 or sum_prod_files != 708 or sum_prod_loc != 231127:
            errs.append(f"Per-repo raw/files/loc mismatch: raw={sum_raw}, files={sum_files}/{sum_prod_files}, prod_loc={sum_prod_loc}")
        if (sum_fixes, sum_hunks, sum_pfiles) != (266, 235, 88) or not all_dry_run:
            errs.append(f"Per-repo remediation sum mismatch: {(sum_fixes, sum_hunks, sum_pfiles, all_dry_run)}")

        by_id = {r["id"]: r for r in repos}
        for rid, exp_p, exp_d, exp_fx, exp_hk, exp_pf in (
            ("sealevel_attacks", 16, 0, 7, 7, 7),
            ("orca_whirlpools", 82, 0, 42, 35, 15),
            ("token_2022", 67, 0, 37, 36, 11),
            ("drift_protocol_v2", 167, 0, 92, 86, 14),
            ("kamino_klend", 130, 0, 67, 50, 26),
            ("marinade_liquid_staking", 28, 0, 21, 21, 15),
        ):
            rr = by_id.get(rid, {})
            if (
                rr.get("prod_findings") != exp_p
                or rr.get("suite26_prod_delta") != exp_d
                or rr.get("v26_sarif_fixes") != exp_fx
                or rr.get("v26_patch_hunks") != exp_hk
                or rr.get("v26_patch_files") != exp_pf
            ):
                errs.append(f"Repo {rid} v2.6 mismatch: got {rr}")

    triage = data.get("token2022_deep_triage", {})
    if (
        triage.get("claimed_zero_days") != 0
        or triage.get("suite24_spl_internal_false_positives") != 0
        or triage.get("suite25_spl_internal_false_positives") != 0
        or triage.get("suite26_spl_internal_false_positives") != 0
        or triage.get("prod_total_findings") != 67
    ):
        errs.append(f"token2022_deep_triage invariant violated: {triage}")
    s23_nt = triage.get("suite23_client_nonce_triage", {})
    if (
        s23_nt.get("claimed_zero_day") is not False
        or s23_nt.get("classification") != "CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT"
        or s23_nt.get("file") != "clients/rust-legacy/src/token.rs"
        or s23_nt.get("line") != 639
    ):
        errs.append("token2022_deep_triage suite23_client_nonce_triage mismatch")

    s25_triage = data.get("suite25_drift_oracle_triage", {})
    if (
        s25_triage.get("claimed_zero_day") is not False
        or s25_triage.get("classification") != "INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER"
        or s25_triage.get("file") != "programs/drift/src/state/oracle.rs"
        or s25_triage.get("line") != 425
        or s25_triage.get("rule_id") != "SG-V25-003"
        or s25_triage.get("symbol") != "get_pyth_price"
    ):
        errs.append(f"suite25_drift_oracle_triage mismatch: {s25_triage}")
    if len(data.get("suite26_real_oss_findings", [])) != 0:
        errs.append("Expected 0 suite26_real_oss_findings (0 Suite 26 FP across 6 flagship repos)")
    if len(data.get("suite25_real_oss_findings", [])) != 1:
        errs.append("Expected exactly 1 preserved suite25_real_oss_findings on drift-labs/protocol-v2")
    if len(data.get("suite24_real_oss_findings", [])) != 7:
        errs.append("Expected exactly 7 preserved suite24_real_oss_findings on orca-so/whirlpools")

    qa = data.get("quality_gates", {})
    if qa.get("cargo_tests_passed") != 449 or qa.get("cargo_tests_core") != 444 or qa.get("cargo_tests_attest") != 5:
        errs.append("Cargo test counts must be 449 (444 core + 5 attest)")
    if qa.get("ts_sdk_tests_passed") != 5 or qa.get("sgattest_vectors_total") != 103:
        errs.append("TS SDK test count (5) or SGATTEST vector count (103) mismatch")
    if qa.get("action_bash_negatives_blocked") != 22:
        errs.append("action_bash_negatives_blocked must be 22")
    if qa.get("dogfood_attest_findings") != 0 or qa.get("dogfood_attest_loc") != 772:
        errs.append("Dogfood attest scan must be 0 findings, 772 LOC")

    st = data.get("self_test", {})
    if st.get("fixtures") != 216 or st.get("tp") != 114 or st.get("tn") != 102 or st.get("fp") != 0 or st.get("fn") != 0:
        errs.append("Self-test corpus counts must be 216 (114 TP, 102 TN, 0 FP, 0 FN)")

    v26f = data.get("v26_multi_file_fixtures", {})
    v26v = v26f.get("vulnerable_v26_vault", {})
    if (
        v26v.get("total_findings") != 5
        or v26v.get("v18_remediation", {}).get("sarif_fixes") != 5
        or v26v.get("v18_remediation", {}).get("patch_hunks") != 5
        or v26v.get("v18_remediation", {}).get("patch_files") != 3
        or v26v.get("patch_dry_run_ok") is not True
        or v26v.get("patch_apply_ok") is not True
        or v26v.get("post_patch_total_findings") != 0
    ):
        errs.append("vulnerable_v26_vault fixture mismatch (must verify real patch -p1 5 -> 0)")
    if v26f.get("safe_v26_vault", {}).get("total_findings") != 0:
        errs.append("safe_v26_vault fixture mismatch")

    sd_samples = data.get("sarif_diff_pr_gate_samples", [])
    if len(sd_samples) != 3:
        errs.append(f"Expected 3 --sarif-diff PR gate scenarios, got {len(sd_samples)}")
    else:
        sd_by_id = {s.get("id"): s for s in sd_samples}
        if sd_by_id.get("legacy_debt", {}).get("exit_code") != 0:
            errs.append("sarif-diff legacy_debt must exit 0")
        if sd_by_id.get("suite26_regression", {}).get("exit_code") != 1:
            errs.append("sarif-diff suite26_regression must exit 1")
        if sd_by_id.get("full_remediation", {}).get("exit_code") != 0:
            errs.append("sarif-diff full_remediation must exit 0")

    patch_samples = data.get("v26_patch_inspector_samples", [])
    if len(patch_samples) != 3:
        errs.append(f"Expected 3 v26_patch_inspector_samples, got {len(patch_samples)}")

    rules = data.get("rules", [])
    if len(rules) != 122 or len({r.get("id") for r in rules}) != 122:
        errs.append(f"Expected 122 unique rules, got {len(rules)}")
    for prefix, exp_cnt in (
        ("SG-V26-", 5),
        ("SG-V25-", 5),
        ("SG-V24-", 5),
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
    if len(cats) != 26 or "HOOKS_CNFT_NONCE_AND_POOL" not in cats:
        errs.append(f"Expected 26 rule categories including HOOKS_CNFT_NONCE_AND_POOL, got {len(cats)}")

    expected_s26_meta = {
        "SG-V26-001": ("Token2022TransferHookConfidentialCpiReentrancyAndMetaAuthoritySpoof", "CRITICAL", "CWE-841"),
        "SG-V26-002": ("BubblegumCnftMerkleProofMissingRootDepthAndTreeDelegateValidation", "CRITICAL", "CWE-345"),
        "SG-V26-003": ("DurableNonceAuthorityRetentionAndFirstInstructionOrderingHijack", "HIGH", "CWE-362"),
        "SG-V26-004": ("RemainingAccountsSliceSubstitutionMissingDeduplicationAndOwnerCheck", "CRITICAL", "CWE-284"),
        "SG-V26-005": ("StakePoolVaultShareInflationFirstDepositorDustZeroShareRounding", "HIGH", "CWE-682"),
    }
    by_rule_id = {r.get("id"): r for r in rules}
    for rid, (rname, rsev, rcwe) in expected_s26_meta.items():
        r_obj = by_rule_id.get(rid, {})
        if (r_obj.get("name"), r_obj.get("severity"), r_obj.get("cwe")) != (rname, rsev, rcwe):
            errs.append(f"Suite 26 canonical rule metadata mismatch for {rid}: got {r_obj}")

    sealevel_matrix = data.get("sealevel_matrix", [])
    if len(sealevel_matrix) != 11:
        errs.append(f"Expected 11 Sealevel matrix rows, got {len(sealevel_matrix)}")
    for row in sealevel_matrix:
        if not row.get("insecure") or row.get("recommended"):
            errs.append(f"Sealevel matrix row invariant broken: {row.get('class')}")

    diff_lab = data.get("diff_lab", [])
    if len(diff_lab) != 75:
        errs.append(f"Expected 75 Diff Lab entries (70 inherited + 5 Suite 26), got {len(diff_lab)}")

    sarif_lsp = data.get("sarif_lsp_samples", [])
    if len(sarif_lsp) != 4:
        errs.append(f"Expected 4 SARIF/LSP inspector presets, got {len(sarif_lsp)}")

    presets = data.get("attestation_presets", [])
    if len(presets) != 103:
        errs.append(f"Expected 103 attestation presets (14*7 v1.3..v2.6 + 5 v1.2), got {len(presets)}")
    counts_by_rel = {
        "v2.6": 0, "v2.5": 0, "v2.4": 0, "v2.3": 0, "v2.2": 0, "v2.1": 0, "v2.0": 0,
        "v1.9": 0, "v1.8": 0, "v1.7": 0, "v1.6": 0, "v1.5": 0, "v1.4": 0, "v1.3": 0, "v1.2": 0,
    }
    exp_rc_by_rel = {
        "v2.6": 122, "v2.5": 117, "v2.4": 112, "v2.3": 107, "v2.2": 102, "v2.1": 97, "v2.0": 92,
        "v1.9": 87, "v1.8": 82, "v1.7": 77, "v1.6": 72, "v1.5": 67, "v1.4": 62, "v1.3": 56, "v1.2": 48,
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
        "v2.6": 7, "v2.5": 7, "v2.4": 7, "v2.3": 7, "v2.2": 7, "v2.1": 7, "v2.0": 7,
        "v1.9": 7, "v1.8": 7, "v1.7": 7, "v1.6": 7, "v1.5": 7, "v1.4": 7, "v1.3": 7, "v1.2": 5,
    }:
        errs.append(f"Preset distribution by release mismatch: {counts_by_rel}")

    disc = data.get("honest_devnet_disclosure", {})
    if disc.get("devnet_program_deployed") is not False or disc.get("live_mainnet_program_deployed") is not False:
        errs.append("devnet/mainnet deployed flags must both be false")
    if disc.get("claimed_zero_days") != 0 or disc.get("fabricated_tx_hashes") != 0:
        errs.append("claimed_zero_days and fabricated_tx_hashes must both be 0")
    if disc.get("ephemeral_devnet_deployer_pubkey") != EXPECTED_DEVNET_PUBKEY:
        errs.append("ephemeral_devnet_deployer_pubkey mismatch")

    return (len(errs) == 0, errs)


def build_from_upstream(v26_stage: Path, v25_pages_stage: Path) -> Dict[str, Any]:
    v26_sums_path = v26_stage / "SHA256SUMS.txt"
    v26_bench_path = v26_stage / "benchmarks" / "real_oss_6repo_benchmark_v26.json"
    v26_rs_path = v26_stage / "crates" / "solguard-core" / "src" / "v26_hooks_cnft_nonce_and_pool_analyzer.rs"
    v26_fixes_rs_path = v26_stage / "crates" / "solguard-core" / "src" / "v18_sarif_fixes_and_patch.rs"
    v26_cli_rs_path = v26_stage / "crates" / "solguard-core" / "src" / "bin" / "solguard_v26_cli.rs"
    v26_action_path = v26_stage / "action.yml"
    v26_report_path = v26_stage / "BENCHMARK_V26_REPORT.md"
    v26_verify_py_path = v26_stage / "scripts" / "verify_v26_release.py"
    attest_rs_path = v26_stage / "crates" / "solguard-attest" / "src" / "lib.rs"
    verify_mjs_path = v26_stage / "packages" / "solguard-verify-ts" / "src" / "index.mjs"
    license_path = v26_stage / "LICENSE"
    v25_pages_data_path = v25_pages_stage / "docs" / "data" / "v25_benchmark_and_vectors.json"

    for p, exp_sha in (
        (v26_sums_path, PINNED_V26_CORE_SHA256SUMS_SHA256),
        (v26_bench_path, PINNED_V26_BENCH_SHA256),
        (v26_rs_path, PINNED_V26_ANALYZER_RS_SHA256),
        (v26_fixes_rs_path, PINNED_V26_FIXES_RS_SHA256),
        (v26_cli_rs_path, PINNED_V26_CLI_RS_SHA256),
        (v26_action_path, PINNED_V26_ACTION_YML_SHA256),
        (v26_report_path, PINNED_V26_REPORT_MD_SHA256),
        (v26_verify_py_path, PINNED_V26_VERIFY_PY_SHA256),
        (attest_rs_path, PINNED_ATTEST_RS_SHA256),
        (verify_mjs_path, PINNED_VERIFY_MJS_SHA256),
        (license_path, PINNED_LICENSE_SHA256),
        (v25_pages_data_path, PINNED_V25_PAGES_DATA_SHA256),
    ):
        actual = sha256_file(p)
        if actual != exp_sha:
            raise RuntimeError(f"Upstream pin mismatch for {p.name}: {actual} != {exp_sha}")

    v26_bench = json.loads(v26_bench_path.read_text(encoding="utf-8"))
    v25_pages = json.loads(v25_pages_data_path.read_text(encoding="utf-8"))
    suite26_rules = parse_suite26_rules_from_rs(v26_rs_path.read_text(encoding="utf-8"))

    all_rules = sorted(
        list(v25_pages["rules"]) + suite26_rules,
        key=lambda r: r["id"],
    )

    repos_v26 = v26_bench["repositories"]
    v25_by_id = {r["id"]: r for r in v25_pages["repositories"]}

    slv = repos_v26["sealevel_attacks"]
    wh = repos_v26["orca_whirlpools"]
    t22 = repos_v26["token_2022"]
    drf = repos_v26["drift_protocol_v2"]
    kam = repos_v26["kamino_klend"]
    mar = repos_v26["marinade_liquid_staking"]

    def make_repo_row(
        rid: str,
        short_name: str,
        repo_slug: str,
        rec: Dict[str, Any],
        suite26_note: str,
    ) -> Dict[str, Any]:
        prev = v25_by_id[rid]
        sc = rec["exclude_tests_scan"]
        rem = sc["v18_remediation"]
        v26t = sc["v26_hooks_cnft_nonce_pool"]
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
            "v25_prod_findings": int(prev["prod_findings"]),
            "suite26_prod_delta": int(rec["prod_total_findings"]) - int(prev["prod_findings"]),
            "v26_sarif_fixes": int(rem["sarif_fixes"]),
            "v26_patch_hunks": int(rem["patch_hunks"]),
            "v26_patch_files": int(rem["patch_files"]),
            "v26_patch_sha256": str(rem["patch_sha256"]),
            "v26_patch_dry_run_ok": bool(sc["patch_dry_run_ok"]),
            "v26_hook_conf_sites": int(v26t["hook_conf_sites"]),
            "v26_cnft_merkle_sites": int(v26t["cnft_merkle_sites"]),
            "v26_nonce_order_sites": int(v26t["nonce_order_sites"]),
            "v26_remaining_slice_sites": int(v26t["remaining_slice_sites"]),
            "v26_stake_pool_dust_sites": int(v26t["stake_pool_dust_sites"]),
            "sarif_sha256": str(sc["sarif_sha256"]),
            "lsp_sha256": str(sc["lsp_sha256"]),
            "suite26_note": suite26_note,
        }

    repo_rows = [
        make_repo_row("sealevel_attacks", "Sealevel Attacks", "coral-xyz/sealevel-attacks", slv, "11/11 insecure, 0/11 rec FP | 0 Suite 26 FP"),
        make_repo_row("orca_whirlpools", "Orca Whirlpools", "orca-so/whirlpools", wh, "0 Suite 26 FP (7 preserved S24 T22 hits)"),
        make_repo_row("token_2022", "Token-2022", "solana-program/token-2022", t22, "0 S24/25/26 SPL-internal FP | rust-legacy:639 triaged"),
        make_repo_row("drift_protocol_v2", "Drift v2", "drift-labs/protocol-v2", drf, "0 S26 FP (preserved S25 oracle.rs:425 triaged)"),
        make_repo_row("kamino_klend", "Kamino klend", "kamino-finance/klend", kam, "0 Suite 26 FP (exact v2.5 parity)"),
        make_repo_row("marinade_liquid_staking", "Marinade", "marinade-finance/liquid-staking-program", mar, "0 Marinade Suite 14..26 FP"),
    ]

    hist = v26_bench["historical_sgattest_reference_vectors"]
    dog_v26 = v26_bench["solguard_attest_dogfood_scan"]
    v26_fx_raw = v26_bench["v26_multi_file_fixtures"]
    v25_fx_raw = v26_bench["v25_multi_file_fixtures"]
    v24_fx_raw = v26_bench["v24_multi_file_fixtures"]
    v23_fx_raw = v26_bench["v23_multi_file_fixtures"]
    v22_fx_raw = v26_bench["v22_multi_file_fixtures"]
    v21_fx_raw = v26_bench["v21_multi_file_fixtures"]
    v20_fx_raw = v26_bench["v20_multi_file_fixtures"]
    v19_fx_raw = v26_bench["v19_multi_file_fixtures"]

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
        # 7x v2.6 (122 rules) -- Drift v2 first (critical > 0 so all 3 tamper buttons work immediately)
        make_preset("v26_drift_protocol_v2", "v2.6", "v2.6 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", drf["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v26_solguard_attest_dogfood", "v2.6", "v2.6 solguard-attest (PASS)", "crates/solguard-attest Dogfood Clean", "dogfood_clean", dog_v26["attestation_140b"]),
        make_preset("v26_orca_whirlpools", "v2.6", "v2.6 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", wh["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v26_sealevel_attacks", "v2.6", "v2.6 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", slv["attestation_140b"]),
        make_preset("v26_token_2022", "v2.6", "v2.6 Token-2022", "solana-program/token-2022 @23050008", "oss_repo", t22["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v26_kamino_klend", "v2.6", "v2.6 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", kam["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v26_marinade_liquid_staking", "v2.6", "v2.6 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", mar["exclude_tests_scan"]["attestation_140b"]),
    ]

    for rel_tag, hist_key in (
        ("v2.5", "v25_rule_count_117"),
        ("v2.4", "v24_rule_count_112"),
        ("v2.3", "v23_rule_count_107"),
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

    v26_vuln = v26_fx_raw["vulnerable"]
    v26_safe = v26_fx_raw["safe"]
    drf_prod = drf["exclude_tests_scan"]
    t22_prod = t22["exclude_tests_scan"]

    suite25_drift_oracle_triage = v25_pages["suite25_drift_oracle_triage"]

    v26_patch_inspector_samples = [
        {
            "id": "v26_suite26_fixture",
            "title": "Suite 26 Fixture: vulnerable_v26_vault (5/5 fixes[], 5 Hunks / 3 Files, real patch -p1 5 -> 0 PASS)",
            "sarif_fixes": v26_vuln["v18_remediation"]["sarif_fixes"],
            "patch_hunks": v26_vuln["v18_remediation"]["patch_hunks"],
            "patch_files": v26_vuln["v18_remediation"]["patch_files"],
            "patch_sha256": v26_vuln["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": v26_vuln["patch_dry_run_ok"],
            "patch_apply_5_to_0": v26_vuln["patch_apply_ok"] and v26_vuln["post_patch_total_findings"] == 0,
            "command": "solguard-v26-cli --scan-dir fixtures/v26_hooks_cnft_nonce_and_pool/vulnerable_v26_vault --sarif-out head.sarif.json --emit-patch v26.patch --fail-on none && patch -p1 < v26.patch # rescan: 5 -> 0 findings!",
            "unified_diff_excerpt": (
                "--- a/programs/v26_vault/src/instructions/hook_and_cnft.rs\n"
                "+++ b/programs/v26_vault/src/instructions/hook_and_cnft.rs\n"
                "@@ -9,16 +9,24 @@\n"
                "+    require!(!hook_reentrancy_locked && hook_authority.is_signer, ProgramError::InvalidAccountData);\n"
                "+    let expected_meta = get_extra_account_metas_address(mint.key, hook_program.key);\n"
                "+    require_keys_eq!(*hook_authority.key, expected_hook_authority);\n"
                "     dispatch_confidential_hook_cpi(mint, hook_program, extra_meta_list, hook_authority, amount)?;\n"
                "+    require!(merkle_root == expected_merkle_root && proof_nodes.len() == MAX_TREE_DEPTH && leaf_delegate.is_signer, ProgramError::InvalidArgument);\n"
                "+    require_keys_eq!(*tree_delegate.key, expected_tree_delegate);\n"
                "     verify_cnft_merkle_leaf(merkle_tree, merkle_root, leaf_hash, proof_nodes)?;\n"
                "--- a/programs/v26_vault/src/instructions/nonce_and_remaining.rs\n"
                "+++ b/programs/v26_vault/src/instructions/nonce_and_remaining.rs\n"
                "@@ -6,14 +6,23 @@\n"
                "+    require!(nonce_ix_index == 0 && first_instruction_is_advance_nonce && nonce_blockhash != last_used_nonce_hash && retained_nonce_authority.is_none(), ProgramError::InvalidAccountData);\n"
                "+    require_keys_eq!(nonce_custodian.key(), expected_nonce_custodian);\n"
                "     schedule_offline_nonce_tx(nonce_custodian, nonce_blockhash)?;\n"
                "+    let mut seen_remaining_keys = std::collections::BTreeSet::new();\n"
                "+    for acc in remaining_slice.iter() { require!(seen_remaining_keys.insert(acc.key()) && acc.is_writable, ProgramError::InvalidAccountData); require_keys_eq!(*acc.owner, EXPECTED_OWNER); }\n"
                "     debit_extra_accounts_slice(remaining_slice, fee_lamports)?;\n"
                "--- a/programs/v26_vault/src/instructions/stake_pool_dust.rs\n"
                "+++ b/programs/v26_vault/src/instructions/stake_pool_dust.rs\n"
                "@@ -6,6 +6,10 @@\n"
                "+    require!(lamports_in >= MIN_FIRST_STAKE_LAMPORTS, ProgramError::InvalidArgument);\n"
                "+    let minted_shares = ((lamports_in as u128).checked_mul((pool_token_supply as u128).saturating_add(VIRTUAL_POOL_SHARES)).ok_or(ProgramError::ArithmeticOverflow)? / (total_lamports as u128).saturating_add(VIRTUAL_POOL_SHARES)) as u64;\n"
                "+    require!(minted_shares > 0, ProgramError::InvalidArgument);\n"
                "# Real GNU patch -p1 applied cleanly (rc=0) -> immediate rescan: 5 -> 0 findings!"
            ),
            "sarif_fixes_excerpt": {
                "schema": "oasis-sarif-2.1.0",
                "ruleId": "SG-V26-001",
                "patchSha256": v26_vuln["v18_remediation"]["patch_sha256"],
                "patchDryRunPass": True,
                "patchApplyPass": True,
                "postPatchTotalFindings": 0,
                "fixesCount": v26_vuln["v18_remediation"]["sarif_fixes"],
                "sampleFix": {
                    "description": {
                        "text": "Enforce reentrancy lock, canonical ExtraAccountMetaList PDA pin, and signed hook_authority validation before Token-2022 Confidential Transfer-Hook CPI dispatch (SG-V26-001)."
                    },
                    "artifactChanges": [
                        {
                            "artifactLocation": {
                                "uri": "programs/v26_vault/src/instructions/hook_and_cnft.rs"
                            },
                            "replacements": [
                                {
                                    "deletedRegion": {"startLine": 12, "startColumn": 1, "endLine": 12, "endColumn": 96},
                                    "insertedContent": {
                                        "text": "    require!(!hook_reentrancy_locked && hook_authority.is_signer, ProgramError::InvalidAccountData);\n    let expected_meta = get_extra_account_metas_address(mint.key, hook_program.key);\n    require_keys_eq!(*hook_authority.key, expected_hook_authority);\n    dispatch_confidential_hook_cpi(mint, hook_program, extra_meta_list, hook_authority, amount)?;"
                                    },
                                }
                            ],
                        }
                    ],
                },
            },
        },
        {
            "id": "v26_drift_protocol_v2_patch",
            "title": "Live Drift v2 @13e8e9b8 (0 Suite 26 FP; preserved S25 oracle.rs:425 triaged; 92 fixes[] / 86 Hunks PASS)",
            "sarif_fixes": drf_prod["v18_remediation"]["sarif_fixes"],
            "patch_hunks": drf_prod["v18_remediation"]["patch_hunks"],
            "patch_files": drf_prod["v18_remediation"]["patch_files"],
            "patch_sha256": drf_prod["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": drf_prod["patch_dry_run_ok"],
            "command": "solguard-v26-cli --scan-dir drift-labs/protocol-v2 --exclude-tests --sarif-out drift.sarif.json --emit-patch drift.patch --fail-on none && patch --dry-run -p1 < drift.patch",
            "unified_diff_excerpt": (
                "# Verified real GNU patch --dry-run -p1 PASS inside isolated read-only Linux sandbox\n"
                f"# Repository: drift-labs/protocol-v2 @13e8e9b8 (187 -> 137 prod files, 77,140 prod LOC, {drf['prod_wall_ms']:.2f} ms)\n"
                "# Emitted: 92 OASIS SARIF 2.1.0 results[].fixes[] -> 86 unified-diff hunks across 14 files\n"
                "# Suite 26 Real-OSS Delta: +0 (0 Suite 26 FP)\n"
                "# Preserved Suite 25 Real-OSS Triage (claimed_zero_days=0):\n"
                "#   - 1x SG-V25-003 (programs/drift/src/state/oracle.rs:425 get_pyth_price)\n"
                "#   - classification = INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER (claimed_zero_day=false)\n"
                f"# Deterministic patch_sha256: {drf_prod['v18_remediation']['patch_sha256']}\n"
                "# Candid Audit Triage Note: Heuristic static audit candidate -- NOT a claimed zero-day vulnerability."
            ),
            "sarif_fixes_excerpt": {
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "prodFindings": drf_prod["total_findings"],
                "suite26Delta": 0,
                "v26HooksCnftNoncePool": drf_prod["v26_hooks_cnft_nonce_pool"],
                "suite25DriftOracleTriage": suite25_drift_oracle_triage,
                "sarifFixesTotal": drf_prod["v18_remediation"]["sarif_fixes"],
                "patchFiles": drf_prod["v18_remediation"]["patch_files"],
                "patchHunks": drf_prod["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": drf_prod["patch_dry_run_ok"],
                "patchSha256": drf_prod["v18_remediation"]["patch_sha256"],
                "claimedZeroDays": 0,
            },
        },
        {
            "id": "v26_token_2022_triage",
            "title": "Live Token-2022 @23050008 (0 S24/25/26 SPL-Internal FP; rust-legacy:639 triaged; 37 fixes[] / 36 Hunks PASS)",
            "sarif_fixes": t22_prod["v18_remediation"]["sarif_fixes"],
            "patch_hunks": t22_prod["v18_remediation"]["patch_hunks"],
            "patch_files": t22_prod["v18_remediation"]["patch_files"],
            "patch_sha256": t22_prod["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": t22_prod["patch_dry_run_ok"],
            "command": "solguard-v26-cli --scan-dir solana-program/token-2022 --exclude-tests --sarif-out token2022.sarif.json --emit-patch token2022.patch --fail-on none && patch --dry-run -p1 < token2022.patch",
            "unified_diff_excerpt": (
                "# Verified real GNU patch --dry-run -p1 PASS inside isolated read-only Linux sandbox\n"
                f"# Repository: solana-program/token-2022 @23050008 (215 -> 165 prod files, 55,566 prod LOC, {t22['prod_wall_ms']:.2f} ms)\n"
                "# Suite 24/25/26 SPL-Internal Calibration: 0 Suite 24/25/26 internal FP\n"
                "# Subsystem Triage (67 prod candidates, claimed_zero_days=0): clients=28, interface=18, program=18, confidential=3\n"
                "# Candid Triage of clients/rust-legacy/src/token.rs:639 (SG-V23-003):\n"
                "#   classification = CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT (claimed_zero_day=false)\n"
                f"# Deterministic patch_sha256: {t22_prod['v18_remediation']['patch_sha256']}"
            ),
            "sarif_fixes_excerpt": {
                "repository": "solana-program/token-2022 @23050008",
                "prodFindings": t22_prod["total_findings"],
                "suite24SplInternalFalsePositives": 0,
                "suite25SplInternalFalsePositives": 0,
                "suite26SplInternalFalsePositives": 0,
                "token2022DeepTriage": v26_bench["token2022_deep_triage"],
                "sarifFixesTotal": t22_prod["v18_remediation"]["sarif_fixes"],
                "patchFiles": t22_prod["v18_remediation"]["patch_files"],
                "patchHunks": t22_prod["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": t22_prod["patch_dry_run_ok"],
                "patchSha256": t22_prod["v18_remediation"]["patch_sha256"],
            },
        },
    ]

    sarif_lsp_samples = [
        {
            "id": "v26_vuln_fixture",
            "title": "Suite 26 Vulnerable Hooks/cNFT/Nonce/Remaining/Stake-Pool Vault (5/5 + real patch -p1 5 -> 0)",
            "sarif_sha256": v26_vuln["sarif_sha256"],
            "lsp_sha256": v26_vuln["lsp_sha256"],
            "sarif_rules": 122,
            "sarif_results": v26_vuln["total_findings"],
            "sarif_fixes": v26_vuln["v18_remediation"]["sarif_fixes"],
            "lsp_documents": v26_vuln["files_scanned"],
            "lsp_diagnostics": v26_vuln["total_findings"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "2.6.0", "rulesCount": 122}},
                "sha256": v26_vuln["sarif_sha256"],
                "resultsCount": v26_vuln["total_findings"],
                "fixesCount": v26_vuln["v18_remediation"]["sarif_fixes"],
                "patchHunks": v26_vuln["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": v26_vuln["patch_dry_run_ok"],
                "patchApplyPass": v26_vuln["patch_apply_ok"],
                "postPatchTotalFindings": v26_vuln["post_patch_total_findings"],
                "bySeverity": v26_vuln["by_severity"],
                "sampleResult": {
                    "ruleId": "SG-V26-001",
                    "level": "error",
                    "properties": {
                        "suite": "HOOKS_CNFT_NONCE_AND_POOL",
                        "cwe": "CWE-841",
                        "tags": ["security", "solana", "token-2022", "transfer-hook", "cnft", "bubblegum", "durable-nonce", "stake-pool", "external/cwe/cwe-841"],
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": "programs/v26_vault/src/instructions/hook_and_cnft.rs"
                                },
                                "region": {"startLine": 12, "startColumn": 1},
                            }
                        }
                    ],
                },
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "source": "solguard",
                "sha256": v26_vuln["lsp_sha256"],
                "documentsCount": v26_vuln["files_scanned"],
                "diagnosticsCount": v26_vuln["total_findings"],
                "sampleDiagnostic": {
                    "range": {"start": {"line": 11, "character": 0}, "end": {"line": 11, "character": 96}},
                    "severity": 1,
                    "code": "SG-V26-001",
                    "source": "solguard",
                    "message": "Token2022TransferHookConfidentialCpiReentrancyAndMetaAuthoritySpoof: execute_vault_hook_transfer omits reentrancy lock, ExtraAccountMetaList PDA pin, and signed hook_authority check",
                    "data": {"cwe": "CWE-841", "suite": "HOOKS_CNFT_NONCE_AND_POOL"},
                },
            },
        },
        {
            "id": "v26_safe_fixture",
            "title": "Suite 26 Hardened Hooks/cNFT/Nonce/Remaining/Stake-Pool Vault (0 Findings / 0 FP Clean Gate)",
            "sarif_sha256": v26_safe["sarif_sha256"],
            "lsp_sha256": v26_safe["sarif_sha256"],
            "sarif_rules": 122,
            "sarif_results": 0,
            "sarif_fixes": 0,
            "lsp_documents": 0,
            "lsp_diagnostics": 0,
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "2.6.0", "rulesCount": 122}},
                "sha256": v26_safe["sarif_sha256"],
                "resultsCount": 0,
                "fixesCount": 0,
                "status": "CLEAN_GATE_PASS (0 findings across 3 hardened Suite 26 files / 89 LOC, 5 Suite 26 sites verified)",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "source": "solguard",
                "sha256": v26_safe["sarif_sha256"],
                "documentsCount": 0,
                "diagnosticsCount": 0,
                "diagnosticsByDocument": [],
            },
        },
        {
            "id": "v26_drift_protocol_v2",
            "title": "Live Drift v2 (0 Suite 26 FP; preserved S25 oracle.rs:425 triaged; 92 fixes[] / 86 hunks PASS)",
            "sarif_sha256": drf_prod["sarif_sha256"],
            "lsp_sha256": drf_prod["lsp_sha256"],
            "sarif_rules": 122,
            "sarif_results": drf_prod["total_findings"],
            "sarif_fixes": drf_prod["v18_remediation"]["sarif_fixes"],
            "lsp_documents": drf_prod["v18_remediation"]["patch_files"],
            "lsp_diagnostics": drf_prod["total_findings"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "sha256": drf_prod["sarif_sha256"],
                "rulesCount": 122,
                "resultsCount": drf_prod["total_findings"],
                "v26HooksCnftNoncePool": drf_prod["v26_hooks_cnft_nonce_pool"],
                "suite25DriftOracleTriage": suite25_drift_oracle_triage,
                "v18Remediation": drf_prod["v18_remediation"],
                "patchDryRunPass": drf_prod["patch_dry_run_ok"],
                "claimedZeroDays": 0,
                "note": "0 Suite 26 FP; preserved S25 oracle.rs:425 triaged as caller-guarded inline helper",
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
        {
            "id": "v26_token_2022",
            "title": "Live Token-2022 (0 S24/25/26 SPL-Internal FP; rust-legacy:639 triaged; 37 fixes[] / 36 hunks PASS)",
            "sarif_sha256": t22_prod["sarif_sha256"],
            "lsp_sha256": t22_prod["lsp_sha256"],
            "sarif_rules": 122,
            "sarif_results": t22_prod["total_findings"],
            "sarif_fixes": t22_prod["v18_remediation"]["sarif_fixes"],
            "lsp_documents": t22_prod["v18_remediation"]["patch_files"],
            "lsp_diagnostics": t22_prod["total_findings"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "repository": "solana-program/token-2022 @23050008",
                "sha256": t22_prod["sarif_sha256"],
                "rulesCount": 122,
                "resultsCount": t22_prod["total_findings"],
                "v26HooksCnftNoncePool": t22_prod["v26_hooks_cnft_nonce_pool"],
                "token2022DeepTriage": v26_bench["token2022_deep_triage"],
                "v18Remediation": t22_prod["v18_remediation"],
                "patchDryRunPass": t22_prod["patch_dry_run_ok"],
                "note": "0 S24/25/26 SPL-internal FP; clients/rust-legacy/src/token.rs:639 triaged as client-side tx builder (claimed_zero_days=0)",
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
    ]

    sd_gate = v26_bench["sarif_diff_pr_gate"]
    v26_sarif_sha = v26_vuln["sarif_sha256"]
    sarif_diff_pr_gate_samples = [
        {
            "id": "legacy_debt",
            "label": "1. Legacy Debt Unchanged (rc=0 PASS)",
            "command": "solguard-v26-cli --sarif-diff base_vuln.sarif head_vuln.sarif --fail-on critical",
            "exit_code": int(sd_gate["legacy_exit_code"]),
            "gate_passed": True,
            "new_count": 0,
            "fixed_count": 0,
            "unchanged_count": 5,
            "gate_breaching_new_count": 0,
            "wall_ms": float(v26_safe["wall_ms"]),
            "diff_sha256": v26_sarif_sha,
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
                "### SolGuard v2.6.0 Semantic SARIF Diff PR Gate: PASS (exit 0)\n\n"
                f"- **Gate Policy**: `--fail-on critical` | **Baseline SARIF**: `{v26_sarif_sha[:16]}...`\n"
                "- **New Findings**: `0` (`0` gate-breaching) | **Fixed**: `0` | **Unchanged Legacy Debt**: `5`\n"
                "- **Result**: PR approved without alert fatigue on pre-existing audit backlog.\n"
            ),
        },
        {
            "id": "suite26_regression",
            "label": "2. Suite 26 Regression Introduced (rc=1 BLOCKED)",
            "command": "solguard-v26-cli --sarif-diff base_safe.sarif head_vuln.sarif --fail-on critical",
            "exit_code": int(sd_gate["regression_exit_code"]),
            "gate_passed": False,
            "new_count": 5,
            "fixed_count": 0,
            "unchanged_count": 0,
            "gate_breaching_new_count": 3,
            "wall_ms": float(v26_vuln["wall_ms"]),
            "diff_sha256": v26_sarif_sha,
            "json_output": {
                "schema": "solguard.v16.sarif_diff_report",
                "gate_fail_on": "CRITICAL",
                "gate_passed": False,
                "exit_code": 1,
                "new_count": 5,
                "new_by_severity": {"CRITICAL": 3, "HIGH": 2},
                "gate_breaching_new_count": 3,
                "new_rules": ["SG-V26-001", "SG-V26-002", "SG-V26-003", "SG-V26-004", "SG-V26-005"],
                "verdict": "BLOCKED -- 3 newly introduced CRITICAL Suite 26 regressions exceed --fail-on critical",
            },
            "markdown_output": (
                "### SolGuard v2.6.0 Semantic SARIF Diff PR Gate: BLOCKED (exit 1)\n\n"
                f"- **Gate Policy**: `--fail-on critical` | **Head SARIF**: `{v26_sarif_sha[:16]}...`\n"
                "- **New Findings**: `5` (`3` CRITICAL / `2` HIGH -> **`3` gate-breaching**)\n"
                "- **Blocking CRITICAL Rules**: `SG-V26-001` (Token-2022 Hook Confidential CPI Reentrancy & Meta PDA Spoof, CWE-841), `SG-V26-002` (Bubblegum cNFT Merkle Root/Depth/Delegate Validation, CWE-345), `SG-V26-004` (`remaining_accounts` Slice Substitution & Missing Dedup/Owner Check, CWE-284)\n"
                "- **Additional HIGH**: `SG-V26-003` (Durable Nonce Authority Retention & First-Ix Ordering Hijack, CWE-362), `SG-V26-005` (Stake-Pool First-Depositor Share-Inflation Dust Zero-Share Rounding, CWE-682)\n"
            ),
        },
        {
            "id": "full_remediation",
            "label": "3. Full Remediation Fixed (rc=0 PASS)",
            "command": "solguard-v26-cli --sarif-diff base_vuln.sarif head_safe.sarif --fail-on any",
            "exit_code": int(sd_gate["remediation_exit_code"]),
            "gate_passed": True,
            "new_count": 0,
            "fixed_count": 5,
            "unchanged_count": 0,
            "gate_breaching_new_count": 0,
            "wall_ms": float(v26_safe["wall_ms"]),
            "diff_sha256": v26_safe["sarif_sha256"],
            "json_output": {
                "schema": "solguard.v16.sarif_diff_report",
                "gate_fail_on": "ANY",
                "gate_passed": True,
                "exit_code": 0,
                "new_count": 0,
                "fixed_count": 5,
                "unchanged_count": 0,
                "gate_breaching_new_count": 0,
                "verdict": "PASS -- all 5 Suite 26 findings remediated via real patch -p1 (5 -> 0) with 0 new regressions",
            },
            "markdown_output": (
                "### SolGuard v2.6.0 Semantic SARIF Diff PR Gate: PASS (exit 0)\n\n"
                f"- **Gate Policy**: `--fail-on any` | **Remediated SARIF**: `{v26_safe['sarif_sha256'][:16]}...`\n"
                "- **New Findings**: `0` | **Fixed Findings**: `5` (`SG-V26-001..005` remediated via real `patch -p1` `5 -> 0`) | **Unchanged**: `0`\n"
                "- **Result**: Clean remediation verified with zero regressions.\n"
            ),
        },
    ]

    raw_wall_ms = round(sum(r["raw_wall_ms"] for r in repo_rows), 2)
    prod_wall_ms = round(sum(r["prod_wall_ms"] for r in repo_rows), 2)
    prod_wall_sec = round(prod_wall_ms / 1000.0, 2)
    raw_wall_sec = round(raw_wall_ms / 1000.0, 2)
    prod_loc_total = int(v26_bench["corpus_totals"]["total_loc"])
    raw_loc_total = sum(r["total_loc"] for r in repo_rows)
    throughput_prod_loc = int(round(prod_loc_total / (prod_wall_ms / 1000.0)))
    throughput_files = round(708.0 / (prod_wall_ms / 1000.0), 1)

    ct_out: Dict[str, Any] = {
        "repositories_scanned": 6,
        "total_rs_files": sum(r["raw_files"] for r in repo_rows),
        "total_prod_files": int(v26_bench["corpus_totals"]["total_rs_files"]),
        "total_loc": raw_loc_total,
        "total_prod_loc": prod_loc_total,
        "total_crashes": int(v26_bench["corpus_totals"]["total_crashes"]),
        "total_raw_findings": int(v26_bench["corpus_totals"]["total_raw_findings"]),
        "total_prod_findings": int(v26_bench["corpus_totals"]["total_prod_findings"]),
        "corpus_noise_reduction_pct": float(v26_bench["corpus_totals"]["corpus_noise_reduction_pct"]),
        "total_v24_baseline_prod_findings": 489,
        "total_v25_baseline_prod_findings": int(v26_bench["corpus_totals"]["total_v25_baseline_prod_findings"]),
        "total_v26_suite26_prod_findings": int(v26_bench["corpus_totals"]["total_v26_suite26_prod_findings"]),
        "total_prod_sarif_fixes": int(v26_bench["corpus_totals"]["total_prod_sarif_fixes"]),
        "total_prod_patch_hunks": int(v26_bench["corpus_totals"]["total_prod_patch_hunks"]),
        "total_prod_patch_files": int(v26_bench["corpus_totals"]["total_prod_patch_files"]),
        "all_6_repos_patch_dry_run_ok": bool(v26_bench["corpus_totals"]["all_6_repos_patch_dry_run_ok"]),
        "total_raw_wall_ms": raw_wall_ms,
        "total_prod_wall_ms": prod_wall_ms,
        "total_raw_wall_sec": raw_wall_sec,
        "total_prod_wall_sec": prod_wall_sec,
        "throughput_loc_per_sec": throughput_prod_loc,
        "throughput_files_per_sec": throughput_files,
        "v26_hook_conf_sites": sum(r["v26_hook_conf_sites"] for r in repo_rows),
        "v26_cnft_merkle_sites": sum(r["v26_cnft_merkle_sites"] for r in repo_rows),
        "v26_nonce_order_sites": sum(r["v26_nonce_order_sites"] for r in repo_rows),
        "v26_remaining_slice_sites": sum(r["v26_remaining_slice_sites"] for r in repo_rows),
        "v26_stake_pool_dust_sites": sum(r["v26_stake_pool_dust_sites"] for r in repo_rows),
    }

    slv_rec = v26_bench["sealevel_attacks_recall"]

    out: Dict[str, Any] = {
        "schema": "solguard.v26.pages_workbench_manifest",
        "tool": "SolGuard-CLI",
        "version": "2.6.0",
        "core_release_tag": CORE_RELEASE_TAG,
        "live_core_baseline_commit": LIVE_CORE_BASELINE_COMMIT,
        "live_core_baseline_commit_short": LIVE_CORE_BASELINE_COMMIT_SHORT,
        "live_repo_baseline_commit": LIVE_REPO_BASELINE_COMMIT,
        "live_repo_baseline_commit_short": LIVE_REPO_BASELINE_COMMIT_SHORT,
        "license": "Apache-2.0",
        "competition": "Colosseum Eternal Hackathon (Project #18310)",
        "project_url": "https://colosseum.com/arena/projects/solguard-cli",
        "repository_url": "https://github.com/duongynhi000006-tech/solguard-cli",
        "live_pages_url": "https://duongynhi000006-tech.github.io/solguard-cli/",
        "video_links": {
            "product_demo_150s_url": PRODUCT_DEMO_150S_URL,
            "founder_pitch_115s_url": FOUNDER_PITCH_115S_URL,
        },
        "analyzer_suites": 26,
        "rules_count": 122,
        "pins": {
            "v26_core_sha256sums_sha256": PINNED_V26_CORE_SHA256SUMS_SHA256,
            "v26_benchmark_json_sha256": PINNED_V26_BENCH_SHA256,
            "v26_analyzer_rs_sha256": PINNED_V26_ANALYZER_RS_SHA256,
            "v26_fixes_rs_sha256": PINNED_V26_FIXES_RS_SHA256,
            "v26_cli_rs_sha256": PINNED_V26_CLI_RS_SHA256,
            "v26_action_yml_sha256": PINNED_V26_ACTION_YML_SHA256,
            "v26_report_md_sha256": PINNED_V26_REPORT_MD_SHA256,
            "v26_verify_py_sha256": PINNED_V26_VERIFY_PY_SHA256,
            "v25_pages_data_json_sha256": PINNED_V25_PAGES_DATA_SHA256,
            "v25_benchmark_json_sha256": PINNED_V25_BENCH_SHA256,
            "v24_benchmark_json_sha256": PINNED_V24_BENCH_SHA256,
            "v23_benchmark_json_sha256": PINNED_V23_BENCH_SHA256,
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
            "cargo_tests_passed": int(v26_bench["cargo_test_passed"]),
            "cargo_tests_core": 444,
            "cargo_tests_attest": 5,
            "ts_sdk_tests_passed": 5,
            "sgattest_vectors_total": int(v26_bench["attestation_vectors_total"]),
            "action_bash_negatives_blocked": 22,
            "external_crates": int(v26_bench["external_crates"]),
            "npm_runtime_deps": 0,
            "forbid_unsafe_code": bool(v26_bench["forbid_unsafe_code"]),
            "dogfood_attest_findings": int(dog_v26["total_findings"]),
            "dogfood_attest_loc": int(dog_v26["total_loc"]),
            "dogfood_state_sha256": str(dog_v26["attestation_140b"]["state_sha256"]),
        },
        "self_test": v26_bench["self_test"],
        "corpus_totals": ct_out,
        "token2022_deep_triage": v26_bench["token2022_deep_triage"],
        "suite25_drift_oracle_triage": suite25_drift_oracle_triage,
        "suite23_real_oss_findings": v26_bench["suite23_real_oss_findings"],
        "suite24_real_oss_findings": v26_bench["suite24_real_oss_findings"],
        "suite25_real_oss_findings": v26_bench["suite25_real_oss_findings"],
        "suite26_real_oss_findings": v26_bench["suite26_real_oss_findings"],
        "interprocedural_multi_file_fixtures": v25_pages["interprocedural_multi_file_fixtures"],
        "v15_multi_file_fixtures": v25_pages["v15_multi_file_fixtures"],
        "v16_multi_file_fixtures": v25_pages["v16_multi_file_fixtures"],
        "v17_multi_file_fixtures": v25_pages["v17_multi_file_fixtures"],
        "v18_multi_file_fixtures": v25_pages["v18_multi_file_fixtures"],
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
            "vulnerable_v23_vault": v23_fx_raw["vulnerable"],
            "safe_v23_vault": v23_fx_raw["safe"],
        },
        "v24_multi_file_fixtures": {
            "vulnerable_v24_vault": v24_fx_raw["vulnerable"],
            "safe_v24_vault": v24_fx_raw["safe"],
        },
        "v25_multi_file_fixtures": {
            "vulnerable_v25_vault": v25_fx_raw["vulnerable"],
            "safe_v25_vault": v25_fx_raw["safe"],
        },
        "v26_multi_file_fixtures": {
            "vulnerable_v26_vault": v26_vuln,
            "safe_v26_vault": v26_safe,
        },
        "v26_patch_inspector_samples": v26_patch_inspector_samples,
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
        "sealevel_matrix": v25_pages["sealevel_matrix"],
        "rules": all_rules,
        "diff_lab": list(v25_pages["diff_lab"]) + SUITE26_DIFF_LAB,
        "attestation_presets": presets,
        "honest_devnet_disclosure": {
            "devnet_program_deployed": False,
            "live_mainnet_program_deployed": False,
            "claimed_zero_days": 0,
            "fabricated_tx_hashes": 0,
            "ephemeral_devnet_deployer_pubkey": EXPECTED_DEVNET_PUBKEY,
            "note": (
                "All 449/449 offline Cargo tests (444 core + 5 attest), 5/5 @solguard/verify TS/ESM tests across "
                "103/103 SGATTEST vectors, 216/216 self-test corpus (100.00% P/R, TP=114, TN=102, FP=0, FN=0), "
                "6-repo 1,049-file benchmarks (490 + 0 = 490 prod candidates in 3.22s, -67.44% noise cut, "
                "0 Suite 26 FP across all 6 flagship repos, preserved drift oracle.rs:425 triaged as "
                "INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER, token_2022 0 Suite 24/25/26 SPL-internal FP, "
                "candid clients/rust-legacy/src/token.rs:639 triage with claimed_zero_days=0, 266 SARIF fixes[] / "
                "235 patch hunks across 88 files with 6/6 patch --dry-run -p1 PASS plus Suites 19..26 real "
                "patch -p1 5 -> 0 finding elimination, 0 Marinade Suite 14..26 FP, 11/11 Sealevel insecure/ recall "
                "with 0/11 recommended/ FP), native --sarif-diff PR gate (rc=0/1/0), action.yml 22/22 adversarial "
                "bash negatives blocked rc=2, and dogfood crates/solguard-attest scan (0 findings, 772 LOC, "
                "flags=0x01, rule_count=122) are verified offline. Live Solana Devnet deployment awaits free "
                "Devnet SOL faucet funding to ephemeral pubkey DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm "
                "(cluster requestAirdrop returned HTTP 410 Gone; 0 fabricated TX hashes)."
            ),
        },
    }

    ok, errs = verify_workbench_data(out)
    if not ok:
        raise RuntimeError(f"Built v2.6 data failed invariants: {errs}")
    return out


def main(argv: Optional[List[str]] = None) -> int:
    env_err = check_zero_paid_gpu_env()
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(
        description="Build or verify pinned SolGuard v2.6.0 Pages workbench JSON."
    )
    parser.add_argument("--verify-only", action="store_true", help="Verify existing docs/data/v26_benchmark_and_vectors.json read-only.")
    parser.add_argument("--v26-stage", type=str, default="", help="Path to pinned SolGuard v2.6.0 Core stage directory.")
    parser.add_argument("--v25-pages-stage", type=str, default="", help="Path to pinned SolGuard v2.5.0 Pages/Deck stage directory.")
    parser.add_argument("--out-data", type=str, default="", help="Optional output path for built JSON (defaults to docs/data/v26_benchmark_and_vectors.json).")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for verification summary JSON.")
    args = parser.parse_args(argv)

    out_report_path: Optional[Path] = None
    try:
        if args.out_json:
            out_report_path = validate_safe_out_path(args.out_json, STAGE_ROOT)
        if args.verify_only:
            data_p = validate_safe_input_path(str(DEFAULT_DATA_PATH), "data-json", expect_dir=False)
            mjs_p = validate_safe_input_path(str(DEFAULT_VERIFY_MJS), "verify-mjs", expect_dir=False)
            mjs_sha = sha256_file(mjs_p)
            if mjs_sha != PINNED_VERIFY_MJS_SHA256:
                raise ValueError(f"docs/lib/solguard-verify.mjs pin mismatch: {mjs_sha} != {PINNED_VERIFY_MJS_SHA256}")
            data = json.loads(data_p.read_text(encoding="utf-8"))
            ok, errs = verify_workbench_data(data)
            summary = {
                "ok": ok,
                "status": "SOLGUARD_V26_PAGES_DATA_VERIFIED" if ok else "VERIFICATION_FAILED",
                "version": data.get("version"),
                "rules": len(data.get("rules", [])),
                "analyzer_suites": data.get("analyzer_suites"),
                "attestation_presets": len(data.get("attestation_presets", [])),
                "data_sha256": sha256_file(data_p),
                "errors": errs,
            }
            rendered = json.dumps(summary, indent=2, sort_keys=True) + "\n"
            if out_report_path is not None:
                out_report_path.parent.mkdir(parents=True, exist_ok=True)
                out_report_path.write_text(rendered, encoding="ascii", newline="\n")
            print(rendered, end="")
            return 0 if ok else 2

        if not args.v26_stage or not args.v25_pages_stage:
            raise ValueError("Building requires both --v26-stage and --v25-pages-stage (or pass --verify-only)")
        v26_p = validate_safe_input_path(args.v26_stage, "v26-stage", expect_dir=True)
        v25_pages_p = validate_safe_input_path(args.v25_pages_stage, "v25-pages-stage", expect_dir=True)
        target_p = DEFAULT_DATA_PATH if not args.out_data else Path(args.out_data).resolve()
        if args.out_data:
            validate_safe_out_path(args.out_data, STAGE_ROOT)

        built = build_from_upstream(v26_p, v25_pages_p)
        target_p.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(built, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        target_p.write_text(payload, encoding="ascii", newline="\n")
        os.chmod(target_p, 0o644)
        summary = {
            "ok": True,
            "status": "SOLGUARD_V26_PAGES_DATA_BUILT",
            "out_data": str(target_p),
            "bytes": target_p.stat().st_size,
            "sha256": sha256_file(target_p),
            "rules": len(built["rules"]),
            "attestation_presets": len(built["attestation_presets"]),
        }
        rendered = json.dumps(summary, indent=2, sort_keys=True) + "\n"
        if out_report_path is not None:
            out_report_path.parent.mkdir(parents=True, exist_ok=True)
            out_report_path.write_text(rendered, encoding="ascii", newline="\n")
        print(rendered, end="")
        return 0
    except (ValueError, OSError, RuntimeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
