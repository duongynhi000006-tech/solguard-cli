#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.8.0 -- Deterministic Telemetry, 82-Rule / 18-Suite Catalog, Suite 18
Token-2022 Dangerous Extensions & Realloc/Resize Fixtures, Machine-Applicable OASIS SARIF 2.1.0
results[].fixes[] & --emit-patch RFC Unified-Diff Inspector, Native --sarif-diff PR Gate,
LSP 3.17 Excerpts & 47-Vector 140-Byte SGATTEST Manifest Builder.

Builds or verifies `docs/data/v18_benchmark_and_vectors.json` directly from sealed SolGuard v1.8.0
upstream telemetry (`benchmarks/real_oss_6repo_benchmark_v18.json`,
`crates/solguard-core/src/v18_token2022_extensions_and_realloc_analyzer.rs`,
`crates/solguard-core/src/v18_sarif_fixes_and_patch.rs`,
`crates/solguard-core/src/bin/solguard_v18_cli.rs`, `action.yml`, `LICENSE`), sealed v1.7.0
workbench metadata (`docs/data/v17_benchmark_and_vectors.json`), and verbatim `@solguard/verify`.
100% Pure Python 3 stdlib only, zero unsafe writes, zero assert, zero bare except.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

STAGE_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA_PATH = STAGE_ROOT / "docs" / "data" / "v18_benchmark_and_vectors.json"
DEFAULT_VERIFY_MJS = STAGE_ROOT / "docs" / "lib" / "solguard-verify.mjs"

PINNED_V18_BENCH_SHA256 = "7dc93695a431d50e1ebf563beb961b55b4c0710bb7f5632e92d7e8a82bfa22a4"
PINNED_V18_ANALYZER_RS_SHA256 = "3b7925ede3771382db773733eb8fd9e65998dc35d0f065df89121290c73fc8c6"
PINNED_V18_FIXES_RS_SHA256 = "b0d605a26cc6941e69e8a46935774ecaf74d4ed4dbd1ad679625773ada54d630"
PINNED_V18_CLI_RS_SHA256 = "479570625a52135bb7fe1e68d666190577347a0cf12125b24397a7d5cafff990"
PINNED_V18_ACTION_YML_SHA256 = "c161011745972939b1877fc0ce1a5a251684dd9a5478fa9d5bf7587bc5a04d67"
PINNED_V18_REPORT_MD_SHA256 = "07569064da46e227f4610d9f53694f346039661a896ddf885953c917fac5c2c8"
PINNED_V18_VERIFY_PY_SHA256 = "046cd244a252dc2e862b05073f2e916704e9fa745b10dfa985960c071812a8ab"
PINNED_V17_PAGES_DATA_SHA256 = "14fb77275859414c65042f2cd762ffcb01d2ab116c836448f55d68b9ace3d368"
PINNED_V17_BENCH_SHA256 = "cc0ab25fe31d7f3cb424f33b37904845ceec1324135c3329f50f10c168c681f1"
PINNED_V16_BENCH_SHA256 = "b14ff3c8df120d655c8d99717389cf6145a23fa438d59b50f2a130c16cfb2480"
PINNED_V15_BENCH_SHA256 = "fad89cab254505df6ebba5dcbb2ff5012852fbfcf1fa9d7b266834a18cdfbab5"
PINNED_V14_BENCH_SHA256 = "c6d65c9d97b98a6683180d846b2f058604a7d46f313f7e170b940f5838047750"
PINNED_V13_BENCH_SHA256 = "96dd71127d8832429d53c8bc5ffe5d720589b6781e6b2ff4ebec8b2723fee300"
PINNED_V12_BENCH_SHA256 = "cde0143472b870560de91fdb8217c4342d0959eba2699dc742e910cf0cb935ed"
PINNED_VERIFY_MJS_SHA256 = "0527eba43d91c7770162d4d7daed627926d998a0f01ea9ccb9a84f0bd1e7eb82"
PINNED_ATTEST_RS_SHA256 = "42627d3a88efeda11bde1b3b0e66f6e7b51c874f2bd62a503f33ed7d15a857a7"
PINNED_LICENSE_SHA256 = "df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df"
EXPECTED_DEVNET_PUBKEY = "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm"

V18_DEMO_URL = "https://youtu.be/Y7F8NCtf-t8"
PRODUCT_DEMO_150S_URL = "https://youtu.be/RmHduZjUdmw"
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

SUITE18_DIFF_LAB: List[Dict[str, str]] = [
    {
        "title": "31. Token-2022 PermanentDelegate & DefaultAccountState::Frozen Mint Acceptance",
        "rule": "SG-V18-001",
        "vulnerable": (
            "pub fn initialize_t22_vault(mint_data: &[u8]) -> Result<()> {\n"
            "    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;\n"
            "    for ext in mint.get_extension_types()? {\n"
            "        match ext {\n"
            "            // BUG: permits PermanentDelegate & omits DefaultAccountState::Frozen!\n"
            "            ExtensionType::PermanentDelegate => Ok(()),\n"
            "            ExtensionType::TransferHook => Err(ErrCode::HookRejected.into()),\n"
            "            _ => Ok(()),\n"
            "        }?;\n"
            "    }\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn initialize_t22_vault_safe(mint_data: &[u8]) -> Result<()> {\n"
            "    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;\n"
            "    if let Ok(pd) = mint.get_extension::<PermanentDelegate>() {\n"
            "        require!(Option::<Pubkey>::from(pd.delegate).is_none(), ErrCode::PermDelegate);\n"
            "    }\n"
            "    if let Ok(das) = mint.get_extension::<DefaultAccountState>() {\n"
            "        require!(das.state != AccountState::Frozen as u8, ErrCode::DefaultFrozen);\n"
            "    }\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "32. Token-2022 TransferFeeConfig Credits Pre-Fee Amount Instead of Actual Delta",
        "rule": "SG-V18-002",
        "vulnerable": (
            "pub fn deposit_t22_with_fee(ctx: Context<DepositFeeCtx>, amount: u64, fee: u64) -> Result<()> {\n"
            "    let balance_before = ctx.accounts.vault_ata.amount;\n"
            "    let _ = balance_before;\n"
            "    token_interface::transfer_checked_with_fee(cpi_ctx, amount, 6, fee)?;\n"
            "    // BUG: credits nominal pre-fee `amount` without reload() + balance delta!\n"
            "    ctx.accounts.vault.total_deposited = ctx.accounts.vault.total_deposited.checked_add(amount).unwrap();\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn deposit_t22_with_fee_safe(ctx: Context<DepositFeeCtx>, amount: u64, fee: u64) -> Result<()> {\n"
            "    let balance_before = ctx.accounts.vault_ata.amount;\n"
            "    token_interface::transfer_checked_with_fee(cpi_ctx, amount, 6, fee)?;\n"
            "    ctx.accounts.vault_ata.reload()?;\n"
            "    let actual_received = ctx.accounts.vault_ata.amount.checked_sub(balance_before).unwrap();\n"
            "    ctx.accounts.vault.total_deposited = ctx.accounts.vault.total_deposited.checked_add(actual_received).unwrap();\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "33. Token-2022 MintCloseAuthority & ConfidentialTransferMint Plaintext LP Desync",
        "rule": "SG-V18-003",
        "vulnerable": (
            "pub fn sync_lp_reserve_accounting(mint_data: &[u8], lp_vault_ata: &TokenAccount) -> Result<u64> {\n"
            "    // BUG: trusts plaintext `.amount` without rejecting MintCloseAuthority or ConfidentialTransferMint!\n"
            "    let _mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;\n"
            "    Ok(lp_vault_ata.amount)\n"
            "}"
        ),
        "recommended": (
            "pub fn sync_lp_reserve_accounting_safe(mint_data: &[u8], lp_vault_ata: &TokenAccount) -> Result<u64> {\n"
            "    let mint = PodStateWithExtensions::<PodMint>::unpack(mint_data)?;\n"
            "    require!(mint.get_extension::<MintCloseAuthority>().is_err(), ErrCode::ClosableMint);\n"
            "    require!(mint.get_extension::<ConfidentialTransferMint>().is_err(), ErrCode::ConfidentialMint);\n"
            "    Ok(lp_vault_ata.amount)\n"
            "}"
        ),
    },
    {
        "title": "34. Token-2022 TransferHook Callback Missing TransferHookAccount::transferring Guard",
        "rule": "SG-V18-004",
        "vulnerable": (
            "pub fn transfer_hook_execute(source_data: &[u8], vault: &mut VaultState, amount: u64) -> Result<()> {\n"
            "    let acct = StateWithExtensions::<Account>::unpack(source_data)?;\n"
            "    // BUG: ignores TransferHookAccount.transferring; caller can invoke hook directly!\n"
            "    let _ext = acct.get_extension::<TransferHookAccount>()?;\n"
            "    vault.hook_volume = vault.hook_volume.saturating_add(amount);\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn transfer_hook_execute_safe(source_data: &[u8], vault: &mut VaultState, amount: u64) -> Result<()> {\n"
            "    let acct = StateWithExtensions::<Account>::unpack(source_data)?;\n"
            "    let ext = acct.get_extension::<TransferHookAccount>()?;\n"
            "    require!(bool::from(ext.transferring), ErrCode::NotCurrentlyTransferring);\n"
            "    vault.hook_volume = vault.hook_volume.saturating_add(amount);\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "35. Solana 2.0+ AccountInfo::resize() Missing MAX_PERMITTED_DATA_INCREASE & Rent Floor",
        "rule": "SG-V18-005",
        "vulnerable": (
            "pub fn expand_orderbook_account(book: &AccountInfo, new_len: usize) -> Result<()> {\n"
            "    // BUG: unguarded 1-arg Solana 2.0+ resize omits Rent::minimum_balance & 10 KiB growth cap!\n"
            "    book.resize(new_len)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn expand_orderbook_safe(book: &AccountInfo, new_len: usize) -> Result<()> {\n"
            "    let old_len = book.data_len();\n"
            "    require!(new_len.saturating_sub(old_len) <= MAX_PERMITTED_DATA_INCREASE, ErrCode::TooLarge);\n"
            "    let min_rent = Rent::get()?.minimum_balance(new_len);\n"
            "    require!(book.lamports() >= min_rent, ErrCode::InsufficientRent);\n"
            "    book.resize(new_len)?;\n"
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


def _check_no_symlinks_prefix(path: Path) -> None:
    abs_p = Path(os.path.abspath(str(path)))
    cur: Optional[Path] = None
    for part in abs_p.parts:
        cur = Path(part) if cur is None else (cur / part)
        if os.path.lexists(str(cur)) and stat.S_ISLNK(os.lstat(str(cur)).st_mode):
            raise ValueError(f"Symlink ancestor or target forbidden: {cur}")


def validate_safe_out_path(raw: str, stage_root: Path) -> Path:
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ValueError("Empty or control-character output path")
    p = Path(raw)
    if ".." in p.parts:
        raise ValueError(f"Path traversal forbidden: {raw}")

    for part in p.parts:
        seg = part.lower()
        for bad in FORBIDDEN_OUT_TOKENS:
            if bad in seg:
                raise ValueError(f"Sensitive token '{bad}' forbidden in output path segment '{seg}': {raw}")

    _check_no_symlinks_prefix(p)
    candidate = p.resolve()
    if candidate.exists() and candidate.is_dir():
        raise ValueError(f"Output path must be a file, not a directory: {raw}")

    for part in candidate.parts:
        seg = part.lower()
        for bad in FORBIDDEN_OUT_TOKENS:
            if bad in seg:
                raise ValueError(f"Sensitive token '{bad}' forbidden in resolved path segment '{seg}': {candidate}")

    root_res = stage_root.resolve()
    try:
        candidate.relative_to(root_res)
        in_stage = True
    except ValueError:
        in_stage = False
    if in_stage:
        raise ValueError(f"Writing report inside immutable stage tree is forbidden: {raw}")
    return candidate


def parse_suite18_rules_from_rs(rs_text: str) -> List[Dict[str, str]]:
    pattern = re.compile(
        r"pub const RULE_V18_[A-Z0-9_]+:\s*RuleDescriptor\s*=\s*RuleDescriptor\s*\{(.*?)\};",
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
                raise ValueError(f"Missing string field {field} in Suite 18 RuleDescriptor")
            return fm.group(1).replace('\\"', '"')

        sev_m = re.search(r"default_severity:\s*(Severity::[A-Za-z]+)", body)
        if not sev_m or sev_m.group(1) not in sev_map:
            raise ValueError("Missing or unknown default_severity in Suite 18 RuleDescriptor")

        rules.append(
            {
                "id": grab_str("id"),
                "name": grab_str("name"),
                "category": "TOKEN2022_EXTENSIONS_AND_REALLOC",
                "severity": sev_map[sev_m.group(1)],
                "cwe": grab_str("cwe"),
                "short_description": grab_str("short_description"),
                "remediation": grab_str("remediation"),
                "source_file": "v18_token2022_extensions_and_realloc_analyzer.rs",
            }
        )
    if len(rules) != 5:
        raise ValueError(f"Expected exactly 5 Suite 18 rules, parsed {len(rules)}")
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
    if data.get("schema") != "solguard.v18.pages_workbench_manifest":
        errs.append(f"Unexpected schema: {data.get('schema')}")
    if data.get("version") != "1.8.0":
        errs.append(f"Unexpected version: {data.get('version')}")
    if data.get("analyzer_suites") != 18:
        errs.append(f"Expected 18 analyzer suites, got {data.get('analyzer_suites')}")
    if data.get("rules_count") != 82:
        errs.append(f"Expected 82 rules_count, got {data.get('rules_count')}")

    pins = data.get("pins", {})
    for key, exp in (
        ("v18_benchmark_json_sha256", PINNED_V18_BENCH_SHA256),
        ("v18_analyzer_rs_sha256", PINNED_V18_ANALYZER_RS_SHA256),
        ("v18_fixes_rs_sha256", PINNED_V18_FIXES_RS_SHA256),
        ("v18_cli_rs_sha256", PINNED_V18_CLI_RS_SHA256),
        ("v18_action_yml_sha256", PINNED_V18_ACTION_YML_SHA256),
        ("v18_report_md_sha256", PINNED_V18_REPORT_MD_SHA256),
        ("v18_verify_py_sha256", PINNED_V18_VERIFY_PY_SHA256),
        ("v17_pages_data_json_sha256", PINNED_V17_PAGES_DATA_SHA256),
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
    if vids.get("v18_release_demo_url") != V18_DEMO_URL:
        errs.append("v18_release_demo_url mismatch")
    if vids.get("product_demo_150s_url") != PRODUCT_DEMO_150S_URL:
        errs.append("product_demo_150s_url mismatch")
    if vids.get("founder_pitch_115s_url") != FOUNDER_PITCH_115S_URL:
        errs.append("founder_pitch_115s_url mismatch")

    ct = data.get("corpus_totals", {})
    if ct.get("repositories_scanned") != 6:
        errs.append("Expected 6 repositories_scanned")
    if ct.get("total_rs_files") != 1049 or ct.get("total_prod_files") != 708 or ct.get("total_loc") != 402710:
        errs.append("Corpus file/LOC totals mismatch")
    if ct.get("total_crashes") != 0:
        errs.append("Expected 0 crashes")
    if ct.get("total_raw_findings") != 1384 or ct.get("total_prod_findings") != 425:
        errs.append("Corpus raw (1384) / prod (425) findings totals mismatch")
    if (
        ct.get("total_v13_baseline_prod_findings") != 370
        or ct.get("total_v14_baseline_prod_findings") != 395
        or ct.get("total_v15_baseline_prod_findings") != 410
        or ct.get("total_v16_baseline_prod_findings") != 412
        or ct.get("total_v17_baseline_prod_findings") != 415
        or ct.get("total_v18_suite18_prod_findings") != 10
    ):
        errs.append("v1.3..v1.8 baseline/delta mismatch (expected 370->395->410->412->415 + 10 = 425)")
    if ct.get("total_v17_baseline_prod_findings", 0) + ct.get("total_v18_suite18_prod_findings", 0) != ct.get("total_prod_findings"):
        errs.append("415 + 10 = 425 identity failed")
    if (
        ct.get("total_prod_sarif_fixes") != 201
        or ct.get("total_prod_patch_hunks") != 177
        or ct.get("total_prod_patch_files") != 73
    ):
        errs.append("v1.8 remediation totals mismatch (expected 201 fixes, 177 hunks, 73 files)")
    if (
        ct.get("interprocedural_prod_functions_indexed") != 4558
        or ct.get("interprocedural_prod_call_edges") != 5664
        or ct.get("interprocedural_prod_cross_file_edges") != 3154
    ):
        errs.append("Interprocedural prod call-graph totals mismatch")
    if (
        ct.get("v17_prod_cpi_call_edges") != 12305
        or ct.get("v17_prod_cross_file_cpi_edges") != 9228
        or ct.get("v17_prod_max_transitive_depth") != 5
        or ct.get("v17_prod_remaining_accounts_handlers") != 163
    ):
        errs.append("Suite 17 CPI call-graph totals mismatch")
    if (
        ct.get("anchor_idl_prod_files_parsed") != 8
        or ct.get("anchor_idl_prod_instructions_checked") != 124
        or ct.get("anchor_idl_prod_accounts_checked") != 610
    ):
        errs.append("Anchor IDL totals mismatch")
    if ct.get("total_prod_wall_sec", 99.0) >= 4.5 or ct.get("total_raw_wall_sec", 99.0) >= 8.0:
        errs.append("Wall time exceeded budget")

    repos = data.get("repositories", [])
    if len(repos) != 6:
        errs.append(f"Expected 6 repositories entries, got {len(repos)}")
    else:
        sum_v17 = sum(r["v17_prod_findings"] for r in repos)
        sum_s18 = sum(r["suite18_prod_delta"] for r in repos)
        sum_prod = sum(r["prod_findings"] for r in repos)
        sum_raw = sum(r["raw_findings"] for r in repos)
        sum_files = sum(r["raw_files"] for r in repos)
        sum_prod_files = sum(r["prod_files"] for r in repos)
        sum_loc = sum(r["total_loc"] for r in repos)
        sum_fixes = sum(r["v18_sarif_fixes"] for r in repos)
        sum_hunks = sum(r["v18_patch_hunks"] for r in repos)
        sum_pfiles = sum(r["v18_patch_files"] for r in repos)
        all_dry_run = all(r.get("v18_patch_dry_run_ok") is True for r in repos)

        if sum_v17 != 415 or sum_s18 != 10 or sum_prod != 425 or sum_v17 + sum_s18 != sum_prod:
            errs.append(f"Per-repo sum mismatch: v17={sum_v17}, s18={sum_s18}, prod={sum_prod}")
        if sum_raw != 1384 or sum_files != 1049 or sum_prod_files != 708 or sum_loc != 402710:
            errs.append(f"Per-repo raw/files/loc mismatch: raw={sum_raw}, files={sum_files}/{sum_prod_files}, loc={sum_loc}")
        if (sum_fixes, sum_hunks, sum_pfiles) != (201, 177, 73) or not all_dry_run:
            errs.append(f"Per-repo remediation sum mismatch: {(sum_fixes, sum_hunks, sum_pfiles, all_dry_run)}")
        by_id = {r["id"]: r for r in repos}
        for rid, exp_p, exp_d, exp_fx, exp_hk in (
            ("sealevel_attacks", 15, 0, 6, 6),
            ("orca_whirlpools", 71, 4, 31, 28),
            ("token_2022", 40, 0, 10, 9),
            ("drift_protocol_v2", 150, 6, 75, 72),
            ("kamino_klend", 121, 0, 58, 41),
            ("marinade_liquid_staking", 28, 0, 21, 21),
        ):
            rr = by_id.get(rid, {})
            if (
                rr.get("prod_findings") != exp_p
                or rr.get("suite18_prod_delta") != exp_d
                or rr.get("v18_sarif_fixes") != exp_fx
                or rr.get("v18_patch_hunks") != exp_hk
            ):
                errs.append(f"Repo {rid} v1.8 mismatch: got {rr}")

    qa = data.get("quality_gates", {})
    if qa.get("cargo_tests_passed") != 314 or qa.get("cargo_tests_core") != 309 or qa.get("cargo_tests_attest") != 5:
        errs.append("Cargo test counts must be 314 (309 core + 5 attest)")
    if qa.get("ts_sdk_tests_passed") != 5 or qa.get("sgattest_vectors_total") != 47:
        errs.append("TS SDK test count (5) or SGATTEST vector count (47) mismatch")
    if qa.get("action_bash_negatives_blocked") != 15:
        errs.append("action_bash_negatives_blocked must be 15")
    if (
        qa.get("dogfood_attest_findings") != 0
        or qa.get("dogfood_attest_functions") != 15
        or qa.get("dogfood_attest_call_edges") != 11
        or qa.get("dogfood_attest_v17_cpi_edges") != 14
    ):
        errs.append("Dogfood attest scan must be 0 findings, 15 functions, 11 call edges, 14 Suite 17 CPI edges")

    st = data.get("self_test", {})
    if st.get("fixtures") != 136 or st.get("tp") != 74 or st.get("tn") != 62 or st.get("fp") != 0 or st.get("fn") != 0:
        errs.append("Self-test corpus counts must be 136 (74 TP, 62 TN, 0 FP, 0 FN)")

    if data.get("interprocedural_multi_file_fixtures", {}).get("vulnerable_cross_file_vault", {}).get("total_findings") != 6:
        errs.append("vulnerable_cross_file_vault mismatch")
    if data.get("interprocedural_multi_file_fixtures", {}).get("safe_validated_wrapper_vault", {}).get("total_findings") != 0:
        errs.append("safe_validated_wrapper_vault mismatch")
    if data.get("v15_multi_file_fixtures", {}).get("vulnerable_idl_t22_vault", {}).get("total_findings") != 5:
        errs.append("vulnerable_idl_t22_vault mismatch")
    if data.get("v15_multi_file_fixtures", {}).get("safe_idl_t22_vault", {}).get("total_findings") != 0:
        errs.append("safe_idl_t22_vault mismatch")
    if data.get("v16_multi_file_fixtures", {}).get("vulnerable_defi_vault", {}).get("total_findings") != 5:
        errs.append("vulnerable_defi_vault mismatch")
    if data.get("v16_multi_file_fixtures", {}).get("safe_defi_vault", {}).get("total_findings") != 0:
        errs.append("safe_defi_vault mismatch")
    if data.get("v17_multi_file_fixtures", {}).get("vulnerable_remaining_cpi_vault", {}).get("total_findings") != 5:
        errs.append("vulnerable_remaining_cpi_vault mismatch")
    if data.get("v17_multi_file_fixtures", {}).get("safe_remaining_cpi_vault", {}).get("total_findings") != 0:
        errs.append("safe_remaining_cpi_vault mismatch")
    v18f = data.get("v18_multi_file_fixtures", {})
    v18v = v18f.get("vulnerable_t22_ext_vault", {})
    if (
        v18v.get("total_findings") != 5
        or v18v.get("v18_remediation", {}).get("sarif_fixes") != 5
        or v18v.get("v18_remediation", {}).get("patch_hunks") != 3
        or v18v.get("patch_dry_run_ok") is not True
    ):
        errs.append("vulnerable_t22_ext_vault fixture mismatch")
    if v18f.get("safe_t22_ext_vault", {}).get("total_findings") != 0:
        errs.append("safe_t22_ext_vault fixture mismatch")

    sd_samples = data.get("sarif_diff_pr_gate_samples", [])
    if len(sd_samples) != 3:
        errs.append(f"Expected 3 --sarif-diff PR gate scenarios, got {len(sd_samples)}")
    else:
        sd_by_id = {s.get("id"): s for s in sd_samples}
        if sd_by_id.get("legacy_debt", {}).get("exit_code") != 0:
            errs.append("sarif-diff legacy_debt must exit 0")
        if sd_by_id.get("suite18_regression", {}).get("exit_code") != 1:
            errs.append("sarif-diff suite18_regression must exit 1")
        if sd_by_id.get("full_remediation", {}).get("exit_code") != 0:
            errs.append("sarif-diff full_remediation must exit 0")

    patch_samples = data.get("v18_patch_inspector_samples", [])
    if len(patch_samples) != 3:
        errs.append(f"Expected 3 v18_patch_inspector_samples, got {len(patch_samples)}")

    rules = data.get("rules", [])
    if len(rules) != 82 or len({r.get("id") for r in rules}) != 82:
        errs.append(f"Expected 82 unique rules, got {len(rules)}")
    for prefix, exp_cnt in (("SG-V18-", 5), ("SG-V17-", 5), ("SG-V16-", 5), ("SG-V15-", 5), ("SG-V14-", 6), ("SG-V13-", 8)):
        actual_cnt = len([r for r in rules if str(r.get("id", "")).startswith(prefix)])
        if actual_cnt != exp_cnt:
            errs.append(f"Expected {exp_cnt} {prefix}* rules, got {actual_cnt}")
    cats = {r.get("category") for r in rules}
    if len(cats) != 18 or "TOKEN2022_EXTENSIONS_AND_REALLOC" not in cats:
        errs.append(f"Expected 18 rule categories including TOKEN2022_EXTENSIONS_AND_REALLOC, got {len(cats)}")

    sealevel_matrix = data.get("sealevel_matrix", [])
    if len(sealevel_matrix) != 11:
        errs.append(f"Expected 11 Sealevel matrix rows, got {len(sealevel_matrix)}")
    for row in sealevel_matrix:
        if not row.get("insecure") or row.get("recommended"):
            errs.append(f"Sealevel matrix row invariant broken: {row.get('class')}")

    diff_lab = data.get("diff_lab", [])
    if len(diff_lab) != 35:
        errs.append(f"Expected 35 Diff Lab entries (30 inherited + 5 Suite 18), got {len(diff_lab)}")

    sarif_lsp = data.get("sarif_lsp_samples", [])
    if len(sarif_lsp) != 4:
        errs.append(f"Expected 4 SARIF/LSP inspector presets, got {len(sarif_lsp)}")

    presets = data.get("attestation_presets", [])
    if len(presets) != 47:
        errs.append(f"Expected 47 attestation presets (7*6 v1.3..v1.8 + 5 v1.2), got {len(presets)}")
    counts_by_rel = {"v1.8": 0, "v1.7": 0, "v1.6": 0, "v1.5": 0, "v1.4": 0, "v1.3": 0, "v1.2": 0}
    exp_rc_by_rel = {"v1.8": 82, "v1.7": 77, "v1.6": 72, "v1.5": 67, "v1.4": 62, "v1.3": 56, "v1.2": 48}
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
    if counts_by_rel != {"v1.8": 7, "v1.7": 7, "v1.6": 7, "v1.5": 7, "v1.4": 7, "v1.3": 7, "v1.2": 5}:
        errs.append(f"Preset distribution by release mismatch: {counts_by_rel}")

    disc = data.get("honest_devnet_disclosure", {})
    if disc.get("devnet_program_deployed") is not False or disc.get("live_mainnet_program_deployed") is not False:
        errs.append("devnet/mainnet deployed flags must both be false")
    if disc.get("ephemeral_devnet_deployer_pubkey") != EXPECTED_DEVNET_PUBKEY:
        errs.append("ephemeral_devnet_deployer_pubkey mismatch")

    return (len(errs) == 0, errs)


def build_from_upstream(v18_stage: Path, v17_pages_stage: Path) -> Dict[str, Any]:
    v18_bench_path = v18_stage / "benchmarks" / "real_oss_6repo_benchmark_v18.json"
    v18_rs_path = v18_stage / "crates" / "solguard-core" / "src" / "v18_token2022_extensions_and_realloc_analyzer.rs"
    v18_fixes_rs_path = v18_stage / "crates" / "solguard-core" / "src" / "v18_sarif_fixes_and_patch.rs"
    v18_cli_rs_path = v18_stage / "crates" / "solguard-core" / "src" / "bin" / "solguard_v18_cli.rs"
    v18_action_path = v18_stage / "action.yml"
    v18_report_path = v18_stage / "BENCHMARK_V18_REPORT.md"
    v18_verify_py_path = v18_stage / "scripts" / "verify_v18_release.py"
    attest_rs_path = v18_stage / "crates" / "solguard-attest" / "src" / "lib.rs"
    verify_mjs_path = v18_stage / "packages" / "solguard-verify-ts" / "src" / "index.mjs"
    license_path = v18_stage / "LICENSE"
    v17_pages_data_path = v17_pages_stage / "docs" / "data" / "v17_benchmark_and_vectors.json"

    for p, exp_sha in (
        (v18_bench_path, PINNED_V18_BENCH_SHA256),
        (v18_rs_path, PINNED_V18_ANALYZER_RS_SHA256),
        (v18_fixes_rs_path, PINNED_V18_FIXES_RS_SHA256),
        (v18_cli_rs_path, PINNED_V18_CLI_RS_SHA256),
        (v18_action_path, PINNED_V18_ACTION_YML_SHA256),
        (v18_report_path, PINNED_V18_REPORT_MD_SHA256),
        (v18_verify_py_path, PINNED_V18_VERIFY_PY_SHA256),
        (attest_rs_path, PINNED_ATTEST_RS_SHA256),
        (verify_mjs_path, PINNED_VERIFY_MJS_SHA256),
        (license_path, PINNED_LICENSE_SHA256),
        (v17_pages_data_path, PINNED_V17_PAGES_DATA_SHA256),
    ):
        actual = sha256_file(p)
        if actual != exp_sha:
            raise RuntimeError(f"Upstream pin mismatch for {p.name}: {actual} != {exp_sha}")

    v18_bench = json.loads(v18_bench_path.read_text(encoding="utf-8"))
    v17_pages = json.loads(v17_pages_data_path.read_text(encoding="utf-8"))
    suite18_rules = parse_suite18_rules_from_rs(v18_rs_path.read_text(encoding="utf-8"))

    all_rules = sorted(
        list(v17_pages["rules"]) + suite18_rules,
        key=lambda r: r["id"],
    )

    repos_v18 = v18_bench["repositories"]
    v17_by_id = {r["id"]: r for r in v17_pages["repositories"]}

    slv = repos_v18["sealevel_attacks"]
    wh = repos_v18["orca_whirlpools"]
    t22 = repos_v18["token_2022"]
    drf = repos_v18["drift_protocol_v2"]
    kam = repos_v18["kamino_klend"]
    mar = repos_v18["marinade_liquid_staking"]

    def make_repo_row(
        rid: str,
        short_name: str,
        rec: Dict[str, Any],
        is_sealevel: bool,
        suite18_note: str,
    ) -> Dict[str, Any]:
        sc = rec["raw_scan"] if is_sealevel else rec["exclude_tests_scan"]
        raw_sc = rec["raw_scan"]
        v17_prod = v17_by_id[rid]["prod_findings"]
        cpi = sc["v17_cpi_graph"]
        rem = sc["v18_remediation"]
        return {
            "id": rid,
            "short_name": short_name,
            "repo": rec["repo"],
            "commit": rec["commit"],
            "commit_short": rec["commit_short"],
            "raw_files": rec["total_rs_files"],
            "prod_files": rec["total_rs_files"] if is_sealevel else sc["files_scanned"],
            "total_loc": rec["total_loc"],
            "raw_findings": raw_sc["total_findings"],
            "prod_findings": sc["total_findings"],
            "noise_reduction_pct": 0.0 if is_sealevel else rec["noise_reduction_pct"],
            "raw_wall_ms": raw_sc["wall_ms"],
            "prod_wall_ms": sc["wall_ms"],
            "v17_prod_findings": v17_prod,
            "suite18_prod_delta": sc["total_findings"] - v17_prod,
            "v18_sarif_fixes": rem["sarif_fixes"],
            "v18_patch_hunks": rem["patch_hunks"],
            "v18_patch_files": rem["patch_files"],
            "v18_patch_sha256": rem["patch_sha256"],
            "v18_patch_dry_run_ok": sc["patch_dry_run_ok"],
            "prod_functions": sc["interprocedural"]["functions_indexed"],
            "prod_call_edges": sc["interprocedural"]["call_edges"],
            "prod_cross_file_edges": sc["interprocedural"]["cross_file_edges"],
            "v17_cpi_call_edges": cpi["cpi_call_edges"],
            "v17_cross_file_cpi_edges": cpi["cross_file_cpi_edges"],
            "v17_max_transitive_depth": cpi["max_transitive_depth"],
            "v17_remaining_accounts_handlers": cpi["remaining_accounts_handlers"],
            "idl_files_parsed": sc["anchor_idl_cross_check"]["idl_files_parsed"],
            "idl_instructions_checked": sc["anchor_idl_cross_check"]["instructions_checked"],
            "idl_accounts_checked": sc["anchor_idl_cross_check"]["accounts_checked"],
            "sarif_sha256": sc["sarif_sha256"],
            "lsp_sha256": sc["lsp_sha256"],
            "lsp_documents_count": sc["lsp_documents_count"],
            "suite18_note": suite18_note,
        }

    repo_rows = [
        make_repo_row("sealevel_attacks", "Sealevel Attacks", slv, True, "(zero regression: 11/11 caught, 0/11 rec FP)"),
        make_repo_row("orca_whirlpools", "Orca Whirlpools", wh, False, "(SG-V18-005: 4 tick_array_manager & Pinocchio .resize())"),
        make_repo_row("token_2022", "Token-2022", t22, False, "(0 Suite 18 FP: SPL runtime & CLI builders excluded)"),
        make_repo_row("drift_protocol_v2", "Drift v2", drf, False, "(SG-V18-003: 6 lp_pool/lp_admin/keeper LP accounting)"),
        make_repo_row("kamino_klend", "Kamino klend", kam, False, "(0 Suite 17/18 FP preserved)"),
        make_repo_row("marinade_liquid_staking", "Marinade", mar, False, "(0 Suite 14/15/16/17/18 FP preserved)"),
    ]

    hist = v18_bench["historical_sgattest_reference_vectors"]
    hist_v17 = hist["v17_rule_count_77"]
    hist_v16 = hist["v16_rule_count_72"]
    hist_v15 = hist["v15_rule_count_67"]
    hist_v14 = hist["v14_rule_count_62"]
    hist_v13 = hist["v13_rule_count_56"]
    hist_v12 = hist["v12_rule_count_48"]
    dog_v18 = v18_bench["solguard_attest_dogfood_scan"]
    v18_fx = v18_bench["v18_multi_file_fixtures"]
    sd_bm = v18_bench["sarif_diff_pr_gate_benchmark"]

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
        # 7x v1.8 (82 rules) -- Whirlpools first (critical > 0 so all 3 tamper buttons work out-of-the-box)
        make_preset("v18_orca_whirlpools", "v1.8", "v1.8 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", wh["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v18_solguard_attest_dogfood", "v1.8", "v1.8 solguard-attest (PASS)", "crates/solguard-attest Dogfood Clean", "dogfood_clean", dog_v18["attestation_140b"]),
        make_preset("v18_sealevel_attacks", "v1.8", "v1.8 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", slv["attestation_140b"]),
        make_preset("v18_token_2022", "v1.8", "v1.8 Token-2022", "solana-program/token-2022 @23050008", "oss_repo", t22["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v18_drift_protocol_v2", "v1.8", "v1.8 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", drf["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v18_kamino_klend", "v1.8", "v1.8 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", kam["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v18_marinade_liquid_staking", "v1.8", "v1.8 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", mar["exclude_tests_scan"]["attestation_140b"]),
        # 7x v1.7 (77 rules)
        make_preset("v17_orca_whirlpools", "v1.7", "v1.7 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", hist_v17["orca_whirlpools"]),
        make_preset("v17_solguard_attest_dogfood", "v1.7", "v1.7 solguard-attest (PASS)", "crates/solguard-attest Dogfood Clean", "dogfood_clean", hist_v17["solguard_attest_dogfood"]),
        make_preset("v17_sealevel_attacks", "v1.7", "v1.7 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", hist_v17["sealevel_attacks"]),
        make_preset("v17_token_2022", "v1.7", "v1.7 Token-2022", "solana-program/token-2022 @23050008", "oss_repo", hist_v17["token_2022"]),
        make_preset("v17_drift_protocol_v2", "v1.7", "v1.7 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", hist_v17["drift_protocol_v2"]),
        make_preset("v17_kamino_klend", "v1.7", "v1.7 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", hist_v17["kamino_klend"]),
        make_preset("v17_marinade_liquid_staking", "v1.7", "v1.7 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", hist_v17["marinade_liquid_staking"]),
        # 7x v1.6 (72 rules)
        make_preset("v16_orca_whirlpools", "v1.6", "v1.6 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", hist_v16["orca_whirlpools"]),
        make_preset("v16_solguard_attest_dogfood", "v1.6", "v1.6 solguard-attest (PASS)", "crates/solguard-attest Dogfood Clean", "dogfood_clean", hist_v16["solguard_attest_dogfood"]),
        make_preset("v16_sealevel_attacks", "v1.6", "v1.6 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", hist_v16["sealevel_attacks"]),
        make_preset("v16_token_2022", "v1.6", "v1.6 Token-2022", "solana-program/token-2022 @23050008", "oss_repo", hist_v16["token_2022"]),
        make_preset("v16_drift_protocol_v2", "v1.6", "v1.6 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", hist_v16["drift_protocol_v2"]),
        make_preset("v16_kamino_klend", "v1.6", "v1.6 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", hist_v16["kamino_klend"]),
        make_preset("v16_marinade_liquid_staking", "v1.6", "v1.6 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", hist_v16["marinade_liquid_staking"]),
        # 7x v1.5 (67 rules)
        make_preset("v15_orca_whirlpools", "v1.5", "v1.5 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", hist_v15["orca_whirlpools"]),
        make_preset("v15_solguard_attest_dogfood", "v1.5", "v1.5 solguard-attest (PASS)", "crates/solguard-attest Dogfood Clean", "dogfood_clean", hist_v15["solguard_attest_dogfood"]),
        make_preset("v15_sealevel_attacks", "v1.5", "v1.5 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", hist_v15["sealevel_attacks"]),
        make_preset("v15_token_2022", "v1.5", "v1.5 Token-2022", "solana-program/token-2022 @23050008", "oss_repo", hist_v15["token_2022"]),
        make_preset("v15_drift_protocol_v2", "v1.5", "v1.5 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", hist_v15["drift_protocol_v2"]),
        make_preset("v15_kamino_klend", "v1.5", "v1.5 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", hist_v15["kamino_klend"]),
        make_preset("v15_marinade_liquid_staking", "v1.5", "v1.5 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", hist_v15["marinade_liquid_staking"]),
        # 7x v1.4 (62 rules)
        make_preset("v14_orca_whirlpools", "v1.4", "v1.4 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", hist_v14["orca_whirlpools"]),
        make_preset("v14_solguard_attest_dogfood", "v1.4", "v1.4 solguard-attest (PASS)", "crates/solguard-attest Dogfood Clean", "dogfood_clean", hist_v14["solguard_attest_dogfood"]),
        make_preset("v14_sealevel_attacks", "v1.4", "v1.4 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", hist_v14["sealevel_attacks"]),
        make_preset("v14_token_2022", "v1.4", "v1.4 Token-2022", "solana-program/token-2022 @23050008", "oss_repo", hist_v14["token_2022"]),
        make_preset("v14_drift_protocol_v2", "v1.4", "v1.4 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", hist_v14["drift_protocol_v2"]),
        make_preset("v14_kamino_klend", "v1.4", "v1.4 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", hist_v14["kamino_klend"]),
        make_preset("v14_marinade_liquid_staking", "v1.4", "v1.4 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", hist_v14["marinade_liquid_staking"]),
        # 7x v1.3 (56 rules)
        make_preset("v13_orca_whirlpools", "v1.3", "v1.3 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", hist_v13["orca_whirlpools"]),
        make_preset("v13_solguard_attest_dogfood", "v1.3", "v1.3 solguard-attest (PASS)", "crates/solguard-attest Dogfood Clean", "dogfood_clean", hist_v13["solguard_attest_dogfood"]),
        make_preset("v13_sealevel_attacks", "v1.3", "v1.3 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", hist_v13["sealevel_attacks"]),
        make_preset("v13_token_2022", "v1.3", "v1.3 Token-2022", "solana-program/token-2022 @23050008", "oss_repo", hist_v13["token_2022"]),
        make_preset("v13_drift_protocol_v2", "v1.3", "v1.3 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", hist_v13["drift_protocol_v2"]),
        make_preset("v13_kamino_klend", "v1.3", "v1.3 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", hist_v13["kamino_klend"]),
        make_preset("v13_marinade_liquid_staking", "v1.3", "v1.3 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", hist_v13["marinade_liquid_staking"]),
        # 5x v1.2 (48 rules)
        make_preset("v12_orca_whirlpools", "v1.2", "v1.2 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", hist_v12["orca_whirlpools"]),
        make_preset("v12_sealevel_attacks", "v1.2", "v1.2 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", hist_v12["sealevel_attacks"]),
        make_preset("v12_drift_protocol_v2", "v1.2", "v1.2 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", hist_v12["drift_protocol_v2"]),
        make_preset("v12_kamino_klend", "v1.2", "v1.2 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", hist_v12["kamino_klend"]),
        make_preset("v12_marinade_liquid_staking", "v1.2", "v1.2 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", hist_v12["marinade_liquid_staking"]),
    ]

    v18_vuln = v18_fx["vulnerable_t22_ext_vault"]
    v18_safe = v18_fx["safe_t22_ext_vault"]
    wh_prod = wh["exclude_tests_scan"]
    drf_prod = drf["exclude_tests_scan"]

    v18_patch_inspector_samples = [
        {
            "id": "v18_suite18_fixture",
            "title": "Suite 18 Fixture: vulnerable_t22_ext_vault (5/5 SARIF fixes[], 3 Hunks / 2 Files, patch -p1 PASS)",
            "sarif_fixes": v18_vuln["v18_remediation"]["sarif_fixes"],
            "patch_hunks": v18_vuln["v18_remediation"]["patch_hunks"],
            "patch_files": v18_vuln["v18_remediation"]["patch_files"],
            "patch_sha256": v18_vuln["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": v18_vuln["patch_dry_run_ok"],
            "command": "solguard-v18-cli --scan-dir fixtures/v18_token2022_extensions_and_realloc/vulnerable_t22_ext_vault --sarif-out head.sarif.json --emit-patch v18.patch --fail-on none",
            "unified_diff_excerpt": (
                "--- a/programs/t22_vault/src/instructions/hook_and_realloc.rs\n"
                "+++ b/programs/t22_vault/src/instructions/hook_and_realloc.rs\n"
                "@@ -10,10 +10,14 @@\n"
                "     let acct = StateWithExtensions::<Account>::unpack(source_data)?;\n"
                "-    let _ext = acct.get_extension::<TransferHookAccount>()?;\n"
                "+    let hook_ext = acct.get_extension::<TransferHookAccount>()?;\n"
                "+    require!(bool::from(hook_ext.transferring), ProgramError::InvalidAccountData);\n"
                "     vault.hook_volume = vault.hook_volume.saturating_add(amount);\n"
                "     Ok(())\n"
                " }\n"
                " \n"
                " pub fn expand_orderbook_account(book: &AccountInfo, new_len: usize) -> Result<()> {\n"
                "+    require!(new_len.saturating_sub(book.data_len()) <= MAX_PERMITTED_DATA_INCREASE, ProgramError::InvalidRealloc);\n"
                "+    require!(book.lamports() >= Rent::get()?.minimum_balance(new_len), ProgramError::InsufficientFunds);\n"
                "     book.resize(new_len)?;\n"
                "     Ok(())\n"
                " }"
            ),
            "sarif_fixes_excerpt": {
                "schema": "oasis-sarif-2.1.0",
                "ruleId": "SG-V18-005",
                "patchSha256": v18_vuln["v18_remediation"]["patch_sha256"],
                "patchDryRunPass": True,
                "fixesCount": v18_vuln["v18_remediation"]["sarif_fixes"],
                "sampleFix": {
                    "description": {
                        "text": "Enforce MAX_PERMITTED_DATA_INCREASE bound and Rent::minimum_balance(new_len) before `book.resize(new_len)` (SG-V18-005)."
                    },
                    "artifactChanges": [
                        {
                            "artifactLocation": {
                                "uri": "programs/t22_vault/src/instructions/hook_and_realloc.rs"
                            },
                            "replacements": [
                                {
                                    "deletedRegion": {"startLine": 19, "startColumn": 1, "endLine": 19, "endColumn": 25},
                                    "insertedContent": {
                                        "text": "    require!(new_len.saturating_sub(book.data_len()) <= MAX_PERMITTED_DATA_INCREASE, ProgramError::InvalidRealloc);\n    require!(book.lamports() >= Rent::get()?.minimum_balance(new_len), ProgramError::InsufficientFunds);\n    book.resize(new_len)?;"
                                    },
                                }
                            ],
                        }
                    ],
                },
            },
        },
        {
            "id": "v18_orca_whirlpools_patch",
            "title": "Live Orca Whirlpools @044d0828 (31 SARIF fixes[], 28 Hunks / 13 Files, patch -p1 PASS)",
            "sarif_fixes": wh_prod["v18_remediation"]["sarif_fixes"],
            "patch_hunks": wh_prod["v18_remediation"]["patch_hunks"],
            "patch_files": wh_prod["v18_remediation"]["patch_files"],
            "patch_sha256": wh_prod["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": wh_prod["patch_dry_run_ok"],
            "command": "solguard-v18-cli --scan-dir orca-so/whirlpools --exclude-tests --sarif-out whirlpools.sarif.json --emit-patch whirlpools.patch --fail-on none && patch --dry-run -p1 < whirlpools.patch",
            "unified_diff_excerpt": (
                "# Verified real GNU `patch --dry-run -p1` PASS inside isolated read-only Linux sandbox\n"
                "# Repository: orca-so/whirlpools @044d0828 (165 prod files, 111,072 LOC, 446.90 ms)\n"
                "# Emitted: 31 OASIS SARIF 2.1.0 results[].fixes[] -> 28 unified-diff hunks across 13 files\n"
                "# Suite 18 Delta: +4 SG-V18-005 candidates (tick_array_manager.rs & Pinocchio port .resize())\n"
                f"# Deterministic patch_sha256: {wh_prod['v18_remediation']['patch_sha256']}\n"
                "# Note: Heuristic static audit candidates; rent-topup may reside in outer instruction wrappers."
            ),
            "sarif_fixes_excerpt": {
                "repository": "orca-so/whirlpools @044d0828",
                "prodFindings": wh_prod["total_findings"],
                "suite18Delta": {"SG-V18-005": 4},
                "sarifFixesTotal": wh_prod["v18_remediation"]["sarif_fixes"],
                "patchFiles": wh_prod["v18_remediation"]["patch_files"],
                "patchHunks": wh_prod["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": wh_prod["patch_dry_run_ok"],
                "patchSha256": wh_prod["v18_remediation"]["patch_sha256"],
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
        },
        {
            "id": "v18_drift_v2_patch",
            "title": "Live Drift Protocol v2 @13e8e9b8 (75 SARIF fixes[], 72 Hunks / 11 Files, patch -p1 PASS)",
            "sarif_fixes": drf_prod["v18_remediation"]["sarif_fixes"],
            "patch_hunks": drf_prod["v18_remediation"]["patch_hunks"],
            "patch_files": drf_prod["v18_remediation"]["patch_files"],
            "patch_sha256": drf_prod["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": drf_prod["patch_dry_run_ok"],
            "command": "solguard-v18-cli --scan-dir drift-labs/protocol-v2 --exclude-tests --sarif-out drift.sarif.json --emit-patch drift.patch --fail-on none && patch --dry-run -p1 < drift.patch",
            "unified_diff_excerpt": (
                "# Verified real GNU `patch --dry-run -p1` PASS inside isolated read-only Linux sandbox\n"
                "# Repository: drift-labs/protocol-v2 @13e8e9b8 (137 prod files, 152,968 LOC, 1,238.05 ms)\n"
                "# Emitted: 75 OASIS SARIF 2.1.0 results[].fixes[] -> 72 unified-diff hunks across 11 files\n"
                "# Suite 18 Delta: +6 SG-V18-003 candidates (lp_pool.rs, lp_admin.rs, keeper.rs LP accounting)\n"
                f"# Deterministic patch_sha256: {drf_prod['v18_remediation']['patch_sha256']}\n"
                "# Note: Heuristic static audit candidates; protocol may rely on mint-listing allowlists."
            ),
            "sarif_fixes_excerpt": {
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "prodFindings": drf_prod["total_findings"],
                "suite18Delta": {"SG-V18-003": 6},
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
            "id": "v18_vuln_fixture",
            "title": "Suite 18 Vulnerable Token-2022 & Realloc Vault (5/5 SG-V18-001..005 + 5/5 SARIF fixes[])",
            "sarif_sha256": v18_vuln["sarif_sha256"],
            "lsp_sha256": v18_vuln["lsp_sha256"],
            "sarif_rules": v18_vuln["sarif_rules_count"],
            "sarif_results": v18_vuln["sarif_results_count"],
            "sarif_fixes": v18_vuln["v18_remediation"]["sarif_fixes"],
            "lsp_documents": v18_vuln["lsp_documents_count"],
            "lsp_diagnostics": v18_vuln["lsp_diagnostics_count"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "1.8.0", "rulesCount": 82}},
                "sha256": v18_vuln["sarif_sha256"],
                "resultsCount": v18_vuln["sarif_results_count"],
                "fixesCount": v18_vuln["v18_remediation"]["sarif_fixes"],
                "patchHunks": v18_vuln["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": v18_vuln["patch_dry_run_ok"],
                "bySeverity": v18_vuln["by_severity"],
                "sampleResult": {
                    "ruleId": "SG-V18-002",
                    "level": "error",
                    "properties": {
                        "suite": "TOKEN2022_EXTENSIONS_AND_REALLOC",
                        "cwe": "CWE-682",
                        "security-severity": "9.5",
                        "tags": ["security", "solana", "token-2022", "external/cwe/cwe-682"],
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": "fixtures/v18_token2022_extensions_and_realloc/vulnerable_t22_ext_vault/programs/t22_vault/src/instructions/mint_and_fee_ops.rs"
                                },
                                "region": {"startLine": 36, "startColumn": 1},
                            }
                        }
                    ],
                },
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "source": "solguard",
                "sha256": v18_vuln["lsp_sha256"],
                "documentsCount": v18_vuln["lsp_documents_count"],
                "diagnosticsCount": v18_vuln["lsp_diagnostics_count"],
                "sampleDiagnostic": {
                    "range": {"start": {"line": 35, "character": 0}, "end": {"line": 35, "character": 72}},
                    "severity": 1,
                    "code": "SG-V18-002",
                    "source": "solguard",
                    "message": "Token2022TransferFeeActualReceivedMismatch: deposit_t22_with_fee credits pre-fee amount without post-reload balance delta",
                    "data": {"cwe": "CWE-682", "suite": "TOKEN2022_EXTENSIONS_AND_REALLOC"},
                },
            },
        },
        {
            "id": "v18_safe_fixture",
            "title": "Suite 18 Hardened Token-2022 & Realloc Vault (0 Findings / 0 FP Clean Gate)",
            "sarif_sha256": v18_safe["sarif_sha256"],
            "lsp_sha256": v18_safe["lsp_sha256"],
            "sarif_rules": v18_safe["sarif_rules_count"],
            "sarif_results": v18_safe["sarif_results_count"],
            "sarif_fixes": 0,
            "lsp_documents": v18_safe["lsp_documents_count"],
            "lsp_diagnostics": v18_safe["lsp_diagnostics_count"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "1.8.0", "rulesCount": 82}},
                "sha256": v18_safe["sarif_sha256"],
                "resultsCount": 0,
                "fixesCount": 0,
                "status": "CLEAN_GATE_PASS (0 findings across 2 hardened Suite 18 files / 86 LOC)",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "source": "solguard",
                "sha256": v18_safe["lsp_sha256"],
                "documentsCount": 0,
                "diagnosticsCount": 0,
                "diagnosticsByDocument": [],
            },
        },
        {
            "id": "v18_orca_whirlpools",
            "title": "Live Orca Whirlpools (+4 Suite 18 SG-V18-005 .resize(), 31 fixes[] / 28 hunks PASS, -92.62%)",
            "sarif_sha256": wh_prod["sarif_sha256"],
            "lsp_sha256": wh_prod["lsp_sha256"],
            "sarif_rules": wh_prod["sarif_rules_count"],
            "sarif_results": wh_prod["sarif_results_count"],
            "sarif_fixes": wh_prod["v18_remediation"]["sarif_fixes"],
            "lsp_documents": wh_prod["lsp_documents_count"],
            "lsp_diagnostics": wh_prod["lsp_diagnostics_count"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "repository": "orca-so/whirlpools @044d0828",
                "sha256": wh_prod["sarif_sha256"],
                "rulesCount": 82,
                "resultsCount": wh_prod["sarif_results_count"],
                "v18Remediation": wh_prod["v18_remediation"],
                "patchDryRunPass": wh_prod["patch_dry_run_ok"],
                "suite18Breakdown": {"SG-V18-005": 4},
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "repository": "orca-so/whirlpools @044d0828",
                "sha256": wh_prod["lsp_sha256"],
                "documentsCount": wh_prod["lsp_documents_count"],
                "diagnosticsCount": wh_prod["lsp_diagnostics_count"],
                "prodWallMs": wh_prod["wall_ms"],
                "noiseReductionPct": wh["noise_reduction_pct"],
            },
        },
        {
            "id": "v18_drift_v2",
            "title": "Live Drift Protocol v2 (+6 Suite 18 SG-V18-003 LP Accounting, 75 fixes[] / 72 hunks PASS)",
            "sarif_sha256": drf_prod["sarif_sha256"],
            "lsp_sha256": drf_prod["lsp_sha256"],
            "sarif_rules": drf_prod["sarif_rules_count"],
            "sarif_results": drf_prod["sarif_results_count"],
            "sarif_fixes": drf_prod["v18_remediation"]["sarif_fixes"],
            "lsp_documents": drf_prod["lsp_documents_count"],
            "lsp_diagnostics": drf_prod["lsp_diagnostics_count"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "sha256": drf_prod["sarif_sha256"],
                "rulesCount": 82,
                "resultsCount": drf_prod["sarif_results_count"],
                "v18Remediation": drf_prod["v18_remediation"],
                "patchDryRunPass": drf_prod["patch_dry_run_ok"],
                "anchorIdlCrossCheck": drf_prod["anchor_idl_cross_check"],
                "suite18Breakdown": {"SG-V18-003": 6},
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "sha256": drf_prod["lsp_sha256"],
                "documentsCount": drf_prod["lsp_documents_count"],
                "diagnosticsCount": drf_prod["lsp_diagnostics_count"],
                "prodWallMs": drf_prod["wall_ms"],
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
        },
    ]

    ld = sd_bm["legacy_identical_debt_gate"]
    rg = sd_bm["new_suite18_regression_gate"]
    fx = sd_bm["full_remediation_fixed_gate"]
    rg_crit = rg["new_by_severity"]["CRITICAL"]
    rg_high = rg["new_by_severity"]["HIGH"]
    sarif_diff_pr_gate_samples = [
        {
            "id": "legacy_debt",
            "label": "1. Legacy Debt Unchanged (rc=0 PASS)",
            "command": "solguard-v18-cli --sarif-diff base_vuln.sarif head_vuln.sarif --fail-on critical",
            "exit_code": ld["exit_code"],
            "gate_passed": ld["gate_passed"],
            "new_count": ld["new_count"],
            "fixed_count": 0,
            "unchanged_count": ld["unchanged_count"],
            "gate_breaching_new_count": 0,
            "wall_ms": ld["wall_ms"],
            "diff_sha256": ld["diff_sha256"],
            "json_output": {
                "schema": "solguard.v16.sarif_diff_report",
                "gate_fail_on": "CRITICAL",
                "gate_passed": True,
                "exit_code": 0,
                "new_count": 0,
                "fixed_count": 0,
                "unchanged_count": ld["unchanged_count"],
                "gate_breaching_new_count": 0,
                "diff_sha256": ld["diff_sha256"],
                "wall_ms": ld["wall_ms"],
                "verdict": f"PASS -- 0 newly introduced regressions ({ld['unchanged_count']} legacy baseline findings unchanged)",
            },
            "markdown_output": (
                "### SolGuard v1.8.0 Semantic SARIF Diff PR Gate: PASS (exit 0)\n\n"
                "- **Gate Policy**: `--fail-on critical` | **Diff SHA-256**: `" + ld["diff_sha256"][:16] + "...`\n"
                f"- **New Findings**: `0` (`0` gate-breaching) | **Fixed**: `0` | **Unchanged Legacy Debt**: `{ld['unchanged_count']}`\n"
                f"- **Result**: PR approved in `{ld['wall_ms']:.2f} ms` without alert fatigue on pre-existing audit backlog.\n"
            ),
        },
        {
            "id": "suite18_regression",
            "label": "2. Suite 18 Regression Introduced (rc=1 BLOCKED)",
            "command": "solguard-v18-cli --sarif-diff base_safe.sarif head_vuln.sarif --fail-on critical",
            "exit_code": rg["exit_code"],
            "gate_passed": rg["gate_passed"],
            "new_count": rg["new_count"],
            "fixed_count": 0,
            "unchanged_count": 0,
            "gate_breaching_new_count": rg["gate_breaching_new_count"],
            "wall_ms": rg["wall_ms"],
            "diff_sha256": rg["diff_sha256"],
            "json_output": {
                "schema": "solguard.v16.sarif_diff_report",
                "gate_fail_on": "CRITICAL",
                "gate_passed": False,
                "exit_code": 1,
                "new_count": rg["new_count"],
                "new_by_severity": rg["new_by_severity"],
                "gate_breaching_new_count": rg["gate_breaching_new_count"],
                "new_rules": ["SG-V18-001", "SG-V18-002", "SG-V18-003", "SG-V18-004", "SG-V18-005"],
                "diff_sha256": rg["diff_sha256"],
                "wall_ms": rg["wall_ms"],
                "verdict": f"BLOCKED -- {rg['gate_breaching_new_count']} newly introduced CRITICAL Suite 18 regressions exceed --fail-on critical",
            },
            "markdown_output": (
                "### SolGuard v1.8.0 Semantic SARIF Diff PR Gate: BLOCKED (exit 1)\n\n"
                "- **Gate Policy**: `--fail-on critical` | **Diff SHA-256**: `" + rg["diff_sha256"][:16] + "...`\n"
                f"- **New Findings**: `{rg['new_count']}` (`{rg_crit}` CRITICAL / `{rg_high}` HIGH -> **`{rg['gate_breaching_new_count']}` gate-breaching**)\n"
                "- **Blocking CRITICAL Rules**: `SG-V18-001` (PermanentDelegate/Frozen), `SG-V18-002` (TransferFee Delta), `SG-V18-003` (CloseAuth/Confidential), `SG-V18-004` (TransferHook Reentrancy)\n"
                "- **Additional HIGH**: `SG-V18-005` (`AccountInfo::resize()` Rent & Data-Growth Guard)\n"
            ),
        },
        {
            "id": "full_remediation",
            "label": "3. Full Remediation Fixed (rc=0 PASS)",
            "command": "solguard-v18-cli --sarif-diff base_vuln.sarif head_safe.sarif --fail-on any",
            "exit_code": fx["exit_code"],
            "gate_passed": fx["gate_passed"],
            "new_count": fx["new_count"],
            "fixed_count": fx["fixed_count"],
            "unchanged_count": 0,
            "gate_breaching_new_count": 0,
            "wall_ms": fx["wall_ms"],
            "diff_sha256": fx["diff_sha256"],
            "json_output": {
                "schema": "solguard.v16.sarif_diff_report",
                "gate_fail_on": "ANY",
                "gate_passed": True,
                "exit_code": 0,
                "new_count": 0,
                "fixed_count": fx["fixed_count"],
                "unchanged_count": 0,
                "gate_breaching_new_count": 0,
                "diff_sha256": fx["diff_sha256"],
                "wall_ms": fx["wall_ms"],
                "verdict": f"PASS -- all {fx['fixed_count']} Suite 18 findings remediated with 0 new regressions",
            },
            "markdown_output": (
                "### SolGuard v1.8.0 Semantic SARIF Diff PR Gate: PASS (exit 0)\n\n"
                "- **Gate Policy**: `--fail-on any` | **Diff SHA-256**: `" + fx["diff_sha256"][:16] + "...`\n"
                f"- **New Findings**: `0` | **Fixed Findings**: `{fx['fixed_count']}` (`SG-V18-001..005` remediated) | **Unchanged**: `0`\n"
                f"- **Result**: Clean remediation verified in `{fx['wall_ms']:.2f} ms`.\n"
            ),
        },
    ]

    ct = dict(v18_bench["corpus_totals"])
    ct["total_prod_files"] = sum(r["prod_files"] for r in repo_rows)

    out: Dict[str, Any] = {
        "schema": "solguard.v18.pages_workbench_manifest",
        "tool": "SolGuard-CLI",
        "version": "1.8.0",
        "license": "Apache-2.0",
        "competition": "Colosseum Eternal Hackathon (Project #18310)",
        "project_url": "https://colosseum.com/arena/projects/solguard-cli",
        "repository_url": "https://github.com/duongynhi000006-tech/solguard-cli",
        "live_pages_url": "https://duongynhi000006-tech.github.io/solguard-cli/",
        "video_links": {
            "v18_release_demo_url": V18_DEMO_URL,
            "product_demo_150s_url": PRODUCT_DEMO_150S_URL,
            "founder_pitch_115s_url": FOUNDER_PITCH_115S_URL,
        },
        "analyzer_suites": 18,
        "rules_count": 82,
        "pins": {
            "v18_benchmark_json_sha256": PINNED_V18_BENCH_SHA256,
            "v18_analyzer_rs_sha256": PINNED_V18_ANALYZER_RS_SHA256,
            "v18_fixes_rs_sha256": PINNED_V18_FIXES_RS_SHA256,
            "v18_cli_rs_sha256": PINNED_V18_CLI_RS_SHA256,
            "v18_action_yml_sha256": PINNED_V18_ACTION_YML_SHA256,
            "v18_report_md_sha256": PINNED_V18_REPORT_MD_SHA256,
            "v18_verify_py_sha256": PINNED_V18_VERIFY_PY_SHA256,
            "v17_pages_data_json_sha256": PINNED_V17_PAGES_DATA_SHA256,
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
            "cargo_tests_passed": 314,
            "cargo_tests_core": 309,
            "cargo_tests_attest": 5,
            "ts_sdk_tests_passed": 5,
            "sgattest_vectors_total": 47,
            "action_bash_negatives_blocked": 15,
            "external_crates": 0,
            "npm_runtime_deps": 0,
            "forbid_unsafe_code": True,
            "dogfood_attest_findings": dog_v18["total_findings"],
            "dogfood_attest_loc": dog_v18["total_loc"],
            "dogfood_attest_functions": dog_v18["interprocedural"]["functions_indexed"],
            "dogfood_attest_call_edges": dog_v18["interprocedural"]["call_edges"],
            "dogfood_attest_v17_cpi_edges": dog_v18["v17_cpi_graph"]["cpi_call_edges"],
            "dogfood_state_sha256": dog_v18["attestation_140b"]["state_sha256"],
        },
        "self_test": v18_bench["self_test"],
        "corpus_totals": ct,
        "interprocedural_multi_file_fixtures": v18_bench["v14_multi_file_fixtures"],
        "v15_multi_file_fixtures": v18_bench["v15_multi_file_fixtures"],
        "v16_multi_file_fixtures": v18_bench["v16_multi_file_fixtures"],
        "v17_multi_file_fixtures": v18_bench["v17_multi_file_fixtures"],
        "v18_multi_file_fixtures": v18_fx,
        "v18_patch_inspector_samples": v18_patch_inspector_samples,
        "sarif_diff_pr_gate_benchmark": sd_bm,
        "sarif_diff_pr_gate_samples": sarif_diff_pr_gate_samples,
        "sarif_lsp_samples": sarif_lsp_samples,
        "sealevel_summary": {
            "commit": slv["commit"],
            "commit_short": slv["commit_short"],
            "insecure_classes_caught": slv["insecure_categories_detected"],
            "insecure_classes_total": 11,
            "recommended_false_positives": slv["recommended_false_positives"],
            "secure_flagged": 0,
        },
        "repositories": repo_rows,
        "sealevel_matrix": list(v17_pages["sealevel_matrix"]),
        "rules": all_rules,
        "diff_lab": list(v17_pages["diff_lab"]) + SUITE18_DIFF_LAB,
        "attestation_presets": presets,
        "sandbox_methodology": v18_bench["sandbox_methodology"],
        "honest_devnet_disclosure": {
            "devnet_program_deployed": False,
            "live_mainnet_program_deployed": False,
            "ephemeral_devnet_deployer_pubkey": EXPECTED_DEVNET_PUBKEY,
            "note": (
                "All 314/314 offline Cargo tests, 5/5 @solguard/verify TS/ESM tests across 47/47 SGATTEST vectors, "
                "136/136 self-test corpus (100% P/R), 6-repo 1,049-file benchmarks (415 + 10 = 425 prod candidates "
                "in 3.10s, 201 SARIF fixes[] / 177 patch hunks across 73 files with 6/6 patch --dry-run -p1 PASS, "
                "12,305 CPI edges, 8 Drift IDLs), native --sarif-diff PR gate benchmarks, and dogfood "
                "crates/solguard-attest scan (0 findings, 15 fns, 11 call edges, 14 CPI edges, flags=0x01, rule_count=82) "
                "are verified offline. Live Solana Devnet deployment awaits free Devnet SOL faucet funding to "
                "ephemeral pubkey DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm (cluster requestAirdrop returned HTTP 410 Gone; 0 fabricated TX hashes)."
            ),
        },
    }

    ok, errs = verify_workbench_data(out)
    if not ok:
        raise RuntimeError(f"Built v1.8 data failed invariants: {errs}")
    return out


def main(argv: Optional[List[str]] = None) -> int:
    env_err = check_zero_paid_gpu_env()
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="Build or verify SolGuard v1.8.0 GitHub Pages data manifest.")
    parser.add_argument("--verify-only", action="store_true", help="Verify existing docs/data/v18_benchmark_and_vectors.json without writes.")
    parser.add_argument("--v18-stage", type=Path, help="Read-only path to sealed colosseum_solguard_v18_token2022_extensions_and_sarif_fixes_stage.")
    parser.add_argument("--v17-pages-stage", type=Path, help="Read-only path to sealed colosseum_solguard_v17_pages_and_deck_flagship_sync_stage.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path to emit verification summary JSON.")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    if args.out_json:
        try:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
            return 2

    if args.verify_only:
        data = json.loads(DEFAULT_DATA_PATH.read_text(encoding="utf-8"))
        ok, errs = verify_workbench_data(data)
        mjs_sha = sha256_file(DEFAULT_VERIFY_MJS)
        if mjs_sha != PINNED_VERIFY_MJS_SHA256:
            ok = False
            errs.append(f"docs/lib/solguard-verify.mjs SHA-256 mismatch: {mjs_sha}")
        report = {
            "status": "SOLGUARD_V18_PAGES_DATA_VERIFIED" if ok else "VERIFICATION_FAILED",
            "ok": ok,
            "version": data.get("version"),
            "rules": len(data.get("rules", [])),
            "analyzer_suites": data.get("analyzer_suites"),
            "repositories": len(data.get("repositories", [])),
            "attestation_presets": len(data.get("attestation_presets", [])),
            "diff_lab": len(data.get("diff_lab", [])),
            "patch_inspector_samples": len(data.get("v18_patch_inspector_samples", [])),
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

    if not args.v18_stage or not args.v17_pages_stage:
        print("Error: --v18-stage and --v17-pages-stage are required unless --verify-only is set.", file=sys.stderr)
        return 2

    built = build_from_upstream(args.v18_stage, args.v17_pages_stage)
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


if __name__ == "__main__":
    raise SystemExit(main())
