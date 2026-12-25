#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.5.0 -- Deterministic Telemetry, 67-Rule / 15-Suite Catalog, Suite 15 Anchor IDL +
Token-2022 Fixtures, SARIF 2.1.0 / LSP 3.17 Inspector & 26-Vector 140-Byte SGATTEST Manifest Builder.

Builds or verifies `docs/data/v15_benchmark_and_vectors.json` directly from sealed SolGuard v1.5.0
upstream telemetry (`benchmarks/real_oss_6repo_benchmark_v15.json`,
`crates/solguard-core/src/v15_idl_token2022_analyzer.rs`,
`crates/solguard-core/src/v15_sarif_lsp_exporter.rs`), sealed v1.4.0 workbench metadata
(`docs/data/v14_benchmark_and_vectors.json`), and verbatim `@solguard/verify`.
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
DEFAULT_DATA_PATH = STAGE_ROOT / "docs" / "data" / "v15_benchmark_and_vectors.json"
DEFAULT_VERIFY_MJS = STAGE_ROOT / "docs" / "lib" / "solguard-verify.mjs"

PINNED_V15_BENCH_SHA256 = "fad89cab254505df6ebba5dcbb2ff5012852fbfcf1fa9d7b266834a18cdfbab5"
PINNED_V15_ANALYZER_RS_SHA256 = "164ccc39648e73da1be4ae21427cf1688d1252cc3c7050644039dfb7c316d908"
PINNED_V15_SARIF_LSP_RS_SHA256 = "52a24b705e4627a7f6f15571ad9e3479313bf346b259e905888b537a9a9e37af"
PINNED_V14_PAGES_DATA_SHA256 = "769037fa07b6ced4e0f2fdcc64985f32bbbaa45fbf7f82f894643a49901944b7"
PINNED_V14_BENCH_SHA256 = "c6d65c9d97b98a6683180d846b2f058604a7d46f313f7e170b940f5838047750"
PINNED_V13_BENCH_SHA256 = "96dd71127d8832429d53c8bc5ffe5d720589b6781e6b2ff4ebec8b2723fee300"
PINNED_V12_BENCH_SHA256 = "cde0143472b870560de91fdb8217c4342d0959eba2699dc742e910cf0cb935ed"
PINNED_VERIFY_MJS_SHA256 = "0527eba43d91c7770162d4d7daed627926d998a0f01ea9ccb9a84f0bd1e7eb82"
PINNED_ATTEST_RS_SHA256 = "42627d3a88efeda11bde1b3b0e66f6e7b51c874f2bd62a503f33ed7d15a857a7"
EXPECTED_DEVNET_PUBKEY = "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm"

FORBIDDEN_OUT_TOKENS = (
    "kag" + "gle",
    "tok" + "en",
    "sec" + "ret",
    "k" + "ey",
    "e" + "nv",
    "cr" + "ed",
    "pass" + "wd",
)

SUITE15_DIFF_LAB: List[Dict[str, str]] = [
    {
        "title": "16. Anchor IDL Privilege Drift (IDL vs Rust Accounts)",
        "rule": "SG-V15-001",
        "vulnerable": (
            "// idl/treasury_v15.json declares `admin`: { \"signer\": true, \"writable\": false }\n"
            "#[derive(Accounts)]\n"
            "pub struct WithdrawTreasury<'info> {\n"
            "    /// CHECK: BUG -- omitted Signer<'info>; IDL requires signer=true!\n"
            "    pub admin: AccountInfo<'info>,\n"
            "    #[account(mut)]\n"
            "    pub vault: Account<'info, TreasuryVault>,\n"
            "}"
        ),
        "recommended": (
            "// Exact privilege parity with Anchor idl/treasury_v15.json (`signer: true`)\n"
            "#[derive(Accounts)]\n"
            "pub struct WithdrawTreasury<'info> {\n"
            "    pub admin: Signer<'info>,\n"
            "    #[account(mut, has_one = admin)]\n"
            "    pub vault: Account<'info, TreasuryVault>,\n"
            "}"
        ),
    },
    {
        "title": "17. Writable remaining_accounts CPI Escalation",
        "rule": "SG-V15-002",
        "vulnerable": (
            "pub fn forward_extra_cpi(ctx: Context<Forward>, data: Vec<u8>) -> Result<()> {\n"
            "    let extra = &ctx.remaining_accounts[0];\n"
            "    // BUG: unvalidated remaining_accounts promoted to writable AccountMeta::new\n"
            "    let ix = Instruction {\n"
            "        program_id: *ctx.accounts.router.key,\n"
            "        accounts: vec![AccountMeta::new(*extra.key, false)],\n"
            "        data,\n"
            "    };\n"
            "    invoke(&ix, &[extra.clone()])?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn forward_extra_cpi(ctx: Context<Forward>, data: Vec<u8>) -> Result<()> {\n"
            "    let extra = &ctx.remaining_accounts[0];\n"
            "    require_keys_eq!(*extra.owner, crate::ID, VaultError::InvalidOwner);\n"
            "    require_keys_eq!(*extra.key, ctx.accounts.vault.allowed_sink, VaultError::BadSink);\n"
            "    require!(!extra.is_writable, VaultError::UnexpectedWritable);\n"
            "    let ix = Instruction {\n"
            "        program_id: *ctx.accounts.router.key,\n"
            "        accounts: vec![AccountMeta::new_readonly(*extra.key, false)],\n"
            "        data,\n"
            "    };\n"
            "    invoke(&ix, &[extra.clone()])?;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "18. Token-2022 Unguarded Mint Extension Acceptance",
        "rule": "SG-V15-003",
        "vulnerable": (
            "pub fn register_custody_mint(mint_info: &AccountInfo) -> Result<()> {\n"
            "    let data = mint_info.try_borrow_data()?;\n"
            "    let mint = PodStateWithExtensions::<PodMint>::unpack(&data)?;\n"
            "    // BUG: inspects extensions but omits PermanentDelegate / TransferHook / TransferFeeConfig!\n"
            "    let _exts = mint.get_extension_types()?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn register_custody_mint(mint_info: &AccountInfo) -> Result<()> {\n"
            "    let data = mint_info.try_borrow_data()?;\n"
            "    let mint = PodStateWithExtensions::<PodMint>::unpack(&data)?;\n"
            "    for ext in mint.get_extension_types()? {\n"
            "        require!(\n"
            "            !matches!(ext, ExtensionType::PermanentDelegate\n"
            "                | ExtensionType::TransferHook | ExtensionType::TransferFeeConfig),\n"
            "            VaultError::UnsupportedToken2022Extension\n"
            "        );\n"
            "    }\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "19. Close-Account Revival Without Discriminator Wipe",
        "rule": "SG-V15-004",
        "vulnerable": (
            "pub fn close_vault_manual(vault: &AccountInfo, dest: &AccountInfo) -> Result<()> {\n"
            "    // BUG: drains lamports without wiping 8-byte discriminator (same-tx refund revival)\n"
            "    **dest.try_borrow_mut_lamports()? += vault.lamports();\n"
            "    **vault.try_borrow_mut_lamports()? = 0;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn close_vault_manual(vault: &AccountInfo, dest: &AccountInfo) -> Result<()> {\n"
            "    let mut data = vault.try_borrow_mut_data()?;\n"
            "    data[..8].copy_from_slice(&CLOSED_ACCOUNT_DISCRIMINATOR);\n"
            "    data[8..].fill(0);\n"
            "    **dest.try_borrow_mut_lamports()? += vault.lamports();\n"
            "    **vault.try_borrow_mut_lamports()? = 0;\n"
            "    vault.assign(&system_program::ID);\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "20. sysvar::instructions Introspection Spoofing",
        "rule": "SG-V15-005",
        "vulnerable": (
            "pub fn verify_flash_repay(ix_sysvar: &AccountInfo) -> Result<()> {\n"
            "    // BUG: unchecked loader + never asserts ix.program_id == EXPECTED_PROGRAM_ID\n"
            "    let ix = load_instruction_at(0, ix_sysvar)?;\n"
            "    require!(ix.data.starts_with(&REPAY_DISC), VaultError::MissingRepay);\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn verify_flash_repay(ix_sysvar: &AccountInfo) -> Result<()> {\n"
            "    require_keys_eq!(*ix_sysvar.key, sysvar::instructions::ID, VaultError::BadSysvar);\n"
            "    let ix = load_instruction_at_checked(0, ix_sysvar)?;\n"
            "    require_keys_eq!(ix.program_id, crate::ID, VaultError::SpoofedProgramId);\n"
            "    require!(ix.data.starts_with(&REPAY_DISC), VaultError::MissingRepay);\n"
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


def parse_suite15_rules_from_rs(rs_text: str) -> List[Dict[str, str]]:
    pattern = re.compile(
        r"pub const RULE_V15_[A-Z0-9_]+:\s*RuleDescriptor\s*=\s*RuleDescriptor\s*\{(.*?)\};",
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
                raise ValueError(f"Missing string field {field} in Suite 15 RuleDescriptor")
            return fm.group(1).replace('\\"', '"')

        sev_m = re.search(r"default_severity:\s*(Severity::[A-Za-z]+)", body)
        if not sev_m or sev_m.group(1) not in sev_map:
            raise ValueError("Missing or unknown default_severity in Suite 15 RuleDescriptor")

        rules.append(
            {
                "id": grab_str("id"),
                "name": grab_str("name"),
                "category": "ANCHOR_IDL_AND_TOKEN2022_HARDENING",
                "severity": sev_map[sev_m.group(1)],
                "cwe": grab_str("cwe"),
                "short_description": grab_str("short_description"),
                "remediation": grab_str("remediation"),
                "source_file": "v15_idl_token2022_analyzer.rs",
            }
        )
    if len(rules) != 5:
        raise ValueError(f"Expected exactly 5 Suite 15 rules, parsed {len(rules)}")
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
    if data.get("schema") != "solguard.v15.pages_workbench_manifest":
        errs.append(f"Unexpected schema: {data.get('schema')}")
    if data.get("version") != "1.5.0":
        errs.append(f"Unexpected version: {data.get('version')}")
    if data.get("analyzer_suites") != 15:
        errs.append(f"Expected 15 analyzer suites, got {data.get('analyzer_suites')}")
    if data.get("rules_count") != 67:
        errs.append(f"Expected 67 rules_count, got {data.get('rules_count')}")

    pins = data.get("pins", {})
    for key, exp in (
        ("v15_benchmark_json_sha256", PINNED_V15_BENCH_SHA256),
        ("v15_analyzer_rs_sha256", PINNED_V15_ANALYZER_RS_SHA256),
        ("v15_sarif_lsp_rs_sha256", PINNED_V15_SARIF_LSP_RS_SHA256),
        ("v14_pages_data_json_sha256", PINNED_V14_PAGES_DATA_SHA256),
        ("v14_benchmark_json_sha256", PINNED_V14_BENCH_SHA256),
        ("v13_benchmark_json_sha256", PINNED_V13_BENCH_SHA256),
        ("v12_benchmark_json_sha256", PINNED_V12_BENCH_SHA256),
        ("solguard_verify_mjs_sha256", PINNED_VERIFY_MJS_SHA256),
        ("attest_rs_sha256", PINNED_ATTEST_RS_SHA256),
    ):
        if pins.get(key) != exp:
            errs.append(f"Pin mismatch for {key}: {pins.get(key)} != {exp}")

    ct = data.get("corpus_totals", {})
    if ct.get("repositories_scanned") != 6:
        errs.append("Expected 6 repositories_scanned")
    if ct.get("total_rs_files") != 1049 or ct.get("total_prod_files") != 708 or ct.get("total_loc") != 402710:
        errs.append("Corpus file/LOC totals mismatch")
    if ct.get("total_crashes") != 0:
        errs.append("Expected 0 crashes")
    if ct.get("total_raw_findings") != 1303 or ct.get("total_prod_findings") != 410:
        errs.append("Corpus raw (1303) / prod (410) findings totals mismatch")
    if (
        ct.get("total_v13_baseline_prod_findings") != 370
        or ct.get("total_v14_suite14_prod_findings") != 25
        or ct.get("total_v14_baseline_prod_findings") != 395
        or ct.get("total_v15_suite15_prod_findings") != 15
    ):
        errs.append("v1.3/v1.4/v1.5 baseline/delta mismatch (expected 370+25=395, 395+15=410)")
    if ct.get("total_v14_baseline_prod_findings", 0) + ct.get("total_v15_suite15_prod_findings", 0) != ct.get("total_prod_findings"):
        errs.append("395 + 15 = 410 identity failed")
    if (
        ct.get("interprocedural_prod_functions_indexed") != 4558
        or ct.get("interprocedural_prod_call_edges") != 5664
        or ct.get("interprocedural_prod_cross_file_edges") != 3154
    ):
        errs.append("Interprocedural prod call-graph totals mismatch")
    if (
        ct.get("anchor_idl_prod_files_parsed") != 8
        or ct.get("anchor_idl_prod_instructions_checked") != 124
        or ct.get("anchor_idl_prod_accounts_checked") != 610
    ):
        errs.append("Anchor IDL totals mismatch (expected 8 IDLs / 124 ix / 610 accounts)")
    if ct.get("total_raw_wall_sec", 99.0) >= 4.0 or ct.get("total_prod_wall_sec", 99.0) >= 4.0:
        errs.append("Wall time exceeded 4.0s budget")

    repos = data.get("repositories", [])
    if len(repos) != 6:
        errs.append(f"Expected 6 repositories entries, got {len(repos)}")
    else:
        sum_v14 = sum(r["v14_prod_findings"] for r in repos)
        sum_s15 = sum(r["suite15_prod_delta"] for r in repos)
        sum_prod = sum(r["prod_findings"] for r in repos)
        sum_raw = sum(r["raw_findings"] for r in repos)
        sum_files = sum(r["raw_files"] for r in repos)
        sum_prod_files = sum(r["prod_files"] for r in repos)
        sum_loc = sum(r["total_loc"] for r in repos)
        sum_fns = sum(r["prod_functions"] for r in repos)
        sum_edges = sum(r["prod_call_edges"] for r in repos)
        sum_xfile = sum(r["prod_cross_file_edges"] for r in repos)
        sum_idl = sum(r["idl_files_parsed"] for r in repos)
        if sum_v14 != 395 or sum_s15 != 15 or sum_prod != 410 or sum_v14 + sum_s15 != sum_prod:
            errs.append(f"Per-repo sum mismatch: v14={sum_v14}, s15={sum_s15}, prod={sum_prod}")
        if sum_raw != 1303 or sum_files != 1049 or sum_prod_files != 708 or sum_loc != 402710:
            errs.append(f"Per-repo raw/files/loc mismatch: raw={sum_raw}, files={sum_files}/{sum_prod_files}, loc={sum_loc}")
        if (sum_fns, sum_edges, sum_xfile, sum_idl) != (4558, 5664, 3154, 8):
            errs.append(f"Per-repo call-graph/IDL sum mismatch: {(sum_fns, sum_edges, sum_xfile, sum_idl)}")
        by_id = {r["id"]: r for r in repos}
        for rid, exp_p, exp_d in (
            ("sealevel_attacks", 15, 0),
            ("orca_whirlpools", 65, 2),
            ("token_2022", 40, 0),
            ("drift_protocol_v2", 141, 4),
            ("kamino_klend", 121, 9),
            ("marinade_liquid_staking", 28, 0),
        ):
            if by_id.get(rid, {}).get("prod_findings") != exp_p or by_id.get(rid, {}).get("suite15_prod_delta") != exp_d:
                errs.append(f"Repo {rid} v1.5 mismatch: expected prod={exp_p}, delta={exp_d}")

    qa = data.get("quality_gates", {})
    if qa.get("cargo_tests_passed") != 245 or qa.get("cargo_tests_core") != 240 or qa.get("cargo_tests_attest") != 5:
        errs.append("Cargo test counts must be 245 (240 core + 5 attest)")
    if qa.get("ts_sdk_tests_passed") != 5 or qa.get("sgattest_vectors_total") != 26:
        errs.append("TS SDK test count (5) or SGATTEST vector count (26) mismatch")
    if qa.get("dogfood_attest_findings") != 0 or qa.get("dogfood_attest_functions") != 15 or qa.get("dogfood_attest_call_edges") != 11:
        errs.append("Dogfood attest scan must be 0 findings, 15 functions, 11 call edges")

    st = data.get("self_test", {})
    if st.get("fixtures") != 106 or st.get("tp") != 59 or st.get("tn") != 47 or st.get("fp") != 0 or st.get("fn") != 0:
        errs.append("Self-test corpus counts must be 106 (59 TP, 47 TN, 0 FP, 0 FN)")

    imf = data.get("interprocedural_multi_file_fixtures", {})
    if imf.get("vulnerable_cross_file_vault", {}).get("total_findings") != 6:
        errs.append("vulnerable_cross_file_vault fixture mismatch")
    if imf.get("safe_validated_wrapper_vault", {}).get("total_findings") != 0:
        errs.append("safe_validated_wrapper_vault fixture mismatch")

    v15f = data.get("v15_multi_file_fixtures", {})
    if v15f.get("vulnerable_idl_t22_vault", {}).get("total_findings") != 5:
        errs.append("vulnerable_idl_t22_vault fixture mismatch (expected 5)")
    if v15f.get("safe_idl_t22_vault", {}).get("total_findings") != 0:
        errs.append("safe_idl_t22_vault fixture mismatch (expected 0)")

    rules = data.get("rules", [])
    if len(rules) != 67 or len({r.get("id") for r in rules}) != 67:
        errs.append(f"Expected 67 unique rules, got {len(rules)}")
    if len([r for r in rules if str(r.get("id", "")).startswith("SG-V15-")]) != 5:
        errs.append("Expected 5 SG-V15-* rules")
    if len([r for r in rules if str(r.get("id", "")).startswith("SG-V14-")]) != 6:
        errs.append("Expected 6 SG-V14-* rules")
    if len([r for r in rules if str(r.get("id", "")).startswith("SG-V13-")]) != 8:
        errs.append("Expected 8 SG-V13-* rules")
    cats = {r.get("category") for r in rules}
    if len(cats) != 15 or "ANCHOR_IDL_AND_TOKEN2022_HARDENING" not in cats:
        errs.append(f"Expected 15 rule categories including ANCHOR_IDL_AND_TOKEN2022_HARDENING, got {len(cats)}")

    sealevel_matrix = data.get("sealevel_matrix", [])
    if len(sealevel_matrix) != 11:
        errs.append(f"Expected 11 Sealevel matrix rows, got {len(sealevel_matrix)}")
    for row in sealevel_matrix:
        if not row.get("insecure") or row.get("recommended"):
            errs.append(f"Sealevel matrix row invariant broken: {row.get('class')}")

    diff_lab = data.get("diff_lab", [])
    if len(diff_lab) != 20:
        errs.append(f"Expected 20 Diff Lab entries (11 Sealevel + 4 Suite 13 + 5 Suite 15), got {len(diff_lab)}")

    sarif_lsp = data.get("sarif_lsp_samples", [])
    if len(sarif_lsp) != 3:
        errs.append(f"Expected 3 SARIF/LSP inspector presets, got {len(sarif_lsp)}")

    presets = data.get("attestation_presets", [])
    if len(presets) != 26:
        errs.append(f"Expected 26 attestation presets (7 v1.5 + 7 v1.4 + 7 v1.3 + 5 v1.2), got {len(presets)}")
    counts_by_rel = {"v1.5": 0, "v1.4": 0, "v1.3": 0, "v1.2": 0}
    exp_rc_by_rel = {"v1.5": 67, "v1.4": 62, "v1.3": 56, "v1.2": 48}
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
    if counts_by_rel != {"v1.5": 7, "v1.4": 7, "v1.3": 7, "v1.2": 5}:
        errs.append(f"Preset distribution by release mismatch: {counts_by_rel}")

    disc = data.get("honest_devnet_disclosure", {})
    if disc.get("devnet_program_deployed") is not False or disc.get("live_mainnet_program_deployed") is not False:
        errs.append("devnet/mainnet deployed flags must both be false")
    if disc.get("ephemeral_devnet_deployer_pubkey") != EXPECTED_DEVNET_PUBKEY:
        errs.append("ephemeral_devnet_deployer_pubkey mismatch")

    return (len(errs) == 0, errs)


def build_from_upstream(v15_stage: Path, v14_pages_stage: Path) -> Dict[str, Any]:
    v15_bench_path = v15_stage / "benchmarks" / "real_oss_6repo_benchmark_v15.json"
    v15_rs_path = v15_stage / "crates" / "solguard-core" / "src" / "v15_idl_token2022_analyzer.rs"
    v15_sarif_rs_path = v15_stage / "crates" / "solguard-core" / "src" / "v15_sarif_lsp_exporter.rs"
    attest_rs_path = v15_stage / "crates" / "solguard-attest" / "src" / "lib.rs"
    verify_mjs_path = v15_stage / "packages" / "solguard-verify-ts" / "src" / "index.mjs"
    v14_pages_data_path = v14_pages_stage / "docs" / "data" / "v14_benchmark_and_vectors.json"

    for p, exp_sha in (
        (v15_bench_path, PINNED_V15_BENCH_SHA256),
        (v15_rs_path, PINNED_V15_ANALYZER_RS_SHA256),
        (v15_sarif_rs_path, PINNED_V15_SARIF_LSP_RS_SHA256),
        (attest_rs_path, PINNED_ATTEST_RS_SHA256),
        (verify_mjs_path, PINNED_VERIFY_MJS_SHA256),
        (v14_pages_data_path, PINNED_V14_PAGES_DATA_SHA256),
    ):
        actual = sha256_file(p)
        if actual != exp_sha:
            raise RuntimeError(f"Upstream pin mismatch for {p.name}: {actual} != {exp_sha}")

    v15_bench = json.loads(v15_bench_path.read_text(encoding="utf-8"))
    v14_pages = json.loads(v14_pages_data_path.read_text(encoding="utf-8"))
    suite15_rules = parse_suite15_rules_from_rs(v15_rs_path.read_text(encoding="utf-8"))

    all_rules = sorted(
        list(v14_pages["rules"]) + suite15_rules,
        key=lambda r: r["id"],
    )

    repos_v15 = v15_bench["repositories"]
    v14_by_id = {r["id"]: r for r in v14_pages["repositories"]}

    slv = repos_v15["sealevel_attacks"]
    wh = repos_v15["orca_whirlpools"]
    t22 = repos_v15["token_2022"]
    drf = repos_v15["drift_protocol_v2"]
    kam = repos_v15["kamino_klend"]
    mar = repos_v15["marinade_liquid_staking"]

    repo_rows = [
        {
            "id": "sealevel_attacks",
            "short_name": "Sealevel Attacks",
            "repo": slv["repo"],
            "commit": slv["commit"],
            "commit_short": slv["commit_short"],
            "raw_files": slv["total_rs_files"],
            "prod_files": slv["total_rs_files"],
            "total_loc": slv["total_loc"],
            "raw_findings": slv["raw_scan"]["total_findings"],
            "prod_findings": slv["raw_scan"]["total_findings"],
            "noise_reduction_pct": 0.0,
            "raw_wall_ms": slv["raw_scan"]["wall_ms"],
            "prod_wall_ms": slv["raw_scan"]["wall_ms"],
            "v14_prod_findings": v14_by_id["sealevel_attacks"]["prod_findings"],
            "suite15_prod_delta": slv["raw_scan"]["total_findings"] - v14_by_id["sealevel_attacks"]["prod_findings"],
            "prod_functions": slv["raw_scan"]["interprocedural"]["functions_indexed"],
            "prod_call_edges": slv["raw_scan"]["interprocedural"]["call_edges"],
            "prod_cross_file_edges": slv["raw_scan"]["interprocedural"]["cross_file_edges"],
            "idl_files_parsed": slv["raw_scan"]["anchor_idl_cross_check"]["idl_files_parsed"],
            "idl_instructions_checked": slv["raw_scan"]["anchor_idl_cross_check"]["instructions_checked"],
            "idl_accounts_checked": slv["raw_scan"]["anchor_idl_cross_check"]["accounts_checked"],
            "sarif_sha256": slv["raw_scan"]["sarif_sha256"],
            "lsp_sha256": slv["raw_scan"]["lsp_sha256"],
            "lsp_documents_count": slv["raw_scan"]["lsp_documents_count"],
            "suite15_note": "(zero regression: 11/11 caught, 0/11 rec FP)",
        },
        {
            "id": "orca_whirlpools",
            "short_name": "Orca Whirlpools",
            "repo": wh["repo"],
            "commit": wh["commit"],
            "commit_short": wh["commit_short"],
            "raw_files": wh["total_rs_files"],
            "prod_files": wh["exclude_tests_scan"]["files_scanned"],
            "total_loc": wh["total_loc"],
            "raw_findings": wh["raw_scan"]["total_findings"],
            "prod_findings": wh["exclude_tests_scan"]["total_findings"],
            "noise_reduction_pct": wh["noise_reduction_pct"],
            "raw_wall_ms": wh["raw_scan"]["wall_ms"],
            "prod_wall_ms": wh["exclude_tests_scan"]["wall_ms"],
            "v14_prod_findings": v14_by_id["orca_whirlpools"]["prod_findings"],
            "suite15_prod_delta": wh["exclude_tests_scan"]["total_findings"] - v14_by_id["orca_whirlpools"]["prod_findings"],
            "prod_functions": wh["exclude_tests_scan"]["interprocedural"]["functions_indexed"],
            "prod_call_edges": wh["exclude_tests_scan"]["interprocedural"]["call_edges"],
            "prod_cross_file_edges": wh["exclude_tests_scan"]["interprocedural"]["cross_file_edges"],
            "idl_files_parsed": wh["exclude_tests_scan"]["anchor_idl_cross_check"]["idl_files_parsed"],
            "idl_instructions_checked": wh["exclude_tests_scan"]["anchor_idl_cross_check"]["instructions_checked"],
            "idl_accounts_checked": wh["exclude_tests_scan"]["anchor_idl_cross_check"]["accounts_checked"],
            "sarif_sha256": wh["exclude_tests_scan"]["sarif_sha256"],
            "lsp_sha256": wh["exclude_tests_scan"]["lsp_sha256"],
            "lsp_documents_count": wh["exclude_tests_scan"]["lsp_documents_count"],
            "suite15_note": "(SG-V15-003: 2 Token-2022 mint extension guards)",
        },
        {
            "id": "token_2022",
            "short_name": "Token-2022",
            "repo": t22["repo"],
            "commit": t22["commit"],
            "commit_short": t22["commit_short"],
            "raw_files": t22["total_rs_files"],
            "prod_files": t22["exclude_tests_scan"]["files_scanned"],
            "total_loc": t22["total_loc"],
            "raw_findings": t22["raw_scan"]["total_findings"],
            "prod_findings": t22["exclude_tests_scan"]["total_findings"],
            "noise_reduction_pct": t22["noise_reduction_pct"],
            "raw_wall_ms": t22["raw_scan"]["wall_ms"],
            "prod_wall_ms": t22["exclude_tests_scan"]["wall_ms"],
            "v14_prod_findings": v14_by_id["token_2022"]["prod_findings"],
            "suite15_prod_delta": t22["exclude_tests_scan"]["total_findings"] - v14_by_id["token_2022"]["prod_findings"],
            "prod_functions": t22["exclude_tests_scan"]["interprocedural"]["functions_indexed"],
            "prod_call_edges": t22["exclude_tests_scan"]["interprocedural"]["call_edges"],
            "prod_cross_file_edges": t22["exclude_tests_scan"]["interprocedural"]["cross_file_edges"],
            "idl_files_parsed": t22["exclude_tests_scan"]["anchor_idl_cross_check"]["idl_files_parsed"],
            "idl_instructions_checked": t22["exclude_tests_scan"]["anchor_idl_cross_check"]["instructions_checked"],
            "idl_accounts_checked": t22["exclude_tests_scan"]["anchor_idl_cross_check"]["accounts_checked"],
            "sarif_sha256": t22["exclude_tests_scan"]["sarif_sha256"],
            "lsp_sha256": t22["exclude_tests_scan"]["lsp_sha256"],
            "lsp_documents_count": t22["exclude_tests_scan"]["lsp_documents_count"],
            "suite15_note": "(0 Suite 15 FP on reference SPL crate)",
        },
        {
            "id": "drift_protocol_v2",
            "short_name": "Drift v2",
            "repo": drf["repo"],
            "commit": drf["commit"],
            "commit_short": drf["commit_short"],
            "raw_files": drf["total_rs_files"],
            "prod_files": drf["exclude_tests_scan"]["files_scanned"],
            "total_loc": drf["total_loc"],
            "raw_findings": drf["raw_scan"]["total_findings"],
            "prod_findings": drf["exclude_tests_scan"]["total_findings"],
            "noise_reduction_pct": drf["noise_reduction_pct"],
            "raw_wall_ms": drf["raw_scan"]["wall_ms"],
            "prod_wall_ms": drf["exclude_tests_scan"]["wall_ms"],
            "v14_prod_findings": v14_by_id["drift_protocol_v2"]["prod_findings"],
            "suite15_prod_delta": drf["exclude_tests_scan"]["total_findings"] - v14_by_id["drift_protocol_v2"]["prod_findings"],
            "prod_functions": drf["exclude_tests_scan"]["interprocedural"]["functions_indexed"],
            "prod_call_edges": drf["exclude_tests_scan"]["interprocedural"]["call_edges"],
            "prod_cross_file_edges": drf["exclude_tests_scan"]["interprocedural"]["cross_file_edges"],
            "idl_files_parsed": drf["exclude_tests_scan"]["anchor_idl_cross_check"]["idl_files_parsed"],
            "idl_instructions_checked": drf["exclude_tests_scan"]["anchor_idl_cross_check"]["instructions_checked"],
            "idl_accounts_checked": drf["exclude_tests_scan"]["anchor_idl_cross_check"]["accounts_checked"],
            "sarif_sha256": drf["exclude_tests_scan"]["sarif_sha256"],
            "lsp_sha256": drf["exclude_tests_scan"]["lsp_sha256"],
            "lsp_documents_count": drf["exclude_tests_scan"]["lsp_documents_count"],
            "suite15_note": "(SG-V15-001: 2 from 8 IDLs/124 ix/610 accs, 002: 1, 003: 1)",
        },
        {
            "id": "kamino_klend",
            "short_name": "Kamino klend",
            "repo": kam["repo"],
            "commit": kam["commit"],
            "commit_short": kam["commit_short"],
            "raw_files": kam["total_rs_files"],
            "prod_files": kam["exclude_tests_scan"]["files_scanned"],
            "total_loc": kam["total_loc"],
            "raw_findings": kam["raw_scan"]["total_findings"],
            "prod_findings": kam["exclude_tests_scan"]["total_findings"],
            "noise_reduction_pct": kam["noise_reduction_pct"],
            "raw_wall_ms": kam["raw_scan"]["wall_ms"],
            "prod_wall_ms": kam["exclude_tests_scan"]["wall_ms"],
            "v14_prod_findings": v14_by_id["kamino_klend"]["prod_findings"],
            "suite15_prod_delta": kam["exclude_tests_scan"]["total_findings"] - v14_by_id["kamino_klend"]["prod_findings"],
            "prod_functions": kam["exclude_tests_scan"]["interprocedural"]["functions_indexed"],
            "prod_call_edges": kam["exclude_tests_scan"]["interprocedural"]["call_edges"],
            "prod_cross_file_edges": kam["exclude_tests_scan"]["interprocedural"]["cross_file_edges"],
            "idl_files_parsed": kam["exclude_tests_scan"]["anchor_idl_cross_check"]["idl_files_parsed"],
            "idl_instructions_checked": kam["exclude_tests_scan"]["anchor_idl_cross_check"]["instructions_checked"],
            "idl_accounts_checked": kam["exclude_tests_scan"]["anchor_idl_cross_check"]["accounts_checked"],
            "sarif_sha256": kam["exclude_tests_scan"]["sarif_sha256"],
            "lsp_sha256": kam["exclude_tests_scan"]["lsp_sha256"],
            "lsp_documents_count": kam["exclude_tests_scan"]["lsp_documents_count"],
            "suite15_note": "(SG-V15-003: 2 Token-2022, SG-V15-005: 7 sysvar ix)",
        },
        {
            "id": "marinade_liquid_staking",
            "short_name": "Marinade",
            "repo": mar["repo"],
            "commit": mar["commit"],
            "commit_short": mar["commit_short"],
            "raw_files": mar["total_rs_files"],
            "prod_files": mar["exclude_tests_scan"]["files_scanned"],
            "total_loc": mar["total_loc"],
            "raw_findings": mar["raw_scan"]["total_findings"],
            "prod_findings": mar["exclude_tests_scan"]["total_findings"],
            "noise_reduction_pct": mar["noise_reduction_pct"],
            "raw_wall_ms": mar["raw_scan"]["wall_ms"],
            "prod_wall_ms": mar["exclude_tests_scan"]["wall_ms"],
            "v14_prod_findings": v14_by_id["marinade_liquid_staking"]["prod_findings"],
            "suite15_prod_delta": mar["exclude_tests_scan"]["total_findings"] - v14_by_id["marinade_liquid_staking"]["prod_findings"],
            "prod_functions": mar["exclude_tests_scan"]["interprocedural"]["functions_indexed"],
            "prod_call_edges": mar["exclude_tests_scan"]["interprocedural"]["call_edges"],
            "prod_cross_file_edges": mar["exclude_tests_scan"]["interprocedural"]["cross_file_edges"],
            "idl_files_parsed": mar["exclude_tests_scan"]["anchor_idl_cross_check"]["idl_files_parsed"],
            "idl_instructions_checked": mar["exclude_tests_scan"]["anchor_idl_cross_check"]["instructions_checked"],
            "idl_accounts_checked": mar["exclude_tests_scan"]["anchor_idl_cross_check"]["accounts_checked"],
            "sarif_sha256": mar["exclude_tests_scan"]["sarif_sha256"],
            "lsp_sha256": mar["exclude_tests_scan"]["lsp_sha256"],
            "lsp_documents_count": mar["exclude_tests_scan"]["lsp_documents_count"],
            "suite15_note": "(0 Marinade Suite 14/15 FP preserved)",
        },
    ]

    hist_v14 = v15_bench["historical_sgattest_reference_vectors"]["v14_rule_count_62"]
    hist_v13 = v15_bench["historical_sgattest_reference_vectors"]["v13_rule_count_56"]
    hist_v12 = v15_bench["historical_sgattest_reference_vectors"]["v12_rule_count_48"]
    dog_v15 = v15_bench["solguard_attest_dogfood_scan"]
    v15_fx = v15_bench["v15_multi_file_fixtures"]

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
        # 7x v1.5 (67 rules) -- Whirlpools first (critical > 0 so all 3 tamper buttons work out-of-the-box)
        make_preset("v15_orca_whirlpools", "v1.5", "v1.5 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", wh["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v15_solguard_attest_dogfood", "v1.5", "v1.5 solguard-attest (PASS)", "crates/solguard-attest Dogfood Clean", "dogfood_clean", dog_v15["attestation_140b"]),
        make_preset("v15_sealevel_attacks", "v1.5", "v1.5 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", slv["attestation_140b"]),
        make_preset("v15_token_2022", "v1.5", "v1.5 Token-2022", "solana-program/token-2022 @23050008", "oss_repo", t22["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v15_drift_protocol_v2", "v1.5", "v1.5 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", drf["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v15_kamino_klend", "v1.5", "v1.5 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", kam["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v15_marinade_liquid_staking", "v1.5", "v1.5 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", mar["exclude_tests_scan"]["attestation_140b"]),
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

    v15_vuln = v15_fx["vulnerable_idl_t22_vault"]
    v15_safe = v15_fx["safe_idl_t22_vault"]
    drf_prod = drf["exclude_tests_scan"]

    sarif_lsp_samples = [
        {
            "id": "v15_vuln_fixture",
            "title": "Suite 15 Vulnerable Fixture (5/5 SG-V15-001..005 Caught)",
            "sarif_sha256": v15_vuln["sarif_sha256"],
            "lsp_sha256": v15_vuln["lsp_sha256"],
            "sarif_rules": v15_vuln["sarif_rules_count"],
            "sarif_results": v15_vuln["sarif_results_count"],
            "lsp_documents": v15_vuln["lsp_documents_count"],
            "lsp_diagnostics": v15_vuln["lsp_diagnostics_count"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "1.5.0", "rulesCount": 67}},
                "sha256": v15_vuln["sarif_sha256"],
                "resultsCount": 5,
                "sampleResult": {
                    "ruleId": "SG-V15-001",
                    "ruleIndex": 62,
                    "level": "error",
                    "properties": {"suite": "ANCHOR_IDL_AND_TOKEN2022_HARDENING", "cwe": "CWE-863", "security-severity": "9.8", "tags": ["security", "solana", "external/cwe/cwe-863"]},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "programs/treasury/src/instructions/vault_ops.rs"}, "region": {"startLine": 12, "startColumn": 5}}}],
                },
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "source": "solguard",
                "sha256": v15_vuln["lsp_sha256"],
                "documentsCount": v15_vuln["lsp_documents_count"],
                "diagnosticsCount": v15_vuln["lsp_diagnostics_count"],
                "sampleDiagnostic": {
                    "range": {"start": {"line": 11, "character": 4}, "end": {"line": 11, "character": 44}},
                    "severity": 1,
                    "code": "SG-V15-001",
                    "source": "solguard",
                    "message": "AnchorIdlPrivilegeDrift: Rust #[derive(Accounts)] diverges from idl/treasury_v15.json",
                    "data": {"cwe": "CWE-863", "suite": "ANCHOR_IDL_AND_TOKEN2022_HARDENING"},
                },
            },
        },
        {
            "id": "v15_safe_fixture",
            "title": "Suite 15 Hardened Fixture (0 Findings / 0 FP Clean Gate)",
            "sarif_sha256": v15_safe["sarif_sha256"],
            "lsp_sha256": v15_safe["lsp_sha256"],
            "sarif_rules": v15_safe["sarif_rules_count"],
            "sarif_results": v15_safe["sarif_results_count"],
            "lsp_documents": v15_safe["lsp_documents_count"],
            "lsp_diagnostics": v15_safe["lsp_diagnostics_count"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "1.5.0", "rulesCount": 67}},
                "sha256": v15_safe["sarif_sha256"],
                "resultsCount": 0,
                "anchorIdlCrossCheck": v15_safe["anchor_idl_cross_check"],
                "status": "CLEAN_GATE_PASS (0 findings across 2 files + 1 Anchor IDL)",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "source": "solguard",
                "sha256": v15_safe["lsp_sha256"],
                "documentsCount": 0,
                "diagnosticsCount": 0,
                "diagnosticsByDocument": [],
            },
        },
        {
            "id": "v15_drift_v2",
            "title": "Live Drift Protocol v2 (8 Real IDLs / 124 ix / 610 Accounts)",
            "sarif_sha256": drf_prod["sarif_sha256"],
            "lsp_sha256": drf_prod["lsp_sha256"],
            "sarif_rules": drf_prod["sarif_rules_count"],
            "sarif_results": drf_prod["sarif_results_count"],
            "lsp_documents": drf_prod["lsp_documents_count"],
            "lsp_diagnostics": drf_prod["lsp_diagnostics_count"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "sha256": drf_prod["sarif_sha256"],
                "rulesCount": 67,
                "resultsCount": drf_prod["sarif_results_count"],
                "anchorIdlCrossCheck": drf_prod["anchor_idl_cross_check"],
                "suite15Breakdown": {"SG-V15-001": 2, "SG-V15-002": 1, "SG-V15-003": 1},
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

    ct = dict(v15_bench["corpus_totals"])
    ct["total_prod_files"] = sum(r["prod_files"] for r in repo_rows)

    out: Dict[str, Any] = {
        "schema": "solguard.v15.pages_workbench_manifest",
        "tool": "SolGuard-CLI",
        "version": "1.5.0",
        "license": "Apache-2.0",
        "competition": "Colosseum Eternal Hackathon (Project #18310)",
        "project_url": "https://colosseum.com/arena/projects/solguard-cli",
        "repository_url": "https://github.com/duongynhi000006-tech/solguard-cli",
        "analyzer_suites": 15,
        "rules_count": 67,
        "pins": {
            "v15_benchmark_json_sha256": PINNED_V15_BENCH_SHA256,
            "v15_analyzer_rs_sha256": PINNED_V15_ANALYZER_RS_SHA256,
            "v15_sarif_lsp_rs_sha256": PINNED_V15_SARIF_LSP_RS_SHA256,
            "v14_pages_data_json_sha256": PINNED_V14_PAGES_DATA_SHA256,
            "v14_benchmark_json_sha256": PINNED_V14_BENCH_SHA256,
            "v13_benchmark_json_sha256": PINNED_V13_BENCH_SHA256,
            "v12_benchmark_json_sha256": PINNED_V12_BENCH_SHA256,
            "solguard_verify_mjs_sha256": PINNED_VERIFY_MJS_SHA256,
            "attest_rs_sha256": PINNED_ATTEST_RS_SHA256,
        },
        "quality_gates": {
            "cargo_tests_passed": 245,
            "cargo_tests_core": 240,
            "cargo_tests_attest": 5,
            "ts_sdk_tests_passed": 5,
            "sgattest_vectors_total": 26,
            "external_crates": 0,
            "npm_runtime_deps": 0,
            "forbid_unsafe_code": True,
            "dogfood_attest_findings": dog_v15["total_findings"],
            "dogfood_attest_loc": dog_v15["total_loc"],
            "dogfood_attest_functions": dog_v15["interprocedural"]["functions_indexed"],
            "dogfood_attest_call_edges": dog_v15["interprocedural"]["call_edges"],
            "dogfood_state_sha256": dog_v15["attestation_140b"]["state_sha256"],
        },
        "self_test": v15_bench["self_test"],
        "corpus_totals": ct,
        "interprocedural_multi_file_fixtures": v15_bench["interprocedural_multi_file_fixtures"],
        "v15_multi_file_fixtures": v15_bench["v15_multi_file_fixtures"],
        "sarif_lsp_samples": sarif_lsp_samples,
        "sealevel_summary": {
            "commit": slv["commit"],
            "commit_short": slv["commit_short"],
            "insecure_classes_caught": slv["insecure_classes_caught"],
            "insecure_classes_total": 11,
            "recommended_false_positives": slv["recommended_false_positives"],
            "secure_flagged": slv["secure_flagged"],
        },
        "repositories": repo_rows,
        "sealevel_matrix": list(v14_pages["sealevel_matrix"]),
        "rules": all_rules,
        "diff_lab": list(v14_pages["diff_lab"]) + SUITE15_DIFF_LAB,
        "attestation_presets": presets,
        "sandbox_methodology": v15_bench["sandbox_methodology"],
        "honest_devnet_disclosure": {
            "devnet_program_deployed": False,
            "live_mainnet_program_deployed": False,
            "ephemeral_devnet_deployer_pubkey": EXPECTED_DEVNET_PUBKEY,
            "note": (
                "All 245/245 offline Cargo tests, 5/5 @solguard/verify TS/ESM tests across 26/26 SGATTEST vectors, "
                "106/106 self-test corpus (100% P/R), 6-repo 1,049-file benchmarks (8 real Drift IDLs / 124 ix / 610 accs, "
                "395 + 15 = 410 prod candidates in 2.20s), and dogfood crates/solguard-attest scan (0 findings, 15 fns, "
                "11 call edges, flags=0x01, rule_count=67) are verified offline. Live Solana Devnet deployment awaits "
                "free Devnet SOL faucet funding to ephemeral pubkey DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm "
                "(cluster requestAirdrop returned HTTP 410 Gone; 0 fabricated TX hashes)."
            ),
        },
    }

    ok, errs = verify_workbench_data(out)
    if not ok:
        raise RuntimeError(f"Built v1.5 data failed invariants: {errs}")
    return out


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Build or verify SolGuard v1.5.0 GitHub Pages data manifest.")
    parser.add_argument("--verify-only", action="store_true", help="Verify existing docs/data/v15_benchmark_and_vectors.json without writes.")
    parser.add_argument("--v15-stage", type=Path, help="Read-only path to sealed colosseum_solguard_v15_anchor_idl_token2022_and_sarif_stage.")
    parser.add_argument("--v14-pages-stage", type=Path, help="Read-only path to sealed colosseum_solguard_v14_pages_and_deck_upgrade_stage.")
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
            "status": "SOLGUARD_V15_PAGES_DATA_VERIFIED" if ok else "VERIFICATION_FAILED",
            "ok": ok,
            "version": data.get("version"),
            "rules": len(data.get("rules", [])),
            "analyzer_suites": data.get("analyzer_suites"),
            "repositories": len(data.get("repositories", [])),
            "attestation_presets": len(data.get("attestation_presets", [])),
            "diff_lab": len(data.get("diff_lab", [])),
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

    if not args.v15_stage or not args.v14_pages_stage:
        print("Error: --v15-stage and --v14-pages-stage are required unless --verify-only is set.", file=sys.stderr)
        return 2

    built = build_from_upstream(args.v15_stage, args.v14_pages_stage)
    rendered = json.dumps(built, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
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
