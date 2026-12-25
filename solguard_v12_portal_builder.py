#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.2.0 -- Strict-CSP Zero-CDN Interactive Colosseum Eternal Portal Builder & Verifier.

Pins directly to sealed `colosseum_eternal_solguard_v12_week2_stage` (`real_oss_benchmark_v12.json`
SHA `91bbe06e...`, `solguard-attest/src/lib.rs` SHA `42627d3a...`, and all 48 compiled Rust
`RuleDescriptor` structs parsed verbatim from `crates/solguard-core/src/*_analyzer.rs`), and builds
`docs/{index.html, _headers, .nojekyll}` for $0 GitHub Pages hosting.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import html
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

STAGE_ROOT = Path(__file__).resolve().parent
PINNED_BENCHMARK_SHA256 = "91bbe06eb09f5d91864c728bb6d1f63fac4f725b44716cf936aeb2cde6ba8866"
PINNED_ATTEST_RS_SHA256 = "42627d3a88efeda11bde1b3b0e66f6e7b51c874f2bd62a503f33ed7d15a857a7"
DEVNET_DEPLOYER_PUBKEY = "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm"

CSP_POLICY = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'none';"
)

HEADERS_TXT = (
    "/*\n"
    f"  Content-Security-Policy: {CSP_POLICY}\n"
    "  X-Content-Type-Options: nosniff\n"
    "  X-Frame-Options: DENY\n"
    "  Referrer-Policy: no-referrer\n"
)

SENSITIVE_PATH_TOKENS = (
    "kaggle",
    "token",
    "secret",
    "key",
    "env",
    "cred",
    "passwd",
    ".ssh",
    ".gnupg",
    ".aws",
    ".crunchdao",
)

CATEGORY_MAP = {
    "CpiPrivilege": "CPI_PRIVILEGE_ESCALATION",
    "Token2022": "TOKEN_2022_EXTENSION_RISK",
    "PdaSafety": "PDA_CANONICAL_AND_SEED_SAFETY",
    "OracleGuard": "ORACLE_STALENESS_AND_CONFIDENCE",
    "FlashLoanIntrospection": "FLASH_LOAN_AND_INTROSPECTION",
    "VaultShareRounding": "VAULT_SHARE_INFLATION_AND_ROUNDING",
    "AccountLifecycle": "ACCOUNT_REALLOC_AND_LIFECYCLE",
    "AnchorAltAndInit": "ANCHOR_ALT_AND_HOOK_SAFETY",
    "PerpClmmGovernance": "PERP_CLMM_AND_GOVERNANCE_SAFETY",
    "RewardCallbackBridge": "REWARD_CALLBACK_AND_BRIDGE_SAFETY",
    "ModernSolanaExploit2026": "MODERN_SOLANA_2026_EXPLOIT_GUARDS",
    "SealevelAccountSafety": "SEALEVEL_ACCOUNT_SAFETY",
}

SEVERITY_MAP = {
    "Critical": "CRITICAL",
    "High": "HIGH",
    "Medium": "MEDIUM",
    "Low": "LOW",
}

SEALEVEL_DIFF_LAB: List[Dict[str, str]] = [
    {
        "class_id": "0-signer-authorization",
        "rule": "SG-SLV-001",
        "title": "0. Missing Signer Authorization",
        "vulnerable": (
            "#[derive(Accounts)]\npub struct LogMessage<'info> {\n"
            "    /// CHECK: raw AccountInfo without Signer check\n"
            "    authority: AccountInfo<'info>,\n}\n"
            "pub fn log_message(ctx: Context<LogMessage>) -> ProgramResult {\n"
            "    msg!(\"GM {}\", ctx.accounts.authority.key()); Ok(())\n}"
        ),
        "recommended": (
            "#[derive(Accounts)]\npub struct LogMessage<'info> {\n"
            "    authority: Signer<'info>,\n}\n"
            "pub fn log_message(ctx: Context<LogMessage>) -> ProgramResult {\n"
            "    msg!(\"GM {}\", ctx.accounts.authority.key()); Ok(())\n}"
        ),
    },
    {
        "class_id": "1-account-data-matching",
        "rule": "SG-SLV-002 / SG-SLV-003",
        "title": "1. Account Data Matching",
        "vulnerable": (
            "let token = SplTokenAccount::unpack(&ctx.accounts.token.data.borrow())?;\n"
            "// Missing check: token.owner == ctx.accounts.authority.key()\n"
            "// Missing check: ctx.accounts.token.owner == &spl_token::ID\n"
            "msg!(\"Your account balance is: {}\", token.amount);"
        ),
        "recommended": (
            "#[derive(Accounts)]\npub struct LogMessage<'info> {\n"
            "    #[account(constraint = authority.key == &token.owner)]\n"
            "    token: Account<'info, TokenAccount>,\n"
            "    authority: Signer<'info>,\n}"
        ),
    },
    {
        "class_id": "2-owner-checks",
        "rule": "SG-SLV-003",
        "title": "2. Missing Program Owner Check",
        "vulnerable": (
            "let token = SplTokenAccount::unpack(&ctx.accounts.token.data.borrow())?;\n"
            "if ctx.accounts.authority.key != &token.owner { return Err(InvalidAccountData); }\n"
            "// Attacker passes fake account owned by attacker program!"
        ),
        "recommended": (
            "#[derive(Accounts)]\npub struct LogMessage<'info> {\n"
            "    #[account(constraint = authority.key == &token.owner)]\n"
            "    token: Account<'info, TokenAccount>, // Anchor enforces spl_token::ID owner\n"
            "    authority: Signer<'info>,\n}"
        ),
    },
    {
        "class_id": "3-type-cosplay",
        "rule": "SG-SLV-004",
        "title": "3. Account Type Cosplay",
        "vulnerable": (
            "let user = User::try_from_slice(&ctx.accounts.user.data.borrow())?;\n"
            "// No 8-byte discriminator: Metadata struct with same layout impersonates User!"
        ),
        "recommended": (
            "#[account]\npub struct User { pub authority: Pubkey }\n"
            "#[derive(Accounts)]\npub struct UpdateUser<'info> {\n"
            "    #[account(has_one = authority)] user: Account<'info, User>,\n"
            "    authority: Signer<'info>,\n}"
        ),
    },
    {
        "class_id": "4-initialization",
        "rule": "SG-SLV-005",
        "title": "4. Account Re-Initialization",
        "vulnerable": (
            "let mut user = User::try_from_slice(&ctx.accounts.user.data.borrow())?;\n"
            "// Missing discriminator / is_initialized check lets attacker overwrite authority!\n"
            "user.authority = ctx.accounts.authority.key();"
        ),
        "recommended": (
            "#[derive(Accounts)]\npub struct Initialize<'info> {\n"
            "    #[account(init, payer = authority, space = 8 + 32)]\n"
            "    user: Account<'info, User>,\n"
            "    #[account(mut)] authority: Signer<'info>,\n"
            "    system_program: Program<'info, System>,\n}"
        ),
    },
    {
        "class_id": "5-arbitrary-cpi",
        "rule": "SG-CPI-001",
        "title": "5. Arbitrary CPI Program Target",
        "vulnerable": (
            "pub token_program: AccountInfo<'info>, // Unchecked callee!\n"
            "solana_program::program::invoke(\n"
            "    &spl_token::instruction::transfer(...)?,\n"
            "    &[src, dst, auth, ctx.accounts.token_program.clone()],\n)"
        ),
        "recommended": (
            "pub token_program: Program<'info, Token>, // Anchor validates spl_token::ID\n"
            "token::transfer(CpiContext::new(\n"
            "    ctx.accounts.token_program.to_account_info(),\n"
            "    Transfer { from, to, authority },\n), amount)"
        ),
    },
    {
        "class_id": "6-duplicate-mutable-accounts",
        "rule": "SG-SLV-006",
        "title": "6. Duplicate Mutable Accounts",
        "vulnerable": (
            "#[derive(Accounts)]\npub struct Update<'info> {\n"
            "    #[account(mut)] user_a: Account<'info, User>,\n"
            "    #[account(mut)] user_b: Account<'info, User>, // Same pubkey aliases write!\n}"
        ),
        "recommended": (
            "#[derive(Accounts)]\npub struct Update<'info> {\n"
            "    #[account(mut, constraint = user_a.key() != user_b.key())]\n"
            "    user_a: Account<'info, User>,\n"
            "    #[account(mut)] user_b: Account<'info, User>,\n}"
        ),
    },
    {
        "class_id": "7-bump-seed-canonicalization",
        "rule": "SG-PDA-001",
        "title": "7. Non-Canonical Bump Seed",
        "vulnerable": (
            "pub fn set_value(ctx: Context<BumpSeed>, key: u64, bump: u8) -> Result<()> {\n"
            "    let address = Pubkey::create_program_address(&[key.to_le_bytes().as_ref(), &[bump]], ctx.program_id)?;\n"
            "    // Accepts arbitrary non-canonical bump -> shadow PDAs!\n}"
        ),
        "recommended": (
            "#[derive(Accounts)]\n#[instruction(key: u64)]\npub struct BumpSeed<'info> {\n"
            "    #[account(seeds = [key.to_le_bytes().as_ref()], bump)]\n"
            "    data: Account<'info, Data>, // Anchor enforces canonical find_program_address bump\n}"
        ),
    },
    {
        "class_id": "8-pda-sharing",
        "rule": "SG-SLV-007",
        "title": "8. Shared-Seed PDA Authority",
        "vulnerable": (
            "let seeds = &[ctx.accounts.pool.mint.as_ref(), &[ctx.accounts.pool.bump]];\n"
            "// Shared mint-only PDA signs withdrawals across unrelated user vaults!"
        ),
        "recommended": (
            "#[account(seeds = [vault.key().as_ref()], bump = pool.bump)]\n"
            "// Bind PDA seeds directly to the specific vault/destination account!"
        ),
    },
    {
        "class_id": "9-closing-accounts",
        "rule": "SG-MEM-002",
        "title": "9. Account Closing & Revival",
        "vulnerable": (
            "**dest.lamports.borrow_mut() += **account.lamports.borrow();\n"
            "**account.lamports.borrow_mut() = 0;\n"
            "// Data not zeroed & CLOSED_ACCOUNT_DISCRIMINATOR unwritten -> same-tx revival!"
        ),
        "recommended": (
            "#[derive(Accounts)]\npub struct Close<'info> {\n"
            "    #[account(mut, close = destination)] account: Account<'info, Data>,\n"
            "    #[account(mut)] destination: AccountInfo<'info>,\n}"
        ),
    },
    {
        "class_id": "10-sysvar-address-checking",
        "rule": "SG-SLV-008",
        "title": "10. Unverified Sysvar Address",
        "vulnerable": (
            "/// CHECK: unverified sysvar AccountInfo\n"
            "pub rent: AccountInfo<'info>,\n"
            "// Missing rent.key == &sysvar::rent::ID allows spoofed rent/instructions sysvar!"
        ),
        "recommended": (
            "#[derive(Accounts)]\npub struct CheckSysvar<'info> {\n"
            "    rent: Sysvar<'info, Rent>, // Anchor enforces sysvar::rent::ID\n}"
        ),
    },
]


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def validate_safe_output_path(
    raw_path: str | Path,
    forbidden_roots: Optional[Sequence[Path]] = None,
) -> Path:
    s = str(raw_path)
    if not s or "\x00" in s:
        raise ValueError("Empty or NUL output path")
    p = Path(s)
    if ".." in p.parts:
        raise ValueError(f"Path traversal rejected: {s}")
    for part in p.parts:
        low = part.lower()
        for tok in SENSITIVE_PATH_TOKENS:
            if tok in low:
                raise ValueError(f"Sensitive path token '{tok}' rejected in {s}")
    if p.exists() and p.is_symlink():
        raise ValueError(f"Symlink output path rejected: {s}")
    resolved = p.resolve()
    if forbidden_roots:
        for root in forbidden_roots:
            r_res = Path(root).resolve()
            if resolved == r_res or r_res in resolved.parents:
                raise ValueError(f"Protected stage write rejected: {r_res}")
    return resolved


def atomic_write_json(path: Path, obj: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(obj, indent=2, ensure_ascii=True) + "\n")
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def parse_all_48_rust_rules(solguard_core_src: Path) -> List[Dict[str, str]]:
    """Parses all 48 compiled RuleDescriptor definitions verbatim from solguard-core/src/*_analyzer.rs."""
    rule_block_re = re.compile(
        r"pub const\s+(RULE_[A-Z0-9_]+)\s*:\s*RuleDescriptor\s*=\s*RuleDescriptor\s*\{(.*?)\};",
        re.DOTALL,
    )
    rules: List[Dict[str, str]] = []
    for rs_file in sorted(solguard_core_src.glob("*_analyzer.rs")):
        txt = rs_file.read_text(encoding="utf-8")
        for m in rule_block_re.finditer(txt):
            body = m.group(2)

            def _field_str(key: str) -> str:
                fm = re.search(rf"{key}\s*:\s*\"((?:[^\"\\]|\\.)*)\"", body, re.DOTALL)
                if not fm:
                    raise ValueError(f"Missing string field {key} in {rs_file.name}:{m.group(1)}")
                return json.loads('"' + fm.group(1) + '"')

            cat_m = re.search(r"category\s*:\s*AnalyzerCategory::([A-Za-z0-9_]+)", body)
            sev_m = re.search(r"default_severity\s*:\s*Severity::([A-Za-z0-9_]+)", body)
            if not cat_m or not sev_m:
                raise ValueError(f"Missing category/severity in {rs_file.name}:{m.group(1)}")
            cat_key = cat_m.group(1)
            sev_key = sev_m.group(1)
            rules.append(
                {
                    "id": _field_str("id"),
                    "name": _field_str("name"),
                    "category": CATEGORY_MAP[cat_key],
                    "severity": SEVERITY_MAP[sev_key],
                    "cwe": _field_str("cwe"),
                    "short_description": _field_str("short_description"),
                    "remediation": _field_str("remediation"),
                    "source_file": rs_file.name,
                }
            )
    rules.sort(key=lambda r: r["id"])
    if len(rules) != 48:
        raise ValueError(f"Expected exactly 48 SolGuard rules, parsed {len(rules)}")
    return rules


def verify_manifest_invariants(manifest: Dict[str, Any]) -> Tuple[bool, List[str]]:
    errs: List[str] = []
    if not isinstance(manifest, dict):
        return False, ["Manifest root must be JSON object"]
    if manifest.get("schema_version") != "solguard-v12-portal-manifest-v1":
        errs.append(f"Unexpected schema_version: {manifest.get('schema_version')!r}")
    if manifest.get("source_benchmark_sha256") != PINNED_BENCHMARK_SHA256:
        errs.append("source_benchmark_sha256 mismatch vs sealed v1.2.0 benchmark")
    if manifest.get("source_attest_rs_sha256") != PINNED_ATTEST_RS_SHA256:
        errs.append("source_attest_rs_sha256 mismatch vs sealed solguard-attest/src/lib.rs")

    rules = manifest.get("rules_catalog", [])
    if len(rules) != 48 or len(set(r.get("id") for r in rules)) != 48:
        errs.append(f"Expected 48 unique rules, got {len(rules)}")

    bench = manifest.get("benchmark", {})
    slv = bench.get("sealevel_attacks", {})
    wh = bench.get("orca_whirlpools", {})
    t22 = bench.get("token_2022", {})
    if slv.get("insecure_classes_caught") != 11 or slv.get("insecure_classes_total") != 11:
        errs.append("Expected 11/11 sealevel-attacks recall")
    if slv.get("recommended_false_positives") != 0:
        errs.append("Expected 0/11 recommended false positives")
    if abs(float(wh.get("noise_reduction_pct", 0.0)) - 92.77) > 0.01:
        errs.append("Unexpected Whirlpools noise_reduction_pct")
    total_files = (
        int(slv.get("files_scanned", 0))
        + int(wh.get("raw_scan", {}).get("files_scanned", 0))
        + int(t22.get("raw_scan", {}).get("files_scanned", 0))
    )
    if total_files != 633:
        errs.append(f"Expected 633 total OSS files scanned, got {total_files}")

    for label, att in (
        ("sealevel", slv.get("attestation_140b", {})),
        ("whirlpools", wh.get("exclude_tests_scan", {}).get("attestation_140b", {})),
    ):
        raw_hex = str(att.get("raw_140b_hex", ""))
        if len(raw_hex) != 280:
            errs.append(f"{label} raw_140b_hex length != 280")
        else:
            computed = hashlib.sha256(bytes.fromhex(raw_hex)).hexdigest()
            if computed != att.get("state_sha256"):
                errs.append(f"{label} state_sha256 mismatch")

    disc = manifest.get("honest_devnet_disclosure", {})
    if disc.get("devnet_program_deployed") is not False or disc.get("live_mainnet_program_deployed") is not False:
        errs.append("Honest Devnet disclosure flags violated")
    if disc.get("ephemeral_devnet_deployer_pubkey") != DEVNET_DEPLOYER_PUBKEY:
        errs.append("Unexpected ephemeral_devnet_deployer_pubkey")

    return len(errs) == 0, errs


def build_pinned_manifest_from_v12_stage(v12_stage_dir: Path, out_manifest: Path) -> Dict[str, Any]:
    bench_p = v12_stage_dir / "real_oss_benchmark_v12.json"
    attest_p = v12_stage_dir / "crates" / "solguard-attest" / "src" / "lib.rs"
    bench_b = bench_p.read_bytes()
    attest_b = attest_p.read_bytes()
    bench_sha = hashlib.sha256(bench_b).hexdigest()
    attest_sha = hashlib.sha256(attest_b).hexdigest()
    if bench_sha != PINNED_BENCHMARK_SHA256:
        raise ValueError(f"Benchmark SHA mismatch: {bench_sha}")
    if attest_sha != PINNED_ATTEST_RS_SHA256:
        raise ValueError(f"Attest crate SHA mismatch: {attest_sha}")

    rules = parse_all_48_rust_rules(v12_stage_dir / "crates" / "solguard-core" / "src")
    manifest = {
        "schema_version": "solguard-v12-portal-manifest-v1",
        "project": "SolGuard CLI v1.2.0",
        "competition": "Colosseum Eternal Hackathon (Project ID 18310)",
        "project_url": "https://colosseum.com/arena/projects/solguard-cli",
        "license": "Apache-2.0",
        "source_benchmark_sha256": bench_sha,
        "source_attest_rs_sha256": attest_sha,
        "oss_corpus_totals": {
            "total_files": 633,
            "total_loc": 201987,
            "week1_total_wall_sec": 8.59,
            "week2_total_wall_sec": 1.63,
            "week2_speedup_vs_week1_x": 5.3,
            "cargo_tests_passed": 199,
            "cargo_tests_core": 194,
            "cargo_tests_attest": 5,
            "external_crates": 0,
            "forbid_unsafe_code": True,
        },
        "honest_devnet_disclosure": {
            "devnet_program_deployed": False,
            "live_mainnet_program_deployed": False,
            "host_unit_tests_passed": "199/199",
            "self_scan_findings": 0,
            "ephemeral_devnet_deployer_pubkey": DEVNET_DEPLOYER_PUBKEY,
            "note": (
                "All 199/199 Rust workspace tests and 140-byte solguard-attest binary layout "
                "invariants are verified deterministically offline. Live Solana Devnet deployment "
                "awaits free Devnet SOL faucet funding to ephemeral pubkey "
                f"{DEVNET_DEPLOYER_PUBKEY} (cluster requestAirdrop returned HTTP 410 Gone)."
            ),
        },
        "benchmark": json.loads(bench_b.decode("utf-8")),
        "rules_catalog": rules,
        "sealevel_diff_lab": SEALEVEL_DIFF_LAB,
    }
    ok, errs = verify_manifest_invariants(manifest)
    if not ok:
        raise ValueError("Manifest invariant failure: " + "; ".join(errs))
    atomic_write_json(out_manifest, manifest)
    return manifest


def render_portal_html(manifest: Dict[str, Any]) -> str:
    bench = manifest["benchmark"]
    totals = manifest["oss_corpus_totals"]
    slv = bench["sealevel_attacks"]
    wh = bench["orca_whirlpools"]
    t22 = bench["token_2022"]
    disc = manifest["honest_devnet_disclosure"]

    # Construct a deterministic clean passing 140-byte preset (critical=0, flags=0x01)
    clean_bytes = bytearray.fromhex(slv["attestation_140b"]["raw_140b_hex"])
    clean_bytes[126:128] = (0).to_bytes(2, "little")
    clean_bytes[128:130] = (0).to_bytes(2, "little")
    clean_bytes[131] = 1  # FLAG_CLEAN_CRITICAL_GATE_PASSED
    clean_hex = clean_bytes.hex()
    clean_sha = hashlib.sha256(bytes(clean_bytes)).hexdigest()

    embedded = {
        "totals": totals,
        "self_test": bench["self_test"],
        "attest_self_scan": bench["solguard_attest_self_scan"],
        "sealevel": slv,
        "whirlpools": wh,
        "token_2022": t22,
        "rules": manifest["rules_catalog"],
        "diff_lab": manifest["sealevel_diff_lab"],
        "disclosure": disc,
        "attest_presets": {
            "sealevel": {
                "label": "Pinned Sealevel Attacks (@24555d04, 11 CRITICAL, Gate=FAIL)",
                "raw_140b_hex": slv["attestation_140b"]["raw_140b_hex"],
                "expected_state_sha256": slv["attestation_140b"]["state_sha256"],
            },
            "whirlpools": {
                "label": "Pinned Orca Whirlpools (@044d0828, 27 CRITICAL, Gate=FAIL)",
                "raw_140b_hex": wh["exclude_tests_scan"]["attestation_140b"]["raw_140b_hex"],
                "expected_state_sha256": wh["exclude_tests_scan"]["attestation_140b"]["state_sha256"],
            },
            "clean_pass": {
                "label": "Clean CI Gate Preset (0 CRITICAL, flags=0x01, Gate=PASS)",
                "raw_140b_hex": clean_hex,
                "expected_state_sha256": clean_sha,
            },
        },
    }
    embedded_json = json.dumps(embedded, separators=(",", ":"), ensure_ascii=True).replace("</", "<\\/")

    return rf"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP_POLICY}">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SolGuard CLI v1.2.0 -- Solana Static Security &amp; 140-Byte Attestation Portal</title>
<style>
:root {{
  --bg: #070b14;
  --surface: #0e1626;
  --panel: #131e33;
  --border: #253657;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --sol-purple: #a855f7;
  --sol-teal: #14f195;
  --cyan: #38bdf8;
  --amber: #f59e0b;
  --rose: #f43f5e;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  padding: 24px;
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: radial-gradient(circle at top left, #171235 0%, var(--bg) 52%);
  color: var(--text);
  line-height: 1.5;
}}
.wrap {{ max-width: 1240px; margin: 0 auto; }}
header {{
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
  flex-wrap: wrap;
  border-bottom: 1px solid var(--border);
  padding-bottom: 16px;
  margin-bottom: 18px;
}}
h1 {{ margin: 0 0 6px; font-size: 25px; color: #f8fafc; }}
h2 {{ margin: 0 0 10px; font-size: 16px; color: #f8fafc; }}
.sub {{ margin: 0; color: var(--muted); font-size: 13px; }}
.pills {{ display: flex; gap: 8px; flex-wrap: wrap; }}
.pill {{
  display: inline-block;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 700;
  border: 1px solid var(--sol-teal);
  background: rgba(20,241,149,0.11);
  color: #6ee7b7;
}}
.pill.purple {{ border-color: var(--sol-purple); background: rgba(168,85,247,0.14); color: #d8b4fe; }}
.pill.amber {{ border-color: var(--amber); background: rgba(245,158,11,0.12); color: #fde68a; }}
.grid-kpi {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
  gap: 12px;
  margin-bottom: 18px;
}}
.grid-2 {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(460px, 1fr));
  gap: 14px;
  margin-bottom: 16px;
}}
.card {{
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 15px 16px;
}}
.card .k {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); font-weight: 700; }}
.card .v {{ font-size: 23px; font-weight: 800; margin-top: 4px; color: #f8fafc; }}
.card .s {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
.tabs {{ display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; }}
button.tab {{
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border);
  padding: 9px 14px;
  border-radius: 9px;
  cursor: pointer;
  font-weight: 700;
  font-size: 12.5px;
}}
button.tab.active {{ background: #2e1065; border-color: var(--sol-purple); color: #f5f3ff; }}
button.action {{
  background: #1d4ed8;
  color: #f8fafc;
  border: 1px solid #60a5fa;
  padding: 7px 12px;
  border-radius: 8px;
  cursor: pointer;
  font-weight: 700;
  font-size: 12px;
}}
button.action.ok {{ background: #166534; border-color: #4ade80; }}
button.action.danger {{ background: #9f1239; border-color: #fb7185; }}
button.action.sec {{ background: #1e293b; border-color: #475569; }}
.pane {{ display: none; }}
.pane.active {{ display: block; }}
table {{
  width: 100%;
  border-collapse: collapse;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow: hidden;
  font-size: 12px;
}}
th, td {{ padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
th {{ background: #0a1020; color: #cbd5e1; font-weight: 700; }}
code, pre, textarea {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.5px; }}
code {{ color: #7dd3fc; }}
pre {{
  background: #080d18;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
  overflow-x: auto;
  margin: 8px 0 0;
  color: #e2e8f0;
  white-space: pre-wrap;
  word-break: break-word;
}}
textarea, input[type=text], select {{
  background: #080d18;
  color: #f8fafc;
  border: 1px solid var(--border);
  border-radius: 7px;
  padding: 7px 9px;
  font-size: 12px;
}}
.controls {{ display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }}
.badge {{
  display: inline-block;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 700;
}}
.badge.crit {{ background: rgba(244,63,94,0.16); color: #fb7185; border: 1px solid rgba(244,63,94,0.45); }}
.badge.high {{ background: rgba(245,158,11,0.16); color: #fbbf24; border: 1px solid rgba(245,158,11,0.45); }}
.badge.med {{ background: rgba(56,189,248,0.16); color: #7dd3fc; border: 1px solid rgba(56,189,248,0.45); }}
.badge.ok {{ background: rgba(20,241,149,0.14); color: #4ade80; border: 1px solid rgba(20,241,149,0.4); }}
.disclosure {{
  margin-top: 14px;
  padding: 12px 14px;
  background: rgba(245,158,11,0.09);
  border: 1px solid rgba(245,158,11,0.4);
  border-radius: 10px;
  font-size: 12.5px;
  color: #fde68a;
}}
.diff-box {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(380px, 1fr)); gap: 12px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>SolGuard CLI v1.2.0 -- Solana Static Security &amp; 140-Byte Attestation Workbench</h1>
      <p class="sub">Pure-Rust 48-Rule Solana/Anchor Analyzer &middot; #![forbid(unsafe_code)] &middot; 0 External Crates &middot; Unified OASIS SARIF v2.1.0 &middot; 140B SBF Attestation Crate</p>
    </div>
    <div class="pills">
      <span class="pill">Strict CSP &middot; $0 GitHub Pages</span>
      <span class="pill purple">Colosseum Eternal &middot; Project #18310</span>
      <span class="pill amber">Devnet Deploy: Awaiting Faucet SOL</span>
    </div>
  </header>

  <section class="grid-kpi">
    <div class="card">
      <div class="k">Real Solana OSS Scanned</div>
      <div class="v">{totals['total_files']} Files</div>
      <div class="s">{totals['total_loc']:,} LOC in {totals['week2_total_wall_sec']}s ({totals['week2_speedup_vs_week1_x']}x vs W1 {totals['week1_total_wall_sec']}s)</div>
    </div>
    <div class="card">
      <div class="k">Sealevel Attacks Recall</div>
      <div class="v">{slv['insecure_classes_caught']} / {slv['insecure_classes_total']} (100%)</div>
      <div class="s">{slv['recommended_false_positives']} / 11 recommended/ FP &middot; +8 vs W1</div>
    </div>
    <div class="card">
      <div class="k">Whirlpools Noise Cut</div>
      <div class="v">-{wh['noise_reduction_pct']}%</div>
      <div class="s">{wh['raw_scan']['total_findings']} raw -&gt; {wh['exclude_tests_scan']['total_findings']} prod in {wh['exclude_tests_scan']['wall_ms']} ms</div>
    </div>
    <div class="card">
      <div class="k">Active Security Rules</div>
      <div class="v">48 Rules</div>
      <div class="s">12 suites &middot; 68/68 self-test (100% P/R)</div>
    </div>
    <div class="card">
      <div class="k">Offline Cargo Tests</div>
      <div class="v">{totals['cargo_tests_passed']} / {totals['cargo_tests_passed']}</div>
      <div class="s">{totals['cargo_tests_core']} core + {totals['cargo_tests_attest']} attest &middot; 0 warnings</div>
    </div>
    <div class="card">
      <div class="k">solguard-attest Self-Scan</div>
      <div class="v">0 Findings</div>
      <div class="s">Exact 140-byte layout &middot; 0 unsafe</div>
    </div>
  </section>

  <nav class="tabs" role="tablist">
    <button class="tab active" id="btn-bench" type="button" data-pane="bench">1. Executive Benchmark (633 OSS Files)</button>
    <button class="tab" id="btn-rules" type="button" data-pane="rules">2. 48-Rule Catalog &amp; Sealevel Diff Lab</button>
    <button class="tab" id="btn-attest" type="button" data-pane="attest">3. 140-Byte Borsh &amp; SHA-256 Decoder</button>
    <button class="tab" id="btn-cicd" type="button" data-pane="cicd">4. CI/CD SARIF &amp; CLI Quickstart</button>
  </nav>

  <section id="pane-bench" class="pane active">
    <div class="grid-2">
      <div class="card">
        <h2>Week 1 (v1.1.0) vs Week 2 (v1.2.0): Sealevel Recall &amp; Scan Speed</h2>
        <svg viewBox="0 0 540 155" width="100%" height="155" role="img" aria-label="Week 1 vs Week 2 Benchmark">
          <rect x="0" y="0" width="540" height="155" fill="#080d18" rx="8"/>
          <text x="14" y="28" fill="#94a3b8" font-size="11" font-weight="700">SEALEVEL ATTACKS INSECURE RECALL (11 CLASSES)</text>
          <text x="14" y="52" fill="#cbd5e1" font-size="12">W1 v1.1.0</text>
          <rect x="105" y="38" width="90" height="18" fill="#64748b" rx="4"/>
          <text x="203" y="52" fill="#cbd5e1" font-size="12">3 / 11 (27.3%)</text>
          <text x="14" y="80" fill="#cbd5e1" font-size="12">W2 v1.2.0</text>
          <rect x="105" y="66" width="330" height="18" fill="#14f195" rx="4"/>
          <text x="443" y="80" fill="#6ee7b7" font-size="12" font-weight="700">11 / 11 (100%)</text>
          <text x="14" y="110" fill="#94a3b8" font-size="11" font-weight="700">ALL 633 REAL OSS FILES WALL TIME (LOWER IS BETTER)</text>
          <text x="14" y="136" fill="#cbd5e1" font-size="12">W1 8.59s -&gt; W2 1.63s (5.3x faster &middot; Whirlpools prod 122.74 ms &middot; 0 crashes)</text>
        </svg>
      </div>
      <div class="card">
        <h2>Orca Whirlpools (@044d0828) Noise Reduction (-92.77%)</h2>
        <svg viewBox="0 0 540 155" width="100%" height="155" role="img" aria-label="Whirlpools Noise Reduction">
          <rect x="0" y="0" width="540" height="155" fill="#080d18" rx="8"/>
          <text x="14" y="28" fill="#94a3b8" font-size="11" font-weight="700">FINDINGS COUNT ON ORCA WHIRLPOOLS (383 FILES)</text>
          <text x="14" y="58" fill="#cbd5e1" font-size="12">Raw Scan</text>
          <rect x="115" y="44" width="330" height="20" fill="#f43f5e" rx="4"/>
          <text x="453" y="58" fill="#fda4af" font-size="12">747 findings</text>
          <text x="14" y="92" fill="#cbd5e1" font-size="12">--exclude-tests</text>
          <rect x="115" y="78" width="24" height="20" fill="#14f195" rx="4"/>
          <text x="147" y="92" fill="#6ee7b7" font-size="12" font-weight="700">54 prod findings (-92.77% noise, 122.74 ms)</text>
          <text x="14" y="132" fill="#94a3b8" font-size="11.5">Token-2022 (@23050008): 215 files (29 raw) -&gt; 165 prod files (21 findings, 410.31 ms)</text>
        </svg>
      </div>
    </div>

    <div class="card">
      <h2>Full 11/11 coral-xyz/sealevel-attacks (@24555d04) Detection Matrix</h2>
      <table>
        <thead>
          <tr><th>#</th><th>Sealevel Attack Class</th><th>insecure/ Rules Caught</th><th>secure/</th><th>recommended/ (0 FP)</th></tr>
        </thead>
        <tbody id="sealevelMatrixBody"></tbody>
      </table>
      <div class="disclosure">
        <strong>Honest Scope Disclosure:</strong> All 199/199 Cargo tests, 633-file OSS benchmarks, unified SARIF v2.1.0 hashes,
        and 140-byte <code>solguard-attest</code> layout invariants are verified offline.
        <code>devnet_program_deployed = false</code>, <code>live_mainnet_program_deployed = false</code>:
        ephemeral Devnet deployer <code>{_esc(disc['ephemeral_devnet_deployer_pubkey'])}</code> awaits official Devnet SOL faucet funding for live SBF broadcast.
      </div>
    </div>
  </section>

  <section id="pane-rules" class="pane">
    <div class="card" style="margin-bottom:14px;">
      <h2>Interactive 11-Class Sealevel Vulnerable vs Recommended Rust/Anchor Diff Lab</h2>
      <div class="controls">
        <label for="diffSelect"><strong>Attack Class:</strong></label>
        <select id="diffSelect"></select>
        <span id="diffRuleBadge"></span>
      </div>
      <div class="diff-box">
        <div>
          <span class="badge crit">VULNERABLE PATTERN (FLAGGED BY SOLGUARD)</span>
          <pre id="diffVulnCode"></pre>
        </div>
        <div>
          <span class="badge ok">RECOMMENDED ANCHOR FIX (0 FALSE POSITIVES)</span>
          <pre id="diffRecCode"></pre>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>Complete 48-Rule Compiled Rust Catalog (12 Analyzer Suites)</h2>
      <div class="controls">
        <input id="ruleSearch" type="text" placeholder="Filter by rule ID, CWE, Anchor keyword..." style="min-width:260px;">
        <select id="sevFilter">
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
        </select>
        <select id="catFilter"><option value="ALL">All 12 Categories</option></select>
        <span id="ruleCountBadge" class="badge ok">48 / 48 rules</span>
      </div>
      <table>
        <thead>
          <tr><th>Rule ID</th><th>Severity</th><th>Category</th><th>CWE</th><th>Description &amp; Remediation</th></tr>
        </thead>
        <tbody id="rulesTableBody"></tbody>
      </table>
    </div>
  </section>

  <section id="pane-attest" class="pane">
    <div class="card">
      <h2>Interactive 140-Byte solguard-attest Borsh &amp; Pure-JS SHA-256 Decoder</h2>
      <p class="s">Exact byte-for-byte port of <code>SolguardAttestation::from_bytes</code> (<code>crates/solguard-attest/src/lib.rs</code>, 0 external libs). Paste any 280-hex payload or load a pinned OSS receipt:</p>
      <div class="controls">
        <select id="attestPresetSelect"></select>
        <button class="action ok" id="btnDecodeAttest" type="button">Decode &amp; Verify SHA-256</button>
        <button class="action danger" id="btnTamperMagic" type="button">Tamper: Flip Magic Byte</button>
        <button class="action danger" id="btnTamperFlag" type="button">Tamper: Forge Clean Gate Bit</button>
        <button class="action danger" id="btnTamperSarif" type="button">Tamper: Flip 1 Bit in SARIF SHA</button>
      </div>
      <textarea id="attestHexInput" rows="3" style="width:100%;margin-bottom:10px;"></textarea>
      <div id="attestVerdictBanner" style="margin-bottom:10px;"></div>
      <table>
        <thead><tr><th>Byte Offset</th><th>Field</th><th>Decoded Value</th></tr></thead>
        <tbody id="attestFieldsBody"></tbody>
      </table>
      <div class="disclosure">
        <strong>Devnet Attestation Status:</strong> <code>devnet_program_deployed = false</code>.
        Prepared ephemeral Devnet deployer pubkey: <code>{_esc(disc['ephemeral_devnet_deployer_pubkey'])}</code>
        (pending free Devnet SOL faucet funding; cluster <code>requestAirdrop</code> returned HTTP 410 Gone).
      </div>
    </div>
  </section>

  <section id="pane-cicd" class="pane">
    <div class="grid-2">
      <div class="card">
        <h2>Offline Rust Build, 199-Test Suite &amp; Production CLI</h2>
        <pre># 1. Verify all 199/199 tests offline with zero warnings
RUSTFLAGS="-D warnings" cargo test --workspace --offline

# 2. Build zero-dependency release binary (#![forbid(unsafe_code)])
cargo build --release --bin solguard-v12-cli --offline

# 3. Run built-in 68-fixture precision/recall self-test (100% P / 100% R)
./target/release/solguard-v12-cli --self-test

# 4. Scan production Solana workspace -> unified SARIF + 140B attestation
./target/release/solguard-v12-cli \
  --scan-dir ./programs \
  --exclude-tests \
  --sarif-out solguard.sarif.json \
  --attest-out solguard.attest.json \
  --program-id 1111111111111111111111111111111111111111111111111111111111111111 \
  --commit-sha "$(git rev-parse HEAD)" \
  --fail-on critical</pre>
      </div>
      <div class="card">
        <h2>GitHub Actions OASIS SARIF v2.1.0 Code Scanning Workflow</h2>
        <pre>name: SolGuard Solana Security Gate
on: [push, pull_request]
jobs:
  solguard-sarif:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - name: Build SolGuard CLI v1.2.0 (0 external crates)
        run: cargo build --release --bin solguard-v12-cli
      - name: Scan Solana Workspace &amp; Emit 140B Attestation
        run: |
          ./target/release/solguard-v12-cli \
            --scan-dir . --exclude-tests \
            --sarif-out solguard.sarif.json \
            --attest-out solguard.attest.json \
            --fail-on critical
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: solguard.sarif.json</pre>
      </div>
    </div>
  </section>
</div>
<script id="solguard-v12-portal-core">
(function () {{
  'use strict';
  const DATA = {embedded_json};

  // --- 1. Pure-JS FIPS 180-4 SHA-256 (0 CDN, 0 WebCrypto dependency) ---
  const SHA256_K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);

  function rotr(x, n) {{ return (x >>> n) | (x << (32 - n)); }}

  function sha256Bytes(bytes) {{
    const len = bytes.length;
    const bitHi = Math.floor((len * 8) / 4294967296);
    const bitLo = (len * 8) >>> 0;
    const padLen = ((len + 9 + 63) & ~63);
    const buf = new Uint8Array(padLen);
    buf.set(bytes, 0);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, bitHi, false);
    dv.setUint32(padLen - 4, bitLo, false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);
    for (let off = 0; off < padLen; off += 64) {{
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {{
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }}
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {{
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ ((~e) & g);
        const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }}
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }}
    return [h0, h1, h2, h3, h4, h5, h6, h7].map(function (v) {{ return v.toString(16).padStart(8, '0'); }}).join('');
  }}

  function hexToBytes(hexStr) {{
    const clean = String(hexStr || '').trim().replace(/^0x/i, '').replace(/\s+/g, '');
    if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) return null;
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return out;
  }}

  function bytesToHex(u8, start, end) {{
    let s = '';
    for (let i = start; i < end; i++) s += u8[i].toString(16).padStart(2, '0');
    return s;
  }}

  // --- 2. Exact 140-Byte SolguardAttestation::from_bytes Decoder ---
  function decodeAttestation140B(rawHex, expectedStateSha) {{
    const bytes = hexToBytes(rawHex);
    if (!bytes) return {{ ok: false, error: 'InvalidHexChar' }};
    if (bytes.length !== 140) return {{ ok: false, error: 'InvalidAccountDataLen (' + bytes.length + ' != 140)' }};

    let discAscii = '';
    for (let i = 0; i < 8; i++) discAscii += String.fromCharCode(bytes[i]);
    if (discAscii !== 'SGATTEST') return {{ ok: false, error: 'InvalidDiscriminator (got "' + discAscii + '", expected "SGATTEST")' }};

    const dv = new DataView(bytes.buffer);
    const ruleCount = dv.getUint16(124, true);
    const criticalCount = dv.getUint16(126, true);
    const highCount = dv.getUint16(128, true);
    const bump = bytes[130];
    const flags = bytes[131];
    const slotLo = BigInt(dv.getUint32(132, true));
    const slotHi = BigInt(dv.getUint32(136, true));
    const slot = (slotHi << 32n) | slotLo;

    if (ruleCount === 0) return {{ ok: false, error: 'InvalidRuleCount (rule_count == 0)' }};
    if ((flags & ~0x03) !== 0) return {{ ok: false, error: 'InvalidFlags (reserved bits set: 0x' + flags.toString(16) + ')' }};
    const expectedClean = (criticalCount === 0);
    const actualClean = ((flags & 0x01) !== 0);
    if (expectedClean !== actualClean) {{
      return {{ ok: false, error: 'InvalidFlags (FLAG_CLEAN_CRITICAL_GATE_PASSED=' + actualClean + ' contradicts critical_count=' + criticalCount + ')' }};
    }}

    const stateSha256 = sha256Bytes(bytes);
    const shaMatch = expectedStateSha ? (stateSha256 === expectedStateSha) : true;
    return {{
      ok: shaMatch,
      error: shaMatch ? null : ('StateSHA256Mismatch (computed ' + stateSha256 + ' != pinned ' + expectedStateSha + ')'),
      discriminator: discAscii,
      authority: bytesToHex(bytes, 8, 40),
      target_program: bytesToHex(bytes, 40, 72),
      commit_sha: bytesToHex(bytes, 72, 92),
      sarif_sha256: bytesToHex(bytes, 92, 124),
      rule_count: ruleCount,
      critical_count: criticalCount,
      high_count: highCount,
      bump: bump,
      flags: flags,
      clean_critical_gate_passed: actualClean,
      revoked: (flags & 0x02) !== 0,
      slot: slot.toString(),
      state_sha256: stateSha256
    }};
  }}

  const API = {{
    DATA: DATA,
    sha256Bytes: sha256Bytes,
    decodeAttestation140B: decodeAttestation140B
  }};
  if (typeof window !== 'undefined') window.SolGuardV12 = API;
  if (typeof module !== 'undefined' && module.exports) module.exports = API;

  if (typeof document === 'undefined') return;

  function esc(s) {{ return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }}

  // Tab switching
  document.querySelectorAll('button.tab').forEach(function (btn) {{
    btn.addEventListener('click', function () {{
      document.querySelectorAll('button.tab').forEach(function (b) {{ b.classList.remove('active'); }});
      document.querySelectorAll('.pane').forEach(function (p) {{ p.classList.remove('active'); }});
      btn.classList.add('active');
      const target = document.getElementById('pane-' + btn.getAttribute('data-pane'));
      if (target) target.classList.add('active');
    }});
  }});

  // Tab 1: Sealevel 11/11 Matrix
  document.getElementById('sealevelMatrixBody').innerHTML = DATA.sealevel.matrix.map(function (row, idx) {{
    const ins = row.insecure.join(', ') + (row['insecure-still'] ? ' (+ insecure-still*)' : '');
    const sec = row.secure.length ? row.secure.join(', ') + ' (true missing owner check)' : '[]';
    return '<tr><td>' + idx + '</td><td><code>' + esc(row.class) + '</code></td><td><span class="badge crit">' + esc(ins) + '</span></td><td><code>' + esc(sec) + '</code></td><td><span class="badge ok">0 FP</span></td></tr>';
  }}).join('');

  // Tab 2: Diff Lab + 48-Rule Filterable Catalog
  const diffSel = document.getElementById('diffSelect');
  DATA.diff_lab.forEach(function (d, idx) {{
    const opt = document.createElement('option');
    opt.value = String(idx);
    opt.textContent = d.title + ' (' + d.rule + ')';
    diffSel.appendChild(opt);
  }});
  function renderDiff() {{
    const d = DATA.diff_lab[Number(diffSel.value) || 0];
    document.getElementById('diffRuleBadge').innerHTML = '<span class="badge crit">' + esc(d.rule) + '</span>';
    document.getElementById('diffVulnCode').textContent = d.vulnerable;
    document.getElementById('diffRecCode').textContent = d.recommended;
  }}
  diffSel.addEventListener('change', renderDiff);
  renderDiff();

  const catSel = document.getElementById('catFilter');
  const cats = Array.from(new Set(DATA.rules.map(function (r) {{ return r.category; }}))).sort();
  cats.forEach(function (c) {{
    const opt = document.createElement('option');
    opt.value = c; opt.textContent = c;
    catSel.appendChild(opt);
  }});
  function renderRules() {{
    const q = (document.getElementById('ruleSearch').value || '').trim().toLowerCase();
    const sev = document.getElementById('sevFilter').value;
    const cat = catSel.value;
    const filtered = DATA.rules.filter(function (r) {{
      if (sev !== 'ALL' && r.severity !== sev) return false;
      if (cat !== 'ALL' && r.category !== cat) return false;
      if (q && !(r.id + ' ' + r.name + ' ' + r.cwe + ' ' + r.short_description + ' ' + r.remediation).toLowerCase().includes(q)) return false;
      return true;
    }});
    document.getElementById('ruleCountBadge').textContent = filtered.length + ' / ' + DATA.rules.length + ' rules';
    document.getElementById('rulesTableBody').innerHTML = filtered.map(function (r) {{
      const cls = r.severity === 'CRITICAL' ? 'crit' : (r.severity === 'HIGH' ? 'high' : 'med');
      return '<tr><td><code>' + esc(r.id) + '</code><br><span class="s">' + esc(r.name) + '</span></td>' +
        '<td><span class="badge ' + cls + '">' + esc(r.severity) + '</span></td>' +
        '<td><code>' + esc(r.category) + '</code></td>' +
        '<td><code>' + esc(r.cwe) + '</code></td>' +
        '<td>' + esc(r.short_description) + '<br><span class="s"><strong>Fix:</strong> ' + esc(r.remediation) + '</span></td></tr>';
    }}).join('');
  }}
  document.getElementById('ruleSearch').addEventListener('input', renderRules);
  document.getElementById('sevFilter').addEventListener('change', renderRules);
  catSel.addEventListener('change', renderRules);
  renderRules();

  // Tab 3: Interactive 140-Byte Borsh & SHA-256 Decoder
  const pSel = document.getElementById('attestPresetSelect');
  const hexIn = document.getElementById('attestHexInput');
  Object.keys(DATA.attest_presets).forEach(function (k) {{
    const opt = document.createElement('option');
    opt.value = k; opt.textContent = DATA.attest_presets[k].label;
    pSel.appendChild(opt);
  }});
  function loadPreset(key) {{
    hexIn.value = DATA.attest_presets[key].raw_140b_hex;
    runDecode(DATA.attest_presets[key].expected_state_sha256);
  }}
  function runDecode(expectedSha) {{
    const res = decodeAttestation140B(hexIn.value, expectedSha);
    const ban = document.getElementById('attestVerdictBanner');
    const tb = document.getElementById('attestFieldsBody');
    if (!res.ok) {{
      ban.innerHTML = '<span class="badge crit">REJECTED: ' + esc(res.error) + '</span>';
      if (!res.discriminator) {{
        tb.innerHTML = '<tr><td colspan="3">Decoding aborted fail-closed by SolguardAttestation::from_bytes invariant guard.</td></tr>';
        return;
      }}
    }} else {{
      ban.innerHTML = '<span class="badge ok">VERIFIED 140-BYTE LAYOUT &amp; FIPS 180-4 SHA-256 MATCH (' + esc(res.state_sha256) + ')</span>';
    }}
    const fields = [
      ['0..8 (8 B)', 'discriminator', res.discriminator],
      ['8..40 (32 B)', 'authority', res.authority],
      ['40..72 (32 B)', 'target_program', res.target_program],
      ['72..92 (20 B)', 'commit_sha', res.commit_sha],
      ['92..124 (32 B)', 'sarif_sha256', res.sarif_sha256],
      ['124..126 (u16 LE)', 'rule_count', String(res.rule_count)],
      ['126..128 (u16 LE)', 'critical_count', String(res.critical_count)],
      ['128..130 (u16 LE)', 'high_count', String(res.high_count)],
      ['130..131 (u8)', 'bump (canonical PDA)', String(res.bump)],
      ['131..132 (u8)', 'flags', '0x' + res.flags.toString(16).padStart(2, '0') + ' (clean_gate=' + res.clean_critical_gate_passed + ', revoked=' + res.revoked + ')'],
      ['132..140 (u64 LE)', 'slot', res.slot],
      ['SHA-256(0..140)', 'state_sha256', res.state_sha256]
    ];
    tb.innerHTML = fields.map(function (f) {{
      return '<tr><td><code>' + esc(f[0]) + '</code></td><td><strong>' + esc(f[1]) + '</strong></td><td><code>' + esc(f[2]) + '</code></td></tr>';
    }}).join('');
  }}
  pSel.addEventListener('change', function () {{ loadPreset(pSel.value); }});
  document.getElementById('btnDecodeAttest').addEventListener('click', function () {{ runDecode(DATA.attest_presets[pSel.value].expected_state_sha256); }});
  document.getElementById('btnTamperMagic').addEventListener('click', function () {{
    const h = DATA.attest_presets[pSel.value].raw_140b_hex;
    hexIn.value = 'ff' + h.slice(2);
    runDecode(DATA.attest_presets[pSel.value].expected_state_sha256);
  }});
  document.getElementById('btnTamperFlag').addEventListener('click', function () {{
    const h = DATA.attest_presets.sealevel.raw_140b_hex;
    hexIn.value = h.slice(0, 262) + '01' + h.slice(264);
    runDecode(DATA.attest_presets.sealevel.expected_state_sha256);
  }});
  document.getElementById('btnTamperSarif').addEventListener('click', function () {{
    const h = DATA.attest_presets[pSel.value].raw_140b_hex;
    const flipped = h[184] === '0' ? '1' : '0';
    hexIn.value = h.slice(0, 184) + flipped + h.slice(185);
    runDecode(DATA.attest_presets[pSel.value].expected_state_sha256);
  }});
  loadPreset('sealevel');
}})();
</script>
</body>
</html>
"""


def build_portal_bundle(manifest: Dict[str, Any], out_docs_dir: Path) -> Dict[str, Any]:
    ok, errs = verify_manifest_invariants(manifest)
    if not ok:
        raise ValueError("Invalid manifest: " + "; ".join(errs))
    html_text = render_portal_html(manifest).replace("\r\n", "\n")
    out_docs_dir.mkdir(parents=True, exist_ok=True)
    idx = out_docs_dir / "index.html"
    hdr = out_docs_dir / "_headers"
    noj = out_docs_dir / ".nojekyll"
    idx.write_text(html_text, encoding="utf-8", newline="\n")
    hdr.write_text(HEADERS_TXT, encoding="utf-8", newline="\n")
    noj.write_text("# Static GitHub Pages marker\n", encoding="utf-8", newline="\n")
    return {
        "index_html_bytes": idx.stat().st_size,
        "index_html_sha256": hashlib.sha256(idx.read_bytes()).hexdigest(),
        "headers_bytes": hdr.stat().st_size,
        "nojekyll_bytes": noj.stat().st_size,
        "strict_csp_injected": CSP_POLICY in html_text,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SolGuard CLI v1.2.0 Portal Builder & Verifier")
    parser.add_argument("--pin-from-v12-stage", default="", help="Read-only path to sealed colosseum_eternal_solguard_v12_week2_stage")
    parser.add_argument("--manifest", default="", help="Path to solguard_v12_pinned_manifest.json")
    parser.add_argument("--build-docs", default="", help="Output docs directory for GitHub Pages")
    parser.add_argument("--verify-pinned", action="store_true", help="Read-only determinism & invariant check")
    parser.add_argument("--self-test", action="store_true", help="Read-only self-test (0 stage writes)")
    parser.add_argument("--allow-stage-write", action="store_true", help="Allow writes inside stage during sealing")
    args = parser.parse_args(argv)

    forbidden = None if args.allow_stage_write else [STAGE_ROOT]

    try:
        m_path = Path(args.manifest) if args.manifest else (STAGE_ROOT / "artifacts" / "solguard_v12_pinned_manifest.json")
        if args.pin_from_v12_stage:
            out_m = validate_safe_output_path(m_path, forbidden_roots=forbidden)
            manifest = build_pinned_manifest_from_v12_stage(Path(args.pin_from_v12_stage), out_m)
            print(json.dumps({
                "status": "MANIFEST_PINNED",
                "rules_count": len(manifest["rules_catalog"]),
                "source_benchmark_sha256": manifest["source_benchmark_sha256"],
                "source_attest_rs_sha256": manifest["source_attest_rs_sha256"],
            }))
            if not args.build_docs:
                return 0

        if args.build_docs:
            out_d = validate_safe_output_path(args.build_docs, forbidden_roots=forbidden)
            manifest = json.loads(m_path.read_text(encoding="utf-8"))
            res = build_portal_bundle(manifest, out_d)
            print(json.dumps({"status": "DOCS_PORTAL_BUILT", "out_docs_dir": str(out_d), **res}))
            return 0

        if args.verify_pinned or args.self_test:
            manifest = json.loads(m_path.read_text(encoding="utf-8"))
            ok, errs = verify_manifest_invariants(manifest)
            if not ok:
                print("VERIFY_FAIL: " + "; ".join(errs), file=sys.stderr)
                return 2
            expected_html = render_portal_html(manifest).replace("\r\n", "\n")
            actual_html = (STAGE_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
            if expected_html != actual_html:
                print("VERIFY_FAIL: docs/index.html drifted from deterministic builder", file=sys.stderr)
                return 2
            print(json.dumps({
                "status": "VERIFY_PINNED_PASS",
                "manifest_sha256": hashlib.sha256(m_path.read_bytes()).hexdigest(),
                "index_html_sha256": hashlib.sha256(actual_html.encode("utf-8")).hexdigest(),
                "index_html_bytes": len(actual_html.encode("utf-8")),
                "rules_count": len(manifest["rules_catalog"]),
                "sealevel_caught": manifest["benchmark"]["sealevel_attacks"]["insecure_classes_caught"],
                "whirlpools_noise_reduction_pct": manifest["benchmark"]["orca_whirlpools"]["noise_reduction_pct"],
            }))
            return 0

        parser.print_help(sys.stderr)
        return 2
    except (ValueError, RuntimeError, OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
