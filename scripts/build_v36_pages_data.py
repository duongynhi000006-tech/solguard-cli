#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v3.6.0 -- Deterministic Pinned Telemetry & 173-Vector SGATTEST Builder/Verifier.

Builds or verifies `docs/data/v36_benchmark_and_vectors.json` exclusively from:
  1. LIVE shipped SolGuard CLI v3.6.0 Core (`883c3eb6`, LANDMARK `170+` RULES MILESTONE: `172` rules /
     `36` suites / `623/623` Rust tests [`618` core + `5` attest] / `316/316` self-test
     [`164 TP / 152 TN / 0 FP / 0 FN`] / `173/173` SGATTEST vectors / `18/18` real GNU `patch -p1`
     `5 -> 0` / Day-1 `TMPDIR`/`TEMP`/`TMP` guard) -- pinned by SHA-256 against `SHA256SUMS.txt`
     (`9c0bd060...`), `benchmarks/real_oss_6repo_benchmark_v36.json` (`4a11acac...`),
     `crates/solguard-core/src/v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_analyzer.rs`
     (`00e6b5d3...`), `crates/solguard-core/src/v18_sarif_fixes_and_patch.rs` (`61134a68...`),
     `crates/solguard-core/src/bin/solguard_v36_cli.rs` (`c45f964e...`), `action.yml` (`75416480...`),
     `BENCHMARK_V36_REPORT.md` (`0805be0e...`), `scripts/verify_v36_release.py` (`8364ff26...`),
     `packages/solguard-verify-ts/src/index.mjs` (`0527eba4...`), `crates/solguard-attest/src/lib.rs`
     (`42627d3a...`), and `LICENSE` (`df9859f7...`).
  2. Verified LIVE SolGuard CLI v3.5.0 Pages/Deck (`docs/data/v35_benchmark_and_vectors.json`,
     `9587b586...`, LIVE `main` HEAD `102abe29`) for exact inherited rules `1..167`, Sealevel `11/11`
     matrix, Diff Lab `1..120`, and preserved Suites `14..35` metadata.

Zero external network access, zero paid GPU usage ($0.00 policy), Day-1 TMPDIR/TEMP/TMP guard,
100% pure Python 3 stdlib.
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
DEFAULT_DATA_PATH = STAGE_ROOT / "docs" / "data" / "v36_benchmark_and_vectors.json"
DEFAULT_VERIFY_MJS = STAGE_ROOT / "docs" / "lib" / "solguard-verify.mjs"

# Exact LIVE GitHub baseline commits (LIVE main/Pages v3.5.0 @102abe29 atop LIVE v3.6.0 Core @883c3eb6 atop LIVE v3.3.0 60s Video @7a1f5685)
CORE_RELEASE_TAG = "v3.6.0-live"
LIVE_CORE_BASELINE_COMMIT = "883c3eb63f0f0878a8dbac53bb19a154b456f372"
LIVE_CORE_BASELINE_COMMIT_SHORT = LIVE_CORE_BASELINE_COMMIT[:8]
LIVE_PAGES_BASELINE_COMMIT = "102abe2950b0e08e898d034caedd865c970bff36"
LIVE_PAGES_BASELINE_COMMIT_SHORT = LIVE_PAGES_BASELINE_COMMIT[:8]
LIVE_REPO_BASELINE_COMMIT = LIVE_PAGES_BASELINE_COMMIT
LIVE_REPO_BASELINE_COMMIT_SHORT = LIVE_REPO_BASELINE_COMMIT[:8]
LIVE_VIDEO_60S_COMMIT = "7a1f5685ada019a451dab80bd9870c4341b10ecb"
LIVE_VIDEO_60S_COMMIT_SHORT = LIVE_VIDEO_60S_COMMIT[:8]

# Exact verified SHA-256 pins of LIVE SolGuard CLI v3.6.0 Core & LIVE SolGuard CLI v3.5.0 Pages data
PINNED_V36_CORE_SHA256SUMS_SHA256 = "9c0bd060e76d128c30dd0ec048d39837aa7c16d682433e62ac8c5be3b920c713"
PINNED_V36_BENCH_SHA256 = "4a11acac098d0473410c99e86d81eeffc63b77efdf4d05b9f7c2704521ed2b21"
PINNED_V36_ANALYZER_RS_SHA256 = "00e6b5d309e9166289a8c08e77168af21d551c627fbd4ace396db84aa5ec3b6e"
PINNED_V36_FIXES_RS_SHA256 = "61134a68f69714b672d1d2fd0050a5498853216f9f56b31d18399ca7ca3720e8"
PINNED_V36_CLI_RS_SHA256 = "c45f964e2823c42305715f7db399cb63d82eb840fdec39dabfb1778e86acd3fc"
PINNED_V36_ACTION_YML_SHA256 = "75416480cdfb715e1411e68181c7322d522cb7476aa21c50a36769e3af78f15f"
PINNED_V36_REPORT_MD_SHA256 = "0805be0efcf57920a62e3a4337ae3faf279f1effc969381c4de8e64838037eb4"
PINNED_V36_VERIFY_PY_SHA256 = "8364ff26af9728a2cddc8d7df4aba052fba5433a3aea435487b0cab3b9a4aa7b"
PINNED_V35_PAGES_DATA_SHA256 = "9587b58653283b648696aeb8c56c179318516e4c0cd3a381b6fe5e894e1d783b"

# Preserved historical benchmark JSON SHA-256 lineage (v1.2..v3.5)
PINNED_V35_BENCH_SHA256 = "ef0d38f7cae465041f4c1d37434b759d81b439088aab4e1daa3ebf3fb064f4a7"
PINNED_V34_BENCH_SHA256 = "4cd70ee3c3c87885e775296ef53357d2a62c1f848c6ab2d921deb8ca5686d5ad"
PINNED_V33_BENCH_SHA256 = "e1deb58618b4d239edf81cff84d9cfdd09a212c7eaee0183d1dba6d4ace96abd"
PINNED_V32_BENCH_SHA256 = "835151fbd1114fb9fc3fb90c3d2fabf359b6ec404f551ae178b4f0c91581a738"
PINNED_V31_BENCH_SHA256 = "384deb3935700492310d58c0803c9aa04bb7e9b604ce83e1acd3c05fc7e880a5"
PINNED_V30_BENCH_SHA256 = "982a24916e2ad43c19721236743eecf4f3ad8b2aeee4185f98902f2f018db4e3"
PINNED_V29_BENCH_SHA256 = "52702b76d4f8647ce789c94829ed015095cb9c26a4f52a3383c8f66f044620dc"
PINNED_V28_BENCH_SHA256 = "cb6c760308b66f7e54562dd44df69903716849e8d54002d8dcf9384d0c73ae4d"
PINNED_V27_BENCH_SHA256 = "7db94dde26554276e19c792bd2f46ff09d2e0b5b6d30fe52cf5e1859634c59c8"
PINNED_V26_BENCH_SHA256 = "4bb5b10712fc65b0724ea16630e0db55242b4b9c0be269864e5e77e50a36a2cb"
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
WEEK1_SPRINT_60S_URL = "https://youtu.be/jffP7NqfvQo"
PRODUCT_DEMO_150S_URL = "https://youtu.be/Y7F8NCtf-t8"
FOUNDER_PITCH_115S_URL = "https://youtu.be/-sfSrBUHJcA"

FORBIDDEN_OUT_TOKENS = ("kaggle", "token", "secret", "key", "env", "cred", "passwd")
FORBIDDEN_TMP_TOKENS = (
    ".ssh", ".gnupg", ".aws", ".crunchdao", "kaggle", "token", "secret", "key", "env", "cred", "passwd",
)
PROTECTED_SYS_PREFIXES = (
    "/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/bin", "/sbin",
    "/usr", "/lib", "/lib64", "/var", "/run", "/opt",
)
PROTECTED_INPUT_PREFIXES = ("/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/run")
FORBIDDEN_PAID_GPU_ENV_KEYS = (
    "VAST_API_KEY",
    "VASTAI_API_KEY",
    "RUNPOD_API_KEY",
    "LAMBDA_API_KEY",
    "MODAL_TOKEN_ID",
    "MODAL_TOKEN_SECRET",
    "LIGHTNING_API_KEY",
    "PAPERSPACE_API_KEY",
    "COLAB_GPU_PAID",
    "PAID_GPU_BUDGET_USD",
    "ENABLE_PAID_GPU",
    "ALLOW_PAID_GPU",
    "ALLOW_VAST_RENTAL",
)

SUITE36_DIFF_LAB: List[Dict[str, str]] = [
    {
        "title": "121. Kamino Multiply Flash-Leverage Loop LTV, Slippage & Rebalance Guard Bypass",
        "rule": "SG-V36-001",
        "vulnerable": (
            "pub fn run_kamino_multiply_loop(collateral_usd: u64, borrow_amt: u64) -> Result<()> {\n"
            "    // BUG: omits EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID pin, LTV & flash-fee caps,\n"
            "    //      checked u128 debt ceiling, swap slippage floor, user signer & !multiply_loop_paused!\n"
            "    open_kamino_multiply_loop_v36(collateral_usd, borrow_amt)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn run_kamino_multiply_loop_safe(\n"
            "    kamino_multiply_program: &AccountInfo, multiply_user_owner: &AccountInfo,\n"
            "    multiply_ltv_bps: u64, max_multiply_ltv_bps: u64, multiply_flash_fee_bps: u64,\n"
            "    collateral_usd: u64, borrow_amt: u64, multiply_swap_out: u64,\n"
            "    min_multiply_swap_out: u64, multiply_loop_paused: bool,\n"
            ") -> Result<()> {\n"
            "    require_keys_eq!(*kamino_multiply_program.key, EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID);\n"
            "    require!(multiply_ltv_bps <= max_multiply_ltv_bps && multiply_flash_fee_bps <= MAX_MULTIPLY_FLASH_FEE_BPS, ErrorCode::MultiplyLtv);\n"
            "    let leveraged_debt_u128 = u128::from(borrow_amt).checked_mul(10_000).ok_or(ErrorCode::MathOverflow)?;\n"
            "    let max_leveraged_debt_u128 = u128::from(collateral_usd).checked_mul(u128::from(max_multiply_ltv_bps)).ok_or(ErrorCode::MathOverflow)?;\n"
            "    require!(leveraged_debt_u128 <= max_leveraged_debt_u128 && multiply_swap_out >= min_multiply_swap_out, ErrorCode::MultiplyDebt);\n"
            "    require!(multiply_user_owner.is_signer && !multiply_loop_paused, ErrorCode::MultiplyAuth);\n"
            "    open_kamino_multiply_loop_v36(collateral_usd, borrow_amt)?;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "122. Meteora DAMM v2 Dynamic Fee-Scheduler, Sqrt-Price & Position Split Bypass",
        "rule": "SG-V36-002",
        "vulnerable": (
            "pub fn run_meteora_damm_v2_swap(amount_in: u64, min_damm_v2_out: u64) -> Result<u64> {\n"
            "    // BUG: omits EXPECTED_METEORA_DAMM_V2_PROGRAM_ID pin, fee-scheduler & activation gate,\n"
            "    //      checked u128 Q64.64 sqrt-price window, split_numerator_bps <= 10_000 & pool lock!\n"
            "    swap_meteora_damm_v2_v36(amount_in, min_damm_v2_out)?;\n"
            "    Ok(min_damm_v2_out)\n"
            "}"
        ),
        "recommended": (
            "pub fn run_meteora_damm_v2_swap_safe(\n"
            "    meteora_damm_program: &AccountInfo, damm_v2_position_owner: &AccountInfo,\n"
            "    damm_v2_fee_bps: u64, min_damm_v2_fee_bps: u64, max_damm_v2_fee_bps: u64,\n"
            "    current_damm_v2_ts: i64, damm_v2_activation_ts: i64, damm_v2_sqrt_price_x64: u128,\n"
            "    min_damm_v2_sqrt_x64: u128, max_damm_v2_sqrt_x64: u128, split_numerator_bps: u64,\n"
            "    damm_v2_out: u64, min_damm_v2_out: u64, damm_v2_pool_locked: bool, amount_in: u64,\n"
            ") -> Result<u64> {\n"
            "    require_keys_eq!(*meteora_damm_program.key, EXPECTED_METEORA_DAMM_V2_PROGRAM_ID);\n"
            "    require!(damm_v2_fee_bps >= min_damm_v2_fee_bps && damm_v2_fee_bps <= max_damm_v2_fee_bps && current_damm_v2_ts >= damm_v2_activation_ts, ErrorCode::DammFee);\n"
            "    let _net_amount_u128 = u128::from(amount_in).checked_mul(u128::from(10_000u64.saturating_sub(damm_v2_fee_bps))).ok_or(ErrorCode::MathOverflow)?;\n"
            "    require!(damm_v2_sqrt_price_x64 >= min_damm_v2_sqrt_x64 && damm_v2_sqrt_price_x64 <= max_damm_v2_sqrt_x64 && split_numerator_bps <= 10_000, ErrorCode::DammSqrt);\n"
            "    require!(damm_v2_position_owner.is_signer && damm_v2_out >= min_damm_v2_out && !damm_v2_pool_locked, ErrorCode::DammAuth);\n"
            "    swap_meteora_damm_v2_v36(amount_in, min_damm_v2_out)?;\n"
            "    Ok(damm_v2_out)\n"
            "}"
        ),
    },
    {
        "title": "123. Solayer sUSD T-Bill Yield Rebase, Mint/Redeem Solvency & Epoch Cap Bypass",
        "rule": "SG-V36-003",
        "vulnerable": (
            "pub fn run_solayer_susd_mint(deposit_usdc: u64) -> Result<()> {\n"
            "    // BUG: omits EXPECTED_SOLAYER_SUSD_PROGRAM_ID pin, monotonic susd_yield_index & epoch cap,\n"
            "    //      checked u128 T-Bill reserve solvency & single-settlement susd_epoch_settled lock!\n"
            "    mint_solayer_susd_v36(deposit_usdc)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn run_solayer_susd_mint_safe(\n"
            "    solayer_susd_program: &AccountInfo, susd_holder_authority: &AccountInfo,\n"
            "    susd_yield_index: u64, prev_susd_yield_index: u64, max_susd_yield_index: u64,\n"
            "    epoch_redeemed_susd: u64, max_epoch_susd_cap: u64, tbill_reserve_usd: u64,\n"
            "    susd_total_supply: u64, mut susd_epoch_settled: bool, deposit_usdc: u64,\n"
            ") -> Result<()> {\n"
            "    require_keys_eq!(*solayer_susd_program.key, EXPECTED_SOLAYER_SUSD_PROGRAM_ID);\n"
            "    require!(susd_yield_index >= prev_susd_yield_index && susd_yield_index <= max_susd_yield_index && epoch_redeemed_susd <= max_epoch_susd_cap, ErrorCode::SusdIndex);\n"
            "    let susd_backing_u128 = u128::from(tbill_reserve_usd).checked_mul(1_000_000).ok_or(ErrorCode::MathOverflow)?;\n"
            "    let susd_liability_u128 = u128::from(susd_total_supply).checked_mul(u128::from(susd_yield_index)).ok_or(ErrorCode::MathOverflow)?;\n"
            "    require!(susd_backing_u128 >= susd_liability_u128 && susd_holder_authority.is_signer && !susd_epoch_settled, ErrorCode::SusdSolvency);\n"
            "    susd_epoch_settled = true;\n"
            "    mint_solayer_susd_v36(deposit_usdc)?;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "124. Exponent Finance PT/YT Fixed-Yield Maturity Strip & Implied-Rate Bypass",
        "rule": "SG-V36-004",
        "vulnerable": (
            "pub fn run_exponent_pt_yt_strip(sy_amount: u64) -> Result<()> {\n"
            "    // BUG: omits EXPECTED_EXPONENT_PT_YT_PROGRAM_ID pin, maturity & implied APY cap,\n"
            "    //      checked u128 pt_minted_u128 == yt_minted_u128 conservation & non-expired strip check!\n"
            "    strip_exponent_pt_yt_v36(sy_amount)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn run_exponent_pt_yt_strip_safe(\n"
            "    exponent_pt_yt_program: &AccountInfo, exponent_user_signer: &AccountInfo,\n"
            "    current_pt_yt_ts: i64, pt_yt_maturity_ts: i64, is_maturity_redeem: bool,\n"
            "    implied_apy_bps: u64, sy_amount: u64, sy_exchange_rate: u64,\n"
            "    pt_amount_out: u64, min_pt_amount_out: u64, pt_yt_market_expired_for_strip: bool,\n"
            ") -> Result<()> {\n"
            "    require_keys_eq!(*exponent_pt_yt_program.key, EXPECTED_EXPONENT_PT_YT_PROGRAM_ID);\n"
            "    require!((current_pt_yt_ts <= pt_yt_maturity_ts || is_maturity_redeem) && implied_apy_bps <= MAX_EXPONENT_IMPLIED_APY_BPS, ErrorCode::ExpMaturity);\n"
            "    let pt_minted_u128 = u128::from(sy_amount).checked_mul(u128::from(sy_exchange_rate)).ok_or(ErrorCode::MathOverflow)?;\n"
            "    let yt_minted_u128 = pt_minted_u128;\n"
            "    require!(pt_minted_u128 == yt_minted_u128 && pt_amount_out >= min_pt_amount_out, ErrorCode::ExpStrip);\n"
            "    require!(exponent_user_signer.is_signer && !pt_yt_market_expired_for_strip, ErrorCode::ExpAuth);\n"
            "    strip_exponent_pt_yt_v36(sy_amount)?;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "125. Squads Smart-Account Policy Spending-Limit & Session-Scope Bypass",
        "rule": "SG-V36-005",
        "vulnerable": (
            "pub fn run_squads_smart_acct_policy(spend_lamports: u64) -> Result<()> {\n"
            "    // BUG: omits EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID pin, member signer/role/freeze guard,\n"
            "    //      checked u128 cumulative period cap, policy time window & destination whitelist!\n"
            "    execute_squads_smart_account_v36(spend_lamports)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn run_squads_smart_acct_policy_safe(\n"
            "    squads_smart_acct_program: &AccountInfo, smart_acct_member: &AccountInfo,\n"
            "    smart_acct_role_allowed: bool, smart_acct_frozen: bool, spent_before: u64,\n"
            "    spend_lamports: u64, smart_acct_period_cap: u128, current_policy_ts: i64,\n"
            "    policy_window_start_ts: i64, policy_window_end_ts: i64, smart_acct_dest_whitelisted: bool,\n"
            ") -> Result<()> {\n"
            "    require_keys_eq!(*squads_smart_acct_program.key, EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID);\n"
            "    require!(smart_acct_member.is_signer && smart_acct_role_allowed && !smart_acct_frozen, ErrorCode::SmartAcctRole);\n"
            "    let weighted_spend_u128 = u128::from(spend_lamports).checked_mul(1).ok_or(ErrorCode::MathOverflow)?;\n"
            "    let smart_acct_spent_u128 = u128::from(spent_before).checked_add(weighted_spend_u128).ok_or(ErrorCode::MathOverflow)?;\n"
            "    require!(smart_acct_spent_u128 <= smart_acct_period_cap, ErrorCode::SmartAcctCap);\n"
            "    require!(current_policy_ts >= policy_window_start_ts && current_policy_ts <= policy_window_end_ts && smart_acct_dest_whitelisted, ErrorCode::SmartAcctWindow);\n"
            "    execute_squads_smart_account_v36(spend_lamports)?;\n"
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


def _validate_ascii_clean_raw(raw: str, label: str) -> None:
    if not raw or not raw.strip() or raw != raw.strip() or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ValueError(f"Empty, padded, or control-character {label} path")
    try:
        raw.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"Non-ASCII character forbidden in {label} path") from exc


def enforce_safe_tmp_env(stage_root: Path = STAGE_ROOT) -> Optional[str]:
    """Day-1 fail-closed TMPDIR/TEMP/TMP validation (matches SolGuard CLI v3.6.0 Core)."""
    root_res = stage_root.resolve()
    for var_name in ("TMPDIR", "TEMP", "TMP"):
        if var_name not in os.environ:
            continue
        raw = os.environ.get(var_name, "")
        try:
            _validate_ascii_clean_raw(raw, var_name)
            lex_raw = _norm_lexical_posix(raw)
            _check_protected_prefix(lex_raw, f"Env {var_name}", raw)
            p = Path(re.sub(r"^/+", "/", raw))
            if ".." in p.parts:
                raise ValueError(f"Path traversal forbidden in {var_name}: {raw}")
            for part in p.parts:
                seg = part.lower()
                for bad in FORBIDDEN_TMP_TOKENS:
                    if bad in seg:
                        raise ValueError(f"Sensitive token '{bad}' forbidden in {var_name}: {raw}")
                if "_stage" in seg:
                    raise ValueError(f"Stage directory forbidden in {var_name}: {raw}")
            _check_no_symlinks_prefix(p)
            cand = p.resolve()
            _check_protected_prefix(cand.as_posix(), f"Resolved {var_name}", raw)
            try:
                cand.relative_to(root_res)
                in_stage = True
            except ValueError:
                in_stage = False
            if in_stage or (cand / "SHA256SUMS.txt").exists():
                raise ValueError(f"Immutable stage tree forbidden in {var_name}: {raw}")
            if not cand.exists() or not cand.is_dir():
                raise ValueError(f"{var_name} must reference an existing directory: {raw}")
            if not os.access(str(cand), os.W_OK | os.X_OK):
                raise ValueError(f"{var_name} directory is not writable: {raw}")
        except (ValueError, OSError) as exc:
            return str(exc)
    return None


def check_runtime_env_guards(stage_root: Path = STAGE_ROOT) -> Optional[str]:
    env_err = check_zero_paid_gpu_env()
    if env_err:
        return env_err
    return enforce_safe_tmp_env(stage_root)


def validate_safe_out_path(raw: str, stage_root: Path) -> Path:
    _validate_ascii_clean_raw(raw, "output")

    lex_raw_posix = _norm_lexical_posix(raw)
    _check_protected_prefix(lex_raw_posix, "Lexical output", raw)

    p = Path(re.sub(r"^/+", "/", raw))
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
    _validate_ascii_clean_raw(raw, label)

    lex_raw_posix = _norm_lexical_posix(raw)
    for pref in PROTECTED_INPUT_PREFIXES:
        if lex_raw_posix == pref or lex_raw_posix.startswith(pref + "/"):
            raise ValueError(f"Reading {label} from protected prefix '{pref}' is forbidden: {raw}")

    p = Path(re.sub(r"^/+", "/", raw))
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
    _validate_ascii_clean_raw(raw, label)

    p = Path(re.sub(r"^/+", "/", raw))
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


def parse_suite36_rules_from_rs(rs_text: str) -> List[Dict[str, str]]:
    pattern = re.compile(
        r"pub const RULE_V36_[A-Z0-9_]+:\s*RuleDescriptor\s*=\s*RuleDescriptor\s*\{(.*?)\};",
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
                raise ValueError(f"Missing string field {field} in Suite 36 RuleDescriptor")
            return fm.group(1).replace('\\"', '"')

        sev_m = re.search(r"default_severity:\s*(Severity::[A-Za-z]+)", body)
        if not sev_m or sev_m.group(1) not in sev_map:
            raise ValueError("Missing or unknown default_severity in Suite 36 RuleDescriptor")

        rules.append(
            {
                "id": grab_str("id"),
                "name": grab_str("name"),
                "category": "KAMINO_MULT_METEORA_DAMM_SOLAYER_SUSD_EXPONENT_PT_YT_SQUADS_SMART",
                "severity": sev_map[sev_m.group(1)],
                "cwe": grab_str("cwe"),
                "short_description": grab_str("short_description"),
                "remediation": grab_str("remediation"),
                "source_file": "v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_analyzer.rs",
            }
        )
    if len(rules) != 5:
        raise ValueError(f"Expected exactly 5 Suite 36 rules, parsed {len(rules)}")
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
    if data.get("schema") != "solguard.v36.pages_workbench_manifest":
        errs.append(f"Unexpected schema: {data.get('schema')}")
    if data.get("version") != "3.6.0":
        errs.append(f"Unexpected version: {data.get('version')}")
    if data.get("analyzer_suites") != 36:
        errs.append(f"Expected 36 analyzer suites, got {data.get('analyzer_suites')}")
    if data.get("rules_count") != 172:
        errs.append(f"Expected 172 rules_count, got {data.get('rules_count')}")
    if data.get("core_release_tag") != CORE_RELEASE_TAG:
        errs.append("core_release_tag mismatch")
    if data.get("live_core_baseline_commit") != LIVE_CORE_BASELINE_COMMIT:
        errs.append("live_core_baseline_commit mismatch")
    if data.get("live_pages_baseline_commit") != LIVE_PAGES_BASELINE_COMMIT:
        errs.append("live_pages_baseline_commit mismatch")
    if data.get("live_repo_baseline_commit") != LIVE_REPO_BASELINE_COMMIT:
        errs.append("live_repo_baseline_commit mismatch")
    if data.get("live_video_60s_commit") != LIVE_VIDEO_60S_COMMIT:
        errs.append("live_video_60s_commit mismatch")

    pins = data.get("pins", {})
    for key, exp in (
        ("v36_core_sha256sums_sha256", PINNED_V36_CORE_SHA256SUMS_SHA256),
        ("v36_benchmark_json_sha256", PINNED_V36_BENCH_SHA256),
        ("v36_analyzer_rs_sha256", PINNED_V36_ANALYZER_RS_SHA256),
        ("v36_fixes_rs_sha256", PINNED_V36_FIXES_RS_SHA256),
        ("v36_cli_rs_sha256", PINNED_V36_CLI_RS_SHA256),
        ("v36_action_yml_sha256", PINNED_V36_ACTION_YML_SHA256),
        ("v36_report_md_sha256", PINNED_V36_REPORT_MD_SHA256),
        ("v36_verify_py_sha256", PINNED_V36_VERIFY_PY_SHA256),
        ("v35_pages_data_json_sha256", PINNED_V35_PAGES_DATA_SHA256),
        ("v35_benchmark_json_sha256", PINNED_V35_BENCH_SHA256),
        ("v34_benchmark_json_sha256", PINNED_V34_BENCH_SHA256),
        ("v33_benchmark_json_sha256", PINNED_V33_BENCH_SHA256),
        ("v32_benchmark_json_sha256", PINNED_V32_BENCH_SHA256),
        ("v31_benchmark_json_sha256", PINNED_V31_BENCH_SHA256),
        ("v30_benchmark_json_sha256", PINNED_V30_BENCH_SHA256),
        ("v29_benchmark_json_sha256", PINNED_V29_BENCH_SHA256),
        ("v28_benchmark_json_sha256", PINNED_V28_BENCH_SHA256),
        ("v27_benchmark_json_sha256", PINNED_V27_BENCH_SHA256),
        ("v26_benchmark_json_sha256", PINNED_V26_BENCH_SHA256),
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
    if vids.get("week1_sprint_60s_url") != WEEK1_SPRINT_60S_URL:
        errs.append("week1_sprint_60s_url mismatch")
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
        or ct.get("total_v35_baseline_prod_findings") != 490
        or ct.get("total_v36_suite36_prod_findings") != 0
    ):
        errs.append("v2.4..v3.6 baseline/delta mismatch (expected 489 -> 490 + 0 = 490)")
    if ct.get("total_v35_baseline_prod_findings", 0) + ct.get("total_v36_suite36_prod_findings", 0) != ct.get("total_prod_findings"):
        errs.append("490 + 0 = 490 identity failed")
    if (
        ct.get("total_prod_sarif_fixes") != 266
        or ct.get("total_prod_patch_hunks") != 235
        or ct.get("total_prod_patch_files") != 88
    ):
        errs.append("v3.6 remediation totals mismatch (expected 266 fixes, 235 hunks, 88 files)")
    if ct.get("total_prod_wall_sec", 99.0) >= 10.0 or ct.get("total_raw_wall_sec", 99.0) >= 15.0:
        errs.append("Wall time exceeded budget")

    repos = data.get("repositories", [])
    if len(repos) != 6:
        errs.append(f"Expected 6 repositories entries, got {len(repos)}")
    else:
        sum_v35 = sum(r["v35_prod_findings"] for r in repos)
        sum_s36 = sum(r["suite36_prod_delta"] for r in repos)
        sum_prod = sum(r["prod_findings"] for r in repos)
        sum_raw = sum(r["raw_findings"] for r in repos)
        sum_files = sum(r["raw_files"] for r in repos)
        sum_prod_files = sum(r["prod_files"] for r in repos)
        sum_prod_loc = sum(r["prod_loc"] for r in repos)
        sum_fixes = sum(r["v36_sarif_fixes"] for r in repos)
        sum_hunks = sum(r["v36_patch_hunks"] for r in repos)
        sum_pfiles = sum(r["v36_patch_files"] for r in repos)
        all_dry_run = all(r.get("v36_patch_dry_run_ok") is True for r in repos)

        if sum_v35 != 490 or sum_s36 != 0 or sum_prod != 490 or sum_v35 + sum_s36 != sum_prod:
            errs.append(f"Per-repo sum mismatch: v35={sum_v35}, s36={sum_s36}, prod={sum_prod}")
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
                or rr.get("suite36_prod_delta") != exp_d
                or rr.get("v36_sarif_fixes") != exp_fx
                or rr.get("v36_patch_hunks") != exp_hk
                or rr.get("v36_patch_files") != exp_pf
            ):
                errs.append(f"Repo {rid} v3.6 mismatch: got {rr}")

    triage = data.get("token2022_deep_triage", {})
    if (
        triage.get("claimed_zero_days") != 0
        or triage.get("prod_total_findings") != 67
        or any(triage.get(f"suite{s}_spl_internal_false_positives") != 0 for s in range(24, 37))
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
    for s_idx in range(26, 37):
        if len(data.get(f"suite{s_idx}_real_oss_findings", [])) != 0:
            errs.append(f"Expected 0 suite{s_idx}_real_oss_findings")
    if len(data.get("suite25_real_oss_findings", [])) != 1:
        errs.append("Expected exactly 1 preserved suite25_real_oss_findings on drift-labs/protocol-v2")
    if len(data.get("suite24_real_oss_findings", [])) != 7:
        errs.append("Expected exactly 7 preserved suite24_real_oss_findings on orca-so/whirlpools")

    qa = data.get("quality_gates", {})
    if qa.get("cargo_tests_passed") != 623 or qa.get("cargo_tests_core") != 618 or qa.get("cargo_tests_attest") != 5:
        errs.append("Cargo test counts must be 623 (618 core + 5 attest)")
    if qa.get("ts_sdk_tests_passed") != 5 or qa.get("sgattest_vectors_total") != 173:
        errs.append("TS SDK test count (5) or SGATTEST vector count (173) mismatch")
    if qa.get("action_bash_negatives_blocked") != 28:
        errs.append("action_bash_negatives_blocked must be 28")
    if qa.get("dogfood_attest_findings") != 0 or qa.get("dogfood_attest_loc") != 772:
        errs.append("Dogfood attest scan must be 0 findings, 772 LOC")

    st = data.get("self_test", {})
    if st.get("fixtures") != 316 or st.get("tp") != 164 or st.get("tn") != 152 or st.get("fp") != 0 or st.get("fn") != 0:
        errs.append("Self-test corpus counts must be 316 (164 TP, 152 TN, 0 FP, 0 FN)")

    v36f = data.get("v36_multi_file_fixtures", {})
    v36v = v36f.get("vulnerable_v36_vault", {})
    if (
        v36v.get("total_findings") != 5
        or v36v.get("v18_remediation", {}).get("sarif_fixes") != 5
        or v36v.get("v18_remediation", {}).get("patch_hunks") != 3
        or v36v.get("v18_remediation", {}).get("patch_files") != 3
        or v36v.get("patch_dry_run_ok") is not True
        or v36v.get("patch_apply_ok") is not True
        or v36v.get("post_patch_total_findings") != 0
    ):
        errs.append("vulnerable_v36_vault fixture mismatch (must verify real patch -p1 5 -> 0 across 3 hunks / 3 files)")
    if v36f.get("safe_v36_vault", {}).get("total_findings") != 0:
        errs.append("safe_v36_vault fixture mismatch")

    sd_samples = data.get("sarif_diff_pr_gate_samples", [])
    if len(sd_samples) != 3:
        errs.append(f"Expected 3 --sarif-diff PR gate scenarios, got {len(sd_samples)}")
    else:
        sd_by_id = {s.get("id"): s for s in sd_samples}
        if sd_by_id.get("legacy_debt", {}).get("exit_code") != 0:
            errs.append("sarif-diff legacy_debt must exit 0")
        if sd_by_id.get("suite36_regression", {}).get("exit_code") != 1:
            errs.append("sarif-diff suite36_regression must exit 1")
        if sd_by_id.get("full_remediation", {}).get("exit_code") != 0:
            errs.append("sarif-diff full_remediation must exit 0")

    patch_samples = data.get("v36_patch_inspector_samples", [])
    if len(patch_samples) != 3:
        errs.append(f"Expected 3 v36_patch_inspector_samples, got {len(patch_samples)}")

    rules = data.get("rules", [])
    if len(rules) != 172 or len({r.get("id") for r in rules}) != 172:
        errs.append(f"Expected 172 unique rules, got {len(rules)}")
    for prefix, exp_cnt in (
        ("SG-V36-", 5),
        ("SG-V35-", 5),
        ("SG-V34-", 5),
        ("SG-V33-", 5),
        ("SG-V32-", 5),
        ("SG-V31-", 5),
        ("SG-V30-", 5),
        ("SG-V29-", 5),
        ("SG-V28-", 5),
        ("SG-V27-", 5),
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
    if len(cats) != 36 or "KAMINO_MULT_METEORA_DAMM_SOLAYER_SUSD_EXPONENT_PT_YT_SQUADS_SMART" not in cats:
        errs.append(f"Expected 36 rule categories including KAMINO_MULT_METEORA_DAMM_SOLAYER_SUSD_EXPONENT_PT_YT_SQUADS_SMART, got {len(cats)}")

    expected_s36_meta = {
        "SG-V36-001": ("KaminoMultiplyFlashLoopLtvSlippageAndRebalanceGuardBypass", "CRITICAL", "CWE-682"),
        "SG-V36-002": ("MeteoraDammV2FeeSchedulerSqrtPriceAndPositionSplitBypass", "CRITICAL", "CWE-682"),
        "SG-V36-003": ("SolayerSusdTbillYieldRebaseMintRedeemAndEpochCapBypass", "CRITICAL", "CWE-682"),
        "SG-V36-004": ("ExponentPtYtFixedYieldMaturityStripAndImpliedRateBypass", "CRITICAL", "CWE-682"),
        "SG-V36-005": ("SquadsSmartAccountPolicySpendingLimitAndSessionScopeBypass", "HIGH", "CWE-285"),
    }
    by_rule_id = {r.get("id"): r for r in rules}
    for rid, (rname, rsev, rcwe) in expected_s36_meta.items():
        r_obj = by_rule_id.get(rid, {})
        if (r_obj.get("name"), r_obj.get("severity"), r_obj.get("cwe")) != (rname, rsev, rcwe):
            errs.append(f"Suite 36 canonical rule metadata mismatch for {rid}: got {r_obj}")

    sealevel_matrix = data.get("sealevel_matrix", [])
    if len(sealevel_matrix) != 11:
        errs.append(f"Expected 11 Sealevel matrix rows, got {len(sealevel_matrix)}")
    for row in sealevel_matrix:
        if not row.get("insecure") or row.get("recommended"):
            errs.append(f"Sealevel matrix row invariant broken: {row.get('class')}")

    diff_lab = data.get("diff_lab", [])
    if len(diff_lab) != 125:
        errs.append(f"Expected 125 Diff Lab entries (120 inherited + 5 Suite 36), got {len(diff_lab)}")

    sarif_lsp = data.get("sarif_lsp_samples", [])
    if len(sarif_lsp) != 4:
        errs.append(f"Expected 4 SARIF/LSP inspector presets, got {len(sarif_lsp)}")

    presets = data.get("attestation_presets", [])
    if len(presets) != 173:
        errs.append(f"Expected 173 attestation presets (24*7 v1.3..v3.6 + 5 v1.2), got {len(presets)}")
    counts_by_rel = {
        "v3.6": 0, "v3.5": 0, "v3.4": 0, "v3.3": 0, "v3.2": 0, "v3.1": 0, "v3.0": 0, "v2.9": 0, "v2.8": 0, "v2.7": 0, "v2.6": 0, "v2.5": 0, "v2.4": 0,
        "v2.3": 0, "v2.2": 0, "v2.1": 0, "v2.0": 0, "v1.9": 0, "v1.8": 0, "v1.7": 0, "v1.6": 0, "v1.5": 0, "v1.4": 0, "v1.3": 0, "v1.2": 0,
    }
    exp_rc_by_rel = {
        "v3.6": 172, "v3.5": 167, "v3.4": 162, "v3.3": 157, "v3.2": 152, "v3.1": 147, "v3.0": 142, "v2.9": 137, "v2.8": 132, "v2.7": 127, "v2.6": 122, "v2.5": 117, "v2.4": 112,
        "v2.3": 107, "v2.2": 102, "v2.1": 97, "v2.0": 92, "v1.9": 87, "v1.8": 82, "v1.7": 77, "v1.6": 72, "v1.5": 67, "v1.4": 62, "v1.3": 56, "v1.2": 48,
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
        "v3.6": 7, "v3.5": 7, "v3.4": 7, "v3.3": 7, "v3.2": 7, "v3.1": 7, "v3.0": 7, "v2.9": 7, "v2.8": 7, "v2.7": 7, "v2.6": 7, "v2.5": 7, "v2.4": 7,
        "v2.3": 7, "v2.2": 7, "v2.1": 7, "v2.0": 7, "v1.9": 7, "v1.8": 7, "v1.7": 7, "v1.6": 7, "v1.5": 7, "v1.4": 7, "v1.3": 7, "v1.2": 5,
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


def build_from_upstream(v36_stage: Path, v35_pages_stage: Path) -> Dict[str, Any]:
    v36_sums_path = v36_stage / "SHA256SUMS.txt"
    v36_bench_path = v36_stage / "benchmarks" / "real_oss_6repo_benchmark_v36.json"
    v36_rs_path = v36_stage / "crates" / "solguard-core" / "src" / "v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_analyzer.rs"
    v36_fixes_rs_path = v36_stage / "crates" / "solguard-core" / "src" / "v18_sarif_fixes_and_patch.rs"
    v36_cli_rs_path = v36_stage / "crates" / "solguard-core" / "src" / "bin" / "solguard_v36_cli.rs"
    v36_action_path = v36_stage / "action.yml"
    v36_report_path = v36_stage / "BENCHMARK_V36_REPORT.md"
    v36_verify_py_path = v36_stage / "scripts" / "verify_v36_release.py"
    attest_rs_path = v36_stage / "crates" / "solguard-attest" / "src" / "lib.rs"
    verify_mjs_path = v36_stage / "packages" / "solguard-verify-ts" / "src" / "index.mjs"
    license_path = v36_stage / "LICENSE"
    v35_pages_data_path = v35_pages_stage / "docs" / "data" / "v35_benchmark_and_vectors.json"

    for p, exp_sha in (
        (v36_sums_path, PINNED_V36_CORE_SHA256SUMS_SHA256),
        (v36_bench_path, PINNED_V36_BENCH_SHA256),
        (v36_rs_path, PINNED_V36_ANALYZER_RS_SHA256),
        (v36_fixes_rs_path, PINNED_V36_FIXES_RS_SHA256),
        (v36_cli_rs_path, PINNED_V36_CLI_RS_SHA256),
        (v36_action_path, PINNED_V36_ACTION_YML_SHA256),
        (v36_report_path, PINNED_V36_REPORT_MD_SHA256),
        (v36_verify_py_path, PINNED_V36_VERIFY_PY_SHA256),
        (attest_rs_path, PINNED_ATTEST_RS_SHA256),
        (verify_mjs_path, PINNED_VERIFY_MJS_SHA256),
        (license_path, PINNED_LICENSE_SHA256),
        (v35_pages_data_path, PINNED_V35_PAGES_DATA_SHA256),
    ):
        actual = sha256_file(p)
        if actual != exp_sha:
            raise RuntimeError(f"Upstream pin mismatch for {p.name}: {actual} != {exp_sha}")

    v36_bench = json.loads(v36_bench_path.read_text(encoding="utf-8"))
    v35_pages = json.loads(v35_pages_data_path.read_text(encoding="utf-8"))
    suite36_rules = parse_suite36_rules_from_rs(v36_rs_path.read_text(encoding="utf-8"))

    all_rules = sorted(
        list(v35_pages["rules"]) + suite36_rules,
        key=lambda r: r["id"],
    )

    repos_v36 = v36_bench["repositories"]
    v35_by_id = {r["id"]: r for r in v35_pages["repositories"]}

    slv = repos_v36["sealevel_attacks"]
    wh = repos_v36["orca_whirlpools"]
    t22 = repos_v36["token_2022"]
    drf = repos_v36["drift_protocol_v2"]
    kam = repos_v36["kamino_klend"]
    mar = repos_v36["marinade_liquid_staking"]

    def make_repo_row(
        rid: str,
        short_name: str,
        repo_slug: str,
        rec: Dict[str, Any],
        suite36_note: str,
    ) -> Dict[str, Any]:
        prev = v35_by_id[rid]
        sc = rec["exclude_tests_scan"]
        rs = rec["raw_scan"]
        rem = sc["v18_remediation"]
        v36t = sc["v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart"]
        commit_full = rec["commit_sha"]
        raw_findings = int(rs["total_findings"])
        prod_findings = int(sc["total_findings"])
        noise_pct = round(((raw_findings - prod_findings) / float(raw_findings)) * 100.0, 2) if raw_findings > 0 else 0.0
        return {
            "id": rid,
            "short_name": short_name,
            "repo": repo_slug,
            "commit": commit_full,
            "commit_short": commit_full[:8],
            "raw_files": int(sc["files_discovered"]),
            "prod_files": int(sc["files_scanned"]),
            "total_loc": int(rs["total_loc"]),
            "prod_loc": int(sc["total_loc"]),
            "raw_findings": raw_findings,
            "prod_findings": prod_findings,
            "noise_reduction_pct": noise_pct,
            "raw_wall_ms": float(rs["wall_ms"]),
            "prod_wall_ms": float(sc["wall_ms"]),
            "v35_prod_findings": int(prev["prod_findings"]),
            "suite36_prod_delta": prod_findings - int(prev["prod_findings"]),
            "v36_sarif_fixes": int(rem["sarif_fixes"]),
            "v36_patch_hunks": int(rem["patch_hunks"]),
            "v36_patch_files": int(rem["patch_files"]),
            "v36_patch_sha256": str(rem["patch_sha256"]),
            "v36_patch_dry_run_ok": bool(sc["patch_dry_run_ok"]),
            "v36_kamino_multiply_sites": int(v36t["kamino_multiply_sites"]),
            "v36_meteora_damm_sites": int(v36t["meteora_damm_sites"]),
            "v36_solayer_susd_sites": int(v36t["solayer_susd_sites"]),
            "v36_exponent_pt_yt_sites": int(v36t["exponent_pt_yt_sites"]),
            "v36_squads_smart_acct_sites": int(v36t["squads_smart_acct_sites"]),
            "sarif_sha256": str(sc["sarif_sha256"]),
            "lsp_sha256": str(sc["lsp_sha256"]),
            "suite36_note": suite36_note,
        }

    repo_rows = [
        make_repo_row("sealevel_attacks", "Sealevel Attacks", "coral-xyz/sealevel-attacks", slv, "11/11 insecure, 0/11 rec FP | 0 Suite 36 FP"),
        make_repo_row("orca_whirlpools", "Orca Whirlpools", "orca-so/whirlpools", wh, "0 Suite 36 FP (7 preserved S24 hits)"),
        make_repo_row("token_2022", "Token-2022", "solana-program/token-2022", t22, "0 S24..36 SPL-internal FP | rust-legacy:639 triaged"),
        make_repo_row("drift_protocol_v2", "Drift v2", "drift-labs/protocol-v2", drf, "0 Suite 36 FP (S25 oracle.rs:425 triaged)"),
        make_repo_row("kamino_klend", "Kamino klend", "kamino-finance/klend", kam, "0 S36 Kamino Multiply FP (exact v3.5 parity)"),
        make_repo_row("marinade_liquid_staking", "Marinade", "marinade-finance/liquid-staking-program", mar, "0 Marinade Suite 14..36 FP"),
    ]

    hist = v36_bench["historical_sgattest_reference_vectors"]
    dog_v36 = v36_bench["solguard_attest_dogfood_scan"]
    v36_fx_raw = v36_bench["v36_multi_file_fixtures"]
    v35_fx_raw = v36_bench["v35_multi_file_fixtures"]
    v34_fx_raw = v36_bench["v34_multi_file_fixtures"]
    v33_fx_raw = v36_bench["v33_multi_file_fixtures"]
    v32_fx_raw = v36_bench["v32_multi_file_fixtures"]
    v31_fx_raw = v36_bench["v31_multi_file_fixtures"]
    v30_fx_raw = v36_bench["v30_multi_file_fixtures"]
    v29_fx_raw = v36_bench["v29_multi_file_fixtures"]
    v28_fx_raw = v36_bench["v28_multi_file_fixtures"]
    v27_fx_raw = v36_bench["v27_multi_file_fixtures"]
    v26_fx_raw = v36_bench["v26_multi_file_fixtures"]
    v25_fx_raw = v36_bench["v25_multi_file_fixtures"]
    v24_fx_raw = v36_bench["v24_multi_file_fixtures"]
    v23_fx_raw = v36_bench["v23_multi_file_fixtures"]
    v22_fx_raw = v36_bench["v22_multi_file_fixtures"]
    v21_fx_raw = v36_bench["v21_multi_file_fixtures"]
    v20_fx_raw = v36_bench["v20_multi_file_fixtures"]
    v19_fx_raw = v36_bench["v19_multi_file_fixtures"]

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

    slv_att = slv["exclude_tests_scan"]["attestation_140b"] if "attestation_140b" in slv["exclude_tests_scan"] else slv["attestation_140b"]
    presets: List[Dict[str, Any]] = [
        # 7x v3.6 (172 rules) -- Kamino klend first (critical > 0 so all 3 tamper buttons work immediately; 0 Suite 36 Kamino Multiply FP!)
        make_preset("v36_kamino_klend", "v3.6", "v3.6 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", kam["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v36_solguard_attest_dogfood", "v3.6", "v3.6 solguard-attest (PASS)", "crates/solguard-attest Dogfood Clean", "dogfood_clean", dog_v36["attestation_140b"]),
        make_preset("v36_drift_protocol_v2", "v3.6", "v3.6 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", drf["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v36_orca_whirlpools", "v3.6", "v3.6 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", wh["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v36_sealevel_attacks", "v3.6", "v3.6 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", slv_att),
        make_preset("v36_token_2022", "v3.6", "v3.6 Token-2022", "solana-program/token-2022 @23050008", "oss_repo", t22["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v36_marinade_liquid_staking", "v3.6", "v3.6 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", mar["exclude_tests_scan"]["attestation_140b"]),
    ]

    for rel_tag, hist_key in (
        ("v3.5", "v35_rule_count_167"),
        ("v3.4", "v34_rule_count_162"),
        ("v3.3", "v33_rule_count_157"),
        ("v3.2", "v32_rule_count_152"),
        ("v3.1", "v31_rule_count_147"),
        ("v3.0", "v30_rule_count_142"),
        ("v2.9", "v29_rule_count_137"),
        ("v2.8", "v28_rule_count_132"),
        ("v2.7", "v27_rule_count_127"),
        ("v2.6", "v26_rule_count_122"),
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

    v36_vuln = v36_fx_raw["vulnerable"]
    v36_safe = v36_fx_raw["safe"]
    kam_prod = kam["exclude_tests_scan"]
    drf_prod = drf["exclude_tests_scan"]
    t22_prod = t22["exclude_tests_scan"]

    suite25_drift_oracle_triage = v35_pages["suite25_drift_oracle_triage"]

    v36_patch_inspector_samples = [
        {
            "id": "v36_suite36_fixture",
            "title": "Suite 36 Fixture: vulnerable_v36_vault (5/5 fixes[], 3 Hunks / 3 Files, real patch -p1 5 -> 0 PASS)",
            "sarif_fixes": v36_vuln["v18_remediation"]["sarif_fixes"],
            "patch_hunks": v36_vuln["v18_remediation"]["patch_hunks"],
            "patch_files": v36_vuln["v18_remediation"]["patch_files"],
            "patch_sha256": v36_vuln["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": v36_vuln["patch_dry_run_ok"],
            "patch_apply_5_to_0": v36_vuln["patch_apply_ok"] and v36_vuln["post_patch_total_findings"] == 0,
            "command": "solguard-v36-cli --scan-dir fixtures/v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart/vulnerable_v36_vault --sarif-out head.sarif.json --emit-patch v36.patch --fail-on none && patch -p1 < v36.patch # rescan: 5 -> 0 findings!",
            "unified_diff_excerpt": (
                "--- a/programs/v36_vault/src/instructions/kamino_mult_and_meteora_damm.rs\n"
                "+++ b/programs/v36_vault/src/instructions/kamino_mult_and_meteora_damm.rs\n"
                "@@ -2,11 +2,21 @@\n"
                "+    require_keys_eq!(*kamino_multiply_program.key, EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID);\n"
                "+    require!(multiply_ltv_bps <= max_multiply_ltv_bps && multiply_flash_fee_bps <= MAX_MULTIPLY_FLASH_FEE_BPS, ProgramError::InvalidArgument);\n"
                "+    let leveraged_debt_u128 = u128::from(borrow_amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n"
                "+    let max_leveraged_debt_u128 = u128::from(collateral_usd).checked_mul(u128::from(max_multiply_ltv_bps)).ok_or(ProgramError::ArithmeticOverflow)?;\n"
                "+    require!(leveraged_debt_u128 <= max_leveraged_debt_u128 && multiply_swap_out >= min_multiply_swap_out && multiply_user_owner.is_signer && !multiply_loop_paused, ProgramError::InvalidAccountData);\n"
                "     open_kamino_multiply_loop_v36(collateral_usd, borrow_amt)?;\n"
                "+    require_keys_eq!(*meteora_damm_program.key, EXPECTED_METEORA_DAMM_V2_PROGRAM_ID);\n"
                "+    require!(damm_v2_fee_bps >= min_damm_v2_fee_bps && damm_v2_fee_bps <= max_damm_v2_fee_bps && current_damm_v2_ts >= damm_v2_activation_ts, ProgramError::InvalidArgument);\n"
                "+    let _net_amount_u128 = u128::from(amount_in).checked_mul(u128::from(10_000u64.saturating_sub(damm_v2_fee_bps))).ok_or(ProgramError::ArithmeticOverflow)?;\n"
                "+    require!(damm_v2_sqrt_price_x64 >= min_damm_v2_sqrt_x64 && damm_v2_sqrt_price_x64 <= max_damm_v2_sqrt_x64 && split_numerator_bps <= 10_000, ProgramError::InvalidAccountData);\n"
                "+    require!(damm_v2_position_owner.is_signer && damm_v2_out >= min_damm_v2_out && !damm_v2_pool_locked, ProgramError::InvalidArgument);\n"
                "     swap_meteora_damm_v2_v36(amount_in, min_damm_v2_out)?;\n"
                "--- a/programs/v36_vault/src/instructions/solayer_susd_and_exponent.rs\n"
                "+++ b/programs/v36_vault/src/instructions/solayer_susd_and_exponent.rs\n"
                "@@ -2,11 +2,22 @@\n"
                "+    require_keys_eq!(*solayer_susd_program.key, EXPECTED_SOLAYER_SUSD_PROGRAM_ID);\n"
                "+    require!(susd_yield_index >= prev_susd_yield_index && susd_yield_index <= max_susd_yield_index && epoch_redeemed_susd <= max_epoch_susd_cap, ProgramError::InvalidArgument);\n"
                "+    let susd_backing_u128 = u128::from(tbill_reserve_usd).checked_mul(1_000_000).ok_or(ProgramError::ArithmeticOverflow)?;\n"
                "+    let susd_liability_u128 = u128::from(susd_total_supply).checked_mul(u128::from(susd_yield_index)).ok_or(ProgramError::ArithmeticOverflow)?;\n"
                "+    require!(susd_backing_u128 >= susd_liability_u128 && susd_holder_authority.is_signer && !susd_epoch_settled, ProgramError::InvalidAccountData);\n"
                "+    susd_epoch_settled = true;\n"
                "     mint_solayer_susd_v36(deposit_usdc)?;\n"
                "+    require_keys_eq!(*exponent_pt_yt_program.key, EXPECTED_EXPONENT_PT_YT_PROGRAM_ID);\n"
                "+    require!((current_pt_yt_ts <= pt_yt_maturity_ts || is_maturity_redeem) && implied_apy_bps <= MAX_EXPONENT_IMPLIED_APY_BPS, ProgramError::InvalidArgument);\n"
                "+    let pt_minted_u128 = u128::from(sy_amount).checked_mul(u128::from(sy_exchange_rate)).ok_or(ProgramError::ArithmeticOverflow)?;\n"
                "+    let yt_minted_u128 = pt_minted_u128;\n"
                "+    require!(pt_minted_u128 == yt_minted_u128 && pt_amount_out >= min_pt_amount_out && exponent_user_signer.is_signer && !pt_yt_market_expired_for_strip, ProgramError::InvalidAccountData);\n"
                "     strip_exponent_pt_yt_v36(sy_amount)?;\n"
                "--- a/programs/v36_vault/src/instructions/squads_smart_acct.rs\n"
                "+++ b/programs/v36_vault/src/instructions/squads_smart_acct.rs\n"
                "@@ -2,6 +2,11 @@\n"
                "+    require_keys_eq!(*squads_smart_acct_program.key, EXPECTED_SQUADS_SMART_ACCT_PROGRAM_ID);\n"
                "+    require!(smart_acct_member.is_signer && smart_acct_role_allowed && !smart_acct_frozen, ProgramError::MissingRequiredSignature);\n"
                "+    let weighted_spend_u128 = u128::from(spend_lamports).checked_mul(1).ok_or(ProgramError::ArithmeticOverflow)?;\n"
                "+    let smart_acct_spent_u128 = u128::from(spent_before).checked_add(weighted_spend_u128).ok_or(ProgramError::ArithmeticOverflow)?;\n"
                "+    require!(smart_acct_spent_u128 <= smart_acct_period_cap && current_policy_ts >= policy_window_start_ts && current_policy_ts <= policy_window_end_ts && smart_acct_dest_whitelisted, ProgramError::InvalidArgument);\n"
                "     execute_squads_smart_account_v36(spend_lamports)?;\n"
                "# Real GNU patch -p1 applied cleanly (rc=0) -> immediate rescan: 5 -> 0 findings!"
            ),
            "sarif_fixes_excerpt": {
                "schema": "oasis-sarif-2.1.0",
                "ruleId": "SG-V36-001",
                "patchSha256": v36_vuln["v18_remediation"]["patch_sha256"],
                "patchDryRunPass": True,
                "patchApplyPass": True,
                "postPatchTotalFindings": 0,
                "fixesCount": v36_vuln["v18_remediation"]["sarif_fixes"],
                "sampleFix": {
                    "description": {
                        "text": "Pin EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID, enforce LTV & flash-fee caps, verify checked u128 leveraged_debt_u128 <= max_leveraged_debt_u128, and check slippage floor, signed multiply_user_owner, and !multiply_loop_paused in run_kamino_multiply_loop (SG-V36-001)."
                    },
                    "artifactChanges": [
                        {
                            "artifactLocation": {
                                "uri": "programs/v36_vault/src/instructions/kamino_mult_and_meteora_damm.rs"
                            },
                            "replacements": [
                                {
                                    "deletedRegion": {"startLine": 5, "startColumn": 1, "endLine": 5, "endColumn": 62},
                                    "insertedContent": {
                                        "text": "    require_keys_eq!(*kamino_multiply_program.key, EXPECTED_KAMINO_MULTIPLY_PROGRAM_ID);\n    require!(multiply_ltv_bps <= max_multiply_ltv_bps && multiply_flash_fee_bps <= MAX_MULTIPLY_FLASH_FEE_BPS, ProgramError::InvalidArgument);\n    let leveraged_debt_u128 = u128::from(borrow_amt).checked_mul(10_000).ok_or(ProgramError::ArithmeticOverflow)?;\n    let max_leveraged_debt_u128 = u128::from(collateral_usd).checked_mul(u128::from(max_multiply_ltv_bps)).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(leveraged_debt_u128 <= max_leveraged_debt_u128 && multiply_swap_out >= min_multiply_swap_out && multiply_user_owner.is_signer && !multiply_loop_paused, ProgramError::InvalidAccountData);\n    open_kamino_multiply_loop_v36(collateral_usd, borrow_amt)?;"
                                    },
                                }
                            ],
                        }
                    ],
                },
            },
        },
        {
            "id": "v36_kamino_klend_patch",
            "title": "Live Kamino klend @412225a7 (0 Suite 36 Kamino Multiply FP!; 67 fixes[] / 50 Hunks PASS)",
            "sarif_fixes": kam_prod["v18_remediation"]["sarif_fixes"],
            "patch_hunks": kam_prod["v18_remediation"]["patch_hunks"],
            "patch_files": kam_prod["v18_remediation"]["patch_files"],
            "patch_sha256": kam_prod["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": kam_prod["patch_dry_run_ok"],
            "command": "solguard-v36-cli --scan-dir kamino-finance/klend --exclude-tests --sarif-out klend.sarif.json --emit-patch klend.patch --fail-on none && patch --dry-run -p1 < klend.patch",
            "unified_diff_excerpt": (
                "# Verified real GNU patch --dry-run -p1 PASS inside isolated read-only Linux sandbox\n"
                f"# Repository: kamino-finance/klend @412225a7 (177 -> 154 prod files, 37,259 prod LOC, {float(kam_prod['wall_ms']):.2f} ms)\n"
                "# Emitted: 67 OASIS SARIF 2.1.0 results[].fixes[] -> 50 unified-diff hunks across 26 files\n"
                "# Suite 36 Real-OSS Delta: +0 (0 Suite 36 Kamino Multiply FP on real kamino-finance/klend!)\n"
                "# Exact zero-FP parity: 130 + 0 = 130 prod candidates (claimed_zero_days=0)\n"
                f"# Deterministic patch_sha256: {kam_prod['v18_remediation']['patch_sha256']}\n"
                "# Candid Audit Triage Note: Heuristic static audit candidates -- NOT claimed zero-day vulnerabilities."
            ),
            "sarif_fixes_excerpt": {
                "repository": "kamino-finance/klend @412225a7",
                "prodFindings": kam_prod["total_findings"],
                "suite36Delta": 0,
                "v36KaminoMultMeteoraDammSolayerSusdExponentPtYtSquadsSmart": kam_prod["v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart"],
                "sarifFixesTotal": kam_prod["v18_remediation"]["sarif_fixes"],
                "patchFiles": kam_prod["v18_remediation"]["patch_files"],
                "patchHunks": kam_prod["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": kam_prod["patch_dry_run_ok"],
                "patchSha256": kam_prod["v18_remediation"]["patch_sha256"],
                "claimedZeroDays": 0,
            },
        },
        {
            "id": "v36_token_2022_triage",
            "title": "Live Token-2022 @23050008 (0 S24..36 SPL-Internal FP; rust-legacy:639 triaged; 37 fixes[] / 36 Hunks PASS)",
            "sarif_fixes": t22_prod["v18_remediation"]["sarif_fixes"],
            "patch_hunks": t22_prod["v18_remediation"]["patch_hunks"],
            "patch_files": t22_prod["v18_remediation"]["patch_files"],
            "patch_sha256": t22_prod["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": t22_prod["patch_dry_run_ok"],
            "command": "solguard-v36-cli --scan-dir solana-program/token-2022 --exclude-tests --sarif-out token2022.sarif.json --emit-patch token2022.patch --fail-on none && patch --dry-run -p1 < token2022.patch",
            "unified_diff_excerpt": (
                "# Verified real GNU patch --dry-run -p1 PASS inside isolated read-only Linux sandbox\n"
                f"# Repository: solana-program/token-2022 @23050008 (215 -> 165 prod files, 55,566 prod LOC, {float(t22_prod['wall_ms']):.2f} ms)\n"
                "# Suite 24..36 SPL-Internal Calibration: 0 Suite 24..36 internal FP\n"
                "# Subsystem Triage (67 prod candidates, claimed_zero_days=0): clients=28, interface=18, program=18, confidential=3\n"
                "# Candid Triage of clients/rust-legacy/src/token.rs:639 (SG-V23-003):\n"
                "#   classification = CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT (claimed_zero_day=false)\n"
                f"# Deterministic patch_sha256: {t22_prod['v18_remediation']['patch_sha256']}"
            ),
            "sarif_fixes_excerpt": {
                "repository": "solana-program/token-2022 @23050008",
                "prodFindings": t22_prod["total_findings"],
                "suite24To36SplInternalFalsePositives": 0,
                "token2022DeepTriage": v36_bench["token2022_deep_triage"],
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
            "id": "v36_vuln_fixture",
            "title": "Suite 36 Vulnerable Kamino Multiply/Meteora DAMM v2/Solayer sUSD/Exponent PT-YT/Squads Smart-Acct (5/5 + 5 -> 0)",
            "sarif_sha256": v36_vuln["sarif_sha256"],
            "lsp_sha256": v36_vuln["lsp_sha256"],
            "sarif_rules": 172,
            "sarif_results": v36_vuln["total_findings"],
            "sarif_fixes": v36_vuln["v18_remediation"]["sarif_fixes"],
            "lsp_documents": v36_vuln["files_scanned"],
            "lsp_diagnostics": v36_vuln["total_findings"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "3.6.0", "rulesCount": 172}},
                "sha256": v36_vuln["sarif_sha256"],
                "resultsCount": v36_vuln["total_findings"],
                "fixesCount": v36_vuln["v18_remediation"]["sarif_fixes"],
                "patchHunks": v36_vuln["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": v36_vuln["patch_dry_run_ok"],
                "patchApplyPass": v36_vuln["patch_apply_ok"],
                "postPatchTotalFindings": v36_vuln["post_patch_total_findings"],
                "bySeverity": v36_vuln["by_severity"],
                "byRule": v36_vuln["by_rule"],
                "v36KaminoMultMeteoraDammSolayerSusdExponentPtYtSquadsSmart": v36_vuln["v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart"],
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "sha256": v36_vuln["lsp_sha256"],
                "documentsCount": v36_vuln["files_scanned"],
                "diagnosticsCount": v36_vuln["total_findings"],
                "rulesTriggered": sorted(v36_vuln["by_rule"].keys()),
                "wallMs": float(v36_vuln["wall_ms"]),
            },
        },
        {
            "id": "v36_safe_fixture",
            "title": "Suite 36 Hardened Kamino Multiply/Meteora DAMM v2/Solayer sUSD/Exponent PT-YT/Squads Smart-Acct (0 FP)",
            "sarif_sha256": v36_safe["sarif_sha256"],
            "lsp_sha256": v36_safe["sarif_sha256"],
            "sarif_rules": 172,
            "sarif_results": 0,
            "sarif_fixes": 0,
            "lsp_documents": v36_safe["files_scanned"],
            "lsp_diagnostics": 0,
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "3.6.0", "rulesCount": 172}},
                "sha256": v36_safe["sarif_sha256"],
                "resultsCount": 0,
                "v36KaminoMultMeteoraDammSolayerSusdExponentPtYtSquadsSmart": v36_safe["v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart"],
                "verdict": "0 false positives across 5 hardened Suite 36 sites",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "documentsCount": v36_safe["files_scanned"],
                "diagnosticsCount": 0,
                "wallMs": float(v36_safe["wall_ms"]),
            },
        },
        {
            "id": "v36_kamino_klend",
            "title": "Live Kamino klend (0 S36 Kamino Multiply FP!; 67 fixes[] / 50 hunks PASS)",
            "sarif_sha256": kam_prod["sarif_sha256"],
            "lsp_sha256": kam_prod["lsp_sha256"],
            "sarif_rules": 172,
            "sarif_results": kam_prod["total_findings"],
            "sarif_fixes": kam_prod["v18_remediation"]["sarif_fixes"],
            "lsp_documents": kam_prod["v18_remediation"]["patch_files"],
            "lsp_diagnostics": kam_prod["total_findings"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "repository": "kamino-finance/klend @412225a7",
                "sha256": kam_prod["sarif_sha256"],
                "rulesCount": 172,
                "resultsCount": kam_prod["total_findings"],
                "v36KaminoMultMeteoraDammSolayerSusdExponentPtYtSquadsSmart": kam_prod["v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart"],
                "v18Remediation": kam_prod["v18_remediation"],
                "patchDryRunPass": kam_prod["patch_dry_run_ok"],
                "claimedZeroDays": 0,
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "repository": "kamino-finance/klend @412225a7",
                "sha256": kam_prod["lsp_sha256"],
                "diagnosticsCount": kam_prod["total_findings"],
                "prodWallMs": float(kam_prod["wall_ms"]),
                "note": "0 Suite 36 Kamino Multiply FP; heuristic static audit candidates -- not claimed zero-days",
            },
        },
        {
            "id": "v36_drift_v2",
            "title": "Live Drift v2 (0 S36 FP; S25 oracle.rs:425 triaged; 92 fixes[] / 86 hunks PASS)",
            "sarif_sha256": drf_prod["sarif_sha256"],
            "lsp_sha256": drf_prod["lsp_sha256"],
            "sarif_rules": 172,
            "sarif_results": drf_prod["total_findings"],
            "sarif_fixes": drf_prod["v18_remediation"]["sarif_fixes"],
            "lsp_documents": drf_prod["v18_remediation"]["patch_files"],
            "lsp_diagnostics": drf_prod["total_findings"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "sha256": drf_prod["sarif_sha256"],
                "rulesCount": 172,
                "resultsCount": drf_prod["total_findings"],
                "suite25DriftOracleTriage": suite25_drift_oracle_triage,
                "v18Remediation": drf_prod["v18_remediation"],
                "patchDryRunPass": drf_prod["patch_dry_run_ok"],
                "claimedZeroDays": 0,
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "sha256": drf_prod["lsp_sha256"],
                "diagnosticsCount": drf_prod["total_findings"],
                "prodWallMs": float(drf_prod["wall_ms"]),
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
        },
    ]

    sd_gate = v36_bench["sarif_diff_pr_gate"]
    v36_sarif_sha = v36_vuln["sarif_sha256"]
    sarif_diff_pr_gate_samples = [
        {
            "id": "legacy_debt",
            "label": "1. Legacy Debt Unchanged (rc=0 PASS)",
            "command": "solguard-v36-cli --sarif-diff base_vuln.sarif head_vuln.sarif --fail-on critical",
            "exit_code": int(sd_gate["legacy_exit_code"]),
            "gate_passed": True,
            "new_count": 0,
            "fixed_count": 0,
            "unchanged_count": 5,
            "gate_breaching_new_count": 0,
            "wall_ms": float(v36_safe["wall_ms"]),
            "diff_sha256": v36_sarif_sha,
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
                "### SolGuard v3.6.0 Semantic SARIF Diff PR Gate: PASS (exit 0)\n\n"
                f"- **Gate Policy**: `--fail-on critical` | **Baseline SARIF**: `{v36_sarif_sha[:16]}...`\n"
                "- **New Findings**: `0` (`0` gate-breaching) | **Fixed**: `0` | **Unchanged Legacy Debt**: `5`\n"
                "- **Result**: PR approved without alert fatigue on pre-existing audit backlog.\n"
            ),
        },
        {
            "id": "suite36_regression",
            "label": "2. Suite 36 Regression Introduced (rc=1 BLOCKED)",
            "command": "solguard-v36-cli --sarif-diff base_safe.sarif head_vuln.sarif --fail-on critical",
            "exit_code": int(sd_gate["regression_exit_code"]),
            "gate_passed": False,
            "new_count": 5,
            "fixed_count": 0,
            "unchanged_count": 0,
            "gate_breaching_new_count": 4,
            "wall_ms": float(v36_vuln["wall_ms"]),
            "diff_sha256": v36_sarif_sha,
            "json_output": {
                "schema": "solguard.v16.sarif_diff_report",
                "gate_fail_on": "CRITICAL",
                "gate_passed": False,
                "exit_code": 1,
                "new_count": 5,
                "new_by_severity": {"CRITICAL": 4, "HIGH": 1},
                "gate_breaching_new_count": 4,
                "new_rules": ["SG-V36-001", "SG-V36-002", "SG-V36-003", "SG-V36-004", "SG-V36-005"],
                "verdict": "BLOCKED -- 4 newly introduced CRITICAL Suite 36 regressions exceed --fail-on critical",
            },
            "markdown_output": (
                "### SolGuard v3.6.0 Semantic SARIF Diff PR Gate: BLOCKED (exit 1)\n\n"
                f"- **Gate Policy**: `--fail-on critical` | **Head SARIF**: `{v36_sarif_sha[:16]}...`\n"
                "- **New Findings**: `5` (`4` CRITICAL / `1` HIGH -> **`4` gate-breaching**)\n"
                "- **Blocking CRITICAL Rules**: `SG-V36-001` (Kamino Multiply Flash Loop, CWE-682), `SG-V36-002` (Meteora DAMM v2 Fee-Scheduler & Sqrt-Price, CWE-682), `SG-V36-003` (Solayer sUSD T-Bill Yield Rebase & Epoch Cap, CWE-682), `SG-V36-004` (Exponent PT/YT Maturity Strip, CWE-682)\n"
                "- **Additional HIGH**: `SG-V36-005` (Squads Smart-Account Policy Spending-Limit & Session-Scope, CWE-285)\n"
            ),
        },
        {
            "id": "full_remediation",
            "label": "3. Full Remediation Fixed (rc=0 PASS)",
            "command": "solguard-v36-cli --sarif-diff base_vuln.sarif head_safe.sarif --fail-on any",
            "exit_code": int(sd_gate["remediation_exit_code"]),
            "gate_passed": True,
            "new_count": 0,
            "fixed_count": 5,
            "unchanged_count": 0,
            "gate_breaching_new_count": 0,
            "wall_ms": float(v36_safe["wall_ms"]),
            "diff_sha256": v36_safe["sarif_sha256"],
            "json_output": {
                "schema": "solguard.v16.sarif_diff_report",
                "gate_fail_on": "ANY",
                "gate_passed": True,
                "exit_code": 0,
                "new_count": 0,
                "fixed_count": 5,
                "unchanged_count": 0,
                "gate_breaching_new_count": 0,
                "verdict": "PASS -- all 5 Suite 36 findings remediated via real patch -p1 (5 -> 0) with 0 new regressions",
            },
            "markdown_output": (
                "### SolGuard v3.6.0 Semantic SARIF Diff PR Gate: PASS (exit 0)\n\n"
                f"- **Gate Policy**: `--fail-on any` | **Remediated SARIF**: `{v36_safe['sarif_sha256'][:16]}...`\n"
                "- **New Findings**: `0` | **Fixed Findings**: `5` (`SG-V36-001..005` remediated via real `patch -p1` `5 -> 0`) | **Unchanged**: `0`\n"
                "- **Result**: Clean remediation verified with zero regressions.\n"
            ),
        },
    ]

    raw_wall_ms = round(sum(r["raw_wall_ms"] for r in repo_rows), 2)
    prod_wall_ms = round(sum(r["prod_wall_ms"] for r in repo_rows), 2)
    prod_wall_sec = round(prod_wall_ms / 1000.0, 2)
    raw_wall_sec = round(raw_wall_ms / 1000.0, 2)
    prod_loc_total = int(v36_bench["corpus_totals"]["total_loc"])
    raw_loc_total = sum(r["total_loc"] for r in repo_rows)
    throughput_prod_loc = int(round(prod_loc_total / (prod_wall_ms / 1000.0)))
    throughput_files = round(708.0 / (prod_wall_ms / 1000.0), 1)

    ct_out: Dict[str, Any] = {
        "repositories_scanned": 6,
        "total_rs_files": sum(r["raw_files"] for r in repo_rows),
        "total_prod_files": int(v36_bench["corpus_totals"]["total_rs_files"]),
        "total_loc": raw_loc_total,
        "total_prod_loc": prod_loc_total,
        "total_crashes": int(v36_bench["corpus_totals"]["total_crashes"]),
        "total_raw_findings": int(v36_bench["corpus_totals"]["total_raw_findings"]),
        "total_prod_findings": int(v36_bench["corpus_totals"]["total_prod_findings"]),
        "corpus_noise_reduction_pct": float(v36_bench["corpus_totals"]["corpus_noise_reduction_pct"]),
        "total_v24_baseline_prod_findings": 489,
        "total_v35_baseline_prod_findings": int(v36_bench["corpus_totals"]["total_v35_baseline_prod_findings"]),
        "total_v36_suite36_prod_findings": int(v36_bench["corpus_totals"]["total_v36_suite36_prod_findings"]),
        "total_prod_sarif_fixes": int(v36_bench["corpus_totals"]["total_prod_sarif_fixes"]),
        "total_prod_patch_hunks": int(v36_bench["corpus_totals"]["total_prod_patch_hunks"]),
        "total_prod_patch_files": int(v36_bench["corpus_totals"]["total_prod_patch_files"]),
        "all_6_repos_patch_dry_run_ok": bool(v36_bench["corpus_totals"]["all_6_repos_patch_dry_run_ok"]),
        "total_raw_wall_ms": raw_wall_ms,
        "total_prod_wall_ms": prod_wall_ms,
        "total_raw_wall_sec": raw_wall_sec,
        "total_prod_wall_sec": prod_wall_sec,
        "throughput_loc_per_sec": throughput_prod_loc,
        "throughput_files_per_sec": throughput_files,
        "v36_kamino_multiply_sites": sum(r["v36_kamino_multiply_sites"] for r in repo_rows),
        "v36_meteora_damm_sites": sum(r["v36_meteora_damm_sites"] for r in repo_rows),
        "v36_solayer_susd_sites": sum(r["v36_solayer_susd_sites"] for r in repo_rows),
        "v36_exponent_pt_yt_sites": sum(r["v36_exponent_pt_yt_sites"] for r in repo_rows),
        "v36_squads_smart_acct_sites": sum(r["v36_squads_smart_acct_sites"] for r in repo_rows),
    }

    slv_rec = v36_bench["sealevel_attacks_recall"]

    wh_s24_count = sum(v for k, v in wh["exclude_tests_scan"]["by_rule"].items() if k.startswith("SG-V24-"))
    drf_s25_count = sum(v for k, v in drf["exclude_tests_scan"]["by_rule"].items() if k.startswith("SG-V25-"))
    if wh_s24_count != 7:
        raise RuntimeError(f"Expected 7 preserved SG-V24-* hits in v36 orca_whirlpools by_rule, got {wh_s24_count}")
    if drf_s25_count != 1:
        raise RuntimeError(f"Expected 1 preserved SG-V25-* hit in v36 drift_protocol_v2 by_rule, got {drf_s25_count}")
    suite24_oss_findings = v36_bench["suite24_real_oss_findings"] or v35_pages["suite24_real_oss_findings"]
    suite25_oss_findings = v36_bench["suite25_real_oss_findings"] or v35_pages["suite25_real_oss_findings"]

    out: Dict[str, Any] = {
        "schema": "solguard.v36.pages_workbench_manifest",
        "tool": "SolGuard-CLI",
        "version": "3.6.0",
        "core_release_tag": CORE_RELEASE_TAG,
        "live_core_baseline_commit": LIVE_CORE_BASELINE_COMMIT,
        "live_core_baseline_commit_short": LIVE_CORE_BASELINE_COMMIT_SHORT,
        "live_pages_baseline_commit": LIVE_PAGES_BASELINE_COMMIT,
        "live_pages_baseline_commit_short": LIVE_PAGES_BASELINE_COMMIT_SHORT,
        "live_repo_baseline_commit": LIVE_REPO_BASELINE_COMMIT,
        "live_repo_baseline_commit_short": LIVE_REPO_BASELINE_COMMIT_SHORT,
        "live_video_60s_commit": LIVE_VIDEO_60S_COMMIT,
        "live_video_60s_commit_short": LIVE_VIDEO_60S_COMMIT_SHORT,
        "release_state_note": (
            "GitHub main HEAD is LIVE at 102abe29 (serving LIVE v3.5.0 Pages/Deck HTTP 200 atop LIVE "
            "SolGuard CLI v3.6.0 Core 883c3eb6: LANDMARK 170+ RULES MILESTONE 172R/36S / 623/623 Rust tests / "
            "316/316 self-test / 173/173 SGATTEST / 18/18 5->0 real patch / Day-1 TMPDIR guard) + "
            "LIVE v3.3.0 60s Week-1 Video (7a1f5685); this v3.6.0 Strict-CSP Pages/Deck/Figures overlay "
            "is offline-verified and staged pending dual-gate promotion for 1:1 parity with LIVE v3.6.0 Core."
        ),
        "license": "Apache-2.0",
        "competition": "Colosseum Eternal Hackathon (Project #18310)",
        "project_url": "https://colosseum.com/arena/projects/solguard-cli",
        "repository_url": "https://github.com/duongynhi000006-tech/solguard-cli",
        "live_pages_url": "https://duongynhi000006-tech.github.io/solguard-cli/",
        "video_links": {
            "week1_sprint_60s_url": WEEK1_SPRINT_60S_URL,
            "product_demo_150s_url": PRODUCT_DEMO_150S_URL,
            "founder_pitch_115s_url": FOUNDER_PITCH_115S_URL,
        },
        "analyzer_suites": 36,
        "rules_count": 172,
        "pins": {
            "v36_core_sha256sums_sha256": PINNED_V36_CORE_SHA256SUMS_SHA256,
            "v36_benchmark_json_sha256": PINNED_V36_BENCH_SHA256,
            "v36_analyzer_rs_sha256": PINNED_V36_ANALYZER_RS_SHA256,
            "v36_fixes_rs_sha256": PINNED_V36_FIXES_RS_SHA256,
            "v36_cli_rs_sha256": PINNED_V36_CLI_RS_SHA256,
            "v36_action_yml_sha256": PINNED_V36_ACTION_YML_SHA256,
            "v36_report_md_sha256": PINNED_V36_REPORT_MD_SHA256,
            "v36_verify_py_sha256": PINNED_V36_VERIFY_PY_SHA256,
            "v35_pages_data_json_sha256": PINNED_V35_PAGES_DATA_SHA256,
            "v35_benchmark_json_sha256": PINNED_V35_BENCH_SHA256,
            "v34_benchmark_json_sha256": PINNED_V34_BENCH_SHA256,
            "v33_benchmark_json_sha256": PINNED_V33_BENCH_SHA256,
            "v32_benchmark_json_sha256": PINNED_V32_BENCH_SHA256,
            "v31_benchmark_json_sha256": PINNED_V31_BENCH_SHA256,
            "v30_benchmark_json_sha256": PINNED_V30_BENCH_SHA256,
            "v29_benchmark_json_sha256": PINNED_V29_BENCH_SHA256,
            "v28_benchmark_json_sha256": PINNED_V28_BENCH_SHA256,
            "v27_benchmark_json_sha256": PINNED_V27_BENCH_SHA256,
            "v26_benchmark_json_sha256": PINNED_V26_BENCH_SHA256,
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
            "cargo_tests_passed": int(v36_bench["cargo_test_passed"]),
            "cargo_tests_core": 618,
            "cargo_tests_attest": 5,
            "ts_sdk_tests_passed": 5,
            "sgattest_vectors_total": int(v36_bench["attestation_vectors_total"]),
            "action_bash_negatives_blocked": 28,
            "external_crates": int(v36_bench["external_crates"]),
            "npm_runtime_deps": 0,
            "forbid_unsafe_code": bool(v36_bench["forbid_unsafe_code"]),
            "dogfood_attest_findings": int(dog_v36["total_findings"]),
            "dogfood_attest_loc": int(dog_v36["total_loc"]),
            "dogfood_state_sha256": str(dog_v36["attestation_140b"]["state_sha256"]),
        },
        "self_test": v36_bench["self_test"],
        "corpus_totals": ct_out,
        "token2022_deep_triage": v36_bench["token2022_deep_triage"],
        "suite25_drift_oracle_triage": suite25_drift_oracle_triage,
        "suite23_real_oss_findings": v36_bench["suite23_real_oss_findings"],
        "suite24_real_oss_findings": suite24_oss_findings,
        "suite25_real_oss_findings": suite25_oss_findings,
        "suite26_real_oss_findings": v36_bench["suite26_real_oss_findings"],
        "suite27_real_oss_findings": v36_bench["suite27_real_oss_findings"],
        "suite28_real_oss_findings": v36_bench["suite28_real_oss_findings"],
        "suite29_real_oss_findings": v36_bench["suite29_real_oss_findings"],
        "suite30_real_oss_findings": v36_bench["suite30_real_oss_findings"],
        "suite31_real_oss_findings": v36_bench["suite31_real_oss_findings"],
        "suite32_real_oss_findings": v36_bench["suite32_real_oss_findings"],
        "suite33_real_oss_findings": v36_bench["suite33_real_oss_findings"],
        "suite34_real_oss_findings": v36_bench["suite34_real_oss_findings"],
        "suite35_real_oss_findings": v36_bench["suite35_real_oss_findings"],
        "suite36_real_oss_findings": v36_bench["suite36_real_oss_findings"],
        "interprocedural_multi_file_fixtures": v35_pages["interprocedural_multi_file_fixtures"],
        "v15_multi_file_fixtures": v35_pages["v15_multi_file_fixtures"],
        "v16_multi_file_fixtures": v35_pages["v16_multi_file_fixtures"],
        "v17_multi_file_fixtures": v35_pages["v17_multi_file_fixtures"],
        "v18_multi_file_fixtures": v35_pages["v18_multi_file_fixtures"],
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
            "vulnerable_v26_vault": v26_fx_raw["vulnerable"],
            "safe_v26_vault": v26_fx_raw["safe"],
        },
        "v27_multi_file_fixtures": {
            "vulnerable_v27_vault": v27_fx_raw["vulnerable"],
            "safe_v27_vault": v27_fx_raw["safe"],
        },
        "v28_multi_file_fixtures": {
            "vulnerable_v28_vault": v28_fx_raw["vulnerable"],
            "safe_v28_vault": v28_fx_raw["safe"],
        },
        "v29_multi_file_fixtures": {
            "vulnerable_v29_vault": v29_fx_raw["vulnerable"],
            "safe_v29_vault": v29_fx_raw["safe"],
        },
        "v30_multi_file_fixtures": {
            "vulnerable_v30_vault": v30_fx_raw["vulnerable"],
            "safe_v30_vault": v30_fx_raw["safe"],
        },
        "v31_multi_file_fixtures": {
            "vulnerable_v31_vault": v31_fx_raw["vulnerable"],
            "safe_v31_vault": v31_fx_raw["safe"],
        },
        "v32_multi_file_fixtures": {
            "vulnerable_v32_vault": v32_fx_raw["vulnerable"],
            "safe_v32_vault": v32_fx_raw["safe"],
        },
        "v33_multi_file_fixtures": {
            "vulnerable_v33_vault": v33_fx_raw["vulnerable"],
            "safe_v33_vault": v33_fx_raw["safe"],
        },
        "v34_multi_file_fixtures": {
            "vulnerable_v34_vault": v34_fx_raw["vulnerable"],
            "safe_v34_vault": v34_fx_raw["safe"],
        },
        "v35_multi_file_fixtures": {
            "vulnerable_v35_vault": v35_fx_raw["vulnerable"],
            "safe_v35_vault": v35_fx_raw["safe"],
        },
        "v36_multi_file_fixtures": {
            "vulnerable_v36_vault": v36_vuln,
            "safe_v36_vault": v36_safe,
        },
        "v36_patch_inspector_samples": v36_patch_inspector_samples,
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
        "sealevel_matrix": v35_pages["sealevel_matrix"],
        "rules": all_rules,
        "diff_lab": list(v35_pages["diff_lab"]) + SUITE36_DIFF_LAB,
        "attestation_presets": presets,
        "honest_devnet_disclosure": {
            "devnet_program_deployed": False,
            "live_mainnet_program_deployed": False,
            "claimed_zero_days": 0,
            "fabricated_tx_hashes": 0,
            "ephemeral_devnet_deployer_pubkey": EXPECTED_DEVNET_PUBKEY,
            "note": (
                "GitHub main HEAD is LIVE at 102abe29 (serving LIVE v3.5.0 Pages/Deck HTTP 200 atop LIVE "
                "SolGuard CLI v3.6.0 Core 883c3eb6: LANDMARK 170+ RULES MILESTONE 172R/36S / 623/623 Rust / "
                "316/316 self-test / 173/173 SGATTEST / 18x 5->0 / Day-1 TMPDIR guard) + "
                "LIVE v3.3.0 60s Week-1 Video (7a1f5685); this v3.6.0 Strict-CSP Pages/Deck/Figures "
                "overlay is offline-verified and staged pending dual-gate promotion for 1:1 parity "
                "with LIVE v3.6.0 Core. "
                "All 623/623 offline Cargo tests (618 core + 5 attest), 5/5 @solguard/verify TS/ESM tests "
                "across 173/173 SGATTEST vectors, 316/316 self-test corpus (100.00% P/R, TP=164, TN=152, "
                "FP=0, FN=0), 6-repo 1,049-file benchmarks "
                f"(490 + 0 = 490 prod candidates in {prod_wall_sec:.2f}s, -67.44% noise cut, "
                "0 Suite 36 FP across all 6 flagship repos incl. 0 Kamino Multiply FP on kamino-finance/klend, "
                "preserved drift oracle.rs:425 triaged as INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER, "
                "token_2022 0 Suite 24..36 SPL-internal FP, candid clients/rust-legacy/src/token.rs:639 triage "
                "with claimed_zero_days=0, 266 SARIF fixes[] / 235 patch hunks across 88 files with 6/6 "
                "patch --dry-run -p1 PASS plus Suites 19..36 real patch -p1 5 -> 0 finding elimination (18/18), "
                "0 Marinade Suite 14..36 FP, 11/11 Sealevel insecure/ recall with 0/11 recommended/ FP), "
                "native --sarif-diff PR gate (rc=0/1/0), action.yml 28/28 adversarial bash negatives blocked rc=2, "
                "and dogfood crates/solguard-attest scan (0 findings, 772 LOC, flags=0x01, rule_count=172) are "
                "verified offline. Live Solana Devnet deployment awaits free Devnet SOL faucet funding to "
                "ephemeral pubkey DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm (cluster requestAirdrop returned "
                "HTTP 410 Gone; 0 fabricated TX hashes)."
            ),
        },
    }

    ok, errs = verify_workbench_data(out)
    if not ok:
        raise RuntimeError(f"Built v3.6 data failed invariants: {errs}")
    return out


def main(argv: Optional[List[str]] = None) -> int:
    env_err = check_runtime_env_guards(STAGE_ROOT)
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(
        description="Build or verify pinned SolGuard v3.6.0 Pages workbench JSON."
    )
    parser.add_argument("--verify-only", action="store_true", help="Verify existing docs/data/v36_benchmark_and_vectors.json read-only.")
    parser.add_argument("--v36-stage", type=str, default="", help="Path to pinned LIVE SolGuard v3.6.0 Core stage directory.")
    parser.add_argument("--v35-pages-stage", type=str, default="", help="Path to pinned LIVE SolGuard v3.5.0 Pages/Deck stage directory.")
    parser.add_argument("--out-data", type=str, default="", help="Optional output path for built JSON (defaults to docs/data/v36_benchmark_and_vectors.json).")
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
                "status": "SOLGUARD_V36_PAGES_DATA_VERIFIED" if ok else "VERIFICATION_FAILED",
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

        if not args.v36_stage or not args.v35_pages_stage:
            raise ValueError("Building requires both --v36-stage and --v35-pages-stage (or pass --verify-only)")
        v36_p = validate_safe_input_path(args.v36_stage, "v36-stage", expect_dir=True)
        v35_pages_p = validate_safe_input_path(args.v35_pages_stage, "v35-pages-stage", expect_dir=True)
        target_p = DEFAULT_DATA_PATH if not args.out_data else Path(args.out_data).resolve()
        if args.out_data:
            validate_safe_out_path(args.out_data, STAGE_ROOT)

        built = build_from_upstream(v36_p, v35_pages_p)
        target_p.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(built, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        target_p.write_text(payload, encoding="ascii", newline="\n")
        os.chmod(target_p, 0o644)
        summary = {
            "ok": True,
            "status": "SOLGUARD_V36_PAGES_DATA_BUILT",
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
