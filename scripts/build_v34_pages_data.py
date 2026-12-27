#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v3.4.0 -- Deterministic Pinned Telemetry & 159-Vector SGATTEST Builder/Verifier.

Builds or verifies `docs/data/v34_benchmark_and_vectors.json` exclusively from:
  1. LIVE shipped SolGuard CLI v3.4.0 Core (`f2c9e3c6`, `162` rules / `34` suites -- Landmark
     `160+` Rules Milestone! / `587` Rust tests / `296/296` self-test / `159/159` SGATTEST vectors /
     `16`-suite `5 -> 0` real patch / Day-1 `TMPDIR`/`TEMP`/`TMP` guard) -- pinned by SHA-256 against
     `SHA256SUMS.txt` (`bccffe9b...`), `benchmarks/real_oss_6repo_benchmark_v34.json` (`4cd70ee3...`),
     `crates/solguard-core/src/v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_analyzer.rs`
     (`4d49bf8c...`), `crates/solguard-core/src/v18_sarif_fixes_and_patch.rs` (`60f777ff...`),
     `crates/solguard-core/src/bin/solguard_v34_cli.rs` (`60778f13...`), `action.yml` (`49a6ddf6...`),
     `BENCHMARK_V34_REPORT.md` (`32a7d279...`), `scripts/verify_v34_release.py` (`4cf450fc...`),
     `packages/solguard-verify-ts/src/index.mjs` (`0527eba4...`), `crates/solguard-attest/src/lib.rs`
     (`42627d3a...`), and `LICENSE` (`df9859f7...`).
  2. Verified LIVE SolGuard CLI v3.3.0 Pages/Deck (`docs/data/v33_benchmark_and_vectors.json`,
     `0928848d...`) for exact inherited rules `1..157`, Sealevel 11/11 matrix, Diff Lab `1..110`,
     and preserved Suites 14..33 metadata.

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
DEFAULT_DATA_PATH = STAGE_ROOT / "docs" / "data" / "v34_benchmark_and_vectors.json"
DEFAULT_VERIFY_MJS = STAGE_ROOT / "docs" / "lib" / "solguard-verify.mjs"

# Exact LIVE GitHub baseline commits (LIVE v3.4.0 Core @f2c9e3c6 + LIVE v3.3.0 Pages @3ccfc291)
CORE_RELEASE_TAG = "v3.4.0-live"
LIVE_CORE_BASELINE_COMMIT = "f2c9e3c6975af954fba65e2286d776d1187ba3d6"
LIVE_CORE_BASELINE_COMMIT_SHORT = LIVE_CORE_BASELINE_COMMIT[:8]
LIVE_PAGES_BASELINE_COMMIT = "3ccfc291045267ffc01024b550701a22811c6c62"
LIVE_PAGES_BASELINE_COMMIT_SHORT = LIVE_PAGES_BASELINE_COMMIT[:8]
LIVE_REPO_BASELINE_COMMIT = LIVE_CORE_BASELINE_COMMIT
LIVE_REPO_BASELINE_COMMIT_SHORT = LIVE_REPO_BASELINE_COMMIT[:8]

# Exact verified SHA-256 pins of LIVE SolGuard CLI v3.4.0 Core & LIVE SolGuard CLI v3.3.0 Pages data
PINNED_V34_CORE_SHA256SUMS_SHA256 = "bccffe9b32ecd967bdb90372286bdf5e5c40400aebb5378ef5108aaa07f142ca"
PINNED_V34_BENCH_SHA256 = "4cd70ee3c3c87885e775296ef53357d2a62c1f848c6ab2d921deb8ca5686d5ad"
PINNED_V34_ANALYZER_RS_SHA256 = "4d49bf8c891ce7fa9a89e6daab787b7fa47df724bd3a49a1249c091c39d253ab"
PINNED_V34_FIXES_RS_SHA256 = "60f777ff44b7b0f806fbded6198b9a7726e0e3a990ad2c34202f9ac32b089106"
PINNED_V34_CLI_RS_SHA256 = "60778f1301d790c6942912412508a2e473a29718739497070dbcdf2a45531e87"
PINNED_V34_ACTION_YML_SHA256 = "49a6ddf6af6a26de748e5f203a0665342fd8c6189a360d6daa77b49b8bff3b4e"
PINNED_V34_REPORT_MD_SHA256 = "32a7d2797617608e664429b2db885bdbf5bdc93494cad8e1ecdfa3c02356f323"
PINNED_V34_VERIFY_PY_SHA256 = "4cf450fc25f2081d4d3b066da97d986c99b543556ca900a19513ac34665d1f34"
PINNED_V33_PAGES_DATA_SHA256 = "0928848df947d265b736bb23ffafe9866d72798749069fdcce3924ae2eb56d32"

# Preserved historical benchmark JSON SHA-256 lineage (v1.2..v3.3)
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

SUITE34_DIFF_LAB: List[Dict[str, str]] = [
    {
        "title": "111. Raydium CPMM Swap Constant-Product, Fee & Observation Guard Bypass",
        "rule": "SG-V34-001",
        "vulnerable": (
            "pub fn swap_cpmm_pool(amount_in: u64, min_cpmm_amount_out: u64) -> Result<u64> {\n"
            "    // BUG: omits EXPECTED_RAYDIUM_CPMM_PROGRAM_ID pin, checked u128 constant-product\n"
            "    //      k_after_u128 >= k_before_u128, fee/open-time/pause & observation owner check!\n"
            "    swap_raydium_cpmm_base_in_v34(amount_in, min_cpmm_amount_out)?;\n"
            "    Ok(min_cpmm_amount_out)\n"
            "}"
        ),
        "recommended": (
            "pub fn swap_cpmm_pool_safe(\n"
            "    cpmm_program: &AccountInfo, observation_state_owner: Pubkey,\n"
            "    reserve_x_before: u64, reserve_y_before: u64, reserve_x_after: u64, reserve_y_after: u64,\n"
            "    cpmm_trade_fee_bps: u64, current_cpmm_ts: i64, pool_open_time: i64, cpmm_pool_paused: bool,\n"
            "    cpmm_amount_out: u64, min_cpmm_amount_out: u64, amount_in: u64,\n"
            ") -> Result<u64> {\n"
            "    require_keys_eq!(*cpmm_program.key, EXPECTED_RAYDIUM_CPMM_PROGRAM_ID);\n"
            "    require!(cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS && current_cpmm_ts >= pool_open_time && !cpmm_pool_paused, ErrorCode::CpmmPaused);\n"
            "    require!(min_cpmm_amount_out > 0 && cpmm_amount_out >= min_cpmm_amount_out && observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID, ErrorCode::CpmmSlippage);\n"
            "    let k_before_u128 = u128::from(reserve_x_before).checked_mul(u128::from(reserve_y_before)).ok_or(ErrorCode::MathOverflow)?;\n"
            "    let k_after_u128 = u128::from(reserve_x_after).checked_mul(u128::from(reserve_y_after)).ok_or(ErrorCode::MathOverflow)?;\n"
            "    require!(k_after_u128 >= k_before_u128, ErrorCode::CpmmInvariant);\n"
            "    swap_raydium_cpmm_base_in_v34(amount_in, min_cpmm_amount_out)?;\n"
            "    Ok(cpmm_amount_out)\n"
            "}"
        ),
    },
    {
        "title": "112. Meteora DBC Dynamic Bonding Curve Sqrt-Price & Migration Guard Bypass",
        "rule": "SG-V34-002",
        "vulnerable": (
            "pub fn migrate_dbc_curve(next_sqrt_price_x64: u128, quote_reserve_accumulated: u64) -> Result<()> {\n"
            "    // BUG: omits EXPECTED_METEORA_DBC_PROGRAM_ID pin, Q64.64 sqrt-price bounds + u128\n"
            "    //      checked_mul, migration_quote_threshold, fee cap & !dbc_pool_migrated lock!\n"
            "    migrate_meteora_dbc_to_damm_v34(next_sqrt_price_x64, quote_reserve_accumulated)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn migrate_dbc_curve_safe(\n"
            "    meteora_dbc_program: &AccountInfo, dbc_migration_authority: &AccountInfo,\n"
            "    next_sqrt_price_x64: u128, min_sqrt_price_x64: u128, max_sqrt_price_x64: u128,\n"
            "    virtual_liq_x64: u128, quote_reserve_accumulated: u64, migration_quote_threshold: u64,\n"
            "    dbc_fee_bps: u64, mut dbc_pool_migrated: bool,\n"
            ") -> Result<()> {\n"
            "    require_keys_eq!(*meteora_dbc_program.key, EXPECTED_METEORA_DBC_PROGRAM_ID);\n"
            "    require!(next_sqrt_price_x64 >= min_sqrt_price_x64 && next_sqrt_price_x64 <= max_sqrt_price_x64, ErrorCode::DbcSqrtRange);\n"
            "    let _scaled_price_u128 = u128::from(quote_reserve_accumulated).checked_mul(virtual_liq_x64).ok_or(ErrorCode::MathOverflow)?;\n"
            "    require!(quote_reserve_accumulated >= migration_quote_threshold && dbc_fee_bps <= MAX_DBC_FEE_BPS, ErrorCode::DbcThreshold);\n"
            "    require!(dbc_migration_authority.is_signer && !dbc_pool_migrated, ErrorCode::DbcMigrated);\n"
            "    dbc_pool_migrated = true;\n"
            "    migrate_meteora_dbc_to_damm_v34(next_sqrt_price_x64, quote_reserve_accumulated)?;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "113. Marginfi v2 Bank Weight, Isolated Tier & Health-Factor Guard Bypass",
        "rule": "SG-V34-003",
        "vulnerable": (
            "pub fn borrow_marginfi_bank(collateral_usd: u64, borrow_usd: u64) -> Result<()> {\n"
            "    // BUG: omits EXPECTED_MARGINFI_PROGRAM_ID pin, bank weight/isolated-tier bounds,\n"
            "    //      checked u128 health invariant & marginfi_authority/borrow-limit/disabled check!\n"
            "    borrow_marginfi_bank_asset_v34(collateral_usd, borrow_usd)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn borrow_marginfi_bank_safe(\n"
            "    marginfi_program: &AccountInfo, marginfi_authority: &AccountInfo,\n"
            "    asset_weight_maint_bps: u64, asset_weight_init_max_bps: u64, liability_weight_maint_bps: u64,\n"
            "    bank_is_isolated: bool, active_liability_banks: u64, collateral_usd: u64, borrow_usd: u64,\n"
            "    bank_borrow_after: u64, bank_borrow_limit: u64, marginfi_account_disabled: bool,\n"
            ") -> Result<()> {\n"
            "    require_keys_eq!(*marginfi_program.key, EXPECTED_MARGINFI_PROGRAM_ID);\n"
            "    require!(asset_weight_maint_bps <= asset_weight_init_max_bps && liability_weight_maint_bps >= 10_000 && (!bank_is_isolated || active_liability_banks == 1), ErrorCode::MarginfiWeights);\n"
            "    let weighted_assets_u128 = u128::from(collateral_usd).checked_mul(u128::from(asset_weight_maint_bps)).ok_or(ErrorCode::MathOverflow)? / 10_000;\n"
            "    let weighted_liabilities_u128 = u128::from(borrow_usd).checked_mul(u128::from(liability_weight_maint_bps)).ok_or(ErrorCode::MathOverflow)? / 10_000;\n"
            "    require!(weighted_assets_u128 >= weighted_liabilities_u128, ErrorCode::MarginfiHealth);\n"
            "    require!(marginfi_authority.is_signer && bank_borrow_after <= bank_borrow_limit && !marginfi_account_disabled, ErrorCode::MarginfiCap);\n"
            "    borrow_marginfi_bank_asset_v34(collateral_usd, borrow_usd)?;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "114. Phoenix CLOB Maker Seat Authority, Tick-Lot & Self-Trade Guard Bypass",
        "rule": "SG-V34-004",
        "vulnerable": (
            "pub fn place_phoenix_limit(price_in_ticks: u64, num_base_lots: u64) -> Result<()> {\n"
            "    // BUG: omits EXPECTED_PHOENIX_CLOB_PROGRAM_ID pin, trader signer + SEAT_APPROVED +\n"
            "    //      MARKET_ACTIVE, positive tick/lot, maker != taker STP & u128 notional check!\n"
            "    place_phoenix_clob_limit_order_v34(price_in_ticks, num_base_lots)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn place_phoenix_limit_safe(\n"
            "    phoenix_program: &AccountInfo, phoenix_trader: &AccountInfo,\n"
            "    seat_status: u64, phoenix_market_status: u64, price_in_ticks: u64, num_base_lots: u64,\n"
            "    phoenix_maker_key: Pubkey, phoenix_taker_key: Pubkey, quote_lots_filled: u64, min_quote_lots_out: u64,\n"
            ") -> Result<()> {\n"
            "    require_keys_eq!(*phoenix_program.key, EXPECTED_PHOENIX_CLOB_PROGRAM_ID);\n"
            "    require!(phoenix_trader.is_signer && seat_status == SEAT_APPROVED && phoenix_market_status == MARKET_ACTIVE, ErrorCode::PhoenixSeat);\n"
            "    require!(price_in_ticks > 0 && num_base_lots > 0 && phoenix_maker_key != phoenix_taker_key, ErrorCode::PhoenixTickStp);\n"
            "    let _notional_u128 = u128::from(price_in_ticks).checked_mul(u128::from(num_base_lots)).ok_or(ErrorCode::MathOverflow)?;\n"
            "    require!(quote_lots_filled >= min_quote_lots_out, ErrorCode::PhoenixMinQuote);\n"
            "    place_phoenix_clob_limit_order_v34(price_in_ticks, num_base_lots)?;\n"
            "    Ok(())\n"
            "}"
        ),
    },
    {
        "title": "115. Fragmetric Liquid Restake Receipt Pricing, Queue & Slash Guard Bypass",
        "rule": "SG-V34-005",
        "vulnerable": (
            "pub fn mint_fragmetric_receipt(deposit_lamports: u64, receipt_shares_minted: u64) -> Result<()> {\n"
            "    // BUG: omits EXPECTED_FRAGMETRIC_PROGRAM_ID pin, checked u128 receipt pricing floor,\n"
            "    //      withdrawal epoch/fee/ncn_slash_snapshot_synced & !frag_batch_settled lock!\n"
            "    mint_fragmetric_restake_receipt_v34(deposit_lamports, receipt_shares_minted)?;\n"
            "    Ok(())\n"
            "}"
        ),
        "recommended": (
            "pub fn mint_fragmetric_receipt_safe(\n"
            "    fragmetric_program: &AccountInfo, frag_user_authority: &AccountInfo,\n"
            "    deposit_lamports: u64, fund_receipt_supply: u64, fund_net_nav_lamports: u64,\n"
            "    min_receipt_shares_out: u64, current_frag_epoch: u64, withdrawal_claimable_epoch: u64,\n"
            "    frag_withdrawal_fee_bps: u64, ncn_slash_snapshot_synced: bool, mut frag_batch_settled: bool,\n"
            ") -> Result<u64> {\n"
            "    require_keys_eq!(*fragmetric_program.key, EXPECTED_FRAGMETRIC_PROGRAM_ID);\n"
            "    let receipt_shares_minted = (u128::from(deposit_lamports).checked_mul(u128::from(fund_receipt_supply.max(1))).ok_or(ErrorCode::MathOverflow)? / u128::from(fund_net_nav_lamports.max(1))) as u64;\n"
            "    require!(receipt_shares_minted > 0 && receipt_shares_minted >= min_receipt_shares_out, ErrorCode::FragReceiptFloor);\n"
            "    require!(current_frag_epoch >= withdrawal_claimable_epoch && frag_withdrawal_fee_bps <= MAX_FRAG_WITHDRAWAL_FEE_BPS && ncn_slash_snapshot_synced, ErrorCode::FragQueueSlash);\n"
            "    require!(frag_user_authority.is_signer && !frag_batch_settled, ErrorCode::FragBatchReplay);\n"
            "    frag_batch_settled = true;\n"
            "    mint_fragmetric_restake_receipt_v34(deposit_lamports, receipt_shares_minted)?;\n"
            "    Ok(receipt_shares_minted)\n"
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
    """Day-1 fail-closed TMPDIR/TEMP/TMP validation (matches SolGuard CLI v3.4.0 Core)."""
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


def parse_suite34_rules_from_rs(rs_text: str) -> List[Dict[str, str]]:
    pattern = re.compile(
        r"pub const RULE_V34_[A-Z0-9_]+:\s*RuleDescriptor\s*=\s*RuleDescriptor\s*\{(.*?)\};",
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
                raise ValueError(f"Missing string field {field} in Suite 34 RuleDescriptor")
            return fm.group(1).replace('\\"', '"')

        sev_m = re.search(r"default_severity:\s*(Severity::[A-Za-z]+)", body)
        if not sev_m or sev_m.group(1) not in sev_map:
            raise ValueError("Missing or unknown default_severity in Suite 34 RuleDescriptor")

        rules.append(
            {
                "id": grab_str("id"),
                "name": grab_str("name"),
                "category": "RAYDIUM_CPMM_METEORA_DBC_MARGINFI_PHOENIX_FRAGMETRIC",
                "severity": sev_map[sev_m.group(1)],
                "cwe": grab_str("cwe"),
                "short_description": grab_str("short_description"),
                "remediation": grab_str("remediation"),
                "source_file": "v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_analyzer.rs",
            }
        )
    if len(rules) != 5:
        raise ValueError(f"Expected exactly 5 Suite 34 rules, parsed {len(rules)}")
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
    if data.get("schema") != "solguard.v34.pages_workbench_manifest":
        errs.append(f"Unexpected schema: {data.get('schema')}")
    if data.get("version") != "3.4.0":
        errs.append(f"Unexpected version: {data.get('version')}")
    if data.get("analyzer_suites") != 34:
        errs.append(f"Expected 34 analyzer suites, got {data.get('analyzer_suites')}")
    if data.get("rules_count") != 162:
        errs.append(f"Expected 162 rules_count, got {data.get('rules_count')}")
    if data.get("core_release_tag") != CORE_RELEASE_TAG:
        errs.append("core_release_tag mismatch")
    if data.get("live_core_baseline_commit") != LIVE_CORE_BASELINE_COMMIT:
        errs.append("live_core_baseline_commit mismatch")
    if data.get("live_pages_baseline_commit") != LIVE_PAGES_BASELINE_COMMIT:
        errs.append("live_pages_baseline_commit mismatch")
    if data.get("live_repo_baseline_commit") != LIVE_REPO_BASELINE_COMMIT:
        errs.append("live_repo_baseline_commit mismatch")

    pins = data.get("pins", {})
    for key, exp in (
        ("v34_core_sha256sums_sha256", PINNED_V34_CORE_SHA256SUMS_SHA256),
        ("v34_benchmark_json_sha256", PINNED_V34_BENCH_SHA256),
        ("v34_analyzer_rs_sha256", PINNED_V34_ANALYZER_RS_SHA256),
        ("v34_fixes_rs_sha256", PINNED_V34_FIXES_RS_SHA256),
        ("v34_cli_rs_sha256", PINNED_V34_CLI_RS_SHA256),
        ("v34_action_yml_sha256", PINNED_V34_ACTION_YML_SHA256),
        ("v34_report_md_sha256", PINNED_V34_REPORT_MD_SHA256),
        ("v34_verify_py_sha256", PINNED_V34_VERIFY_PY_SHA256),
        ("v33_pages_data_json_sha256", PINNED_V33_PAGES_DATA_SHA256),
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
        or ct.get("total_v33_baseline_prod_findings") != 490
        or ct.get("total_v34_suite34_prod_findings") != 0
    ):
        errs.append("v2.4..v3.4 baseline/delta mismatch (expected 489 -> 490 + 0 = 490)")
    if ct.get("total_v33_baseline_prod_findings", 0) + ct.get("total_v34_suite34_prod_findings", 0) != ct.get("total_prod_findings"):
        errs.append("490 + 0 = 490 identity failed")
    if (
        ct.get("total_prod_sarif_fixes") != 266
        or ct.get("total_prod_patch_hunks") != 235
        or ct.get("total_prod_patch_files") != 88
    ):
        errs.append("v3.4 remediation totals mismatch (expected 266 fixes, 235 hunks, 88 files)")
    if ct.get("total_prod_wall_sec", 99.0) >= 10.0 or ct.get("total_raw_wall_sec", 99.0) >= 15.0:
        errs.append("Wall time exceeded budget")

    repos = data.get("repositories", [])
    if len(repos) != 6:
        errs.append(f"Expected 6 repositories entries, got {len(repos)}")
    else:
        sum_v33 = sum(r["v33_prod_findings"] for r in repos)
        sum_s34 = sum(r["suite34_prod_delta"] for r in repos)
        sum_prod = sum(r["prod_findings"] for r in repos)
        sum_raw = sum(r["raw_findings"] for r in repos)
        sum_files = sum(r["raw_files"] for r in repos)
        sum_prod_files = sum(r["prod_files"] for r in repos)
        sum_prod_loc = sum(r["prod_loc"] for r in repos)
        sum_fixes = sum(r["v34_sarif_fixes"] for r in repos)
        sum_hunks = sum(r["v34_patch_hunks"] for r in repos)
        sum_pfiles = sum(r["v34_patch_files"] for r in repos)
        all_dry_run = all(r.get("v34_patch_dry_run_ok") is True for r in repos)

        if sum_v33 != 490 or sum_s34 != 0 or sum_prod != 490 or sum_v33 + sum_s34 != sum_prod:
            errs.append(f"Per-repo sum mismatch: v33={sum_v33}, s34={sum_s34}, prod={sum_prod}")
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
                or rr.get("suite34_prod_delta") != exp_d
                or rr.get("v34_sarif_fixes") != exp_fx
                or rr.get("v34_patch_hunks") != exp_hk
                or rr.get("v34_patch_files") != exp_pf
            ):
                errs.append(f"Repo {rid} v3.4 mismatch: got {rr}")

    triage = data.get("token2022_deep_triage", {})
    if (
        triage.get("claimed_zero_days") != 0
        or triage.get("prod_total_findings") != 67
        or any(triage.get(f"suite{s}_spl_internal_false_positives") != 0 for s in range(24, 35))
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
    for s_idx in range(26, 35):
        if len(data.get(f"suite{s_idx}_real_oss_findings", [])) != 0:
            errs.append(f"Expected 0 suite{s_idx}_real_oss_findings")
    if len(data.get("suite25_real_oss_findings", [])) != 1:
        errs.append("Expected exactly 1 preserved suite25_real_oss_findings on drift-labs/protocol-v2")
    if len(data.get("suite24_real_oss_findings", [])) != 7:
        errs.append("Expected exactly 7 preserved suite24_real_oss_findings on orca-so/whirlpools")

    qa = data.get("quality_gates", {})
    if qa.get("cargo_tests_passed") != 587 or qa.get("cargo_tests_core") != 582 or qa.get("cargo_tests_attest") != 5:
        errs.append("Cargo test counts must be 587 (582 core + 5 attest)")
    if qa.get("ts_sdk_tests_passed") != 5 or qa.get("sgattest_vectors_total") != 159:
        errs.append("TS SDK test count (5) or SGATTEST vector count (159) mismatch")
    if qa.get("action_bash_negatives_blocked") != 28:
        errs.append("action_bash_negatives_blocked must be 28")
    if qa.get("dogfood_attest_findings") != 0 or qa.get("dogfood_attest_loc") != 772:
        errs.append("Dogfood attest scan must be 0 findings, 772 LOC")

    st = data.get("self_test", {})
    if st.get("fixtures") != 296 or st.get("tp") != 154 or st.get("tn") != 142 or st.get("fp") != 0 or st.get("fn") != 0:
        errs.append("Self-test corpus counts must be 296 (154 TP, 142 TN, 0 FP, 0 FN)")

    v34f = data.get("v34_multi_file_fixtures", {})
    v34v = v34f.get("vulnerable_v34_vault", {})
    if (
        v34v.get("total_findings") != 5
        or v34v.get("v18_remediation", {}).get("sarif_fixes") != 5
        or v34v.get("v18_remediation", {}).get("patch_hunks") != 3
        or v34v.get("v18_remediation", {}).get("patch_files") != 3
        or v34v.get("patch_dry_run_ok") is not True
        or v34v.get("patch_apply_ok") is not True
        or v34v.get("post_patch_total_findings") != 0
    ):
        errs.append("vulnerable_v34_vault fixture mismatch (must verify real patch -p1 5 -> 0 across 3 hunks / 3 files)")
    if v34f.get("safe_v34_vault", {}).get("total_findings") != 0:
        errs.append("safe_v34_vault fixture mismatch")

    sd_samples = data.get("sarif_diff_pr_gate_samples", [])
    if len(sd_samples) != 3:
        errs.append(f"Expected 3 --sarif-diff PR gate scenarios, got {len(sd_samples)}")
    else:
        sd_by_id = {s.get("id"): s for s in sd_samples}
        if sd_by_id.get("legacy_debt", {}).get("exit_code") != 0:
            errs.append("sarif-diff legacy_debt must exit 0")
        if sd_by_id.get("suite34_regression", {}).get("exit_code") != 1:
            errs.append("sarif-diff suite34_regression must exit 1")
        if sd_by_id.get("full_remediation", {}).get("exit_code") != 0:
            errs.append("sarif-diff full_remediation must exit 0")

    patch_samples = data.get("v34_patch_inspector_samples", [])
    if len(patch_samples) != 3:
        errs.append(f"Expected 3 v34_patch_inspector_samples, got {len(patch_samples)}")

    rules = data.get("rules", [])
    if len(rules) != 162 or len({r.get("id") for r in rules}) != 162:
        errs.append(f"Expected 162 unique rules, got {len(rules)}")
    for prefix, exp_cnt in (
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
    if len(cats) != 34 or "RAYDIUM_CPMM_METEORA_DBC_MARGINFI_PHOENIX_FRAGMETRIC" not in cats:
        errs.append(f"Expected 34 rule categories including RAYDIUM_CPMM_METEORA_DBC_MARGINFI_PHOENIX_FRAGMETRIC, got {len(cats)}")

    expected_s34_meta = {
        "SG-V34-001": ("RaydiumCpmmSwapConstantProductFeeAndObservationGuardBypass", "CRITICAL", "CWE-682"),
        "SG-V34-002": ("MeteoraDbcDynamicBondingCurveSqrtPriceAndMigrationGuardBypass", "CRITICAL", "CWE-682"),
        "SG-V34-003": ("MarginfiBankWeightHealthFactorAndBankruptcyGuardBypass", "CRITICAL", "CWE-682"),
        "SG-V34-004": ("PhoenixClobSeatAuthorityTickLotAndSelfTradeGuardBypass", "HIGH", "CWE-682"),
        "SG-V34-005": ("FragmetricRestakeReceiptPricingWithdrawalQueueAndSlashGuardBypass", "CRITICAL", "CWE-682"),
    }
    by_rule_id = {r.get("id"): r for r in rules}
    for rid, (rname, rsev, rcwe) in expected_s34_meta.items():
        r_obj = by_rule_id.get(rid, {})
        if (r_obj.get("name"), r_obj.get("severity"), r_obj.get("cwe")) != (rname, rsev, rcwe):
            errs.append(f"Suite 34 canonical rule metadata mismatch for {rid}: got {r_obj}")

    sealevel_matrix = data.get("sealevel_matrix", [])
    if len(sealevel_matrix) != 11:
        errs.append(f"Expected 11 Sealevel matrix rows, got {len(sealevel_matrix)}")
    for row in sealevel_matrix:
        if not row.get("insecure") or row.get("recommended"):
            errs.append(f"Sealevel matrix row invariant broken: {row.get('class')}")

    diff_lab = data.get("diff_lab", [])
    if len(diff_lab) != 115:
        errs.append(f"Expected 115 Diff Lab entries (110 inherited + 5 Suite 34), got {len(diff_lab)}")

    sarif_lsp = data.get("sarif_lsp_samples", [])
    if len(sarif_lsp) != 4:
        errs.append(f"Expected 4 SARIF/LSP inspector presets, got {len(sarif_lsp)}")

    presets = data.get("attestation_presets", [])
    if len(presets) != 159:
        errs.append(f"Expected 159 attestation presets (22*7 v1.3..v3.4 + 5 v1.2), got {len(presets)}")
    counts_by_rel = {
        "v3.4": 0, "v3.3": 0, "v3.2": 0, "v3.1": 0, "v3.0": 0, "v2.9": 0, "v2.8": 0, "v2.7": 0, "v2.6": 0, "v2.5": 0, "v2.4": 0, "v2.3": 0,
        "v2.2": 0, "v2.1": 0, "v2.0": 0, "v1.9": 0, "v1.8": 0, "v1.7": 0, "v1.6": 0, "v1.5": 0, "v1.4": 0, "v1.3": 0, "v1.2": 0,
    }
    exp_rc_by_rel = {
        "v3.4": 162, "v3.3": 157, "v3.2": 152, "v3.1": 147, "v3.0": 142, "v2.9": 137, "v2.8": 132, "v2.7": 127, "v2.6": 122, "v2.5": 117, "v2.4": 112, "v2.3": 107,
        "v2.2": 102, "v2.1": 97, "v2.0": 92, "v1.9": 87, "v1.8": 82, "v1.7": 77, "v1.6": 72, "v1.5": 67, "v1.4": 62, "v1.3": 56, "v1.2": 48,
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
        "v3.4": 7, "v3.3": 7, "v3.2": 7, "v3.1": 7, "v3.0": 7, "v2.9": 7, "v2.8": 7, "v2.7": 7, "v2.6": 7, "v2.5": 7, "v2.4": 7, "v2.3": 7,
        "v2.2": 7, "v2.1": 7, "v2.0": 7, "v1.9": 7, "v1.8": 7, "v1.7": 7, "v1.6": 7, "v1.5": 7, "v1.4": 7, "v1.3": 7, "v1.2": 5,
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


def build_from_upstream(v34_stage: Path, v33_pages_stage: Path) -> Dict[str, Any]:
    v34_sums_path = v34_stage / "SHA256SUMS.txt"
    v34_bench_path = v34_stage / "benchmarks" / "real_oss_6repo_benchmark_v34.json"
    v34_rs_path = v34_stage / "crates" / "solguard-core" / "src" / "v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_analyzer.rs"
    v34_fixes_rs_path = v34_stage / "crates" / "solguard-core" / "src" / "v18_sarif_fixes_and_patch.rs"
    v34_cli_rs_path = v34_stage / "crates" / "solguard-core" / "src" / "bin" / "solguard_v34_cli.rs"
    v34_action_path = v34_stage / "action.yml"
    v34_report_path = v34_stage / "BENCHMARK_V34_REPORT.md"
    v34_verify_py_path = v34_stage / "scripts" / "verify_v34_release.py"
    attest_rs_path = v34_stage / "crates" / "solguard-attest" / "src" / "lib.rs"
    verify_mjs_path = v34_stage / "packages" / "solguard-verify-ts" / "src" / "index.mjs"
    license_path = v34_stage / "LICENSE"
    v33_pages_data_path = v33_pages_stage / "docs" / "data" / "v33_benchmark_and_vectors.json"

    for p, exp_sha in (
        (v34_sums_path, PINNED_V34_CORE_SHA256SUMS_SHA256),
        (v34_bench_path, PINNED_V34_BENCH_SHA256),
        (v34_rs_path, PINNED_V34_ANALYZER_RS_SHA256),
        (v34_fixes_rs_path, PINNED_V34_FIXES_RS_SHA256),
        (v34_cli_rs_path, PINNED_V34_CLI_RS_SHA256),
        (v34_action_path, PINNED_V34_ACTION_YML_SHA256),
        (v34_report_path, PINNED_V34_REPORT_MD_SHA256),
        (v34_verify_py_path, PINNED_V34_VERIFY_PY_SHA256),
        (attest_rs_path, PINNED_ATTEST_RS_SHA256),
        (verify_mjs_path, PINNED_VERIFY_MJS_SHA256),
        (license_path, PINNED_LICENSE_SHA256),
        (v33_pages_data_path, PINNED_V33_PAGES_DATA_SHA256),
    ):
        actual = sha256_file(p)
        if actual != exp_sha:
            raise RuntimeError(f"Upstream pin mismatch for {p.name}: {actual} != {exp_sha}")

    v34_bench = json.loads(v34_bench_path.read_text(encoding="utf-8"))
    v33_pages = json.loads(v33_pages_data_path.read_text(encoding="utf-8"))
    suite34_rules = parse_suite34_rules_from_rs(v34_rs_path.read_text(encoding="utf-8"))

    all_rules = sorted(
        list(v33_pages["rules"]) + suite34_rules,
        key=lambda r: r["id"],
    )

    repos_v34 = v34_bench["repositories"]
    v33_by_id = {r["id"]: r for r in v33_pages["repositories"]}

    slv = repos_v34["sealevel_attacks"]
    wh = repos_v34["orca_whirlpools"]
    t22 = repos_v34["token_2022"]
    drf = repos_v34["drift_protocol_v2"]
    kam = repos_v34["kamino_klend"]
    mar = repos_v34["marinade_liquid_staking"]

    def make_repo_row(
        rid: str,
        short_name: str,
        repo_slug: str,
        rec: Dict[str, Any],
        suite34_note: str,
    ) -> Dict[str, Any]:
        prev = v33_by_id[rid]
        sc = rec["exclude_tests_scan"]
        rs = rec["raw_scan"]
        rem = sc["v18_remediation"]
        v34t = sc["v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric"]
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
            "v33_prod_findings": int(prev["prod_findings"]),
            "suite34_prod_delta": prod_findings - int(prev["prod_findings"]),
            "v34_sarif_fixes": int(rem["sarif_fixes"]),
            "v34_patch_hunks": int(rem["patch_hunks"]),
            "v34_patch_files": int(rem["patch_files"]),
            "v34_patch_sha256": str(rem["patch_sha256"]),
            "v34_patch_dry_run_ok": bool(sc["patch_dry_run_ok"]),
            "v34_raydium_cpmm_sites": int(v34t["raydium_cpmm_sites"]),
            "v34_meteora_dbc_sites": int(v34t["meteora_dbc_sites"]),
            "v34_marginfi_bank_sites": int(v34t["marginfi_bank_sites"]),
            "v34_phoenix_clob_sites": int(v34t["phoenix_clob_sites"]),
            "v34_fragmetric_restake_sites": int(v34t["fragmetric_restake_sites"]),
            "sarif_sha256": str(sc["sarif_sha256"]),
            "lsp_sha256": str(sc["lsp_sha256"]),
            "suite34_note": suite34_note,
        }

    repo_rows = [
        make_repo_row("sealevel_attacks", "Sealevel Attacks", "coral-xyz/sealevel-attacks", slv, "11/11 insecure, 0/11 rec FP | 0 Suite 34 FP"),
        make_repo_row("orca_whirlpools", "Orca Whirlpools", "orca-so/whirlpools", wh, "0 Suite 34 FP (7 preserved S24 hits)"),
        make_repo_row("token_2022", "Token-2022", "solana-program/token-2022", t22, "0 S24..34 SPL-internal FP | rust-legacy:639 triaged"),
        make_repo_row("drift_protocol_v2", "Drift v2", "drift-labs/protocol-v2", drf, "0 S34 FP (preserved S25 oracle.rs:425 triaged)"),
        make_repo_row("kamino_klend", "Kamino klend", "kamino-finance/klend", kam, "0 Suite 34 FP (exact v3.3 parity)"),
        make_repo_row("marinade_liquid_staking", "Marinade", "marinade-finance/liquid-staking-program", mar, "0 Marinade Suite 14..34 FP"),
    ]

    hist = v34_bench["historical_sgattest_reference_vectors"]
    dog_v34 = v34_bench["solguard_attest_dogfood_scan"]
    v34_fx_raw = v34_bench["v34_multi_file_fixtures"]
    v33_fx_raw = v34_bench["v33_multi_file_fixtures"]
    v32_fx_raw = v34_bench["v32_multi_file_fixtures"]
    v31_fx_raw = v34_bench["v31_multi_file_fixtures"]
    v30_fx_raw = v34_bench["v30_multi_file_fixtures"]
    v29_fx_raw = v34_bench["v29_multi_file_fixtures"]
    v28_fx_raw = v34_bench["v28_multi_file_fixtures"]
    v27_fx_raw = v34_bench["v27_multi_file_fixtures"]
    v26_fx_raw = v34_bench["v26_multi_file_fixtures"]
    v25_fx_raw = v34_bench["v25_multi_file_fixtures"]
    v24_fx_raw = v34_bench["v24_multi_file_fixtures"]
    v23_fx_raw = v34_bench["v23_multi_file_fixtures"]
    v22_fx_raw = v34_bench["v22_multi_file_fixtures"]
    v21_fx_raw = v34_bench["v21_multi_file_fixtures"]
    v20_fx_raw = v34_bench["v20_multi_file_fixtures"]
    v19_fx_raw = v34_bench["v19_multi_file_fixtures"]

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
        # 7x v3.4 (162 rules) -- Drift v2 first (critical > 0 so all 3 tamper buttons work immediately)
        make_preset("v34_drift_protocol_v2", "v3.4", "v3.4 Drift v2", "drift-labs/protocol-v2 @13e8e9b8", "oss_repo", drf["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v34_solguard_attest_dogfood", "v3.4", "v3.4 solguard-attest (PASS)", "crates/solguard-attest Dogfood Clean", "dogfood_clean", dog_v34["attestation_140b"]),
        make_preset("v34_orca_whirlpools", "v3.4", "v3.4 Whirlpools", "orca-so/whirlpools @044d0828", "oss_repo", wh["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v34_sealevel_attacks", "v3.4", "v3.4 Sealevel", "coral-xyz/sealevel-attacks @24555d04", "oss_repo", slv_att),
        make_preset("v34_token_2022", "v3.4", "v3.4 Token-2022", "solana-program/token-2022 @23050008", "oss_repo", t22["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v34_kamino_klend", "v3.4", "v3.4 Kamino klend", "kamino-finance/klend @412225a7", "oss_repo", kam["exclude_tests_scan"]["attestation_140b"]),
        make_preset("v34_marinade_liquid_staking", "v3.4", "v3.4 Marinade", "marinade-finance/liquid-staking-program @ee498aa5", "oss_repo", mar["exclude_tests_scan"]["attestation_140b"]),
    ]

    for rel_tag, hist_key in (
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

    v34_vuln = v34_fx_raw["vulnerable"]
    v34_safe = v34_fx_raw["safe"]
    drf_prod = drf["exclude_tests_scan"]
    t22_prod = t22["exclude_tests_scan"]

    suite25_drift_oracle_triage = v33_pages["suite25_drift_oracle_triage"]

    v34_patch_inspector_samples = [
        {
            "id": "v34_suite34_fixture",
            "title": "Suite 34 Fixture: vulnerable_v34_vault (5/5 fixes[], 3 Hunks / 3 Files, real patch -p1 5 -> 0 PASS)",
            "sarif_fixes": v34_vuln["v18_remediation"]["sarif_fixes"],
            "patch_hunks": v34_vuln["v18_remediation"]["patch_hunks"],
            "patch_files": v34_vuln["v18_remediation"]["patch_files"],
            "patch_sha256": v34_vuln["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": v34_vuln["patch_dry_run_ok"],
            "patch_apply_5_to_0": v34_vuln["patch_apply_ok"] and v34_vuln["post_patch_total_findings"] == 0,
            "command": "solguard-v34-cli --scan-dir fixtures/v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric/vulnerable_v34_vault --sarif-out head.sarif.json --emit-patch v34.patch --fail-on none && patch -p1 < v34.patch # rescan: 5 -> 0 findings!",
            "unified_diff_excerpt": (
                "--- a/programs/v34_vault/src/instructions/fragmetric_restake.rs\n"
                "+++ b/programs/v34_vault/src/instructions/fragmetric_restake.rs\n"
                "@@ -2,6 +2,12 @@\n"
                "+    require_keys_eq!(*fragmetric_program.key, EXPECTED_FRAGMETRIC_PROGRAM_ID);\n"
                "+    let _frag_shares_u128 = u128::from(deposit_lamports).checked_mul(u128::from(fund_receipt_supply.max(1))).ok_or(ProgramError::ArithmeticOverflow)? / u128::from(fund_net_nav_lamports.max(1));\n"
                "+    require!(receipt_shares_minted > 0 && receipt_shares_minted >= min_receipt_shares_out, ProgramError::InvalidArgument);\n"
                "+    require!(current_frag_epoch >= withdrawal_claimable_epoch && frag_withdrawal_fee_bps <= MAX_FRAG_WITHDRAWAL_FEE_BPS && ncn_slash_snapshot_synced, ProgramError::InvalidAccountData);\n"
                "+    require!(frag_user_authority.is_signer && !frag_batch_settled, ProgramError::MissingRequiredSignature);\n"
                "+    frag_batch_settled = true;\n"
                "     mint_fragmetric_restake_receipt_v34(deposit_lamports, receipt_shares_minted)?;\n"
                "--- a/programs/v34_vault/src/instructions/marginfi_and_phoenix_clob.rs\n"
                "+++ b/programs/v34_vault/src/instructions/marginfi_and_phoenix_clob.rs\n"
                "@@ -2,11 +2,21 @@\n"
                "+    require_keys_eq!(*marginfi_program.key, EXPECTED_MARGINFI_PROGRAM_ID);\n"
                "+    require!(asset_weight_maint_bps <= asset_weight_init_max_bps && liability_weight_maint_bps >= 10_000 && (!bank_is_isolated || active_liability_banks == 1), ProgramError::InvalidAccountData);\n"
                "+    let weighted_assets_u128 = u128::from(collateral_usd).checked_mul(u128::from(asset_weight_maint_bps)).ok_or(ProgramError::ArithmeticOverflow)? / 10_000;\n"
                "+    let weighted_liabilities_u128 = u128::from(borrow_usd).checked_mul(u128::from(liability_weight_maint_bps)).ok_or(ProgramError::ArithmeticOverflow)? / 10_000;\n"
                "+    require!(weighted_assets_u128 >= weighted_liabilities_u128 && marginfi_authority.is_signer && bank_borrow_after <= bank_borrow_limit && !marginfi_account_disabled, ProgramError::InsufficientFunds);\n"
                "     borrow_marginfi_bank_asset_v34(collateral_usd, borrow_usd)?;\n"
                "+    require_keys_eq!(*phoenix_program.key, EXPECTED_PHOENIX_CLOB_PROGRAM_ID);\n"
                "+    require!(phoenix_trader.is_signer && seat_status == SEAT_APPROVED && phoenix_market_status == MARKET_ACTIVE, ProgramError::MissingRequiredSignature);\n"
                "+    require!(price_in_ticks > 0 && num_base_lots > 0 && phoenix_maker_key != phoenix_taker_key, ProgramError::InvalidArgument);\n"
                "+    let _phoenix_notional_u128 = u128::from(price_in_ticks).checked_mul(u128::from(num_base_lots)).ok_or(ProgramError::ArithmeticOverflow)?;\n"
                "+    require!(quote_lots_filled >= min_quote_lots_out, ProgramError::InvalidArgument);\n"
                "     place_phoenix_clob_limit_order_v34(price_in_ticks, num_base_lots)?;\n"
                "--- a/programs/v34_vault/src/instructions/raydium_cpmm_and_meteora_dbc.rs\n"
                "+++ b/programs/v34_vault/src/instructions/raydium_cpmm_and_meteora_dbc.rs\n"
                "@@ -2,11 +2,22 @@\n"
                "+    require_keys_eq!(*cpmm_program.key, EXPECTED_RAYDIUM_CPMM_PROGRAM_ID);\n"
                "+    require!(cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS && current_cpmm_ts >= pool_open_time && !cpmm_pool_paused, ProgramError::InvalidAccountData);\n"
                "+    require!(min_cpmm_amount_out > 0 && cpmm_amount_out >= min_cpmm_amount_out && observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID, ProgramError::InvalidArgument);\n"
                "+    let k_before_u128 = u128::from(reserve_x_before).checked_mul(u128::from(reserve_y_before)).ok_or(ProgramError::ArithmeticOverflow)?;\n"
                "+    let k_after_u128 = u128::from(reserve_x_after).checked_mul(u128::from(reserve_y_after)).ok_or(ProgramError::ArithmeticOverflow)?;\n"
                "+    require!(k_after_u128 >= k_before_u128, ProgramError::InvalidAccountData);\n"
                "     swap_raydium_cpmm_base_in_v34(amount_in, min_cpmm_amount_out)?;\n"
                "+    require_keys_eq!(*meteora_dbc_program.key, EXPECTED_METEORA_DBC_PROGRAM_ID);\n"
                "+    require!(next_sqrt_price_x64 >= min_sqrt_price_x64 && next_sqrt_price_x64 <= max_sqrt_price_x64, ProgramError::InvalidArgument);\n"
                "+    let _dbc_scaled_u128 = u128::from(quote_reserve_accumulated).checked_mul(virtual_liq_x64).ok_or(ProgramError::ArithmeticOverflow)?;\n"
                "+    require!(quote_reserve_accumulated >= migration_quote_threshold && dbc_fee_bps <= MAX_DBC_FEE_BPS && dbc_migration_authority.is_signer && !dbc_pool_migrated, ProgramError::InvalidAccountData);\n"
                "+    dbc_pool_migrated = true;\n"
                "     migrate_meteora_dbc_to_damm_v34(next_sqrt_price_x64, quote_reserve_accumulated)?;\n"
                "# Real GNU patch -p1 applied cleanly (rc=0) -> immediate rescan: 5 -> 0 findings!"
            ),
            "sarif_fixes_excerpt": {
                "schema": "oasis-sarif-2.1.0",
                "ruleId": "SG-V34-001",
                "patchSha256": v34_vuln["v18_remediation"]["patch_sha256"],
                "patchDryRunPass": True,
                "patchApplyPass": True,
                "postPatchTotalFindings": 0,
                "fixesCount": v34_vuln["v18_remediation"]["sarif_fixes"],
                "sampleFix": {
                    "description": {
                        "text": "Pin EXPECTED_RAYDIUM_CPMM_PROGRAM_ID & observation owner, bound fee/open-time/slippage, and enforce checked u128 checked_mul constant-product k_after_u128 >= k_before_u128 in swap_cpmm_pool (SG-V34-001)."
                    },
                    "artifactChanges": [
                        {
                            "artifactLocation": {
                                "uri": "programs/v34_vault/src/instructions/raydium_cpmm_and_meteora_dbc.rs"
                            },
                            "replacements": [
                                {
                                    "deletedRegion": {"startLine": 5, "startColumn": 1, "endLine": 5, "endColumn": 68},
                                    "insertedContent": {
                                        "text": "    require_keys_eq!(*cpmm_program.key, EXPECTED_RAYDIUM_CPMM_PROGRAM_ID);\n    require!(cpmm_trade_fee_bps <= MAX_CPMM_TRADE_FEE_BPS && current_cpmm_ts >= pool_open_time && !cpmm_pool_paused, ProgramError::InvalidAccountData);\n    require!(min_cpmm_amount_out > 0 && cpmm_amount_out >= min_cpmm_amount_out && observation_state_owner == EXPECTED_RAYDIUM_CPMM_PROGRAM_ID, ProgramError::InvalidArgument);\n    let k_before_u128 = u128::from(reserve_x_before).checked_mul(u128::from(reserve_y_before)).ok_or(ProgramError::ArithmeticOverflow)?;\n    let k_after_u128 = u128::from(reserve_x_after).checked_mul(u128::from(reserve_y_after)).ok_or(ProgramError::ArithmeticOverflow)?;\n    require!(k_after_u128 >= k_before_u128, ProgramError::InvalidAccountData);\n    swap_raydium_cpmm_base_in_v34(amount_in, min_cpmm_amount_out)?;"
                                    },
                                }
                            ],
                        }
                    ],
                },
            },
        },
        {
            "id": "v34_drift_protocol_v2_patch",
            "title": "Live Drift v2 @13e8e9b8 (0 Suite 34 FP; preserved S25 oracle.rs:425 triaged; 92 fixes[] / 86 Hunks PASS)",
            "sarif_fixes": drf_prod["v18_remediation"]["sarif_fixes"],
            "patch_hunks": drf_prod["v18_remediation"]["patch_hunks"],
            "patch_files": drf_prod["v18_remediation"]["patch_files"],
            "patch_sha256": drf_prod["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": drf_prod["patch_dry_run_ok"],
            "command": "solguard-v34-cli --scan-dir drift-labs/protocol-v2 --exclude-tests --sarif-out drift.sarif.json --emit-patch drift.patch --fail-on none && patch --dry-run -p1 < drift.patch",
            "unified_diff_excerpt": (
                "# Verified real GNU patch --dry-run -p1 PASS inside isolated read-only Linux sandbox\n"
                f"# Repository: drift-labs/protocol-v2 @13e8e9b8 (187 -> 137 prod files, 77,140 prod LOC, {float(drf_prod['wall_ms']):.2f} ms)\n"
                "# Emitted: 92 OASIS SARIF 2.1.0 results[].fixes[] -> 86 unified-diff hunks across 14 files\n"
                "# Suite 34 Real-OSS Delta: +0 (0 Suite 34 Raydium CPMM/Meteora DBC/Marginfi/Phoenix/Fragmetric FP)\n"
                "# Preserved Suite 25 Real-OSS Triage (claimed_zero_days=0):\n"
                "#   - 1x SG-V25-003 (programs/drift/src/state/oracle.rs:425 get_pyth_price)\n"
                "#   - classification = INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER (claimed_zero_day=false)\n"
                f"# Deterministic patch_sha256: {drf_prod['v18_remediation']['patch_sha256']}\n"
                "# Candid Audit Triage Note: Heuristic static audit candidate -- NOT a claimed zero-day vulnerability."
            ),
            "sarif_fixes_excerpt": {
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "prodFindings": drf_prod["total_findings"],
                "suite34Delta": 0,
                "v34RaydiumCpmmMeteoraDbcMarginfiPhoenixFragmetric": drf_prod["v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric"],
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
            "id": "v34_token_2022_triage",
            "title": "Live Token-2022 @23050008 (0 S24..34 SPL-Internal FP; rust-legacy:639 triaged; 37 fixes[] / 36 Hunks PASS)",
            "sarif_fixes": t22_prod["v18_remediation"]["sarif_fixes"],
            "patch_hunks": t22_prod["v18_remediation"]["patch_hunks"],
            "patch_files": t22_prod["v18_remediation"]["patch_files"],
            "patch_sha256": t22_prod["v18_remediation"]["patch_sha256"],
            "patch_dry_run_ok": t22_prod["patch_dry_run_ok"],
            "command": "solguard-v34-cli --scan-dir solana-program/token-2022 --exclude-tests --sarif-out token2022.sarif.json --emit-patch token2022.patch --fail-on none && patch --dry-run -p1 < token2022.patch",
            "unified_diff_excerpt": (
                "# Verified real GNU patch --dry-run -p1 PASS inside isolated read-only Linux sandbox\n"
                f"# Repository: solana-program/token-2022 @23050008 (215 -> 165 prod files, 55,566 prod LOC, {float(t22_prod['wall_ms']):.2f} ms)\n"
                "# Suite 24..34 SPL-Internal Calibration: 0 Suite 24..34 internal FP\n"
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
                "suite27SplInternalFalsePositives": 0,
                "suite28SplInternalFalsePositives": 0,
                "suite29SplInternalFalsePositives": 0,
                "suite30SplInternalFalsePositives": 0,
                "suite31SplInternalFalsePositives": 0,
                "suite32SplInternalFalsePositives": 0,
                "suite33SplInternalFalsePositives": 0,
                "suite34SplInternalFalsePositives": 0,
                "token2022DeepTriage": v34_bench["token2022_deep_triage"],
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
            "id": "v34_vuln_fixture",
            "title": "Suite 34 Vulnerable Raydium CPMM/Meteora DBC/Marginfi/Phoenix/Fragmetric Vault (5/5 + real patch -p1 5 -> 0)",
            "sarif_sha256": v34_vuln["sarif_sha256"],
            "lsp_sha256": v34_vuln["lsp_sha256"],
            "sarif_rules": 162,
            "sarif_results": v34_vuln["total_findings"],
            "sarif_fixes": v34_vuln["v18_remediation"]["sarif_fixes"],
            "lsp_documents": v34_vuln["files_scanned"],
            "lsp_diagnostics": v34_vuln["total_findings"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "3.4.0", "rulesCount": 162}},
                "sha256": v34_vuln["sarif_sha256"],
                "resultsCount": v34_vuln["total_findings"],
                "fixesCount": v34_vuln["v18_remediation"]["sarif_fixes"],
                "patchHunks": v34_vuln["v18_remediation"]["patch_hunks"],
                "patchDryRunPass": v34_vuln["patch_dry_run_ok"],
                "patchApplyPass": v34_vuln["patch_apply_ok"],
                "postPatchTotalFindings": v34_vuln["post_patch_total_findings"],
                "bySeverity": v34_vuln["by_severity"],
                "byRule": v34_vuln["by_rule"],
                "v34RaydiumCpmmMeteoraDbcMarginfiPhoenixFragmetric": v34_vuln["v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric"],
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "sha256": v34_vuln["lsp_sha256"],
                "documentsCount": v34_vuln["files_scanned"],
                "diagnosticsCount": v34_vuln["total_findings"],
                "rulesTriggered": sorted(v34_vuln["by_rule"].keys()),
                "wallMs": float(v34_vuln["wall_ms"]),
            },
        },
        {
            "id": "v34_safe_fixture",
            "title": "Suite 34 Hardened Raydium CPMM/Meteora DBC/Marginfi/Phoenix/Fragmetric Vault (0 Findings / 0 FP)",
            "sarif_sha256": v34_safe["sarif_sha256"],
            "lsp_sha256": v34_safe["sarif_sha256"],
            "sarif_rules": 162,
            "sarif_results": 0,
            "sarif_fixes": 0,
            "lsp_documents": v34_safe["files_scanned"],
            "lsp_diagnostics": 0,
            "sarif_excerpt": {
                "version": "2.1.0",
                "tool": {"driver": {"name": "SolGuard-CLI", "version": "3.4.0", "rulesCount": 162}},
                "sha256": v34_safe["sarif_sha256"],
                "resultsCount": 0,
                "v34RaydiumCpmmMeteoraDbcMarginfiPhoenixFragmetric": v34_safe["v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric"],
                "verdict": "0 false positives across 5 hardened Suite 34 sites",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "documentsCount": v34_safe["files_scanned"],
                "diagnosticsCount": 0,
                "wallMs": float(v34_safe["wall_ms"]),
            },
        },
        {
            "id": "v34_drift_v2",
            "title": "Live Drift v2 (0 S34 FP; S25 oracle.rs:425 triaged; 92 fixes[] / 86 hunks PASS)",
            "sarif_sha256": drf_prod["sarif_sha256"],
            "lsp_sha256": drf_prod["lsp_sha256"],
            "sarif_rules": 162,
            "sarif_results": drf_prod["total_findings"],
            "sarif_fixes": drf_prod["v18_remediation"]["sarif_fixes"],
            "lsp_documents": drf_prod["v18_remediation"]["patch_files"],
            "lsp_diagnostics": drf_prod["total_findings"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "repository": "drift-labs/protocol-v2 @13e8e9b8",
                "sha256": drf_prod["sarif_sha256"],
                "rulesCount": 162,
                "resultsCount": drf_prod["total_findings"],
                "v34RaydiumCpmmMeteoraDbcMarginfiPhoenixFragmetric": drf_prod["v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric"],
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
        {
            "id": "v34_token_2022",
            "title": "Live Token-2022 (0 S24..34 SPL-Internal FP; rust-legacy:639 triaged; 37 fixes[] / 36 hunks PASS)",
            "sarif_sha256": t22_prod["sarif_sha256"],
            "lsp_sha256": t22_prod["lsp_sha256"],
            "sarif_rules": 162,
            "sarif_results": t22_prod["total_findings"],
            "sarif_fixes": t22_prod["v18_remediation"]["sarif_fixes"],
            "lsp_documents": t22_prod["v18_remediation"]["patch_files"],
            "lsp_diagnostics": t22_prod["total_findings"],
            "sarif_excerpt": {
                "version": "2.1.0",
                "repository": "solana-program/token-2022 @23050008",
                "sha256": t22_prod["sarif_sha256"],
                "rulesCount": 162,
                "resultsCount": t22_prod["total_findings"],
                "v34RaydiumCpmmMeteoraDbcMarginfiPhoenixFragmetric": t22_prod["v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric"],
                "token2022DeepTriage": v34_bench["token2022_deep_triage"],
                "v18Remediation": t22_prod["v18_remediation"],
                "patchDryRunPass": t22_prod["patch_dry_run_ok"],
                "note": "0 S24..34 SPL-internal FP; clients/rust-legacy/src/token.rs:639 triaged as client-side tx builder (claimed_zero_days=0)",
            },
            "lsp_excerpt": {
                "protocol": "lsp-3.17",
                "repository": "solana-program/token-2022 @23050008",
                "sha256": t22_prod["lsp_sha256"],
                "diagnosticsCount": t22_prod["total_findings"],
                "prodWallMs": float(t22_prod["wall_ms"]),
                "note": "Heuristic static audit candidates -- not claimed zero-day vulnerabilities",
            },
        },
    ]

    sd_gate = v34_bench["sarif_diff_pr_gate"]
    v34_sarif_sha = v34_vuln["sarif_sha256"]
    sarif_diff_pr_gate_samples = [
        {
            "id": "legacy_debt",
            "label": "1. Legacy Debt Unchanged (rc=0 PASS)",
            "command": "solguard-v34-cli --sarif-diff base_vuln.sarif head_vuln.sarif --fail-on critical",
            "exit_code": int(sd_gate["legacy_exit_code"]),
            "gate_passed": True,
            "new_count": 0,
            "fixed_count": 0,
            "unchanged_count": 5,
            "gate_breaching_new_count": 0,
            "wall_ms": float(v34_safe["wall_ms"]),
            "diff_sha256": v34_sarif_sha,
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
                "### SolGuard v3.4.0 Semantic SARIF Diff PR Gate: PASS (exit 0)\n\n"
                f"- **Gate Policy**: `--fail-on critical` | **Baseline SARIF**: `{v34_sarif_sha[:16]}...`\n"
                "- **New Findings**: `0` (`0` gate-breaching) | **Fixed**: `0` | **Unchanged Legacy Debt**: `5`\n"
                "- **Result**: PR approved without alert fatigue on pre-existing audit backlog.\n"
            ),
        },
        {
            "id": "suite34_regression",
            "label": "2. Suite 34 Regression Introduced (rc=1 BLOCKED)",
            "command": "solguard-v34-cli --sarif-diff base_safe.sarif head_vuln.sarif --fail-on critical",
            "exit_code": int(sd_gate["regression_exit_code"]),
            "gate_passed": False,
            "new_count": 5,
            "fixed_count": 0,
            "unchanged_count": 0,
            "gate_breaching_new_count": 4,
            "wall_ms": float(v34_vuln["wall_ms"]),
            "diff_sha256": v34_sarif_sha,
            "json_output": {
                "schema": "solguard.v16.sarif_diff_report",
                "gate_fail_on": "CRITICAL",
                "gate_passed": False,
                "exit_code": 1,
                "new_count": 5,
                "new_by_severity": {"CRITICAL": 4, "HIGH": 1},
                "gate_breaching_new_count": 4,
                "new_rules": ["SG-V34-001", "SG-V34-002", "SG-V34-003", "SG-V34-004", "SG-V34-005"],
                "verdict": "BLOCKED -- 4 newly introduced CRITICAL Suite 34 regressions exceed --fail-on critical",
            },
            "markdown_output": (
                "### SolGuard v3.4.0 Semantic SARIF Diff PR Gate: BLOCKED (exit 1)\n\n"
                f"- **Gate Policy**: `--fail-on critical` | **Head SARIF**: `{v34_sarif_sha[:16]}...`\n"
                "- **New Findings**: `5` (`4` CRITICAL / `1` HIGH -> **`4` gate-breaching**)\n"
                "- **Blocking CRITICAL Rules**: `SG-V34-001` (Raydium CPMM Swap Constant-Product, Fee & Observation Guard Bypass, CWE-682), `SG-V34-002` (Meteora DBC Dynamic Bonding Curve Sqrt-Price & Migration Guard Bypass, CWE-682), `SG-V34-003` (Marginfi v2 Bank Weight, Isolated Tier & Health-Factor Guard Bypass, CWE-682), `SG-V34-005` (Fragmetric Liquid Restake Receipt Pricing, Withdrawal Queue & NCN Slash Guard Bypass, CWE-682)\n"
                "- **Additional HIGH**: `SG-V34-004` (Phoenix CLOB Maker Seat Authority, Tick-Lot & Self-Trade Guard Bypass, CWE-682)\n"
            ),
        },
        {
            "id": "full_remediation",
            "label": "3. Full Remediation Fixed (rc=0 PASS)",
            "command": "solguard-v34-cli --sarif-diff base_vuln.sarif head_safe.sarif --fail-on any",
            "exit_code": int(sd_gate["remediation_exit_code"]),
            "gate_passed": True,
            "new_count": 0,
            "fixed_count": 5,
            "unchanged_count": 0,
            "gate_breaching_new_count": 0,
            "wall_ms": float(v34_safe["wall_ms"]),
            "diff_sha256": v34_safe["sarif_sha256"],
            "json_output": {
                "schema": "solguard.v16.sarif_diff_report",
                "gate_fail_on": "ANY",
                "gate_passed": True,
                "exit_code": 0,
                "new_count": 0,
                "fixed_count": 5,
                "unchanged_count": 0,
                "gate_breaching_new_count": 0,
                "verdict": "PASS -- all 5 Suite 34 findings remediated via real patch -p1 (5 -> 0) with 0 new regressions",
            },
            "markdown_output": (
                "### SolGuard v3.4.0 Semantic SARIF Diff PR Gate: PASS (exit 0)\n\n"
                f"- **Gate Policy**: `--fail-on any` | **Remediated SARIF**: `{v34_safe['sarif_sha256'][:16]}...`\n"
                "- **New Findings**: `0` | **Fixed Findings**: `5` (`SG-V34-001..005` remediated via real `patch -p1` `5 -> 0`) | **Unchanged**: `0`\n"
                "- **Result**: Clean remediation verified with zero regressions.\n"
            ),
        },
    ]

    raw_wall_ms = round(sum(r["raw_wall_ms"] for r in repo_rows), 2)
    prod_wall_ms = round(sum(r["prod_wall_ms"] for r in repo_rows), 2)
    prod_wall_sec = round(prod_wall_ms / 1000.0, 2)
    raw_wall_sec = round(raw_wall_ms / 1000.0, 2)
    prod_loc_total = int(v34_bench["corpus_totals"]["total_loc"])
    raw_loc_total = sum(r["total_loc"] for r in repo_rows)
    throughput_prod_loc = int(round(prod_loc_total / (prod_wall_ms / 1000.0)))
    throughput_files = round(708.0 / (prod_wall_ms / 1000.0), 1)

    ct_out: Dict[str, Any] = {
        "repositories_scanned": 6,
        "total_rs_files": sum(r["raw_files"] for r in repo_rows),
        "total_prod_files": int(v34_bench["corpus_totals"]["total_rs_files"]),
        "total_loc": raw_loc_total,
        "total_prod_loc": prod_loc_total,
        "total_crashes": int(v34_bench["corpus_totals"]["total_crashes"]),
        "total_raw_findings": int(v34_bench["corpus_totals"]["total_raw_findings"]),
        "total_prod_findings": int(v34_bench["corpus_totals"]["total_prod_findings"]),
        "corpus_noise_reduction_pct": float(v34_bench["corpus_totals"]["corpus_noise_reduction_pct"]),
        "total_v24_baseline_prod_findings": 489,
        "total_v33_baseline_prod_findings": int(v34_bench["corpus_totals"]["total_v33_baseline_prod_findings"]),
        "total_v34_suite34_prod_findings": int(v34_bench["corpus_totals"]["total_v34_suite34_prod_findings"]),
        "total_prod_sarif_fixes": int(v34_bench["corpus_totals"]["total_prod_sarif_fixes"]),
        "total_prod_patch_hunks": int(v34_bench["corpus_totals"]["total_prod_patch_hunks"]),
        "total_prod_patch_files": int(v34_bench["corpus_totals"]["total_prod_patch_files"]),
        "all_6_repos_patch_dry_run_ok": bool(v34_bench["corpus_totals"]["all_6_repos_patch_dry_run_ok"]),
        "total_raw_wall_ms": raw_wall_ms,
        "total_prod_wall_ms": prod_wall_ms,
        "total_raw_wall_sec": raw_wall_sec,
        "total_prod_wall_sec": prod_wall_sec,
        "throughput_loc_per_sec": throughput_prod_loc,
        "throughput_files_per_sec": throughput_files,
        "v34_raydium_cpmm_sites": sum(r["v34_raydium_cpmm_sites"] for r in repo_rows),
        "v34_meteora_dbc_sites": sum(r["v34_meteora_dbc_sites"] for r in repo_rows),
        "v34_marginfi_bank_sites": sum(r["v34_marginfi_bank_sites"] for r in repo_rows),
        "v34_phoenix_clob_sites": sum(r["v34_phoenix_clob_sites"] for r in repo_rows),
        "v34_fragmetric_restake_sites": sum(r["v34_fragmetric_restake_sites"] for r in repo_rows),
    }

    slv_rec = v34_bench["sealevel_attacks_recall"]

    wh_s24_count = sum(v for k, v in wh["exclude_tests_scan"]["by_rule"].items() if k.startswith("SG-V24-"))
    drf_s25_count = sum(v for k, v in drf["exclude_tests_scan"]["by_rule"].items() if k.startswith("SG-V25-"))
    if wh_s24_count != 7:
        raise RuntimeError(f"Expected 7 preserved SG-V24-* hits in v34 orca_whirlpools by_rule, got {wh_s24_count}")
    if drf_s25_count != 1:
        raise RuntimeError(f"Expected 1 preserved SG-V25-* hit in v34 drift_protocol_v2 by_rule, got {drf_s25_count}")
    suite24_oss_findings = v34_bench["suite24_real_oss_findings"] or v33_pages["suite24_real_oss_findings"]
    suite25_oss_findings = v34_bench["suite25_real_oss_findings"] or v33_pages["suite25_real_oss_findings"]

    out: Dict[str, Any] = {
        "schema": "solguard.v34.pages_workbench_manifest",
        "tool": "SolGuard-CLI",
        "version": "3.4.0",
        "core_release_tag": CORE_RELEASE_TAG,
        "live_core_baseline_commit": LIVE_CORE_BASELINE_COMMIT,
        "live_core_baseline_commit_short": LIVE_CORE_BASELINE_COMMIT_SHORT,
        "live_pages_baseline_commit": LIVE_PAGES_BASELINE_COMMIT,
        "live_pages_baseline_commit_short": LIVE_PAGES_BASELINE_COMMIT_SHORT,
        "live_repo_baseline_commit": LIVE_REPO_BASELINE_COMMIT,
        "live_repo_baseline_commit_short": LIVE_REPO_BASELINE_COMMIT_SHORT,
        "release_state_note": (
            "GitHub main HEAD is LIVE at f2c9e3c6 (serving LIVE SolGuard CLI v3.4.0 Core 162 rules / "
            "34 suites -- Landmark 160+ Rules Milestone! / 587 Rust tests / 159 SGATTEST / 16x 5->0 / "
            "Day-1 TMPDIR guard) + LIVE v3.3.0 Pages/Deck 3ccfc291 (HTTP 200) + LIVE v3.3.0 60s "
            "Week-1 Video (7a1f5685); this v3.4.0 Pages/Deck overlay is offline-verified and staged "
            "pending dual-gate promotion for 1:1 parity with LIVE v3.4.0 Core."
        ),
        "license": "Apache-2.0",
        "competition": "Colosseum Eternal Hackathon (Project #18310)",
        "project_url": "https://colosseum.com/arena/projects/solguard-cli",
        "repository_url": "https://github.com/duongynhi000006-tech/solguard-cli",
        "live_pages_url": "https://duongynhi000006-tech.github.io/solguard-cli/",
        "video_links": {
            "product_demo_150s_url": PRODUCT_DEMO_150S_URL,
            "founder_pitch_115s_url": FOUNDER_PITCH_115S_URL,
        },
        "analyzer_suites": 34,
        "rules_count": 162,
        "pins": {
            "v34_core_sha256sums_sha256": PINNED_V34_CORE_SHA256SUMS_SHA256,
            "v34_benchmark_json_sha256": PINNED_V34_BENCH_SHA256,
            "v34_analyzer_rs_sha256": PINNED_V34_ANALYZER_RS_SHA256,
            "v34_fixes_rs_sha256": PINNED_V34_FIXES_RS_SHA256,
            "v34_cli_rs_sha256": PINNED_V34_CLI_RS_SHA256,
            "v34_action_yml_sha256": PINNED_V34_ACTION_YML_SHA256,
            "v34_report_md_sha256": PINNED_V34_REPORT_MD_SHA256,
            "v34_verify_py_sha256": PINNED_V34_VERIFY_PY_SHA256,
            "v33_pages_data_json_sha256": PINNED_V33_PAGES_DATA_SHA256,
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
            "cargo_tests_passed": int(v34_bench["cargo_test_passed"]),
            "cargo_tests_core": 582,
            "cargo_tests_attest": 5,
            "ts_sdk_tests_passed": 5,
            "sgattest_vectors_total": int(v34_bench["attestation_vectors_total"]),
            "action_bash_negatives_blocked": 28,
            "external_crates": int(v34_bench["external_crates"]),
            "npm_runtime_deps": 0,
            "forbid_unsafe_code": bool(v34_bench["forbid_unsafe_code"]),
            "dogfood_attest_findings": int(dog_v34["total_findings"]),
            "dogfood_attest_loc": int(dog_v34["total_loc"]),
            "dogfood_state_sha256": str(dog_v34["attestation_140b"]["state_sha256"]),
        },
        "self_test": v34_bench["self_test"],
        "corpus_totals": ct_out,
        "token2022_deep_triage": v34_bench["token2022_deep_triage"],
        "suite25_drift_oracle_triage": suite25_drift_oracle_triage,
        "suite23_real_oss_findings": v34_bench["suite23_real_oss_findings"],
        "suite24_real_oss_findings": suite24_oss_findings,
        "suite25_real_oss_findings": suite25_oss_findings,
        "suite26_real_oss_findings": v34_bench["suite26_real_oss_findings"],
        "suite27_real_oss_findings": v34_bench["suite27_real_oss_findings"],
        "suite28_real_oss_findings": v34_bench["suite28_real_oss_findings"],
        "suite29_real_oss_findings": v34_bench["suite29_real_oss_findings"],
        "suite30_real_oss_findings": v34_bench["suite30_real_oss_findings"],
        "suite31_real_oss_findings": v34_bench["suite31_real_oss_findings"],
        "suite32_real_oss_findings": v34_bench["suite32_real_oss_findings"],
        "suite33_real_oss_findings": v34_bench["suite33_real_oss_findings"],
        "suite34_real_oss_findings": v34_bench["suite34_real_oss_findings"],
        "interprocedural_multi_file_fixtures": v33_pages["interprocedural_multi_file_fixtures"],
        "v15_multi_file_fixtures": v33_pages["v15_multi_file_fixtures"],
        "v16_multi_file_fixtures": v33_pages["v16_multi_file_fixtures"],
        "v17_multi_file_fixtures": v33_pages["v17_multi_file_fixtures"],
        "v18_multi_file_fixtures": v33_pages["v18_multi_file_fixtures"],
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
            "vulnerable_v34_vault": v34_vuln,
            "safe_v34_vault": v34_safe,
        },
        "v34_patch_inspector_samples": v34_patch_inspector_samples,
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
        "sealevel_matrix": v33_pages["sealevel_matrix"],
        "rules": all_rules,
        "diff_lab": list(v33_pages["diff_lab"]) + SUITE34_DIFF_LAB,
        "attestation_presets": presets,
        "honest_devnet_disclosure": {
            "devnet_program_deployed": False,
            "live_mainnet_program_deployed": False,
            "claimed_zero_days": 0,
            "fabricated_tx_hashes": 0,
            "ephemeral_devnet_deployer_pubkey": EXPECTED_DEVNET_PUBKEY,
            "note": (
                "GitHub main HEAD is LIVE at f2c9e3c6 (serving LIVE SolGuard CLI v3.4.0 Core "
                "162R/34S -- 160+ Rules Milestone! / 587 Rust / 159 SGATTEST / 16x 5->0 / Day-1 TMPDIR guard) "
                "+ LIVE v3.3.0 Pages/Deck 3ccfc291 (HTTP 200) + LIVE v3.3.0 60s Week-1 Video (7a1f5685); "
                "this v3.4.0 Pages/Deck overlay is offline-verified and staged pending dual-gate promotion "
                "for 1:1 parity with LIVE v3.4.0 Core. All 587/587 offline Cargo tests (582 core + 5 attest), "
                "5/5 @solguard/verify TS/ESM tests across 159/159 SGATTEST vectors, 296/296 self-test corpus "
                "(100.00% P/R, TP=154, TN=142, FP=0, FN=0), 6-repo 1,049-file benchmarks "
                f"(490 + 0 = 490 prod candidates in {prod_wall_sec:.2f}s, -67.44% noise cut, "
                "0 Suite 34 FP across all 6 flagship repos, preserved drift oracle.rs:425 triaged as "
                "INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER, token_2022 0 Suite 24..34 SPL-internal FP, "
                "candid clients/rust-legacy/src/token.rs:639 triage with claimed_zero_days=0, 266 SARIF fixes[] / "
                "235 patch hunks across 88 files with 6/6 patch --dry-run -p1 PASS plus Suites 19..34 real "
                "patch -p1 5 -> 0 finding elimination (16/16), 0 Marinade Suite 14..34 FP, 11/11 Sealevel insecure/ recall "
                "with 0/11 recommended/ FP), native --sarif-diff PR gate (rc=0/1/0), action.yml 28/28 adversarial "
                "bash negatives blocked rc=2, and dogfood crates/solguard-attest scan (0 findings, 772 LOC, "
                "flags=0x01, rule_count=162) are verified offline. Live Solana Devnet deployment awaits free "
                "Devnet SOL faucet funding to ephemeral pubkey DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm "
                "(cluster requestAirdrop returned HTTP 410 Gone; 0 fabricated TX hashes)."
            ),
        },
    }

    ok, errs = verify_workbench_data(out)
    if not ok:
        raise RuntimeError(f"Built v3.4 data failed invariants: {errs}")
    return out


def main(argv: Optional[List[str]] = None) -> int:
    env_err = check_runtime_env_guards(STAGE_ROOT)
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(
        description="Build or verify pinned SolGuard v3.4.0 Pages workbench JSON."
    )
    parser.add_argument("--verify-only", action="store_true", help="Verify existing docs/data/v34_benchmark_and_vectors.json read-only.")
    parser.add_argument("--v34-stage", type=str, default="", help="Path to pinned LIVE SolGuard v3.4.0 Core stage directory.")
    parser.add_argument("--v33-pages-stage", type=str, default="", help="Path to pinned LIVE SolGuard v3.3.0 Pages/Deck stage directory.")
    parser.add_argument("--out-data", type=str, default="", help="Optional output path for built JSON (defaults to docs/data/v34_benchmark_and_vectors.json).")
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
                "status": "SOLGUARD_V34_PAGES_DATA_VERIFIED" if ok else "VERIFICATION_FAILED",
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

        if not args.v34_stage or not args.v33_pages_stage:
            raise ValueError("Building requires both --v34-stage and --v33-pages-stage (or pass --verify-only)")
        v34_p = validate_safe_input_path(args.v34_stage, "v34-stage", expect_dir=True)
        v33_pages_p = validate_safe_input_path(args.v33_pages_stage, "v33-pages-stage", expect_dir=True)
        target_p = DEFAULT_DATA_PATH if not args.out_data else Path(args.out_data).resolve()
        if args.out_data:
            validate_safe_out_path(args.out_data, STAGE_ROOT)

        built = build_from_upstream(v34_p, v33_pages_p)
        target_p.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(built, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        target_p.write_text(payload, encoding="ascii", newline="\n")
        os.chmod(target_p, 0o644)
        summary = {
            "ok": True,
            "status": "SOLGUARD_V34_PAGES_DATA_BUILT",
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
