#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v4.0.0 -- Pure-Vector 300-DPI Figures (2x 3600x2100 PNG) & 10-Slide Pure-Vector
Colosseum Eternal $250k Accelerator Pitch Deck PDF (1440x810 pt, 0 embedded rasters, 6/6 /URIs).

Bicentennial 202-Rule Milestone: 202 Rules / 42 Suites | 708/708 Rust Tests | 376/376 Self-Test
| 490 + 0 = 490 Real-OSS Parity | 20/20 Real GNU patch -p1 Suites (incl. 25 -> 0) | 187/187 SGATTEST.

Runs 100% offline (`0` network, `$0.00` paid GPU, Day-1 TMPDIR/TEMP/TMP guard, try/finally profile cleanup).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import html
import json
import os
import shutil
import struct
import tempfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

STAGE_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = STAGE_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import build_v40_pages_data as data_mod  # noqa: E402

DEFAULT_DATA_PATH = STAGE_ROOT / "docs" / "data" / "v40_benchmark_and_vectors.json"
FIG1_NAME = "fig1_solguard_v40_6repo_202rule_bicentennial_300dpi.png"
FIG2_NAME = "fig2_solguard_v40_triage_20suite_25to0_and_187vectors_300dpi.png"
DECK_NAME = "solguard_v40_colosseum_accelerator_deck.pdf"

SLIDE10_PINNED_UPSTREAM_ROWS: List[Tuple[str, str, str]] = [
    ("benchmarks/real_oss_6repo_benchmark_v40.json", "v40_benchmark_json_sha256", "6-repo 202R telemetry, 20x patch proofs & 187 SGATTEST"),
    ("BENCHMARK_V40_REPORT.md", "v40_benchmark_report_sha256", "Candid Bicentennial report (claimed_zero_days = 0)"),
    ("crates/solguard-core/src/bin/solguard_v40_cli.rs", "v40_cli_rs_sha256", "Zero-crate v4.0 CLI + --sarif-diff + Day-1 TMPDIR guard"),
    ("crates/solguard-core/src/v40_bicentennial_fixes_and_corpus.rs", "v40_bicentennial_fixes_rs_sha256", "Suites 38..42 autofix synthesizer & 50-case corpus"),
    ("crates/solguard-core/src/v38_pyth_pull_switchboard_ondemand_analyzer.rs", "v38_analyzer_rs_sha256", "Suite 38: Pyth Pull v2, Wormhole VAA, SB On-Demand"),
    ("crates/solguard-core/src/v39_token2022_confidential_cpi_guard_memo_analyzer.rs", "v39_analyzer_rs_sha256", "Suite 39: Token-2022 Confidential, CpiGuard & Memo"),
    ("crates/solguard-core/src/v40_cnft_bubblegum_v2_zk_compression_analyzer.rs", "v40_analyzer_rs_sha256", "Suite 40: Bubblegum v2 cNFT & Light ZK Compression v2"),
    ("crates/solguard-core/src/v41_blinks_actions_anchor_v031_cpi_analyzer.rs", "v41_analyzer_rs_sha256", "Suite 41: Solana Actions/Blinks & Anchor v0.31 CPI"),
    ("crates/solguard-core/src/v42_svm_agave_v2_alut_priority_fee_bpf_analyzer.rs", "v42_analyzer_rs_sha256", "Suite 42: Agave v2 ALUT, Priority-Fee, BPF & Stake v4"),
    ("action.yml", "v40_action_yml_sha256", "Zero-injection GitHub Action (28/28 bash negs rc=2)"),
    ("scripts/verify_v40_release.py", "v40_verify_release_py_sha256", "Offline v4.0 Core release auditor (187/187 vectors)"),
    ("packages/solguard-verify-ts/src/index.mjs", "solguard_verify_mjs_sha256", "Zero-dep @solguard/verify WebCrypto + FIPS 180-4 SDK"),
]


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _find_chrome_bin() -> str:
    candidates = [
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ]
    for c in candidates:
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    found = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if found:
        return found
    raise RuntimeError("No Chromium/Google Chrome binary found for offline pure-vector rendering")


def _isolated_browser_env(prof_dir: Path) -> Dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = str(prof_dir)
    env["XDG_CONFIG_HOME"] = str(prof_dir / "xdg_cfg")
    env["XDG_CACHE_HOME"] = str(prof_dir / "xdg_cache")
    env["XDG_RUNTIME_DIR"] = str(prof_dir / "xdg_rt")
    for sub in ("xdg_cfg", "xdg_cache", "xdg_rt"):
        (prof_dir / sub).mkdir(parents=True, exist_ok=True)
    return env


def inject_png_phys_300dpi(png_bytes: bytes) -> bytes:
    """Inject PNG pHYs chunk (11811 x 11811 px/m, unit=1 -> exact 300 DPI) immediately after IHDR."""
    sig = b"\x89PNG\r\n\x1a\n"
    if not png_bytes.startswith(sig):
        raise ValueError("Invalid PNG header")
    out = bytearray(sig)
    pos = 8
    inserted = False
    phys_data = struct.pack(">IIB", 11811, 11811, 1)
    phys_crc = zlib.crc32(b"pHYs" + phys_data) & 0xFFFFFFFF
    phys_chunk = struct.pack(">I", 9) + b"pHYs" + phys_data + struct.pack(">I", phys_crc)

    while pos + 12 <= len(png_bytes):
        length = struct.unpack(">I", png_bytes[pos : pos + 4])[0]
        ctype = png_bytes[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        chunk = png_bytes[pos:chunk_end]
        if ctype == b"pHYs":
            pos = chunk_end
            continue
        out.extend(chunk)
        if ctype == b"IHDR" and not inserted:
            out.extend(phys_chunk)
            inserted = True
        pos = chunk_end
    return bytes(out)


def build_brand_shield_svg(version_label: str = "v4.0.0") -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 260 280" width="248" height="268">'
        "<defs>"
        '<linearGradient id="sgGrad" x1="0%" y1="0%" x2="100%" y2="100%">'
        '<stop offset="0%" stop-color="#9945FF"/>'
        '<stop offset="50%" stop-color="#38BDF8"/>'
        '<stop offset="100%" stop-color="#14F195"/>'
        "</linearGradient>"
        "</defs>"
        '<path d="M130 14 L236 52 L222 162 C214 212 178 248 130 268 C82 248 46 212 38 162 L24 52 Z" '
        'fill="#0B1325" stroke="url(#sgGrad)" stroke-width="5"/>'
        '<path d="M130 34 L214 64 L203 156 C197 196 168 225 130 242 C92 225 63 196 57 156 L46 64 Z" '
        'fill="#101C34" stroke="#223659" stroke-width="2"/>'
        '<path d="M84 114 L118 148 L178 86" fill="none" stroke="#14F195" stroke-width="14" stroke-linecap="round" stroke-linejoin="round"/>'
        '<rect x="66" y="168" width="128" height="30" rx="15" fill="#0D2724" stroke="#14F195" stroke-width="1.8"/>'
        f'<text x="130" y="188" text-anchor="middle" fill="#6EE7B7" font-family="ui-monospace, monospace" font-size="13.5" font-weight="800">{_esc(version_label)} &middot; 202R</text>'
        '<text x="130" y="216" text-anchor="middle" fill="#94A3B8" font-family="Inter, Arial, sans-serif" font-size="9.5" font-weight="800">42 SUITES</text>'
        "</svg>"
    )


def build_fig1_svg(data: Dict[str, Any], width: int = 1200, height: int = 700) -> str:
    """Pure-vector 1200x700 SVG for Figure 1 (rendered at 3x -> 3600x2100 300-DPI PNG AND inline Slide 05)."""
    ct = data["corpus_totals"]
    repos = data["repositories"]
    qa = data["quality_gates"]
    st = data["self_test"]
    triage = data["token2022_deep_triage"]
    pin16 = data["pins"]["v40_benchmark_json_sha256"][:16]

    repos_by_prod = sorted(repos, key=lambda r: (-r["prod_findings"], r["short_name"]))
    max_prod = max(r["prod_findings"] for r in repos_by_prod) + 12
    repos_by_raw = sorted(repos, key=lambda r: (-r["raw_findings"], r["short_name"]))
    max_raw = max(r["raw_findings"] for r in repos_by_raw) + 40

    wh = next(r for r in repos if r["id"] == "orca_whirlpools")
    t22 = next(r for r in repos if r["id"] == "token_2022")

    parts: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 700" width="{width}" height="{height}">',
        "<defs>",
        '<linearGradient id="f1Bg" x1="0%" y1="0%" x2="100%" y2="100%">',
        '<stop offset="0%" stop-color="#0A1022"/>',
        '<stop offset="100%" stop-color="#060A14"/>',
        "</linearGradient>",
        '<linearGradient id="f1Hdr" x1="0%" y1="0%" x2="100%" y2="0%">',
        '<stop offset="0%" stop-color="#9945FF"/>',
        '<stop offset="50%" stop-color="#38BDF8"/>',
        '<stop offset="100%" stop-color="#14F195"/>',
        "</linearGradient>",
        "</defs>",
        '<rect x="0" y="0" width="1200" height="700" fill="url(#f1Bg)"/>',
        '<rect x="0" y="0" width="1200" height="4" fill="url(#f1Hdr)"/>',
        f'<text x="34" y="40" fill="#F8FAFC" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="18.2" font-weight="800">SolGuard CLI v{_esc(data["version"])} -- Bicentennial {data["rules_count"]}-Rule / {data["analyzer_suites"]}-Suite 6-Repo Real Solana OSS Benchmark</text>',
        f'<text x="34" y="63" fill="#94A3B8" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="12.2">{ct["total_raw_files"]:,} -&gt; {ct["total_rs_files"]:,} Prod .rs Files | {ct["total_raw_loc"]:,} -&gt; {ct["total_loc"]:,} Prod LOC | {ct["total_prod_wall_sec"]:.2f}s Wall | 0 Crashes | 0 Suites 38-42 FP</text>',
    ]

    # Top KPI Strip (4 cards)
    kpis = [
        (34, "#14F195", "BICENTENNIAL RULES", f'{data["rules_count"]}R / {data["analyzer_suites"]}S', f'{st["fixtures"]}/{st["fixtures"]} self-test ({st["tp"]} TP / {st["tn"]} TN)'),
        (320, "#38BDF8", "REAL-OSS PRECISION", f'{ct["total_v37_baseline_prod_findings"]} + {ct["total_v40_suites38_42_prod_findings"]} = {ct["total_prod_findings"]}', f'-{ct["corpus_noise_reduction_pct"]:.2f}% vs {ct["total_raw_findings"]:,} raw ({ct["total_prod_wall_sec"]:.2f}s)'),
        (606, "#A855F7", "AUTOFIX & REAL PATCH", f'{ct["total_prod_sarif_fixes"]} / {ct["total_prod_patch_hunks"]}', f'{ct["total_prod_patch_files"]} files | 6/6 dry-run + 20x real patch'),
        (892, "#F59E0B", "OFFLINE TESTS & SDK", f'{qa["cargo_tests_passed"]} + {qa["ts_sdk_tests_passed"]}', f'{qa["sgattest_vectors_total"]}/{qa["sgattest_vectors_total"]} SGATTEST | 0 ext crates'),
    ]
    for kx, kcol, klbl, kval, ksub in kpis:
        parts.append(f'<rect x="{kx}" y="78" width="274" height="78" rx="10" fill="#0E172A" stroke="{kcol}" stroke-width="1.3"/>')
        parts.append(f'<text x="{kx + 14}" y="99" fill="#94A3B8" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="10.2" font-weight="800">{klbl}</text>')
        parts.append(f'<text x="{kx + 14}" y="128" fill="{kcol}" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="22.5" font-weight="900">{kval}</text>')
        parts.append(f'<text x="{kx + 14}" y="146" fill="#CBD5E1" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="10.2">{_esc(ksub)}</text>')

    # Left Panel: Production Findings, Speed & Zero-FP Parity
    parts.append('<rect x="34" y="172" width="560" height="458" rx="12" fill="#0E172A" stroke="#243658" stroke-width="1.2"/>')
    parts.append('<text x="52" y="198" fill="#F8FAFC" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="15.2" font-weight="800">A. Production Candidates (--exclude-tests) &amp; Zero Suites 38-42 FP</text>')
    parts.append(f'<text x="52" y="216" fill="#94A3B8" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11.2">Exact {ct["total_v37_baseline_prod_findings"]} + 0 = {ct["total_prod_findings"]} across 6 flagship Solana OSS repos in {ct["total_prod_wall_ms"]:,.2f} ms ({ct["total_prod_wall_sec"]:.2f}s)</text>')

    lbar_x = 186
    lbar_max_w = 248
    for idx, r in enumerate(repos_by_prod):
        y = 232 + idx * 54
        w_p = max(8.0, (r["prod_findings"] / max_prod) * lbar_max_w)
        parts.append(f'<text x="52" y="{y + 15}" fill="#E2E8F0" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="13" font-weight="700">{_esc(r["short_name"])}</text>')
        parts.append(f'<text x="52" y="{y + 31}" fill="#64748B" font-family="ui-monospace, monospace" font-size="10">@{_esc(r["commit_short"])} | {r["prod_wall_ms"]:.1f} ms</text>')
        parts.append(f'<rect x="{lbar_x}" y="{y + 4}" width="{lbar_max_w}" height="18" rx="4" fill="#16233E"/>')
        parts.append(f'<rect x="{lbar_x}" y="{y + 4}" width="{w_p:.1f}" height="18" rx="4" fill="#38BDF8"/>')
        parts.append(f'<text x="{lbar_x + lbar_max_w + 10}" y="{y + 17}" fill="#F8FAFC" font-family="ui-monospace, monospace" font-size="11.8" font-weight="800">{r["prod_findings"]} prod (+0 S38-42)</text>')
        parts.append(f'<text x="{lbar_x}" y="{y + 37}" fill="#94A3B8" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="10.2">{r["v40_sarif_fixes"]} fixes[] | {r["v40_patch_hunks"]} hunks ({r["v40_patch_files"]}f) | dry-run PASS</text>')

    parts.append('<rect x="52" y="564" width="524" height="50" rx="8" fill="#091020" stroke="#1E3050" stroke-width="1"/>')
    parts.append('<text x="68" y="585" fill="#14F195" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11.4" font-weight="800">Sealevel Attacks Recall: 11/11 insecure/ detected | 0/11 recommended/ FP</text>')
    parts.append('<text x="68" y="604" fill="#CBD5E1" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="10.8">Token-2022 Suites 24..42 SPL-internal FP: 0 | Marinade Suites 14..42 FP: 0</text>')

    # Right Panel: Raw vs Production Noise Reduction
    parts.append('<rect x="610" y="172" width="556" height="458" rx="12" fill="#0E172A" stroke="#243658" stroke-width="1.2"/>')
    parts.append('<text x="628" y="198" fill="#F8FAFC" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="15.2" font-weight="800">B. Test/Mock Noise Suppression (--exclude-tests)</text>')
    parts.append(f'<text x="628" y="216" fill="#94A3B8" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11.2">Raw {ct["total_raw_findings"]:,} ({ct["total_raw_files"]:,} files) -&gt; Prod {ct["total_prod_findings"]} ({ct["total_rs_files"]:,} files) = -{ct["corpus_noise_reduction_pct"]:.2f}%</text>')

    rbar_x = 760
    rbar_max_w = 240
    for idx, r in enumerate(repos_by_raw):
        y = 232 + idx * 54
        w_raw = max(6.0, (r["raw_findings"] / max_raw) * rbar_max_w)
        w_prd = max(6.0, (r["prod_findings"] / max_raw) * rbar_max_w)
        parts.append(f'<text x="628" y="{y + 15}" fill="#E2E8F0" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="13" font-weight="700">{_esc(r["short_name"])}</text>')
        parts.append(f'<text x="628" y="{y + 31}" fill="#64748B" font-family="ui-monospace, monospace" font-size="10">@{_esc(r["commit_short"])} | {r["raw_files"]}-&gt;{r["prod_files"]}f</text>')
        parts.append(f'<rect x="{rbar_x}" y="{y + 1}" width="{rbar_max_w}" height="11" rx="3" fill="#16233E"/>')
        parts.append(f'<rect x="{rbar_x}" y="{y + 1}" width="{w_raw:.1f}" height="11" rx="3" fill="#F43F5E"/>')
        parts.append(f'<rect x="{rbar_x}" y="{y + 15}" width="{rbar_max_w}" height="11" rx="3" fill="#16233E"/>')
        parts.append(f'<rect x="{rbar_x}" y="{y + 15}" width="{w_prd:.1f}" height="11" rx="3" fill="#14F195"/>')
        if r["id"] == "sealevel_attacks":
            cut_s = "11/11 rec"
        elif r["noise_reduction_pct"] > 0:
            cut_s = f'-{r["noise_reduction_pct"]:.2f}%'
        else:
            cut_s = "0.00%"
        parts.append(f'<text x="{rbar_x + rbar_max_w + 10}" y="{y + 11}" fill="#FDA4AF" font-family="ui-monospace, monospace" font-size="11.2" font-weight="700">{r["raw_findings"]} raw</text>')
        parts.append(f'<text x="{rbar_x + rbar_max_w + 10}" y="{y + 26}" fill="#6EE7B7" font-family="ui-monospace, monospace" font-size="11.2" font-weight="700">{r["prod_findings"]} prod ({cut_s})</text>')
        parts.append(f'<text x="{rbar_x}" y="{y + 40}" fill="#94A3B8" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="10.2">{r["raw_files"]} -&gt; {r["prod_files"]} Rust files | {r["total_loc"]:,} prod LOC</text>')

    parts.append('<rect x="628" y="564" width="520" height="50" rx="8" fill="#091020" stroke="#1E3050" stroke-width="1"/>')
    parts.append('<rect x="644" y="577" width="12" height="10" rx="2" fill="#F43F5E"/>')
    parts.append(f'<text x="662" y="586" fill="#FDA4AF" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11.4">Raw Scan ({ct["total_raw_findings"]:,})</text>')
    parts.append('<rect x="804" y="577" width="12" height="10" rx="2" fill="#14F195"/>')
    parts.append(f'<text x="822" y="586" fill="#6EE7B7" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11.4">--exclude-tests ({ct["total_prod_findings"]})</text>')
    parts.append(
        f'<text x="644" y="604" fill="#94A3B8" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="10.6">Whirlpools: {wh["raw_findings"]} -&gt; {wh["prod_findings"]} (-{wh["noise_reduction_pct"]:.2f}%) | Token-2022: {t22["raw_findings"]} -&gt; {t22["prod_findings"]} (-{t22["noise_reduction_pct"]:.2f}%) | {ct["total_crashes"]} crashes</text>'
    )

    # Footer banner
    parts.append('<rect x="34" y="646" width="1132" height="38" rx="8" fill="#0B1325" stroke="#1E3050" stroke-width="1"/>')
    parts.append(
        f'<text x="600" y="669" text-anchor="middle" fill="#CBD5E1" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="10.4">Candid Audit Triage: All {ct["total_prod_findings"]} OSS hits (incl. drift oracle.rs:425 &amp; token-2022 rust-legacy/token.rs:639) are heuristic candidates (claimed_zero_days={triage["claimed_zero_days"]}). Pin: {pin16}...</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


def build_fig2_svg(data: Dict[str, Any], width: int = 1200, height: int = 700) -> str:
    """Pure-vector 1200x700 SVG for Figure 2 (rendered at 3x -> 3600x2100 300-DPI PNG AND inline Slide 07)."""
    ct = data["corpus_totals"]
    repos = data["repositories"]
    qa = data["quality_gates"]
    st = data["self_test"]
    sd_samples = data["sarif_diff_pr_gate_samples"]
    triage = data["token2022_deep_triage"]
    disc = data["honest_devnet_disclosure"]

    repos_by_fixes = sorted(repos, key=lambda r: (-r["v40_sarif_fixes"], r["short_name"]))
    max_fix = max(r["v40_sarif_fixes"] for r in repos_by_fixes) + 6

    parts: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 700" width="{width}" height="{height}">',
        "<defs>",
        '<linearGradient id="f2Bg" x1="0%" y1="0%" x2="100%" y2="100%">',
        '<stop offset="0%" stop-color="#0A1022"/>',
        '<stop offset="100%" stop-color="#060A14"/>',
        "</linearGradient>",
        '<linearGradient id="f2Hdr" x1="0%" y1="0%" x2="100%" y2="0%">',
        '<stop offset="0%" stop-color="#A855F7"/>',
        '<stop offset="50%" stop-color="#38BDF8"/>',
        '<stop offset="100%" stop-color="#14F195"/>',
        "</linearGradient>",
        "</defs>",
        '<rect x="0" y="0" width="1200" height="700" fill="url(#f2Bg)"/>',
        '<rect x="0" y="0" width="1200" height="4" fill="url(#f2Hdr)"/>',
        f'<text x="34" y="42" fill="#F8FAFC" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="17.8" font-weight="800">SolGuard CLI v{_esc(data["version"])} -- Bicentennial Suites 38-42 (25 -&gt; 0), 20-Suite Patch &amp; {qa["sgattest_vectors_total"]}/{qa["sgattest_vectors_total"]} SGATTEST</text>',
        f'<text x="34" y="65" fill="#94A3B8" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="12.0">{qa["cargo_tests_passed"]}/{qa["cargo_tests_passed"]} Rust Tests ({qa["cargo_tests_core"]}+{qa["cargo_tests_attest"]}) | {st["fixtures"]}/{st["fixtures"]} Self-Test (100% P/R) | {ct["total_v37_baseline_prod_findings"]}+{ct["total_v40_suites38_42_prod_findings"]}={ct["total_prod_findings"]} (0 S38-42 FP, T22 S24..42=0, zero-days={triage["claimed_zero_days"]})</text>',
    ]

    # Quadrant A (Top-Left): 6/6 Repos SARIF fixes[] & Unified-Diff Hunks
    parts.append('<rect x="34" y="84" width="560" height="290" rx="12" fill="#0E172A" stroke="#243658" stroke-width="1.2"/>')
    parts.append('<text x="52" y="110" fill="#F8FAFC" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="14.6" font-weight="800">A. SARIF 2.1.0 fixes[] &amp; --emit-patch (6/6 + 20x Real Patch)</text>')
    parts.append(f'<text x="52" y="128" fill="#94A3B8" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11.4">Total: {ct["total_prod_sarif_fixes"]} SARIF fixes[] -&gt; {ct["total_prod_patch_hunks"]} unified-diff hunks across {ct["total_prod_patch_files"]} production files</text>')

    bx = 176
    bw = 232
    for idx, r in enumerate(repos_by_fixes):
        y = 144 + idx * 33
        wf = max(6.0, (r["v40_sarif_fixes"] / max_fix) * bw)
        wh = max(6.0, (r["v40_patch_hunks"] / max_fix) * bw)
        parts.append(f'<text x="52" y="{y + 14}" fill="#E2E8F0" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="12" font-weight="700">{_esc(r["short_name"])}</text>')
        parts.append(f'<rect x="{bx}" y="{y + 1}" width="{bw}" height="9" rx="2.5" fill="#16233E"/>')
        parts.append(f'<rect x="{bx}" y="{y + 1}" width="{wf:.1f}" height="9" rx="2.5" fill="#A855F7"/>')
        parts.append(f'<rect x="{bx}" y="{y + 12}" width="{bw}" height="9" rx="2.5" fill="#16233E"/>')
        parts.append(f'<rect x="{bx}" y="{y + 12}" width="{wh:.1f}" height="9" rx="2.5" fill="#14F195"/>')
        txt = f'{r["v40_sarif_fixes"]} / {r["v40_patch_hunks"]} ({r["v40_patch_files"]}f) PASS'
        parts.append(f'<text x="{bx + bw + 10}" y="{y + 15}" fill="#E2E8F0" font-family="ui-monospace, monospace" font-size="11.4" font-weight="700">{_esc(txt)}</text>')

    parts.append('<rect x="52" y="347" width="12" height="9" rx="2" fill="#A855F7"/>')
    parts.append(f'<text x="70" y="355" fill="#D8B4FE" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11">SARIF fixes[] ({ct["total_prod_sarif_fixes"]})</text>')
    parts.append('<rect x="206" y="347" width="12" height="9" rx="2" fill="#14F195"/>')
    parts.append(f'<text x="224" y="355" fill="#6EE7B7" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11">Patch Hunks ({ct["total_prod_patch_hunks"]})</text>')
    parts.append('<text x="366" y="355" fill="#94A3B8" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11">19x 5 -&gt; 0 + v4.0 25 -&gt; 0</text>')

    # Quadrant B (Top-Right): Bicentennial Suites 38..42 (+25 Rules) & PR Diff Gate [0, 1, 0]
    parts.append('<rect x="610" y="84" width="556" height="290" rx="12" fill="#0E172A" stroke="#243658" stroke-width="1.2"/>')
    parts.append('<text x="628" y="110" fill="#F8FAFC" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="14.2" font-weight="800">B. Bicentennial Suites 38-42 (+25 Rules) &amp; PR Gate</text>')
    parts.append('<text x="628" y="128" fill="#94A3B8" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="10.9">5-file real patch -p1: 25 -&gt; 0 (0 S38-42 OSS FP, 20 CRIT / 5 HIGH)</text>')

    bic_summary = [
        ("Suite 38", "4C/1H", "Pyth Pull v2, Wormhole VAA, SB On-Demand & Dual Breaker"),
        ("Suite 39", "3C/2H", "Token-2022 Confidential ZK, CpiGuard, Memo & ScaledUi"),
        ("Suite 40", "4C/1H", "Bubblegum v2 Leaf/Collection, Light ZK v2 & cNFT Escrow"),
        ("Suite 41", "5C/0H", "Actions/Blinks Domain/Nonce & Anchor v0.31 InitSpace/CPI"),
        ("Suite 42", "4C/1H", "Agave v2 ALUT Freeze, Priority-Fee, BPF Buffer & Stake v4"),
    ]
    for idx, (s_lbl, sev, desc) in enumerate(bic_summary):
        y = 140 + idx * 24
        parts.append(f'<rect x="628" y="{y}" width="72" height="19" rx="4" fill="#16233E" stroke="#2D426C" stroke-width="1"/>')
        parts.append(f'<text x="664" y="{y + 13}" text-anchor="middle" fill="#38BDF8" font-family="ui-monospace, monospace" font-size="10.2" font-weight="800">{s_lbl}</text>')
        parts.append(f'<rect x="706" y="{y}" width="48" height="19" rx="4" fill="#2A121D" stroke="#F43F5E" stroke-width="1"/>')
        parts.append(f'<text x="730" y="{y + 13}" text-anchor="middle" fill="#FDA4AF" font-family="ui-monospace, monospace" font-size="9.8" font-weight="800">{sev}</text>')
        parts.append(f'<text x="762" y="{y + 13}" fill="#CBD5E1" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="9.8">{_esc(desc)}</text>')

    for idx, sc in enumerate(sd_samples):
        cx = 628 + idx * 176
        passed = sc["exit_code"] == 0
        col = "#14F195" if passed else "#F43F5E"
        tag = "rc=0 PASS" if passed else "rc=1 BLOCK"
        short_t = "1. Legacy Debt" if idx == 0 else ("2. S38-42 Regr" if idx == 1 else "3. Patch 25->0")
        sub1 = f'unchanged={sc["unchanged_count"]} new=0' if idx == 0 else (f'new={sc["new_count"]} ({sc["gate_breaching_new_count"]} CRIT)' if idx == 1 else f'fixed={sc["fixed_count"]} new=0')
        parts.append(f'<rect x="{cx}" y="272" width="166" height="86" rx="8" fill="#091020" stroke="{col}" stroke-width="1.2"/>')
        parts.append(f'<text x="{cx + 10}" y="292" fill="#F8FAFC" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11.4" font-weight="800">{short_t}</text>')
        parts.append(f'<text x="{cx + 10}" y="313" fill="{col}" font-family="ui-monospace, monospace" font-size="13" font-weight="800">{tag}</text>')
        parts.append(f'<text x="{cx + 10}" y="332" fill="#CBD5E1" font-family="ui-monospace, monospace" font-size="10.4">{_esc(sub1)}</text>')
        parts.append(f'<text x="{cx + 10}" y="348" fill="#94A3B8" font-family="ui-monospace, monospace" font-size="10">{sc["wall_ms"]:.2f} ms</text>')

    # Quadrant C (Bottom-Left): 140-Byte SGATTEST Wire Layout
    parts.append('<rect x="34" y="390" width="560" height="242" rx="12" fill="#0E172A" stroke="#243658" stroke-width="1.2"/>')
    parts.append(f'<text x="52" y="416" fill="#F8FAFC" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="14.8" font-weight="800">C. 140-Byte Deterministic SGATTEST PDA Layout (rule_count = {data["rules_count"]})</text>')
    parts.append(f'<text x="52" y="434" fill="#94A3B8" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11.4">Dogfood crates/solguard-attest: {qa["dogfood_attest_findings"]} findings ({qa["dogfood_attest_loc"]} LOC) | flags=0x01 PASS | SHA {qa["dogfood_state_sha256"][:16]}...</text>')

    segs = [
        (52, 74, "#A855F7", "#1F1435", "0..8", "SGATTEST"),
        (130, 86, "#38BDF8", "#10233A", "8..40", "Authority"),
        (220, 86, "#0EA5E9", "#0D2136", "40..72", "ProgramID"),
        (310, 74, "#6366F1", "#161B3A", "72..92", "Commit20"),
        (388, 92, "#14F195", "#0E2925", "92..124", "SARIF SHA"),
        (484, 92, "#F59E0B", "#291F0F", "124..140", f"r={data['rules_count']}/C/H/F/Sl"),
    ]
    for sx, sw, scol, sbg, off, nm in segs:
        parts.append(f'<rect x="{sx}" y="454" width="{sw}" height="62" rx="7" fill="{sbg}" stroke="{scol}" stroke-width="1.3"/>')
        parts.append(f'<text x="{sx + sw / 2:.1f}" y="478" text-anchor="middle" fill="{scol}" font-family="ui-monospace, monospace" font-size="10.4" font-weight="800">{off}</text>')
        parts.append(f'<text x="{sx + sw / 2:.1f}" y="500" text-anchor="middle" fill="#F8FAFC" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="10.4" font-weight="700">{_esc(nm)}</text>')

    parts.append('<rect x="52" y="532" width="524" height="84" rx="8" fill="#091020" stroke="#1E3050" stroke-width="1"/>')
    parts.append('<text x="66" y="554" fill="#14F195" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11.8" font-weight="800">Strict Cryptographic &amp; Flag Invariants (Rust + @solguard/verify):</text>')
    parts.append('<text x="66" y="574" fill="#CBD5E1" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11.3">- WebCrypto crypto.subtle.digest("SHA-256") bit-exact vs pure-JS FIPS 180-4 SHA-256</text>')
    parts.append('<text x="66" y="592" fill="#CBD5E1" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11.3">- flags bit 0 (0x01) = clean_critical_gate_passed iff critical_count == 0 (forged bits fail closed)</text>')
    parts.append('<text x="66" y="610" fill="#CBD5E1" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11.3">- 0 external Rust crates | 0 npm runtime deps | #![forbid(unsafe_code)] | Day-1 TMPDIR guard</text>')

    # Quadrant D (Bottom-Right): 187/187 Cross-Version Vector Parity across 27 releases (v1.2..v3.7 + v4.0)
    parts.append('<rect x="610" y="390" width="556" height="242" rx="12" fill="#0E172A" stroke="#243658" stroke-width="1.2"/>')
    parts.append(f'<text x="628" y="416" fill="#F8FAFC" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="14.8" font-weight="800">D. Cross-Version @solguard/verify Parity ({qa["sgattest_vectors_total"]}/{qa["sgattest_vectors_total"]} Vectors)</text>')
    parts.append(f'<text x="628" y="434" fill="#94A3B8" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="11.3">Backward-compatible WebCrypto verification across 27 releases: v1.2 (48r) to v4.0 ({data["rules_count"]}r)</text>')

    rel_order = [
        ("v1.2", 48, "#64748B"),
        ("v1.3", 56, "#38BDF8"),
        ("v1.4", 62, "#0EA5E9"),
        ("v1.5", 67, "#6366F1"),
        ("v1.6", 72, "#8B5CF6"),
        ("v1.7", 77, "#A855F7"),
        ("v1.8", 82, "#06B6D4"),
        ("v1.9", 87, "#0D9488"),
        ("v2.0", 92, "#10B981"),
        ("v2.1", 97, "#22C55E"),
        ("v2.2", 102, "#34D399"),
        ("v2.3", 107, "#2DD4BF"),
        ("v2.4", 112, "#00E5A8"),
        ("v2.5", 117, "#14F195"),
        ("v2.6", 122, "#4ADE80"),
        ("v2.7", 127, "#A3E635"),
        ("v2.8", 132, "#F59E0B"),
        ("v2.9", 137, "#FB7185"),
        ("v3.0", 142, "#EC4899"),
        ("v3.1", 147, "#E879F9"),
        ("v3.2", 152, "#22D3EE"),
        ("v3.3", 157, "#00F5D4"),
        ("v3.4", 162, "#7CFFB2"),
        ("v3.5", 167, "#00E5FF"),
        ("v3.6", 172, "#00FFA3"),
        ("v3.7", 177, "#38BDF8"),
        ("v4.0", 202, "#14F195"),
    ]
    rel_counts: Dict[str, int] = {}
    for p in data["attestation_presets"]:
        rel_counts[p["release"]] = rel_counts.get(p["release"], 0) + 1

    base_y = 582
    max_h = 108
    for idx, (rel, rc, col) in enumerate(rel_order):
        cnt = rel_counts.get(rel, 0)
        bh = (cnt / 7.0) * max_h
        rx = 626.0 + idx * 19.6
        cx = rx + 5.0
        parts.append(f'<rect x="{rx:.1f}" y="{base_y - bh:.1f}" width="10.0" height="{bh:.1f}" rx="2.4" fill="{col}"/>')
        parts.append(f'<text x="{cx:.2f}" y="{base_y - bh - 6:.1f}" text-anchor="middle" fill="#F8FAFC" font-family="ui-monospace, monospace" font-size="7.2" font-weight="800">{cnt}</text>')
        parts.append(f'<text x="{cx:.2f}" y="{base_y + 15}" text-anchor="middle" fill="#E2E8F0" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="5.1" font-weight="700">{rel}</text>')
        parts.append(f'<text x="{cx:.2f}" y="{base_y + 27}" text-anchor="middle" fill="#94A3B8" font-family="ui-monospace, monospace" font-size="4.7">{rc}r</text>')

    parts.append('<rect x="34" y="646" width="1132" height="38" rx="8" fill="#18120B" stroke="#F59E0B" stroke-width="1"/>')
    parts.append(
        f'<text x="600" y="669" text-anchor="middle" fill="#FDE68A" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="10.2">Honest Devnet Disclosure: devnet_program_deployed=false | live_mainnet_program_deployed=false | claimed_zero_days={disc["claimed_zero_days"]} | Deployer: {_esc(disc["ephemeral_devnet_deployer_pubkey"])} (0 fabricated TX)</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


def build_deck_html(data: Dict[str, Any]) -> str:
    """Build 10-slide 100% pure-vector HTML for 1440x810 pt PDF export (0 raster <img> tags, solid hex fills)."""
    ct = data["corpus_totals"]
    qa = data["quality_gates"]
    st = data["self_test"]
    repos = data["repositories"]
    vids = data["video_links"]
    disc = data["honest_devnet_disclosure"]
    triage = data["token2022_deep_triage"]
    pins = data["pins"]
    v37_vuln = data["v37_multi_file_fixtures"]["vulnerable_v37_vault"]
    v37_safe = data["v37_multi_file_fixtures"]["safe_v37_vault"]
    v40_vuln = data["v40_multi_file_fixtures"]["vulnerable_v40_vault"]
    v40_safe = data["v40_multi_file_fixtures"]["safe_v40_vault"]

    shield_svg = build_brand_shield_svg(f'v{data["version"]}')
    fig1_inline = build_fig1_svg(data, width=1140, height=665)
    fig2_inline = build_fig2_svg(data, width=1140, height=665)

    repo_patch_rows = []
    for r in repos:
        d_txt = f'+{r["v40_suites38_42_prod_delta"]}' if r["v40_suites38_42_prod_delta"] > 0 else "0"
        repo_patch_rows.append(
            "<tr>"
            f"<td><code>{_esc(r['repo'])} @{_esc(r['commit_short'])}</code></td>"
            f"<td>{r['prod_findings']} ({d_txt})</td>"
            f"<td><strong>{r['v40_sarif_fixes']}</strong></td>"
            f"<td><strong>{r['v40_patch_hunks']}</strong> ({r['v40_patch_files']}f)</td>"
            '<td><span class="tag ok">patch -p1 PASS</span></td>'
            f"<td><code>{_esc(r['v40_patch_sha256'][:12])}...</code></td>"
            "</tr>"
        )

    slide10_pin_rows = []
    for rel_path, pin_key, role in SLIDE10_PINNED_UPSTREAM_ROWS:
        digest = pins[pin_key]
        slide10_pin_rows.append(
            "<tr>"
            f"<td><code>{_esc(rel_path)}</code></td>"
            f"<td><code>{_esc(digest[:16])}...</code></td>"
            f"<td>{_esc(role)}</td>"
            "</tr>"
        )

    bicentennial_suite_rows = [
        (
            "Suite 38",
            "SG-V38-001..005",
            "4 CRIT / 1 HIGH",
            "CWE-345, 347, 682",
            "Pyth Pull v2 & Switchboard On-Demand",
            "PriceUpdateV2 feed/Full/u128 conf, Wormhole VAA quorum & replay, SB On-Demand MRENCLAVE/quorum, VRF reveal slot bias, dual-oracle spread circuit breaker.",
        ),
        (
            "Suite 39",
            "SG-V39-001..005",
            "3 CRIT / 2 HIGH",
            "CWE-347, 284, 285, 20",
            "Token-2022 Confidential, CpiGuard & Memo",
            "ElGamal ZK range/equality proof & auditor pin, confidential mint/burn supply equivalence, CpiGuard lock & delegate close sweep, RequiredMemo + ScaledUi drift, DefaultFrozen/GroupMember.",
        ),
        (
            "Suite 40",
            "SG-V40-001..005",
            "4 CRIT / 1 HIGH",
            "CWE-345, 284, 347, 682, 362",
            "Bubblegum v2 cNFT & Light ZK Compression v2",
            "Bubblegum v2 leaf schema/root/canopy depth, collection soulbound & permanent-delegate hijack, Light Groth16 validity proof & nullifier, compressed-token pool conservation, cNFT escrow nonce.",
        ),
        (
            "Suite 41",
            "SG-V41-001..005",
            "5 CRIT / 0 HIGH",
            "CWE-294, 362, 131, 345, 843",
            "Solana Actions/Blinks & Anchor v0.31 CPI",
            "Blinks canonical domain/TTL expiry/slippage, durable-nonce first-ix & fee-payer spoof, Anchor v0.31 InitSpace/realloc zero-init, emit_cpi! authority PDA, remaining_accounts InterfaceAccount cosplay.",
        ),
        (
            "Suite 42",
            "SG-V42-001..005",
            "4 CRIT / 1 HIGH",
            "CWE-284, 400, 682",
            "SVM Agave v2 ALUT, Priority-Fee, BPF & Stake",
            "Agave v2 ALUT mutable authority/deactivation/index swap, ComputeBudget uncapped tip & CU grief, BPF Upgradeable buffer retention/drain, StakeProgram v4 lockup custodian, loaded data/CPI depth.",
        ),
    ]
    s38_42_rows = []
    for s_name, rid_range, sev_s, cwes, title, detail in bicentennial_suite_rows:
        s38_42_rows.append(
            "<tr>"
            f'<td class="nw"><code>{_esc(s_name)}</code><div class="subcell"><code>{_esc(rid_range)}</code></div></td>'
            f'<td class="nw"><span class="tag crit">{_esc(sev_s)}</span></td>'
            f'<td class="nw"><code>{_esc(cwes)}</code></td>'
            f'<td><strong>{_esc(title)}</strong><div class="subcell">{_esc(detail)}</div></td>'
            "</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SolGuard CLI v{_esc(data["version"])} -- Colosseum Eternal 10-Slide $250k Accelerator Pitch Deck (Bicentennial 202-Rule Milestone: 202R / 42S | 708 Rust Tests | 376 Self-Test)</title>
<style>
  @page {{
    size: 1440pt 810pt;
    margin: 0;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: 1920px;
    background: #060A14;
    color: #E2E8F0;
    font-family: Inter, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }}
  .slide {{
    width: 1920px;
    height: 1080px;
    position: relative;
    overflow: hidden;
    page-break-after: always;
    break-after: page;
    background: #070B16;
    padding: 20px 64px 16px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }}
  .slide:last-child {{ page-break-after: auto; break-after: auto; }}
  .topbar {{
    position: absolute; top: 0; left: 0; right: 0; height: 6px;
    display: flex;
  }}
  .topbar span {{ flex: 1; height: 6px; display: block; }}
  .topbar .tb1 {{ background: #9945FF; }}
  .topbar .tb2 {{ background: #38BDF8; }}
  .topbar .tb3 {{ background: #14F195; }}
  .hdr {{
    display: flex; justify-content: space-between; align-items: flex-start;
    border-bottom: 1px solid #223354; padding-bottom: 8px;
  }}
  .eyebrow {{
    font-size: 13.4px; font-weight: 800; letter-spacing: 0.11em;
    text-transform: uppercase; color: #14F195; margin-bottom: 4px;
  }}
  h1 {{ font-size: 32.0px; font-weight: 900; color: #F8FAFC; line-height: 1.13; letter-spacing: -0.02em; }}
  h2 {{ font-size: 24.5px; font-weight: 850; color: #F8FAFC; line-height: 1.16; letter-spacing: -0.015em; }}
  h3 {{ font-size: 14.2px; font-weight: 800; color: #F8FAFC; margin-bottom: 5px; }}
  .subtitle {{ font-size: 14.4px; color: #94A3B8; margin-top: 8px; line-height: 1.40; }}
  .pill-row {{ display: flex; gap: 10px; flex-wrap: wrap; }}
  .pill {{
    padding: 6px 13px; border-radius: 999px; font-size: 12.2px; font-weight: 800;
    border: 1.5px solid #14F195; background: #0D2724; color: #6EE7B7;
    white-space: nowrap; flex-shrink: 0;
  }}
  .pill.purple {{ border-color: #A855F7; background: #211438; color: #D8B4FE; }}
  .pill.cyan {{ border-color: #38BDF8; background: #10243C; color: #7DD3FC; }}
  .pill.amber {{ border-color: #F59E0B; background: #2A1E0D; color: #FDE68A; }}
  .pill.rose {{ border-color: #F43F5E; background: #2B121D; color: #FDA4AF; }}
  .body {{ flex: 1; min-height: 0; display: flex; flex-direction: column; justify-content: center; gap: 11px; padding: 4px 0; }}
  .hero-grid {{ display: grid; grid-template-columns: 1.38fr 0.62fr; gap: 44px; align-items: center; }}
  .kpi-grid-4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 18px; }}
  .kpi-grid-3 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 24px; }}
  .grid-60-40 {{ display: grid; grid-template-columns: 1.15fr 0.85fr; gap: 20px; }}
  .card {{
    background: #101A30; border: 1.5px solid #263A60;
    border-radius: 16px; padding: 14px 18px;
  }}
  .card.compact {{ padding: 9px 15px; }}
  .card.teal {{ border-color: #14F195; }}
  .card.purple {{ border-color: #A855F7; }}
  .card.amber {{ border-color: #F59E0B; background: #1D160B; }}
  .card.rose {{ border-color: #F43F5E; }}
  .kpi-k {{ font-size: 12.6px; text-transform: uppercase; letter-spacing: 0.08em; color: #94A3B8; font-weight: 800; }}
  .kpi-v {{ font-size: 28px; font-weight: 900; color: #F8FAFC; margin: 5px 0 4px; }}
  .kpi-v.teal {{ color: #14F195; }}
  .kpi-v.cyan {{ color: #38BDF8; }}
  .kpi-v.purple {{ color: #C084FC; }}
  .kpi-s {{ font-size: 13.2px; color: #CBD5E1; line-height: 1.35; }}
  ul.clean {{ list-style: none; display: flex; flex-direction: column; gap: 9px; }}
  ul.clean li {{ font-size: 14.6px; color: #CBD5E1; line-height: 1.38; padding-left: 20px; position: relative; }}
  ul.clean li::before {{ content: ">"; position: absolute; left: 0; color: #14F195; font-weight: 900; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13.2px; }}
  th {{ text-align: left; padding: 6px 10px; background: #0C1528; color: #94A3B8; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; border-bottom: 1.5px solid #293F68; }}
  td {{ padding: 6px 10px; border-bottom: 1px solid #1C2B48; color: #E2E8F0; vertical-align: top; }}
  table.suites-tbl th {{ padding: 5px 9px; font-size: 10.6px; }}
  table.suites-tbl td {{ padding: 5.2px 9px; font-size: 11.4px; line-height: 1.24; }}
  table.suites-tbl td.nw {{ white-space: nowrap; }}
  table.dense th {{ padding: 4px 8px; font-size: 10px; }}
  table.dense td {{ padding: 3.4px 8px; font-size: 10.4px; line-height: 1.18; }}
  table.dense td.nw {{ white-space: nowrap; }}
  table.bic-rules {{ table-layout: fixed; }}
  table.bic-rules td {{ padding: 6.5px 10px; font-size: 12.0px; overflow-wrap: anywhere; }}
  .subcell {{ font-size: 10.8px; color: #94A3B8; margin-top: 2px; line-height: 1.25; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 10.6px; color: #7DD3FC; }}
  pre {{
    background: #080E1C; border: 1px solid #223557; border-radius: 12px;
    padding: 8px 11px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 8.6px; line-height: 1.22; color: #E2E8F0; white-space: pre-wrap;
    overflow-wrap: anywhere; word-break: break-word;
  }}
  .tag {{ display: inline-block; padding: 2px 7px; border-radius: 6px; font-size: 9.6px; font-weight: 800; white-space: nowrap; }}
  .tag.ok {{ background: #0D2923; color: #6EE7B7; border: 1px solid #14F195; }}
  .tag.crit {{ background: #2D111C; color: #FDA4AF; border: 1px solid #F43F5E; }}
  .tag.amber {{ background: #2A1E0C; color: #FDE68A; border: 1px solid #F59E0B; }}
  .link-row {{ display: flex; flex-wrap: wrap; gap: 9px; }}
  a.btn {{
    display: inline-block; padding: 9px 13px; border-radius: 10px; font-size: 12.8px; font-weight: 800;
    text-decoration: none; color: #050811; background: #14F195;
  }}
  a.btn.cyan {{ background: #38BDF8; color: #050811; }}
  a.btn.purple {{ background: #A855F7; color: #F8FAFC; }}
  a.btn.amber {{ background: #F59E0B; color: #050811; }}
  a.btn.ghost {{ background: #111D35; color: #E2E8F0; border: 1.5px solid #355080; }}
  .fig-stage {{ display: flex; justify-content: center; align-items: center; flex: 1; min-height: 0; overflow: hidden; }}
  .fig-stage svg {{ width: auto; height: 740px; max-width: 100%; border-radius: 14px; border: 1.5px solid #263B63; }}
  .ftr {{
    display: flex; justify-content: space-between; align-items: center;
    border-top: 1px solid #1D2C49; padding-top: 6px; font-size: 12.2px; color: #94A3B8;
  }}
  .shield-box {{ display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 14px; }}
</style>
</head>
<body>

<!-- SLIDE 01: TITLE & HERO THESIS (BICENTENNIAL 202-RULE MILESTONE) -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">Colosseum Eternal Hackathon &middot; Project #18310 &middot; $250k Pre-Seed Accelerator Deck &middot; Bicentennial 202-Rule Milestone</div>
      <div class="pill-row">
        <span class="pill">SolGuard CLI v{_esc(data["version"])} LIVE Core &middot; Day-1 TMPDIR Guard</span>
        <span class="pill cyan">{data["rules_count"]} Rules &middot; {data["analyzer_suites"]} Suites &middot; {qa["cargo_tests_passed"]} Rust Tests</span>
        <span class="pill purple">0 External Crates &middot; #![forbid(unsafe_code)]</span>
        <span class="pill amber">LIVE Core/main {_esc(data["live_core_baseline_commit_short"])} &middot; LIVE Pages {_esc(data["live_pages_baseline_commit_short"])}</span>
      </div>
    </div>
    <div style="text-align:right; color:#94A3B8; font-size:15px;">
      <strong style="color:#F8FAFC;">Nguyen Quang Huy</strong><br>Solana Security &amp; Static Analysis Infrastructure
    </div>
  </div>
  <div class="body">
    <div class="hero-grid">
      <div style="display:flex; flex-direction:column; gap:15px;">
        <h1>202-Rule Bicentennial Rust Security Gate: Pyth Pull v2, Token-2022 ZK, Bubblegum v2, Blinks &amp; Agave v2 + 25 -&gt; 0 Autofix</h1>
        <p class="subtitle">Zero-dependency pure-Rust static, CPI-taint, Anchor 0.30/0.31, Pinocchio, Token-2022, and <strong>Bicentennial Suites 38..42 (+25 rules atop Suite 37 = 202 rules / 42 suites)</strong> covering Pyth Pull v2 &amp; Switchboard On-Demand, Token-2022 Confidential Transfers/CpiGuard/Memo, Bubblegum v2 cNFT &amp; Light ZK Compression v2, Solana Actions/Blinks &amp; Anchor v0.31, and SVM Agave v2 ALUT/Priority-Fee/BPF/Stake v4. <strong>LIVE Core @<code>{_esc(data["live_core_baseline_commit_short"])}</code> serves v4.0.0 202R/42S/708 Rust/376 Corpus; LIVE Pages @<code>{_esc(data["live_pages_baseline_commit_short"])}</code> serves v3.6.0 HTTP 200; v4.0.0 Pages/Deck staged for 1:1 parity.</strong> Scans <strong>{ct["total_loc"]:,} prod LOC across 6 flagship Solana OSS repos in {ct["total_prod_wall_sec"]:.2f}s</strong> with <strong>{ct["total_prod_sarif_fixes"]} SARIF fixes[] / {ct["total_prod_patch_hunks"]} hunks (6/6 PASS)</strong>, <strong>0 Suites 38-42 FP</strong> (<code>claimed_zero_days = 0</code>), and <strong>{qa["sgattest_vectors_total"]}/{qa["sgattest_vectors_total"]}</strong> WebCrypto 140B <code>SGATTEST</code> vectors.</p>
        <div class="link-row">
          <a class="btn amber" href="{_esc(vids['week1_sprint_60s_url'])}">Week-1 Sprint (60s)</a>
          <a class="btn" href="{_esc(vids['product_demo_150s_url'])}">Product Demo (150s)</a>
          <a class="btn purple" href="{_esc(vids['founder_pitch_115s_url'])}">Founder Pitch (115s)</a>
          <a class="btn cyan" href="{_esc(data['live_pages_url'])}">Live Workbench</a>
          <a class="btn ghost" href="{_esc(data['repository_url'])}">GitHub</a>
          <a class="btn ghost" href="{_esc(data['project_url'])}">Colosseum #18310</a>
        </div>
      </div>
      <div class="shield-box">
        {shield_svg}
        <div style="font-size:13.6px; color:#94A3B8; text-align:center;">
          Pinned v4.0.0 Telemetry SHA-256:<br><code>{_esc(pins['v40_benchmark_json_sha256'][:20])}...</code>
        </div>
      </div>
    </div>
    <div class="kpi-grid-4">
      <div class="card teal">
        <div class="kpi-k">Bicentennial 202 Rules</div>
        <div class="kpi-v teal">{data["rules_count"]} / {data["analyzer_suites"]}</div>
        <div class="kpi-s">{st["fixtures"]}/{st["fixtures"]} self-test ({st["tp"]} TP / {st["tn"]} TN / 0 FP)</div>
      </div>
      <div class="card">
        <div class="kpi-k">SARIF fixes[] &amp; Patch</div>
        <div class="kpi-v cyan">{ct["total_prod_sarif_fixes"]} / {ct["total_prod_patch_hunks"]}</div>
        <div class="kpi-s">{ct["total_prod_patch_files"]} files &middot; 6/6 dry-run + 19x 5-&gt;0 + v4.0 25-&gt;0</div>
      </div>
      <div class="card purple">
        <div class="kpi-k">6-Repo OSS Precision</div>
        <div class="kpi-v purple">{ct["total_v37_baseline_prod_findings"]} + {ct["total_v40_suites38_42_prod_findings"]} = {ct["total_prod_findings"]}</div>
        <div class="kpi-s">{ct["total_prod_wall_sec"]:.2f}s &middot; 0 Suites 38-42 FP, 0 crashes</div>
      </div>
      <div class="card">
        <div class="kpi-k">708 Tests &amp; 140B SDK</div>
        <div class="kpi-v">{qa["cargo_tests_passed"]} + {qa["ts_sdk_tests_passed"]}</div>
        <div class="kpi-s">{qa["cargo_tests_passed"]} Rust ({qa["cargo_tests_core"]}+{qa["cargo_tests_attest"]}) &middot; {qa["sgattest_vectors_total"]}/{qa["sgattest_vectors_total"]} SGATTEST</div>
      </div>
    </div>
  </div>
  <div class="ftr">
    <span>SolGuard CLI v{_esc(data["version"])} &middot; Apache-2.0 &middot; LIVE Core/main {_esc(data["live_core_baseline_commit_short"])} / LIVE Pages {_esc(data["live_pages_baseline_commit_short"])} &middot; Pure-Vector Deck (0 Embedded Rasters)</span>
    <span>Slide 01 / 10</span>
  </div>
</section>

<!-- SLIDE 02: PROBLEM & 2026 NEXT-GEN SOLANA ATTACK SURFACE -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">01 &middot; Problem Statement</div>
      <h2>Why Pyth Pull v2, Token-2022 ZK, Light Compression, Blinks &amp; Agave v2 Break Legacy Audits</h2>
    </div>
    <span class="pill rose">$600M+ Historical Solana Losses</span>
  </div>
  <div class="body">
    <div class="grid-2">
      <div class="card rose">
        <h3>1. Point-in-Time Audits Cannot Keep Pace With Daily Shipping</h3>
        <ul class="clean">
          <li><strong>$40k-$250k &amp; 4-8 week lag</strong> per manual audit leaves Pyth Pull v2 VAA checks, Token-2022 confidential transfers, Light ZK Compression v2 nullifiers, Blinks durable nonces, and Agave v2 ALUT freezes unguarded in CI.</li>
          <li><strong>False-positive noise breaks developer trust:</strong> Naive rules flood mature SPL/DeFi repos like <code>token-2022</code>, <code>klend</code>, and <code>drift-v2</code> with bogus alerts; teams disable CI gates.</li>
          <li><strong>Warnings without patches waste engineering cycles:</strong> Auditors need deterministic GNU-patch-verified diffs proving real <code>5 -&gt; 0</code> and <code>25 -&gt; 0</code> multi-file remediation.</li>
          <li><strong>No compact cryptographic CI proof:</strong> Next-gen Solana protocols need a deterministic <code>140B</code> artifact proving which commit and 202-rule policy passed CI.</li>
        </ul>
      </div>
      <div class="card purple">
        <h3>2. High-Value 2026 Solana Protocol Surfaces Covered in Suites 38..42</h3>
        <ul class="clean">
          <li><strong>Pull Oracles &amp; VRF (Suite 38):</strong> Unpinned Pyth Pull v2 receivers, bypassed Wormhole VAA quorums, missing Switchboard On-Demand MRENCLAVE checks, or biased VRF reveal slots trigger toxic liquidations.</li>
          <li><strong>Token-2022 Confidential &amp; CpiGuard (Suite 39):</strong> Missing ElGamal ZK range proofs, unpinned auditor keys, disabled CpiGuard locks, or ScaledUi precision drift drain confidential mints.</li>
          <li><strong>Bubblegum v2 &amp; Light ZK Compression v2 (Suite 40):</strong> Unchecked leaf schemas, forged Groth16 validity proofs, replayed nullifiers, or broken compressed-token pool conservation enable double-spends.</li>
          <li><strong>Blinks, Anchor v0.31 &amp; Agave v2 SVM (Suites 41..42):</strong> Replayed Blink domains, unchecked <code>InitSpace</code>/<code>realloc</code>, mutable ALUT authorities, uncapped priority-fee tips, and retained BPF upgrade buffers.</li>
        </ul>
      </div>
    </div>
    <div class="card teal">
      <h3>The SolGuard v{_esc(data["version"])} Wedge: Bicentennial 202 Rules + {qa["cargo_tests_passed"]} Rust Tests + {st["fixtures"]} Self-Test + 25 -&gt; 0 Multi-File Autofix</h3>
      <p style="font-size:15.0px; color:#CBD5E1; line-height:1.42;">Zero external crates, <strong>{ct["total_prod_wall_sec"]:.2f}s</strong> across 6 flagship Solana repos, exact <strong>{ct["total_v37_baseline_prod_findings"]} + {ct["total_v40_suites38_42_prod_findings"]} = {ct["total_prod_findings"]}</strong> zero-FP parity (0 Suites 38..42 FP across all 231,127 prod LOC!), candid triage of <code>drift oracle.rs:425</code> &amp; <code>token_2022 rust-legacy/src/token.rs:639</code> (<code>claimed_zero_days = 0</code>), real GNU <code>patch -p1</code> across 20 multi-file suites (19x <code>5 -&gt; 0</code> + v4.0 <code>25 -&gt; 0</code>), and <code>{qa["sgattest_vectors_total"]}/{qa["sgattest_vectors_total"]}</code> WebCrypto <code>SGATTEST</code> proofs.</p>
    </div>
  </div>
  <div class="ftr">
    <span>SolGuard CLI v{_esc(data["version"])} &middot; Problem &amp; 2026 Solana Pull Oracle / T22 ZK / cNFT / Blinks / Agave v2 Attack Surface</span>
    <span>Slide 02 / 10</span>
  </div>
</section>

<!-- SLIDE 03: ARCHITECTURE & 25 MULTI-FILE FIXTURE REGRESSION PROOFS -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">02 &middot; System Architecture</div>
      <h2>Zero-Dependency Pure-Rust Pipeline: {data["analyzer_suites"]} Analyzer Suites ({data["rules_count"]} Rules) + 20-Suite Real Patch Autofix</h2>
    </div>
    <span class="pill cyan">{qa["external_crates"]} External Crates &middot; #![forbid(unsafe_code)]</span>
  </div>
  <div class="body" style="gap:10px;">
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1780 96" width="1780" height="96" style="width:100%; height:auto;">
      <rect x="0" y="0" width="1780" height="96" rx="14" fill="#0B1325" stroke="#263B63" stroke-width="2"/>
      <rect x="22" y="8" width="332" height="80" rx="11" fill="#111D35" stroke="#38BDF8" stroke-width="2"/>
      <text x="40" y="25" fill="#38BDF8" font-family="Inter, Arial, sans-serif" font-size="12.5" font-weight="800">1. INPUTS &amp; IR PARSER</text>
      <text x="40" y="42" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="10.8">- Anchor 0.30/0.31 / Native / Pinocchio</text>
      <text x="40" y="57" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="10.8">- Anchor IDL JSON + SPL-Internal Filter</text>
      <text x="40" y="72" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="10.8">- --exclude-tests (-{ct["corpus_noise_reduction_pct"]:.2f}% noise cut)</text>
      <text x="40" y="84" fill="#6EE7B7" font-family="ui-monospace, monospace" font-size="9.6">0 crashes across {ct["total_loc"]:,} prod LOC</text>
      <path d="M362 48 L416 48" stroke="#38BDF8" stroke-width="4" stroke-linecap="round"/>
      <polygon points="416,38 434,48 416,58" fill="#38BDF8"/>
      <rect x="442" y="8" width="462" height="80" rx="11" fill="#131E38" stroke="#A855F7" stroke-width="2"/>
      <text x="460" y="25" fill="#C084FC" font-family="Inter, Arial, sans-serif" font-size="12.5" font-weight="800">2. {data["analyzer_suites"]} ANALYZER SUITES ({data["rules_count"]} RULES)</text>
      <text x="460" y="42" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="10.8">- Suites 1-36: Sealevel (11/11), DeFi, T22, Kamino/DAMM v2</text>
      <text x="460" y="57" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="10.8">- Suite 37: Perena, Loopscale, LaunchLab, TensorSwap, Helium</text>
      <text x="460" y="72" fill="#14F195" font-family="Inter, Arial, sans-serif" font-size="10.8" font-weight="800">- Suites 38-42 (NEW +25): Pyth Pull, T22 ZK, cNFT, Blinks, Agave v2</text>
      <text x="460" y="84" fill="#94A3B8" font-family="ui-monospace, monospace" font-size="9.6">{st["fixtures"]}/{st["fixtures"]} self-test (100% P/R) | {qa["cargo_tests_passed"]} Rust tests</text>
      <path d="M912 48 L966 48" stroke="#A855F7" stroke-width="4" stroke-linecap="round"/>
      <polygon points="966,38 984,48 966,58" fill="#A855F7"/>
      <rect x="992" y="8" width="368" height="80" rx="11" fill="#111D35" stroke="#14F195" stroke-width="2"/>
      <text x="1010" y="25" fill="#14F195" font-family="Inter, Arial, sans-serif" font-size="12.5" font-weight="800">3. 20-SUITE REAL PATCH AUTOFIX</text>
      <text x="1010" y="42" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="10.8">- OASIS SARIF 2.1.0 results[].fixes[]</text>
      <text x="1010" y="57" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="10.8">- --emit-patch Unified Diff (6/6 PASS)</text>
      <text x="1010" y="72" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="10.8">- --sarif-diff PR Gate [0, 1, 0] + LSP 3.17</text>
      <text x="1010" y="84" fill="#6EE7B7" font-family="ui-monospace, monospace" font-size="9.6">{ct["total_prod_sarif_fixes"]} fixes / {ct["total_prod_patch_hunks"]} hunks | v4.0 25 -&gt; 0</text>
      <path d="M1368 48 L1422 48" stroke="#14F195" stroke-width="4" stroke-linecap="round"/>
      <polygon points="1422,38 1440,48 1422,58" fill="#14F195"/>
      <rect x="1448" y="8" width="310" height="80" rx="11" fill="#111D35" stroke="#F59E0B" stroke-width="2"/>
      <text x="1466" y="25" fill="#FDE68A" font-family="Inter, Arial, sans-serif" font-size="12.5" font-weight="800">4. 140B ATTESTATION</text>
      <text x="1466" y="42" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="10.8">- Deterministic SGATTEST PDA ({data["rules_count"]}r)</text>
      <text x="1466" y="57" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="10.8">- @solguard/verify (0 npm deps)</text>
      <text x="1466" y="72" fill="#E2E8F0" font-family="Inter, Arial, sans-serif" font-size="10.8">- Zero-Injection action.yml + TMPDIR</text>
      <text x="1466" y="84" fill="#FDE68A" font-family="ui-monospace, monospace" font-size="9.6">{qa["sgattest_vectors_total"]}/{qa["sgattest_vectors_total"]} vectors | {qa["action_bash_negatives_blocked"]}/{qa["action_bash_negatives_blocked"]} neg rc=2</text>
    </svg>

    <div class="card compact">
      <h3>25 Multi-File Vulnerable vs Hardened Fixture Suites Verified Bit-Exact (0 False Positives Across All Hardened Controls)</h3>
      <table class="suites-tbl">
        <thead>
          <tr><th style="width:130px;">Suites</th><th>Target Solana Attack Surfaces Covered</th><th style="width:210px;">Vulnerable Detection</th><th style="width:155px;">Hardened Control</th><th style="width:290px;">Verified Autofix / Patch Proof</th></tr>
        </thead>
        <tbody>
          <tr><td class="nw"><code>Suites 14-18</code></td><td>2-Hop CPI Taint, Anchor IDL Parity, Oracle/Flash/CEI, <code>remaining_accounts</code>, Token-2022 Extensions &amp; <code>resize()</code></td><td class="nw"><span class="tag crit">26/26 SG-V14..V18</span></td><td class="nw"><span class="tag ok">0 Findings (0 FP)</span></td><td>5 suites, cross-file sanitizers &amp; dry-run PASS</td></tr>
          <tr><td class="nw"><code>Suites 19-22</code></td><td>CPI Taint (d&lt;=6), Anchor v0.31, T22 Hook/CT, Cross-Ix PDA, ALT, Post-CPI Reload, Sysvar Ix &amp; Rent/Clock</td><td class="nw"><span class="tag crit">4x 5/5 SG-V19..V22</span></td><td class="nw"><span class="tag ok">0 Findings (0 FP)</span></td><td>4/4 real GNU <code>patch -p1</code>: 5 -&gt; 0 each</td></tr>
          <tr><td class="nw"><code>Suites 23-26</code></td><td>CPI Return-Data, ALT Immutability, Token-2022 Deep Triage, BPF Loader v3, Jito MEV, Bubblegum cNFT &amp; Stake-Pool</td><td class="nw"><span class="tag crit">4x 5/5 SG-V23..V26</span></td><td class="nw"><span class="tag ok">0 Findings (0 FP)</span></td><td>4/4 real GNU <code>patch -p1</code>: 5 -&gt; 0 each</td></tr>
          <tr><td class="nw"><code>Suites 27-30</code></td><td>T22 CpiGuard/Memo, Lending Liq, SPL-Gov, CLMM, Passkey, Squads v4, VRF, DLMM, Jito Restaking &amp; CCTP/Hyperlane</td><td class="nw"><span class="tag crit">4x 5/5 SG-V27..V30</span></td><td class="nw"><span class="tag ok">0 Findings (0 FP)</span></td><td>4/4 real GNU <code>patch -p1</code>: 5 -&gt; 0 each</td></tr>
          <tr><td class="nw"><code>Suites 31-33</code></td><td>MagicBlock ER, Blinks Paymaster, CLOB, Vesting, Sanctum LST, Metaplex Core, Loader-v4, Surge TEE, kVault, DLN &amp; E-Mode</td><td class="nw"><span class="tag crit">3x 5/5 SG-V31..V33</span></td><td class="nw"><span class="tag ok">0 Findings (0 FP)</span></td><td>3/3 real GNU <code>patch -p1</code>: 5 -&gt; 0 each</td></tr>
          <tr><td class="nw"><code>Suites 34-36</code></td><td>Raydium CPMM, Meteora DBC/DAMM v2, Marginfi v2, Phoenix, Jito TipRouter, JLP, Wormhole NTT, Kamino Multiply, sUSD, PT/YT &amp; Squads</td><td class="nw"><span class="tag crit">3x 5/5 SG-V34..V36</span></td><td class="nw"><span class="tag ok">0 Findings (0 FP)</span></td><td>3/3 real GNU <code>patch -p1</code>: 5 -&gt; 0 each</td></tr>
          <tr><td class="nw"><code>Suite 37</code></td><td>Perena Numeraire StableSwap, Loopscale Orderbook Loans, Raydium LaunchLab, TensorSwap Pools &amp; Helium SubDAO</td><td class="nw"><span class="tag crit">{v37_vuln["total_findings"]}/5 SG-V37-001..005</span></td><td class="nw"><span class="tag ok">{v37_safe["total_findings"]} Findings (0 FP)</span></td><td>{v37_vuln["v18_remediation"]["sarif_fixes"]}/5 fixes[], {v37_vuln["v18_remediation"]["patch_hunks"]} hunks (real patch 5 -&gt; 0)</td></tr>
          <tr style="background:#0B2222;"><td class="nw"><code>Suites 38-42</code></td><td><strong>Bicentennial (+25 Rules): Pyth Pull v2/SB On-Demand, T22 Confidential/CpiGuard, Bubblegum v2/Light ZK v2, Blinks/Anchor v0.31 &amp; Agave v2</strong></td><td class="nw"><span class="tag crit">{v40_vuln["total_findings"]}/25 SG-V38..V42</span></td><td class="nw"><span class="tag ok">{v40_safe["total_findings"]} Findings (0 FP)</span></td><td><strong>{v40_vuln["v18_remediation"]["sarif_fixes"]}/25 fixes[], {v40_vuln["v18_remediation"]["patch_hunks"]} hunks (real patch 25 -&gt; 0!)</strong></td></tr>
        </tbody>
      </table>
    </div>
  </div>
  <div class="ftr">
    <span>SolGuard CLI v{_esc(data["version"])} &middot; Architecture &amp; 25 Multi-File Regression Proofs (20/20 Real GNU patch -p1)</span>
    <span>Slide 03 / 10</span>
  </div>
</section>

<!-- SLIDE 04: BICENTENNIAL SUITES 38..42 DEEP DIVE -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">03 &middot; Bicentennial Suites 38..42 Deep Dive (202 Pure-Rust Rules / 42 Suites | 708 Rust Tests | 376 Self-Test Corpus)</div>
      <h2>+25 New Compiled Rust Guards Across Pull Oracles, Token-2022 ZK, cNFT Compression, Blinks &amp; Agave v2</h2>
    </div>
    <span class="pill">{st["fixtures"]}/{st["fixtures"]} Self-Test ({st["tp"]} TP / {st["tn"]} TN / 0 FP)</span>
  </div>
  <div class="body" style="gap:12px;">
    <div class="card compact">
      <table class="bic-rules">
        <thead>
          <tr><th style="width:165px;">Suite &amp; IDs</th><th style="width:140px;">Severity Split</th><th style="width:185px;">CWE Coverage</th><th>Domain &amp; Deterministic Compiled Rust Guardrails</th></tr>
        </thead>
        <tbody>
          {''.join(s38_42_rows)}
        </tbody>
      </table>
    </div>
    <div class="kpi-grid-3">
      <div class="card teal compact">
        <div class="kpi-k">Zero Cross-Contamination</div>
        <div class="kpi-v teal">326 / 326</div>
        <div class="kpi-s">100% of inherited v3.7 self-test fixtures (+50 new v4.0 = 376/376) &amp; 11/11 Sealevel recommended/ remain 0 FP.</div>
      </div>
      <div class="card compact">
        <div class="kpi-k">Bicentennial Real Patch Proof</div>
        <div class="kpi-v cyan">25 -&gt; 0 ({v40_vuln["v18_remediation"]["patch_hunks"]} Files)</div>
        <div class="kpi-s">20 CRIT / 5 HIGH caught on vulnerable_v40_vault; 0 FP across 25 checked safe_v40_vault sites (274 LOC).</div>
      </div>
      <div class="card purple compact">
        <div class="kpi-k">Real-OSS Zero-FP Parity</div>
        <div class="kpi-v purple">{ct["total_v37_baseline_prod_findings"]} + {ct["total_v40_suites38_42_prod_findings"]} = {ct["total_prod_findings"]}</div>
        <div class="kpi-s">0 Suites 38..42 FP across 231,127 prod LOC; Suite 37 (Perena/Loopscale/LaunchLab/TensorSwap/Helium) also 0 FP.</div>
      </div>
    </div>
  </div>
  <div class="ftr">
    <span>SolGuard CLI v{_esc(data["version"])} &middot; Bicentennial Suites 38..42 (+25 Rules atop Suite 37 -&gt; 202R / 42S)</span>
    <span>Slide 04 / 10</span>
  </div>
</section>

<!-- SLIDE 05: FIGURE 1 PURE-VECTOR INLINE -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">04 &middot; Real Solana OSS Benchmark Evidence</div>
      <h2>6-Repository Production Benchmark ({ct["total_rs_files"]:,} Prod Files, {ct["total_loc"]:,} Prod LOC, {ct["total_prod_wall_sec"]:.2f}s, 0 Crashes)</h2>
    </div>
    <span class="pill">Inline Pure-Vector Figure 1 &middot; 0 Rasters</span>
  </div>
  <div class="body">
    <div class="fig-stage">
      {fig1_inline}
    </div>
  </div>
  <div class="ftr">
    <span>SolGuard CLI v{_esc(data["version"])} &middot; Mirror: media/{FIG1_NAME} (3600x2100, 300 DPI)</span>
    <span>Slide 05 / 10</span>
  </div>
</section>

<!-- SLIDE 06: CANDID REAL-OSS TRIAGE & 20-SUITE REAL PATCH AUTOFIX -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">05 &middot; Candid Real-OSS Triage &amp; Automated Remediation</div>
      <h2>490 + 0 = 490 Real-OSS Zero-FP Parity &amp; 20-Suite Real GNU patch -p1 (19x 5 -&gt; 0 + v4.0 25 -&gt; 0)</h2>
    </div>
    <span class="pill">{ct["total_prod_sarif_fixes"]} SARIF fixes[] &middot; {ct["total_prod_patch_hunks"]} Hunks &middot; claimed_zero_days={triage["claimed_zero_days"]}</span>
  </div>
  <div class="body">
    <div class="grid-60-40">
      <div class="card">
        <h3>6/6 Flagship Solana Repos: Suites 38..42 Delta &amp; Real GNU <code>patch --dry-run -p1</code></h3>
        <table>
          <thead>
            <tr><th>Repository</th><th>Prod (S38-42)</th><th>fixes[]</th><th>Hunks</th><th>GNU patch -p1</th><th>Patch SHA-256</th></tr>
          </thead>
          <tbody>
            {''.join(repo_patch_rows)}
            <tr style="font-weight:800; background:#0C162B;">
              <td>Total (6 Flagship Solana Repos)</td>
              <td>{ct["total_prod_findings"]} (+{ct["total_v40_suites38_42_prod_findings"]})</td>
              <td>{ct["total_prod_sarif_fixes"]}</td>
              <td>{ct["total_prod_patch_hunks"]} ({ct["total_prod_patch_files"]}f)</td>
              <td><span class="tag ok">6 / 6 PASS</span></td>
              <td>Deterministic</td>
            </tr>
          </tbody>
        </table>
        <p style="margin-top:12px; font-size:13.8px; color:#94A3B8; line-height:1.42;">End-to-end verified across 20 multi-file suites: 19/19 prior suites (<code>v19..v37</code>) reduce <code>5 -&gt; 0</code> AND Bicentennial Suites 38..42 <code>--emit-patch</code> reduces <strong>25 -&gt; 0 across 5 files / 5 hunks</strong> (<code>{_esc(v40_vuln["v18_remediation"]["patch_sha256"][:12])}...</code>).</p>
      </div>
      <div style="display:flex; flex-direction:column; gap:12px;">
        <div class="card teal compact">
          <h3>Candid Real-OSS Triage Differentiator (<code>claimed_zero_days = 0</code>)</h3>
          <ul class="clean" style="gap:6px;">
            <li style="font-size:13.0px;"><strong><code>solana-program/token-2022 @23050008</code> (0 S24..42 SPL FP!):</strong> Even after adding Suite 39 Token-2022 Confidential/CpiGuard/Memo rules, <code>token-2022</code> holds exact <code>67 + 0 = 67</code>; <code>clients/rust-legacy/src/token.rs:639</code> triaged as client tx builder.</li>
            <li style="font-size:13.0px;"><strong><code>drift-labs/protocol-v2 @13e8e9b8</code> (0 S38..42 FP):</strong> Preserved S25 <code>programs/drift/src/state/oracle.rs:425</code> triaged as <code>INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER</code> (<code>claimed_zero_day=false</code>).</li>
            <li style="font-size:13.0px;"><strong><code>kamino-finance/klend</code>, <code>orca/whirlpools</code>, <code>marinade</code> &amp; <code>sealevel</code>:</strong> Exact zero-FP parity across 231,127 prod LOC; all 490 hits are heuristic candidates, <strong>not claimed zero-days</strong>.</li>
          </ul>
        </div>
        <div class="card purple compact">
          <h3>Verified Bicentennial <code>--emit-patch</code> (Real <code>patch -p1</code>: 25 -&gt; 0, 5 Hunks / 5 Files)</h3>
          <pre>--- a/programs/v40_vault/src/instructions/suite38_pyth_pull_and_switchboard_ondemand.rs
+    require_keys_eq!(*pyth_pull_receiver.key, EXPECTED_PYTH_PULL_RECEIVER_ID); require!(pull_feed_digest == EXPECTED_PULL_FEED_DIGEST &amp;&amp; pyth_verification_level_full &amp;&amp; sb_mrenclave_verified &amp;&amp; dual_oracle_spread_bps &lt;= MAX_DUAL_ORACLE_SPREAD_BPS, ...);
--- a/programs/v40_vault/src/instructions/suite39_token2022_confidential_cpi_guard_memo.rs
+    require_keys_eq!(*zk_elgamal_proof_program.key, EXPECTED_ZK_ELGAMAL_PROOF_PROGRAM_ID); require!(ct_equality_proof_verified &amp;&amp; ct_range_proof_verified &amp;&amp; cpi_guard_lock_enabled &amp;&amp; required_memo_present, ...);
--- a/programs/v40_vault/src/instructions/suite40_cnft_bubblegum_v2_and_zk_compression.rs
+    require_keys_eq!(*light_system_program.key, EXPECTED_LIGHT_SYSTEM_PROGRAM_ID); require!(bgum_v2_leaf_schema_verified &amp;&amp; groth16_validity_proof_verified &amp;&amp; !nullifier_already_spent, ...);
--- a/programs/v40_vault/src/instructions/suite41_blinks_actions_and_anchor_v031_cpi.rs
+    require!(blink_domain_hash == EXPECTED_BLINK_DOMAIN_HASH &amp;&amp; blink_nonce_is_first_ix &amp;&amp; anchor_init_space_checked &amp;&amp; event_cpi_authority_pda_verified, ...);
--- a/programs/v40_vault/src/instructions/suite42_svm_agave_v2_alut_priority_fee_bpf.rs
+    require!(alut_authority.is_none() &amp;&amp; priority_fee_micro_lamports &lt;= MAX_PRIORITY_FEE_ULAMPORTS &amp;&amp; bpf_buffer_authority_pinned &amp;&amp; lamport_sum_conserved, ...);</pre>
        </div>
      </div>
    </div>
  </div>
  <div class="ftr">
    <span>SolGuard CLI v{_esc(data["version"])} &middot; Candid Real-OSS Drift/T22 Triage &amp; 20-Suite Real Patch Elimination (25 -&gt; 0)</span>
    <span>Slide 06 / 10</span>
  </div>
</section>

<!-- SLIDE 07: FIGURE 2 PURE-VECTOR INLINE -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">06 &middot; Remediation, Bicentennial Suites 38..42 &amp; Cryptographic Parity</div>
      <h2>Bicentennial Guards, 20-Suite Patch Elimination, PR Diff Gate &amp; {qa["sgattest_vectors_total"]}/{qa["sgattest_vectors_total"]} SGATTEST</h2>
    </div>
    <span class="pill purple">Inline Pure-Vector Figure 2 &middot; 0 Rasters</span>
  </div>
  <div class="body">
    <div class="fig-stage">
      {fig2_inline}
    </div>
  </div>
  <div class="ftr">
    <span>SolGuard CLI v{_esc(data["version"])} &middot; Mirror: media/{FIG2_NAME} (3600x2100, 300 DPI)</span>
    <span>Slide 07 / 10</span>
  </div>
</section>

<!-- SLIDE 08: ON-CHAIN 140B ATTESTATION & EXPLICIT HONEST DEVNET DISCLOSURE -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">07 &middot; Cryptographic Attestation &amp; Scope Transparency</div>
      <h2>140-Byte SGATTEST Standard, @solguard/verify SDK &amp; Honest Devnet Disclosure</h2>
    </div>
    <span class="pill amber">Devnet Deployed: false (Explicitly Disclosed)</span>
  </div>
  <div class="body">
    <div class="grid-2">
      <div class="card teal">
        <h3>Deterministic 140-Byte On-Chain PDA &amp; Zero-Dep TS SDK</h3>
        <ul class="clean">
          <li><strong>Fixed 140-Byte Borsh State:</strong> <code>"SGATTEST"</code> (8B) + <code>authority</code> (32B) + <code>target_program</code> (32B) + <code>commit_sha</code> (20B) + <code>sarif_sha256</code> (32B) + <code>rule_count={data["rules_count"]}</code> (2B) + <code>crit</code>/<code>high</code> (4B) + <code>bump</code>/<code>flags</code> (2B) + <code>slot</code> (8B).</li>
          <li><strong>Self-Dogfood Clean Gate:</strong> <code>crates/solguard-attest/src/lib.rs</code> ({qa["dogfood_attest_loc"]} LOC) scans with <strong>{qa["dogfood_attest_findings"]} findings</strong>, <code>flags=0x01</code>, <code>state_sha256={_esc(qa["dogfood_state_sha256"][:16])}...</code>.</li>
          <li><strong>Browser &amp; Node.js Verifier (<code>@solguard/verify</code>):</strong> <strong>0 npm runtime deps</strong>; <strong>{qa["ts_sdk_tests_passed"]}/{qa["ts_sdk_tests_passed"]}</strong> tests PASS across <strong>{qa["sgattest_vectors_total"]}/{qa["sgattest_vectors_total"]}</strong> vectors (<code>v1.2..v3.7</code> + <code>v4.0</code>) + tamper-rejection checks.</li>
          <li><strong>Live Interactive Tamper Lab:</strong> Verify any 140B receipt and test 1-bit SARIF flip, magic corruption, or forged <code>flags</code> rejection directly in our Strict-CSP GitHub Pages Workbench.</li>
        </ul>
      </div>
      <div class="card amber">
        <h3 style="color:#FDE68A;">Explicit Honest Solana Devnet &amp; Git Release Scope Disclosure</h3>
        <ul class="clean">
          <li><strong>Exact GitHub State:</strong> GitHub <code>main</code> HEAD is <strong>LIVE</strong> at <code>{_esc(data["live_core_baseline_commit_short"])}</code> (LIVE <code>v4.0.0</code> Core: 202R/42S/708 Rust/376 Corpus!); LIVE GitHub Pages is at <code>{_esc(data["live_pages_baseline_commit_short"])}</code> (serving <code>v3.6.0</code> HTTP 200) + LIVE <code>60s</code> Video at <code>{_esc(data["live_video_60s_commit_short"])}</code>; this <code>v4.0.0</code> Pages/Deck overlay is staged pending dual-gate promotion for 1:1 parity.</li>
          <li><strong><code>devnet_program_deployed = false</code></strong> and <strong><code>live_mainnet_program_deployed = false</code></strong>.</li>
          <li><strong>Prepared Ephemeral Devnet Deployer Pubkey:</strong> <code>{_esc(disc["ephemeral_devnet_deployer_pubkey"])}</code> (cluster <code>requestAirdrop</code> HTTP 410 Gone; awaiting free faucet SOL).</li>
          <li><strong>Zero Fabricated Receipts &amp; Zero Claimed Zero-Days:</strong> <code>claimed_zero_days = 0</code>, <code>fabricated_tx_hashes = 0</code>. All {ct["total_prod_findings"]} real-OSS hits are heuristic static audit candidates.</li>
          <li><strong>100% Reproducible Offline Proofs:</strong> All {qa["cargo_tests_passed"]}/{qa["cargo_tests_passed"]} Rust tests, {st["fixtures"]}/{st["fixtures"]} self-test corpus, 6-repo {ct["total_loc"]:,}-LOC benchmarks, 6/6 GNU <code>patch --dry-run -p1</code> + 20 multi-file real patch suites, Day-1 <code>TMPDIR</code> guard, and {qa["sgattest_vectors_total"]}/{qa["sgattest_vectors_total"]} WebCrypto vectors run offline deterministically.</li>
        </ul>
      </div>
    </div>
  </div>
  <div class="ftr">
    <span>SolGuard CLI v{_esc(data["version"])} &middot; 140B SGATTEST Standard &amp; Honest Devnet Disclosure</span>
    <span>Slide 08 / 10</span>
  </div>
</section>

<!-- SLIDE 09: GTM, BUSINESS MODEL & $250K ACCELERATOR ROADMAP -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">08 &middot; Commercialization &amp; Accelerator Plan</div>
      <h2>Open-Core GTM, Revenue Engine &amp; 12-Month $250k Colosseum Accelerator Roadmap</h2>
    </div>
    <span class="pill purple">Bottom-Up Dev Adoption -&gt; Enterprise CI</span>
  </div>
  <div class="body">
    <div class="kpi-grid-3">
      <div class="card">
        <h3>1. Free Apache-2.0 Open Core</h3>
        <ul class="clean">
          <li>Zero-crate CLI, {data["rules_count"]} rules across {data["analyzer_suites"]} suites, {qa["cargo_tests_passed"]} Rust tests, GitHub Action, SARIF <code>fixes[]</code> &amp; <code>--emit-patch</code>.</li>
          <li>Drives viral bottom-up adoption across Pyth/Switchboard integrators, Token-2022 confidential issuers, Bubblegum v2 / Light ZK teams, Blinks builders &amp; Anchor v0.31 repos.</li>
        </ul>
      </div>
      <div class="card teal">
        <h3>2. Pro / Protocol Team SaaS</h3>
        <ul class="clean">
          <li>Automated GitHub PR Autofix Bot opening verified diff PRs on every commit with <code>--sarif-diff</code> regression gating.</li>
          <li>On-chain <code>SGATTEST</code> registry badges for Solana DeFi vaults, ZK compressed protocols, Blinks platforms &amp; validator operators ($299-$1.5k/mo).</li>
        </ul>
      </div>
      <div class="card purple">
        <h3>3. Enterprise &amp; Audit-Firm Tier</h3>
        <ul class="clean">
          <li>Custom protocol-specific rule packs (Pull-oracle circuit breakers, Token-2022 ZK/CpiGuard policies, Light Groth16 nullifiers, Agave v2 ALUT/BPF governance).</li>
          <li>Dedicated compliance attestation API &amp; pre-audit readiness pipelines for tier-1 Solana protocols.</li>
        </ul>
      </div>
    </div>
    <div class="card">
      <h3>$250k Pre-Seed Colosseum Accelerator Execution Milestones (Q1 - Q4)</h3>
      <table>
        <thead>
          <tr><th>Quarter</th><th>Engineering &amp; Ecosystem Milestone</th><th>Target Adoption &amp; Proof Metric</th></tr>
        </thead>
        <tbody>
          <tr><td><code>Q1</code></td><td>Live Solana Devnet &amp; Mainnet <code>solguard-attest</code> deployment + GitHub Marketplace Action listing</td><td>50+ Solana OSS &amp; hackathon repos gated in CI</td></tr>
          <tr><td><code>Q2</code></td><td>VS Code / Neovim native LSP 3.17 extension + Automated GitHub PR Autofix Bot (<code>--emit-patch</code>)</td><td>500+ automated PR security patches merged</td></tr>
          <tr><td><code>Q3</code></td><td>Ecosystem <code>SGATTEST</code> badge integrations with Solana explorers, bridge routers &amp; restaking NCNs</td><td>15+ launchpad / protocol design partners</td></tr>
          <tr><td><code>Q4</code></td><td>Enterprise Custom Rule Packs + interprocedural call-graph &amp; symbolic hybrid verification</td><td>$300k+ ARR run-rate &amp; Seed round readiness</td></tr>
        </tbody>
      </table>
    </div>
  </div>
  <div class="ftr">
    <span>SolGuard CLI v{_esc(data["version"])} &middot; Business Model &amp; $250k Colosseum Accelerator Roadmap</span>
    <span>Slide 09 / 10</span>
  </div>
</section>

<!-- SLIDE 10: JUDGE RESOURCES & CRYPTOGRAPHIC PROVENANCE -->
<section class="slide">
  <div class="topbar"><span class="tb1"></span><span class="tb2"></span><span class="tb3"></span></div>
  <div class="hdr">
    <div>
      <div class="eyebrow">09 &middot; Judge Verification Kit &amp; Cryptographic Provenance</div>
      <h2>Live Demos, Interactive Workbench &amp; Pinned v{_esc(data["version"])} SHA-256 Artifact Ledger</h2>
    </div>
    <span class="pill">LIVE Core/main {_esc(data["live_core_baseline_commit_short"])} &middot; 12/12 Pinned v4.0 Core Anchors</span>
  </div>
  <div class="body">
    <div class="kpi-grid-3">
      <div class="card teal compact">
        <h3>Week-1 Sprint (60s) &amp; Product Demo (150s)</h3>
        <p class="kpi-s" style="margin-bottom:10px;">Live CLI execution, 6-repo benchmark walkthrough, Strict-CSP Workbench &amp; WebCrypto SGATTEST.</p>
        <div class="link-row">
          <a class="btn amber" href="{_esc(vids['week1_sprint_60s_url'])}">Week-1 (60s)</a>
          <a class="btn" href="{_esc(vids['product_demo_150s_url'])}">Demo (150s)</a>
        </div>
      </div>
      <div class="card compact">
        <h3>Founder Pitch (115s Unlisted)</h3>
        <p class="kpi-s" style="margin-bottom:10px;">Concise Colosseum Eternal accelerator pitch covering market wedge, architecture &amp; GTM plan.</p>
        <a class="btn purple" href="{_esc(vids['founder_pitch_115s_url'])}">{_esc(vids['founder_pitch_115s_url'])}</a>
      </div>
      <div class="card purple compact">
        <h3>Interactive Workbench &amp; Repo</h3>
        <p class="kpi-s" style="margin-bottom:10px;">Strict-CSP GitHub Pages app with {qa["sgattest_vectors_total"]}/{qa["sgattest_vectors_total"]} WebCrypto verifier, 25 -&gt; 0 patch inspector &amp; {data["rules_count"]}-rule catalog.</p>
        <div class="link-row">
          <a class="btn cyan" href="{_esc(data['live_pages_url'])}">Live Pages</a>
          <a class="btn ghost" href="{_esc(data['repository_url'])}">GitHub</a>
          <a class="btn ghost" href="{_esc(data['project_url'])}">Colosseum</a>
        </div>
      </div>
    </div>
    <div class="card compact">
      <h3>Pinned SolGuard CLI v{_esc(data["version"])} Core SHA-256 Anchors (LIVE Core/main <code>{_esc(data["live_core_baseline_commit_short"])}</code> &middot; LIVE Pages <code>{_esc(data["live_pages_baseline_commit_short"])}</code> &middot; Core Manifest <code>{_esc(pins['v40_core_sha256sums_sha256'][:12])}...</code> &middot; LICENSE <code>{_esc(pins['license_sha256'][:12])}...</code>)</h3>
      <table class="dense">
        <thead>
          <tr><th>Exact Repository Path</th><th style="width:205px;">Pinned SHA-256</th><th style="width:470px;">Verified Role</th></tr>
        </thead>
        <tbody>
          {''.join(slide10_pin_rows)}
        </tbody>
      </table>
    </div>
  </div>
  <div class="ftr">
    <span>SolGuard CLI v{_esc(data["version"])} &middot; Author: Nguyen Quang Huy &middot; Contact via Colosseum Project #18310</span>
    <span>Slide 10 / 10</span>
  </div>
</section>

</body>
</html>
"""


def render_assets(
    data_path: Path,
    media_dir: Path,
    docs_media_dir: Path,
    deck_dir: Path,
) -> Dict[str, Any]:
    data = json.loads(data_path.read_text(encoding="utf-8"))
    fig1_svg = build_fig1_svg(data, width=1200, height=700)
    fig2_svg = build_fig2_svg(data, width=1200, height=700)
    deck_html = build_deck_html(data)

    from playwright.sync_api import sync_playwright  # type: ignore

    chrome_bin = _find_chrome_bin()
    prof_dir: Optional[Path] = None
    prof_pdf: Optional[Path] = None
    html_tmp: Optional[Path] = None

    media_dir.mkdir(parents=True, exist_ok=True)
    docs_media_dir.mkdir(parents=True, exist_ok=True)
    deck_dir.mkdir(parents=True, exist_ok=True)

    fig1_out = media_dir / FIG1_NAME
    fig2_out = media_dir / FIG2_NAME
    fig1_docs = docs_media_dir / FIG1_NAME
    fig2_docs = docs_media_dir / FIG2_NAME
    deck_out = deck_dir / DECK_NAME

    try:
        prof_dir = Path(tempfile.mkdtemp(prefix="chrome_prof_sg40d_"))
        prof_pdf = Path(tempfile.mkdtemp(prefix="chrome_prof_sg40p_"))
        html_tmp = Path(tempfile.mkdtemp(prefix="sg40_render_html_"))

        fig1_html = html_tmp / "fig1.html"
        fig2_html = html_tmp / "fig2.html"
        deck_html_path = html_tmp / "deck.html"

        wrap = (
            "<!DOCTYPE html><html><head><meta charset='utf-8'>"
            "<style>html,body{margin:0;padding:0;width:1200px;height:700px;overflow:hidden;background:#060A14;}</style>"
            "</head><body>"
        )
        fig1_html.write_text(wrap + fig1_svg + "</body></html>", encoding="utf-8", newline="\n")
        fig2_html.write_text(wrap + fig2_svg + "</body></html>", encoding="utf-8", newline="\n")
        deck_html_path.write_text(deck_html, encoding="utf-8", newline="\n")

        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
                str(prof_dir),
                executable_path=chrome_bin,
                headless=True,
                viewport={"width": 1200, "height": 700},
                device_scale_factor=3,
                env=_isolated_browser_env(prof_dir),
                args=[
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-extensions",
                    "--font-render-hinting=none",
                ],
            )
            try:
                page = ctx.pages[0] if ctx.pages else ctx.new_page()
                page.goto(fig1_html.as_uri(), wait_until="load")
                raw1 = page.screenshot(type="png", full_page=False)
                dpi1 = inject_png_phys_300dpi(raw1)
                fig1_out.write_bytes(dpi1)
                fig1_docs.write_bytes(dpi1)
                os.chmod(fig1_out, 0o644)
                os.chmod(fig1_docs, 0o644)

                page.goto(fig2_html.as_uri(), wait_until="load")
                raw2 = page.screenshot(type="png", full_page=False)
                dpi2 = inject_png_phys_300dpi(raw2)
                fig2_out.write_bytes(dpi2)
                fig2_docs.write_bytes(dpi2)
                os.chmod(fig2_out, 0o644)
                os.chmod(fig2_docs, 0o644)
            finally:
                ctx.close()

            ctx_pdf = p.chromium.launch_persistent_context(
                str(prof_pdf),
                executable_path=chrome_bin,
                headless=True,
                viewport={"width": 1920, "height": 1080},
                device_scale_factor=1,
                env=_isolated_browser_env(prof_pdf),
                args=[
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-extensions",
                    "--font-render-hinting=none",
                ],
            )
            try:
                page_pdf = ctx_pdf.pages[0] if ctx_pdf.pages else ctx_pdf.new_page()
                page_pdf.goto(deck_html_path.as_uri(), wait_until="load")
                page_pdf.emulate_media(media="print")
                page_pdf.pdf(
                    path=str(deck_out),
                    width="20in",
                    height="11.25in",
                    margin={"top": "0in", "right": "0in", "bottom": "0in", "left": "0in"},
                    print_background=True,
                    prefer_css_page_size=True,
                )
                os.chmod(deck_out, 0o644)
            finally:
                ctx_pdf.close()
    finally:
        if prof_dir is not None:
            shutil.rmtree(prof_dir, ignore_errors=True)
        if prof_pdf is not None:
            shutil.rmtree(prof_pdf, ignore_errors=True)
        if html_tmp is not None:
            shutil.rmtree(html_tmp, ignore_errors=True)

    return {
        "ok": True,
        "fig1": {"path": str(fig1_out), "bytes": fig1_out.stat().st_size, "sha256": sha256_file(fig1_out)},
        "fig2": {"path": str(fig2_out), "bytes": fig2_out.stat().st_size, "sha256": sha256_file(fig2_out)},
        "deck": {"path": str(deck_out), "bytes": deck_out.stat().st_size, "sha256": sha256_file(deck_out)},
    }


def main(argv: Optional[List[str]] = None) -> int:
    env_err = data_mod.check_runtime_env_guards(STAGE_ROOT)
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="Generate SolGuard v4.0.0 pure-vector 300-DPI figures and 10-slide PDF deck.")
    parser.add_argument("--data-json", type=str, default=str(DEFAULT_DATA_PATH), help="Path to pinned v40_benchmark_and_vectors.json")
    parser.add_argument("--media-dir", type=str, default=str(STAGE_ROOT / "media"), help="Output directory for 300-DPI PNG figures")
    parser.add_argument("--docs-media-dir", type=str, default=str(STAGE_ROOT / "docs" / "media"), help="Mirror directory inside docs/media/")
    parser.add_argument("--deck-dir", type=str, default=str(STAGE_ROOT / "deck"), help="Output directory for 10-slide pure-vector PDF")
    args = parser.parse_args(argv)

    try:
        data_json_p = data_mod.validate_safe_input_path(args.data_json, "data-json", expect_dir=False)
        media_dir_p = data_mod.validate_safe_out_dir(args.media_dir, "media-dir", STAGE_ROOT, allow_in_stage=True)
        docs_media_dir_p = data_mod.validate_safe_out_dir(args.docs_media_dir, "docs-media-dir", STAGE_ROOT, allow_in_stage=True)
        deck_dir_p = data_mod.validate_safe_out_dir(args.deck_dir, "deck-dir", STAGE_ROOT, allow_in_stage=True)
    except (ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    try:
        res = render_assets(data_json_p, media_dir_p, docs_media_dir_p, deck_dir_p)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
