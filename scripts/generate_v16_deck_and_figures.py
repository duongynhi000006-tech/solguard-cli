#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.6.0 -- Deterministic 300-DPI Publication Figures & 10-Slide $250k
Colosseum Accelerator Deck PDF Generator.

Reads pinned real live SolGuard v1.6.0 telemetry (`real_oss_6repo_benchmark_v16.json`
and `v16_benchmark_and_vectors.json`), renders publication-grade `3600x2100` (`300 DPI`,
exact PNG `pHYs` `11811x11811` px/m) figures (`media/fig1_...`, `media/fig2_...`, mirrored
into `docs/media/`) and a `10`-slide `16:9` (`1440 x 810 pt`) pure-vector PDF with a clean
vector SVG `v1.6.0` Slide 01 shield badge and clickable `/URI` hyperlinks using an isolated
headless Chromium session (`chrome_prof_sg16d_*` deleted unconditionally in `try/finally`,
zero external network requests).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import base64
import hashlib
import html
import json
import os
import shutil
import stat
import struct
import tempfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional

STAGE_ROOT = Path(__file__).resolve().parent.parent

PINNED_V16_BENCH_SHA256 = "b14ff3c8df120d655c8d99717389cf6145a23fa438d59b50f2a130c16cfb2480"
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

CHROME_CANDIDATES = (
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)

PNG_SIG = b"\x89PNG\r\n\x1a\n"
DPI_300_PPM = 11811  # round(300 / 0.0254) pixels per meter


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


def validate_safe_out_path(raw: str, stage_root: Path, allow_in_stage: bool = False) -> Path:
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

    if not allow_in_stage:
        root_res = stage_root.resolve()
        try:
            candidate.relative_to(root_res)
            in_stage = True
        except ValueError:
            in_stage = False
        if in_stage:
            raise ValueError(f"Writing output inside immutable stage tree is forbidden: {raw}")
    return candidate


def inject_png_300dpi_phys(raw_png: bytes) -> bytes:
    """Replace or insert an exact 300-DPI (11811x11811 px/m, unit=1) PNG pHYs chunk right after IHDR."""
    if not raw_png.startswith(PNG_SIG):
        raise ValueError("Invalid PNG signature")
    pos = 8
    chunks: List[bytes] = []
    phys_data = struct.pack(">IIB", DPI_300_PPM, DPI_300_PPM, 1)
    phys_crc = zlib.crc32(b"pHYs" + phys_data) & 0xFFFFFFFF
    phys_chunk = struct.pack(">I", len(phys_data)) + b"pHYs" + phys_data + struct.pack(">I", phys_crc)
    inserted = False

    while pos < len(raw_png):
        length = struct.unpack(">I", raw_png[pos : pos + 4])[0]
        ctype = raw_png[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        chunk = raw_png[pos:chunk_end]
        pos = chunk_end
        if ctype == b"pHYs":
            continue
        chunks.append(chunk)
        if ctype == b"IHDR" and not inserted:
            chunks.append(phys_chunk)
            inserted = True
    return PNG_SIG + b"".join(chunks)


def find_chrome_executable() -> str:
    env_bin = os.environ.get("SOLGUARD_CHROME_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for cand in CHROME_CANDIDATES:
        if Path(cand).is_file():
            return cand
    found = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    return found or ""


def clean_desc(text: str, max_len: int) -> str:
    cleaned = text.replace("`", "")
    if len(cleaned) <= max_len:
        return cleaned
    cut = cleaned[: max_len - 3].rsplit(" ", 1)[0].rstrip(" ,;:-/")
    return cut + "..."


def build_v16_shield_svg() -> str:
    """Pure-vector SVG SolGuard v1.6.0 brand shield emblem."""
    return """<svg viewBox="0 0 320 320" width="320" height="320" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="sgBg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#12102e"/>
      <stop offset="55%" stop-color="#0a1224"/>
      <stop offset="100%" stop-color="#071f24"/>
    </linearGradient>
    <linearGradient id="sgStroke" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#9945ff"/>
      <stop offset="50%" stop-color="#38bdf8"/>
      <stop offset="100%" stop-color="#14f195"/>
    </linearGradient>
    <linearGradient id="sgBar" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#a855f7"/>
      <stop offset="100%" stop-color="#14f195"/>
    </linearGradient>
  </defs>
  <rect x="6" y="6" width="308" height="308" rx="34" fill="url(#sgBg)" stroke="url(#sgStroke)" stroke-width="3"/>
  <path d="M160 36 L252 72 L252 152 C252 212 209 252 160 272 C111 252 68 212 68 152 L68 72 Z"
        fill="#0b1528" stroke="url(#sgStroke)" stroke-width="6" stroke-linejoin="round"/>
  <path d="M160 56 L234 85 L234 150 C234 198 199 231 160 248 C121 231 86 198 86 150 L86 85 Z"
        fill="#081020" stroke="#253657" stroke-width="2"/>
  <rect x="114" y="106" width="92" height="14" rx="7" fill="url(#sgBar)"/>
  <rect x="106" y="132" width="108" height="14" rx="7" fill="#38bdf8"/>
  <rect x="114" y="158" width="92" height="14" rx="7" fill="url(#sgBar)"/>
  <path d="M140 198 L155 213 L186 180" fill="none" stroke="#14f195" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"/>
  <rect x="106" y="274" width="108" height="28" rx="14" fill="#064e3b" stroke="#14f195" stroke-width="2"/>
  <text x="160" y="293" text-anchor="middle" fill="#ecfdf5" font-family="DejaVu Sans, sans-serif" font-size="14" font-weight="800" letter-spacing="1">v1.6.0</text>
</svg>"""


def build_fig1_html(data: Dict[str, Any]) -> str:
    """1800x1050 CSS px rendered at device_scale_factor=2 -> 3600x2100 px @ 300 DPI."""
    repos = data["repositories"]
    ct = data["corpus_totals"]
    qa = data["quality_gates"]
    st = data["self_test"]

    bar_rows_a: List[str] = []
    max_prod = 152
    for idx, r in enumerate(repos):
        y = 48 + idx * 72
        w15 = max(14, round((r["v15_prod_findings"] / max_prod) * 425))
        wd = round((r["suite16_prod_delta"] / max_prod) * 425)
        bar_w_delta = max(10, wd) if r["suite16_prod_delta"] > 0 else 0
        delta_rect = (
            f'<rect x="{208 + w15 + 3}" y="{y}" width="{bar_w_delta}" height="28" rx="4" fill="#14f195"/>'
            if r["suite16_prod_delta"] > 0
            else ""
        )
        lbl = (
            f'{r["v15_prod_findings"]} + {r["suite16_prod_delta"]} = {r["prod_findings"]}'
            if r["suite16_prod_delta"] > 0
            else f'{r["prod_findings"]} (+0)'
        )
        lbl_x = 208 + w15 + (bar_w_delta + 3 if bar_w_delta else 0) + 12
        sub_note = html.escape(r["suite16_note"])
        bar_rows_a.append(
            f'<text x="16" y="{y + 18}" fill="#f1f5f9" font-size="16" font-weight="700">{html.escape(r["short_name"])}</text>'
            f'<text x="16" y="{y + 36}" fill="#94a3b8" font-size="11.5">@{html.escape(r["commit_short"])} &middot; {r["prod_files"]} prod files</text>'
            f'<rect x="208" y="{y}" width="{w15}" height="28" rx="5" fill="#38bdf8"/>'
            f'{delta_rect}'
            f'<text x="{lbl_x}" y="{y + 19}" fill="#f8fafc" font-size="15.5" font-weight="800">{lbl}</text>'
            f'<text x="208" y="{y + 44}" fill="#6ee7b7" font-size="11.5">{sub_note}</text>'
        )

    bar_rows_b: List[str] = []
    max_edges = 1850
    for idx, r in enumerate(repos):
        y = 48 + idx * 72
        w_tot = max(10, round((r["prod_call_edges"] / max_edges) * 400)) if r["prod_call_edges"] > 0 else 6
        w_xf = max(8, round((r["prod_cross_file_edges"] / max_edges) * 400)) if r["prod_cross_file_edges"] > 0 else 0
        xf_rect = (
            f'<rect x="208" y="{y + 15}" width="{w_xf}" height="14" rx="3" fill="#a855f7"/>'
            if w_xf > 0
            else ""
        )
        lbl_x = 208 + w_tot + 12
        idl_tag = (
            f' &middot; {r["idl_files_parsed"]} IDLs ({r["idl_instructions_checked"]} ix / {r["idl_accounts_checked"]} accs)'
            if r["idl_files_parsed"] > 0
            else ""
        )
        edge_lbl = f'{r["prod_call_edges"]:,} edges ({r["prod_cross_file_edges"]:,} x-file)'
        bar_rows_b.append(
            f'<text x="16" y="{y + 18}" fill="#f1f5f9" font-size="16" font-weight="700">{html.escape(r["short_name"])}</text>'
            f'<text x="16" y="{y + 36}" fill="#94a3b8" font-size="11.5">{r["prod_functions"]:,} fns &middot; {r["total_loc"]:,} LOC</text>'
            f'<rect x="208" y="{y}" width="{w_tot}" height="14" rx="3" fill="#38bdf8"/>'
            f'{xf_rect}'
            f'<text x="{lbl_x}" y="{y + 13}" fill="#f8fafc" font-size="14" font-weight="700">{edge_lbl}</text>'
            f'<text x="208" y="{y + 45}" fill="#fde68a" font-size="12" font-weight="700">Prod Wall: {r["prod_wall_ms"]:.2f} ms (Raw: {r["raw_wall_ms"]:.2f} ms){idl_tag}</text>'
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
html, body {{
  width: 1800px; height: 1050px; overflow: hidden;
  background: #070b14;
  background-image: radial-gradient(circle at top left, #171235 0%, #070b14 55%);
  font-family: "DejaVu Sans", "Liberation Sans", system-ui, sans-serif;
  color: #e2e8f0;
}}
.frame {{
  width: 1800px; height: 1050px; padding: 28px 34px 24px;
  display: flex; flex-direction: column; justify-content: space-between;
}}
.top-meta {{
  display: flex; justify-content: space-between; align-items: center;
  border-bottom: 2px solid #253657; padding-bottom: 14px;
}}
.kicker {{
  font-size: 14px; font-weight: 800; letter-spacing: 0.08em; color: #14f195;
  text-transform: uppercase; margin-bottom: 5px;
}}
h1 {{ font-size: 27px; font-weight: 800; color: #f8fafc; letter-spacing: -0.02em; }}
.sub {{ font-size: 14.5px; color: #94a3b8; margin-top: 4px; }}
.pills {{ display: flex; gap: 10px; flex-shrink: 0; margin-left: 18px; }}
.pill {{
  padding: 6px 13px; border-radius: 999px; font-size: 12.5px; font-weight: 800; white-space: nowrap;
  border: 1.5px solid #14f195; background: rgba(20, 241, 149, 0.12); color: #6ee7b7;
}}
.pill.p2 {{ border-color: #a855f7; background: rgba(168, 85, 247, 0.14); color: #d8b4fe; }}
.pill.p3 {{ border-color: #38bdf8; background: rgba(56, 189, 248, 0.14); color: #7dd3fc; }}
.panels {{
  display: grid; grid-template-columns: 1fr 1fr; gap: 22px; margin-top: 18px;
}}
.panel {{
  background: #0e1626; border: 1.5px solid #2a3e66; border-radius: 14px;
  padding: 18px 20px 14px;
}}
.panel h2 {{ font-size: 18px; font-weight: 800; color: #f8fafc; margin-bottom: 6px; }}
.panel .p-sub {{ font-size: 13px; color: #94a3b8; margin-bottom: 10px; }}
.kpi-strip {{
  display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-top: 16px;
}}
.kpi {{
  background: #0e1626; border: 1.5px solid #2a3e66; border-radius: 12px; padding: 13px 16px;
}}
.kpi .kl {{ font-size: 11.5px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.06em; color: #94a3b8; }}
.kpi .kv {{ font-size: 24px; font-weight: 800; color: #14f195; margin-top: 4px; }}
.kpi .kv.c {{ color: #38bdf8; }}
.kpi .kv.p {{ color: #d8b4fe; }}
.kpi .ks {{ font-size: 12px; color: #cbd5e1; margin-top: 3px; }}
.triage {{
  margin-top: 14px; padding: 11px 16px; border-radius: 10px;
  background: rgba(56, 189, 248, 0.09); border: 1.5px solid rgba(56, 189, 248, 0.4);
  font-size: 12.5px; line-height: 1.42; color: #bae6fd;
}}
.foot {{
  margin-top: 10px; display: flex; justify-content: space-between; font-size: 12px; color: #94a3b8;
}}
</style>
</head>
<body>
<div class="frame">
  <div class="top-meta">
    <div>
      <div class="kicker">SOLGUARD CLI v1.6.0 &middot; COLOSSEUM ETERNAL #18310 &middot; 300-DPI PUBLICATION BENCHMARK</div>
      <h1>6-Repository Real Solana OSS, Anchor IDL &amp; Suite 16 DeFi Oracle/Flash-Loan Benchmark</h1>
      <div class="sub">1,049 .rs Files (708 Prod) &middot; 402,710 LOC &middot; 8 Real Drift IDLs (124 ix / 610 Accounts) &middot; 0 Crashes &middot; Pure-Rust 0 External Crates</div>
    </div>
    <div class="pills">
      <span class="pill">72 Rules / 16 Suites</span>
      <span class="pill p2">3.13s Prod / 5.42s Raw</span>
      <span class="pill p3">410 + 2 = 412 Exact</span>
    </div>
  </div>

  <div class="panels">
    <div class="panel">
      <h2>A. Production Findings: v1.5 (67 Rules, 410) vs v1.6 (72 Rules, +2 = 412)</h2>
      <div class="p-sub">Exact additive Suite 16 delta (+2 Drift Pyth Lazer/TWAP; 0 Marinade, 0 Kamino, 0 Whirlpools &amp; 0 Token-2022 Suite 16 FP)</div>
      <svg viewBox="0 0 810 495" width="810" height="495">
        <rect x="0" y="0" width="810" height="495" rx="8" fill="#080d18"/>
        <text x="16" y="26" fill="#94a3b8" font-size="12" font-weight="700">REPOSITORY</text>
        <text x="208" y="26" fill="#94a3b8" font-size="12" font-weight="700">v1.5 BASELINE (BLUE) + SUITE 16 DELTA (EMERALD)</text>
        {"".join(bar_rows_a)}
        <rect x="16" y="474" width="12" height="10" rx="2" fill="#38bdf8"/>
        <text x="34" y="483" fill="#cbd5e1" font-size="12">v1.5 Baseline (410)</text>
        <rect x="176" y="474" width="12" height="10" rx="2" fill="#14f195"/>
        <text x="194" y="483" fill="#6ee7b7" font-size="12">v1.6 Suite 16 Delta (+2)</text>
        <text x="378" y="483" fill="#f8fafc" font-size="12" font-weight="800">Exact Total: 410 + 2 = 412 Prod (-68.43% vs 1,305 Raw)</text>
      </svg>
    </div>

    <div class="panel">
      <h2>B. Call-Graph Scale, Live Drift Anchor IDLs &amp; Sub-4s Prod Throughput</h2>
      <div class="p-sub">4,558 fns, 5,664 edges (3,154 x-file) + 8 real Drift IDLs (124 ix / 610 accs) at 194 files/s &amp; 74,350 LOC/s (nice -n 19)</div>
      <svg viewBox="0 0 810 495" width="810" height="495">
        <rect x="0" y="0" width="810" height="495" rx="8" fill="#080d18"/>
        <text x="16" y="26" fill="#94a3b8" font-size="12" font-weight="700">REPOSITORY</text>
        <text x="208" y="26" fill="#94a3b8" font-size="12" font-weight="700">CALL EDGES (BLUE) / CROSS-FILE (PURPLE) + WALL / IDLS</text>
        {"".join(bar_rows_b)}
        <rect x="16" y="474" width="12" height="10" rx="2" fill="#38bdf8"/>
        <text x="34" y="483" fill="#cbd5e1" font-size="12">Total Edges (5,664)</text>
        <rect x="178" y="474" width="12" height="10" rx="2" fill="#a855f7"/>
        <text x="196" y="483" fill="#d8b4fe" font-size="12">Cross-File (3,154)</text>
        <text x="355" y="483" fill="#fde68a" font-size="12.5" font-weight="800">Prod Wall: {ct["total_prod_wall_ms"]:.2f} ms &middot; 8 Drift IDLs / 610 Accs</text>
      </svg>
    </div>
  </div>

  <div class="kpi-strip">
    <div class="kpi"><div class="kl">Sealevel Attacks Recall</div><div class="kv">11 / 11 (100%)</div><div class="ks">0 / 11 recommended/ FP &middot; zero regression</div></div>
    <div class="kpi"><div class="kl">Corpus Noise Reduction</div><div class="kv c">1,305 -&gt; 412</div><div class="ks">-68.43% noise cut via --exclude-tests</div></div>
    <div class="kpi"><div class="kl">Suite 16 Precision Gate</div><div class="kv p">0 FP on 4 Protos</div><div class="ks">0 Marinade/Kamino/CLMM/T22 FP &middot; +2 Drift</div></div>
    <div class="kpi"><div class="kl">Curated Corpus &amp; Unit QA</div><div class="kv">{st["fixtures"]}/{st["fixtures"]} &middot; {qa["cargo_tests_passed"]} Rust</div><div class="ks">100.00% P/R + {qa["ts_sdk_tests_passed"]}/{qa["ts_sdk_tests_passed"]} TS ({qa["sgattest_vectors_total"]}/{qa["sgattest_vectors_total"]} SGATTEST)</div></div>
  </div>

  <div class="triage">
    <strong>Candid Audit Triage Note:</strong> Static, interprocedural, Anchor IDL, and Suite 16 oracle/DeFi hits reported on mature, third-party audited Solana protocols (Whirlpools, Token-2022, Drift v2, Kamino klend, Marinade) are <strong>heuristic static audit candidates</strong> requiring developer triage -- <strong>not claimed zero-day vulnerabilities</strong>. All 6 scans ran inside an unprivileged network-isolated read-only Linux sandbox (0 untrusted code executed).
  </div>

  <div class="foot">
    <span>SolGuard CLI v1.6.0 &middot; Apache-2.0 &middot; #![forbid(unsafe_code)] &middot; 0 External Rust Crates</span>
    <span>Pinned Benchmark JSON SHA-256: b14ff3c8df120d65... &middot; Honest Scope: devnet_program_deployed = false</span>
  </div>
</div>
</body>
</html>
"""


def build_fig2_html(data: Dict[str, Any]) -> str:
    """1800x1050 CSS px rendered at device_scale_factor=2 -> 3600x2100 px @ 300 DPI."""
    v16_rules = [r for r in data["rules"] if r["id"].startswith("SG-V16-")]
    sd_bm = data["sarif_diff_pr_gate_benchmark"]
    ld = sd_bm["legacy_identical_debt_gate"]
    rg = sd_bm["new_suite16_regression_gate"]
    fx = sd_bm["full_remediation_fixed_gate"]
    qa = data["quality_gates"]

    rule_rows: List[str] = []
    for r in v16_rules:
        sev_cls = "crit" if r["severity"] == "CRITICAL" else "high"
        rule_rows.append(
            f"<tr><td><code>{html.escape(r['id'])}</code></td>"
            f"<td><span class='b {sev_cls}'>{html.escape(r['severity'])}</span></td>"
            f"<td><code>{html.escape(r['cwe'])}</code></td>"
            f"<td><strong>{html.escape(r['name'])}</strong>: {html.escape(clean_desc(r['short_description'], 86))}</td></tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
html, body {{
  width: 1800px; height: 1050px; overflow: hidden;
  background: #070b14;
  background-image: radial-gradient(circle at top right, #1b123a 0%, #070b14 58%);
  font-family: "DejaVu Sans", "Liberation Sans", system-ui, sans-serif;
  color: #e2e8f0;
}}
.frame {{
  width: 1800px; height: 1050px; padding: 26px 34px 22px;
  display: flex; flex-direction: column; justify-content: space-between;
}}
.top-meta {{
  display: flex; justify-content: space-between; align-items: center;
  border-bottom: 2px solid #253657; padding-bottom: 12px;
}}
.kicker {{
  font-size: 14px; font-weight: 800; letter-spacing: 0.08em; color: #a855f7;
  text-transform: uppercase; margin-bottom: 4px;
}}
h1 {{ font-size: 26px; font-weight: 800; color: #f8fafc; letter-spacing: -0.02em; }}
.sub {{ font-size: 14px; color: #94a3b8; margin-top: 3px; }}
.pills {{ display: flex; gap: 10px; flex-shrink: 0; margin-left: 16px; }}
.pill {{
  padding: 6px 13px; border-radius: 999px; font-size: 12.5px; font-weight: 800; white-space: nowrap;
  border: 1.5px solid #14f195; background: rgba(20, 241, 149, 0.12); color: #6ee7b7;
}}
.pill.p2 {{ border-color: #38bdf8; background: rgba(56, 189, 248, 0.14); color: #7dd3fc; }}
.band1 {{
  display: grid; grid-template-columns: 1.24fr 0.76fr; gap: 20px; margin-top: 14px;
}}
.card {{
  background: #0e1626; border: 1.5px solid #2a3e66; border-radius: 13px; padding: 15px 18px;
}}
.card h2 {{ font-size: 16.5px; font-weight: 800; color: #f8fafc; margin-bottom: 9px; }}
table {{ width: 100%; border-collapse: collapse; font-size: 12.2px; }}
th, td {{ padding: 7.5px 8px; border-bottom: 1px solid #1e2d4a; text-align: left; vertical-align: top; }}
th {{ color: #94a3b8; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }}
code {{ font-family: "DejaVu Sans Mono", "Liberation Mono", monospace; color: #7dd3fc; font-size: 11.2px; }}
.b {{ display: inline-block; padding: 2px 7px; border-radius: 5px; font-size: 10.5px; font-weight: 800; }}
.b.crit {{ background: rgba(244, 63, 94, 0.18); color: #fb7185; border: 1px solid rgba(244, 63, 94, 0.5); }}
.b.high {{ background: rgba(245, 158, 11, 0.18); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.5); }}
.b.ok {{ background: rgba(20, 241, 149, 0.16); color: #4ade80; border: 1px solid rgba(20, 241, 149, 0.5); }}
.fix-box {{ border-radius: 10px; padding: 10px 14px; margin-bottom: 9px; border: 1.5px solid #2a3e66; background: #09101f; }}
.fix-box.vuln {{ border-color: rgba(244, 63, 94, 0.55); }}
.fix-box.safe {{ border-color: rgba(20, 241, 149, 0.55); }}
.fix-box.dog {{ border-color: rgba(168, 85, 247, 0.55); margin-bottom: 0; }}
.fix-title {{ display: flex; justify-content: space-between; align-items: center; font-weight: 800; font-size: 13px; color: #f8fafc; margin-bottom: 4px; }}
.fix-meta {{ font-size: 11.8px; color: #cbd5e1; line-height: 1.42; }}
.band2 {{ margin-top: 12px; }}
.band3 {{ display: grid; grid-template-columns: 1.32fr 0.68fr; gap: 20px; margin-top: 12px; }}
.vec-grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 9px; }}
.vec-pill {{
  background: #09101f; border: 1.5px solid #2a3e66; border-radius: 10px; padding: 9px 10px;
}}
.vec-pill .vt {{ font-size: 10.5px; font-weight: 800; color: #14f195; letter-spacing: 0.04em; }}
.vec-pill .vn {{ font-size: 18px; font-weight: 800; color: #f8fafc; margin-top: 2px; }}
.vec-pill .vs {{ font-size: 10.5px; color: #94a3b8; margin-top: 2px; }}
.disc {{
  margin-top: 9px; padding: 9px 13px; border-radius: 9px;
  background: rgba(245, 158, 11, 0.10); border: 1.5px solid rgba(245, 158, 11, 0.45);
  font-size: 11.5px; line-height: 1.38; color: #fde68a;
}}
</style>
</head>
<body>
<div class="frame">
  <div class="top-meta">
    <div>
      <div class="kicker">SOLGUARD CLI v1.6.0 &middot; SUITE 16 DEFI, NATIVE --SARIF-DIFF PR GATE &amp; 33-VECTOR ARCHITECTURE (300 DPI)</div>
      <h1>Suite 16 Oracle/Flash-Loan/CEI Rules, Semantic SARIF Diff PR Gate &amp; 33/33 SGATTEST Parity</h1>
      <div class="sub">Zero-Crate Pure-Rust Engine (#![forbid(unsafe_code)]) &middot; Semantic --sarif-diff (rc=0/1/0) &middot; Zero-Injection action.yml &middot; @solguard/verify</div>
    </div>
    <div class="pills">
      <span class="pill">33 / 33 SGATTEST Vectors</span>
      <span class="pill p2">269 Rust + 5 TS Tests PASS</span>
    </div>
  </div>

  <div class="band1">
    <div class="card">
      <h2>1. Suite 16: DeFi Oracle, Flash-Loan, CEI, AMM &amp; PDA Hardening Rules (SG-V16-001..005)</h2>
      <table>
        <thead>
          <tr><th style="width:102px">Rule ID</th><th style="width:76px">Sev</th><th style="width:78px">CWE</th><th>Rule &amp; DeFi Attack Surface (5/5 Caught vs 0 FP Hardened)</th></tr>
        </thead>
        <tbody>
          {"".join(rule_rows)}
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>2. Native Semantic --sarif-diff PR Regression Gate &amp; Dogfood</h2>
      <div class="fix-box safe">
        <div class="fix-title"><span>Scenario 1: Legacy Debt Unchanged</span><span class="b ok">exit 0 PASS ({ld["wall_ms"]:.2f} ms)</span></div>
        <div class="fix-meta"><code>unchanged=5, new=0</code> &middot; Zero alert fatigue on pre-existing backlog &middot; <code>diff_sha={ld["diff_sha256"][:14]}...</code></div>
      </div>
      <div class="fix-box vuln">
        <div class="fix-title"><span>Scenario 2: New Suite 16 Regression</span><span class="b crit">exit 1 BLOCKED ({rg["wall_ms"]:.2f} ms)</span></div>
        <div class="fix-meta"><code>new=5 (3 CRIT / 2 HIGH, 3 gate-breaching)</code> &middot; Fails PR immediately &middot; <code>diff_sha={rg["diff_sha256"][:14]}...</code></div>
      </div>
      <div class="fix-box dog">
        <div class="fix-title"><span>Scenario 3: Remediation &amp; Dogfood</span><span class="b ok">exit 0 PASS / 0 FINDINGS</span></div>
        <div class="fix-meta">Remediation: <code>fixed=5, new=0</code> ({fx["wall_ms"]:.2f} ms, <code>{fx["diff_sha256"][:14]}...</code>)<br>Dogfood <code>solguard-attest</code>: <strong>0</strong> findings, <code>rule_count=72</code>, <code>flags=0x01</code>, <code>{qa["dogfood_state_sha256"][:14]}...</code></div>
      </div>
    </div>
  </div>

  <div class="band2 card">
    <h2>3. Exact 140-Byte Deterministic Borsh PDA State Layout (crates/solguard-attest/src/lib.rs &lt;=&gt; @solguard/verify)</h2>
    <svg viewBox="0 0 1696 104" width="1696" height="104">
      <rect x="0" y="0" width="1696" height="104" rx="8" fill="#080d18"/>
      <rect x="14" y="14" width="124" height="50" rx="6" fill="#4c1d95" stroke="#a855f7" stroke-width="1.5"/>
      <text x="76" y="36" text-anchor="middle" fill="#f5f3ff" font-size="13" font-weight="800">discriminator</text>
      <text x="76" y="54" text-anchor="middle" fill="#d8b4fe" font-size="11">0..8 (8 B) SGATTEST</text>

      <rect x="144" y="14" width="218" height="50" rx="6" fill="#1e3a5f" stroke="#38bdf8" stroke-width="1.5"/>
      <text x="253" y="36" text-anchor="middle" fill="#f0f9ff" font-size="13" font-weight="800">authority (Pubkey)</text>
      <text x="253" y="54" text-anchor="middle" fill="#7dd3fc" font-size="11">8..40 (32 B)</text>

      <rect x="368" y="14" width="218" height="50" rx="6" fill="#1e3a5f" stroke="#38bdf8" stroke-width="1.5"/>
      <text x="477" y="36" text-anchor="middle" fill="#f0f9ff" font-size="13" font-weight="800">target_program</text>
      <text x="477" y="54" text-anchor="middle" fill="#7dd3fc" font-size="11">40..72 (32 B)</text>

      <rect x="592" y="14" width="166" height="50" rx="6" fill="#172554" stroke="#60a5fa" stroke-width="1.5"/>
      <text x="675" y="36" text-anchor="middle" fill="#eff6ff" font-size="13" font-weight="800">commit_sha</text>
      <text x="675" y="54" text-anchor="middle" fill="#93c5fd" font-size="11">72..92 (20 B)</text>

      <rect x="764" y="14" width="224" height="50" rx="6" fill="#064e3b" stroke="#14f195" stroke-width="1.5"/>
      <text x="876" y="36" text-anchor="middle" fill="#ecfdf5" font-size="13" font-weight="800">sarif_sha256</text>
      <text x="876" y="54" text-anchor="middle" fill="#6ee7b7" font-size="11">92..124 (32 B SHA-256)</text>

      <rect x="994" y="14" width="128" height="50" rx="6" fill="#3b0764" stroke="#c084fc" stroke-width="1.5"/>
      <text x="1058" y="36" text-anchor="middle" fill="#faf5ff" font-size="13" font-weight="800">rule_count</text>
      <text x="1058" y="54" text-anchor="middle" fill="#e9d5ff" font-size="11">124..126 (u16=72)</text>

      <rect x="1128" y="14" width="144" height="50" rx="6" fill="#4c0519" stroke="#fb7185" stroke-width="1.5"/>
      <text x="1200" y="36" text-anchor="middle" fill="#fff1f2" font-size="13" font-weight="800">crit / high</text>
      <text x="1200" y="54" text-anchor="middle" fill="#fda4af" font-size="11">126..130 (2x u16)</text>

      <rect x="1278" y="14" width="150" height="50" rx="6" fill="#451a03" stroke="#f59e0b" stroke-width="1.5"/>
      <text x="1353" y="36" text-anchor="middle" fill="#fffbeb" font-size="13" font-weight="800">bump / flags</text>
      <text x="1353" y="54" text-anchor="middle" fill="#fde68a" font-size="11">130..132 (0x01=PASS)</text>

      <rect x="1434" y="14" width="248" height="50" rx="6" fill="#0f172a" stroke="#64748b" stroke-width="1.5"/>
      <text x="1558" y="36" text-anchor="middle" fill="#f8fafc" font-size="13" font-weight="800">slot (u64 LE) -&gt; state_sha256</text>
      <text x="1558" y="54" text-anchor="middle" fill="#cbd5e1" font-size="11">132..140 (8 B) &middot; SHA-256 over 140 B</text>

      <text x="14" y="88" fill="#94a3b8" font-size="12">Invariants enforced identically in Rust SBF &amp; @solguard/verify: (1) len == 140 B, (2) magic == "SGATTEST", (3) rule_count &gt; 0, (4) clean bit 0x01 IFF critical_count == 0, (5) reserved bits 0xFC == 0.</text>
    </svg>
  </div>

  <div class="band3">
    <div class="card">
      <h2>4. 33/33 Cross-Version Cryptographic Parity (Rust &lt;=&gt; Node.js v22+ &lt;=&gt; Browser WebCrypto)</h2>
      <div class="vec-grid">
        <div class="vec-pill" style="border-color:#14f195;">
          <div class="vt">v1.6 LIVE (72R)</div>
          <div class="vn">7 / 7 PASS</div>
          <div class="vs">eac8b83b... dogfood</div>
        </div>
        <div class="vec-pill">
          <div class="vt" style="color:#6ee7b7">v1.5 PIN (67R)</div>
          <div class="vn">7 / 7 PASS</div>
          <div class="vs">d47f2d0c... dogfood</div>
        </div>
        <div class="vec-pill">
          <div class="vt" style="color:#a7f3d0">v1.4 PIN (62R)</div>
          <div class="vn">7 / 7 PASS</div>
          <div class="vs">55cd0482... dogfood</div>
        </div>
        <div class="vec-pill">
          <div class="vt" style="color:#d8b4fe">v1.3 PIN (56R)</div>
          <div class="vn">7 / 7 PASS</div>
          <div class="vs">ae1930ec... dogfood</div>
        </div>
        <div class="vec-pill">
          <div class="vt" style="color:#7dd3fc">v1.2 PIN (48R)</div>
          <div class="vn">5 / 5 PASS</div>
          <div class="vs">5 OSS historical</div>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>5. Zero-Injection CI Pipeline &amp; Honest Devnet Scope</h2>
      <div class="fix-meta"><strong>action.yml</strong> (env:-only, 13/13 neg <code>rc=2</code>, <code>base-sarif</code> diff) -&gt; <strong>solguard-v16-cli</strong> -&gt; <strong>@solguard/verify</strong></div>
      <div class="disc">
        <strong>Honest Scope Disclosure:</strong> <code>devnet_program_deployed = false</code> &middot; <code>live_mainnet_program_deployed = false</code> &middot; Ephemeral Devnet pubkey <code>{EXPECTED_DEVNET_PUBKEY}</code> awaits free faucet SOL (0 fabricated TX hashes).
      </div>
    </div>
  </div>
</div>
</body>
</html>
"""


def build_deck_html(data: Dict[str, Any], fig1_b64: str, fig2_b64: str) -> str:
    """10-slide 16:9 widescreen pure-vector deck (1920x1080 CSS px -> 20in x 11.25in = 1440 x 810 pt PDF)."""
    qa = data["quality_gates"]
    st = data["self_test"]
    v16f = data["v16_multi_file_fixtures"]
    v16_vuln = v16f["vulnerable_defi_vault"]
    v16_safe = v16f["safe_defi_vault"]
    v16_rules = [r for r in data["rules"] if r["id"].startswith("SG-V16-")]
    sd_bm = data["sarif_diff_pr_gate_benchmark"]
    shield_svg = build_v16_shield_svg()

    s5_rows = "".join(
        f"<tr><td><code>{html.escape(r['id'])}</code></td>"
        f"<td><span class='bdg {'crit' if r['severity'] == 'CRITICAL' else 'high'}'>{html.escape(r['severity'])}</span></td>"
        f"<td><code>{html.escape(r['cwe'])}</code></td>"
        f"<td><strong>{html.escape(r['name'])}</strong></td>"
        f"<td>{html.escape(clean_desc(r['short_description'], 106))}</td></tr>"
        for r in v16_rules
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SolGuard CLI v1.6.0 -- Colosseum Eternal $250k Accelerator Pitch Deck</title>
<style>
@page {{
  size: 20in 11.25in;
  margin: 0;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
html, body {{
  background: #070b14;
  color: #e2e8f0;
  font-family: "DejaVu Sans", "Liberation Sans", system-ui, sans-serif;
  -webkit-print-color-adjust: exact;
  print-color-adjust: exact;
}}
.slide {{
  width: 1920px;
  height: 1080px;
  padding: 52px 68px 44px;
  background: #070b14;
  background-image: radial-gradient(circle at top left, #18133a 0%, #070b14 55%);
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  page-break-after: always;
  break-after: page;
  overflow: hidden;
  position: relative;
}}
.slide:last-child {{ page-break-after: auto; break-after: auto; }}
.shdr {{
  display: flex; justify-content: space-between; align-items: flex-end;
  border-bottom: 2px solid #253657; padding-bottom: 16px;
}}
.kicker {{
  font-size: 15px; font-weight: 800; letter-spacing: 0.1em; color: #14f195;
  text-transform: uppercase; margin-bottom: 6px;
}}
.kicker.p {{ color: #c084fc; }}
.kicker.c {{ color: #38bdf8; }}
h1 {{ font-size: 48px; font-weight: 800; color: #f8fafc; line-height: 1.12; letter-spacing: -0.02em; }}
h2 {{ font-size: 33px; font-weight: 800; color: #f8fafc; line-height: 1.15; letter-spacing: -0.015em; }}
h3 {{ font-size: 22px; font-weight: 800; color: #f8fafc; margin-bottom: 10px; }}
.lead {{ font-size: 19.5px; color: #cbd5e1; line-height: 1.45; margin-top: 10px; }}
.snum {{
  font-size: 14.5px; font-weight: 800; color: #94a3b8; white-space: nowrap; flex-shrink: 0; margin-left: 20px;
  padding: 7px 14px; border-radius: 999px; border: 1.5px solid #334a74; background: #0e1626;
}}
.sbody {{ flex: 1; display: flex; flex-direction: column; justify-content: center; padding: 22px 0; }}
.sfoot {{
  display: flex; justify-content: space-between; align-items: center;
  border-top: 1.5px solid #1e2d4a; padding-top: 12px;
  font-size: 14px; color: #94a3b8;
}}
a {{ color: #38bdf8; text-decoration: none; font-weight: 700; }}
code {{ font-family: "DejaVu Sans Mono", "Liberation Mono", monospace; color: #7dd3fc; font-size: 0.92em; }}
.g2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 26px; }}
.g3 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 22px; }}
.g4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; }}
.card {{
  background: #0e1626; border: 1.5px solid #2a3e66; border-radius: 16px; padding: 24px 26px;
}}
.card.hi {{ border-color: rgba(20,241,149,0.55); background: #0f1b2d; }}
.card.pu {{ border-color: rgba(168,85,247,0.55); background: #14142d; }}
.card.ro {{ border-color: rgba(244,63,94,0.5); background: #1c1020; }}
.card.am {{ border-color: rgba(245,158,11,0.5); background: #1b1710; }}
.bigv {{ font-size: 42px; font-weight: 800; color: #14f195; margin: 6px 0; }}
.bigv.w {{ color: #f8fafc; }}
.bigv.p {{ color: #d8b4fe; }}
.bigv.c {{ color: #38bdf8; }}
.klabel {{ font-size: 13px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.08em; color: #94a3b8; }}
.desc {{ font-size: 16.5px; color: #cbd5e1; line-height: 1.5; }}
ul.bul {{ margin-top: 10px; padding-left: 22px; font-size: 16.5px; color: #cbd5e1; line-height: 1.65; }}
ul.bul li {{ margin-bottom: 6px; }}
.btn-row {{ display: flex; gap: 11px; flex-wrap: nowrap; margin-top: 22px; }}
.cta {{
  display: inline-block; padding: 11px 16px; border-radius: 10px; font-size: 14.5px; font-weight: 800; white-space: nowrap;
  border: 1.5px solid #14f195; background: #065f46; color: #ecfdf5;
}}
.cta.pu {{ border-color: #a855f7; background: #581c87; color: #faf5ff; }}
.cta.cy {{ border-color: #38bdf8; background: #0c4a6e; color: #f0f9ff; }}
.cta.sl {{ border-color: #64748b; background: #1e293b; color: #f1f5f9; }}
table.dtbl {{ width: 100%; border-collapse: collapse; font-size: 15px; background: #0e1626; border: 1.5px solid #2a3e66; border-radius: 12px; overflow: hidden; }}
table.dtbl th, table.dtbl td {{ padding: 11px 13px; border-bottom: 1px solid #1f3052; text-align: left; vertical-align: top; }}
table.dtbl th {{ background: #09101f; color: #94a3b8; font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; }}
.bdg {{ display: inline-block; padding: 3px 9px; border-radius: 6px; font-size: 12px; font-weight: 800; }}
.bdg.crit {{ background: rgba(244,63,94,0.18); color: #fb7185; border: 1px solid rgba(244,63,94,0.5); }}
.bdg.high {{ background: rgba(245,158,11,0.18); color: #fbbf24; border: 1px solid rgba(245,158,11,0.5); }}
.bdg.ok {{ background: rgba(20,241,149,0.16); color: #4ade80; border: 1px solid rgba(20,241,149,0.5); }}
.fig-wrap {{
  background: #080d18; border: 1.5px solid #334a74; border-radius: 14px; padding: 10px;
  display: flex; align-items: center; justify-content: center;
}}
.fig-wrap img {{ width: 100%; max-height: 705px; object-fit: contain; border-radius: 8px; display: block; }}
.triage-s6 {{
  margin-top: 10px; padding: 10px 16px; border-radius: 10px;
  background: rgba(56,189,248,0.09); border: 1.5px solid rgba(56,189,248,0.4);
  font-size: 13.5px; color: #bae6fd; line-height: 1.4;
}}
.disc-bar {{
  margin-top: 16px; padding: 14px 20px; border-radius: 12px;
  background: rgba(245,158,11,0.11); border: 1.5px solid rgba(245,158,11,0.48);
  font-size: 15px; color: #fde68a; line-height: 1.45;
}}
.cover-hero {{ display: grid; grid-template-columns: 1.35fr 0.65fr; gap: 36px; align-items: center; }}
.logo-box {{
  background: #0e1626; border: 2px solid #334a74; border-radius: 24px; padding: 28px;
  display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center;
}}
</style>
</head>
<body>

<!-- SLIDE 01: COVER (PURE-VECTOR SVG v1.6.0 SHIELD) -->
<section class="slide">
  <div class="shdr">
    <div>
      <div class="kicker">COLOSSEUM ETERNAL HACKATHON &middot; PROJECT #18310 &middot; $250K PRE-SEED ACCELERATOR DECK</div>
      <div style="font-size:17px; color:#94a3b8; font-weight:700;">SolGuard CLI v1.6.0 &middot; Pure-Rust Suite 16 DeFi Guard, Native SARIF Diff PR Gate &amp; 140-Byte Attestation</div>
    </div>
    <div class="snum">SLIDE 01 / 10</div>
  </div>
  <div class="sbody">
    <div class="cover-hero">
      <div>
        <h1>Zero-Dependency Rust DeFi Security Gate, Semantic SARIF Diff &amp; 140-Byte Proof Standard</h1>
        <p class="lead">Suite 16 Pyth/Switchboard oracle, flash-loan, CEI CPI-reentrancy, AMM slippage &amp; PDA hardening plus native <code>--sarif-diff</code> PR regression gating (<strong>72 rules / 16 suites</strong>), paired with <strong>140-byte</strong> Borsh <code>SGATTEST</code> proofs verified bit-for-bit in Rust and WebCrypto.</p>
        <div class="g4" style="margin-top:26px;">
          <div class="card hi"><div class="klabel">Active Rules</div><div class="bigv">72</div><div class="desc">16 Suites (+5 v1.6)</div></div>
          <div class="card"><div class="klabel">6-Repo Speed</div><div class="bigv c">3.13s</div><div class="desc">Prod / 0 Crashes</div></div>
          <div class="card pu"><div class="klabel">Offline Tests</div><div class="bigv p">269+5</div><div class="desc">0 Crates &middot; 0 npm</div></div>
          <div class="card"><div class="klabel">140B Vectors</div><div class="bigv w">33/33</div><div class="desc">v1.2..v1.6 Parity</div></div>
        </div>
        <div class="btn-row">
          <a class="cta" href="https://youtu.be/RmHduZjUdmw">Product Demo Video (150s)</a>
          <a class="cta pu" href="https://youtu.be/-sfSrBUHJcA">Founder Pitch Video (115s)</a>
          <a class="cta cy" href="https://duongynhi000006-tech.github.io/solguard-cli/">Live v1.6.0 Interactive Workbench</a>
          <a class="cta sl" href="https://github.com/duongynhi000006-tech/solguard-cli">GitHub: solguard-cli</a>
        </div>
      </div>
      <div class="logo-box">
        {shield_svg}
        <div style="margin-top:18px; font-size:20px; font-weight:800; color:#f8fafc;">SolGuard CLI v1.6.0</div>
        <div style="margin-top:6px; font-size:15px; color:#94a3b8;">Author: Nguyen Quang Huy &middot; Apache-2.0</div>
        <div style="margin-top:10px; font-size:14px;"><a href="https://colosseum.com/arena/projects/solguard-cli">colosseum.com/arena/projects/solguard-cli</a></div>
      </div>
    </div>
  </div>
  <div class="sfoot">
    <span>SolGuard CLI v1.6.0 &middot; Apache-2.0 &middot; #![forbid(unsafe_code)]</span>
    <span>Honest Scope: devnet_program_deployed = false (Pending Free Faucet SOL)</span>
  </div>
</section>

<!-- SLIDE 02: THE PROBLEM -->
<section class="slide">
  <div class="shdr">
    <div>
      <div class="kicker p">01 &middot; THE PROBLEM</div>
      <h2>Solana DeFi Exploits Hit Between Audits -- Legacy CI Alert Fatigue Kills Adoption</h2>
    </div>
    <div class="snum">SLIDE 02 / 10</div>
  </div>
  <div class="sbody">
    <div class="g2">
      <div class="card ro">
        <h3>1. DeFi Oracle, Flash-Loan &amp; Post-CPI Bugs Bypass Linters</h3>
        <ul class="bul">
          <li>High-TVL Solana protocols face <strong>unchecked Pyth EMA/Lazer &amp; Switchboard staleness</strong>, flash-loan sibling-index replay, CEI post-CPI accounting mutations, spot-reserve AMM manipulation, and uncanonicalized PDA bumps.</li>
          <li>Cross-file CPI wrappers, <strong>Anchor IDLs</strong>, and <strong>Token-2022</strong> extensions escape single-file static rules.</li>
        </ul>
      </div>
      <div class="card am">
        <h3>2. Legacy Debt Alert Fatigue Blocks CI Rollout</h3>
        <ul class="bul">
          <li>Mature Solana repos carry existing heuristic backlogs -- naive static scanners break every PR on old findings until engineers disable CI completely.</li>
          <li>Without semantic <strong>PR-only SARIF diff gating</strong>, teams cannot enforce zero new regressions without clearing 100% of legacy noise on Day 1.</li>
        </ul>
      </div>
      <div class="card">
        <h3>3. Zero Machine-Verifiable Proof Between CI and Chain</h3>
        <p class="desc">PDF audit reports sit detached from deployed bytecode commits. Wallets, aggregators, and DAO multisigs cannot programmatically verify whether commit <code>SHA</code> passed a clean security gate before signing an upgrade.</p>
      </div>
      <div class="card">
        <h3>4. Heavy Dependency Chains Break Deterministic Auditing</h3>
        <p class="desc">Security tooling built on 100+ transitive crates or npm packages introduces supply-chain exposure, non-deterministic SARIF diffs, and multi-minute cold builds in airgapped CI runners.</p>
      </div>
    </div>
  </div>
  <div class="sfoot">
    <span>SolGuard CLI v1.6.0 &middot; Problem Statement</span>
    <span>Target Ecosystem: Anchor &middot; Pinocchio &middot; DeFi Oracles &middot; SPL Token-2022 &middot; Solana CI/CD</span>
  </div>
</section>

<!-- SLIDE 03: THE SOLUTION -->
<section class="slide">
  <div class="shdr">
    <div>
      <div class="kicker">02 &middot; THE SOLUTION (v1.6.0 ARCHITECTURE)</div>
      <h2>One Deterministic Zero-Dependency Stack From PR Regression Gate to 140-Byte Proof</h2>
    </div>
    <div class="snum">SLIDE 03 / 10</div>
  </div>
  <div class="sbody">
    <div class="g4">
      <div class="card hi">
        <div class="klabel">PILLAR 1 &middot; RUST ENGINE</div>
        <h3 style="margin-top:8px;">solguard-core (v1.6.0)</h3>
        <ul class="bul" style="font-size:15px;">
          <li><strong>72 rules / 16 suites</strong> incl. Suite 16 DeFi Oracle/Flash-Loan/CEI/AMM/PDA + Suites 14/15.</li>
          <li><strong>0 external crates</strong>, <code>#![forbid(unsafe_code)]</code>, 0 warnings.</li>
          <li>Smart <code>--exclude-tests</code> cuts <strong>68.43%</strong> corpus noise.</li>
        </ul>
      </div>
      <div class="card pu">
        <div class="klabel">PILLAR 2 &middot; PR DIFF + IDE</div>
        <h3 style="margin-top:8px;">--sarif-diff + SARIF/LSP</h3>
        <ul class="bul" style="font-size:15px;">
          <li>Native semantic <strong>--sarif-diff</strong> exits <code>1</code> ONLY on newly introduced regressions (0 legacy alert fatigue).</li>
          <li>Line-shift-resilient matching + PR Markdown comments.</li>
          <li>Full 72-rule SARIF 2.1.0 &amp; LSP 3.17 JSON exporters.</li>
        </ul>
      </div>
      <div class="card">
        <div class="klabel">PILLAR 3 &middot; SBF STANDARD</div>
        <h3 style="margin-top:8px;">solguard-attest (140 B)</h3>
        <ul class="bul" style="font-size:15px;">
          <li>Fixed <strong>140-byte</strong> Borsh PDA layout (<code>"SGATTEST"</code>) binding <code>commit_sha</code> + <code>sarif_sha256</code> + <code>rule_count=72</code>.</li>
          <li>Zero-injection <code>action.yml</code> (<code>env:</code>-only, 13/13 neg <code>rc=2</code>).</li>
          <li>Dogfood self-scan: <strong>0 findings</strong> (<code>flags=0x01</code>).</li>
        </ul>
      </div>
      <div class="card">
        <div class="klabel">PILLAR 4 &middot; TS/ESM SDK</div>
        <h3 style="margin-top:8px;">@solguard/verify</h3>
        <ul class="bul" style="font-size:15px;">
          <li><strong>0 npm runtime deps</strong>, Node v22+ &amp; browser WebCrypto.</li>
          <li>Bit-exact FIPS 180-4 SHA-256 across all <strong>33/33</strong> vectors (v1.2 + v1.3 + v1.4 + v1.5 + v1.6).</li>
          <li>Powers the Strict-CSP GitHub Pages Workbench.</li>
        </ul>
      </div>
    </div>
  </div>
  <div class="sfoot">
    <span>SolGuard CLI v1.6.0 &middot; Architecture</span>
    <span>269/269 Rust Tests &middot; 5/5 TS SDK Tests &middot; 116/116 Curated Self-Test (100% P/R)</span>
  </div>
</section>

<!-- SLIDE 04: SHIPPED LIVE TODAY -->
<section class="slide">
  <div class="shdr">
    <div>
      <div class="kicker c">03 &middot; SHIPPED LIVE TODAY</div>
      <h2>Not Vaporware: Auditable Open-Source v1.6.0 Code, Live Portal &amp; Recorded Demos</h2>
    </div>
    <div class="snum">SLIDE 04 / 10</div>
  </div>
  <div class="sbody">
    <div class="g2">
      <div class="card hi">
        <h3>Live Engineering Receipts (Offline Reproducible)</h3>
        <ul class="bul">
          <li><strong>Cargo Workspace</strong>: <code>{qa["cargo_tests_passed"]}/{qa["cargo_tests_passed"]}</code> tests PASS (<code>{qa["cargo_tests_core"]}</code> core + <code>{qa["cargo_tests_attest"]}</code> attest, 0 warnings under <code>-D warnings</code>, 0 external crates).</li>
          <li><strong>Curated Self-Test Corpus</strong>: <code>{st["fixtures"]}/{st["fixtures"]}</code> (<code>TP={st["tp"]}, TN={st["tn"]}, FP={st["fp"]}, FN={st["fn"]}</code>, <strong>100.00% P/R</strong>; preserves all 106/106 v1.5 fixtures with 0 cross-contamination).</li>
          <li><strong>@solguard/verify SDK</strong>: <code>{qa["ts_sdk_tests_passed"]}/{qa["ts_sdk_tests_passed"]}</code> PASS verifying all <strong>{qa["sgattest_vectors_total"]}/{qa["sgattest_vectors_total"]}</strong> 140B <code>SGATTEST</code> vectors + 11 tamper rejections.</li>
          <li><strong>Dogfood Attestation</strong>: <code>crates/solguard-attest</code> (<code>{qa["dogfood_attest_loc"]}</code> LOC, <code>{qa["dogfood_attest_functions"]}</code> fns, <code>{qa["dogfood_attest_call_edges"]}</code> edges) -&gt; <strong>0 findings</strong> (<code>flags=0x01</code>, <code>rule_count=72</code>, <code>eac8b83b...</code>).</li>
        </ul>
      </div>
      <div class="card pu">
        <h3>Live Judge Assets (One-Click Verification)</h3>
        <ul class="bul">
          <li><strong>GitHub Repo</strong>: <a href="https://github.com/duongynhi000006-tech/solguard-cli">github.com/duongynhi000006-tech/solguard-cli</a></li>
          <li><strong>Interactive Workbench</strong>: <a href="https://duongynhi000006-tech.github.io/solguard-cli/">duongynhi000006-tech.github.io/solguard-cli/</a> (Strict-CSP <code>default-src 'self'</code>, 0 CDN, 72-rule search, --sarif-diff PR Gate Inspector, 25-Class Diff Lab, 33-vector WebCrypto verifier).</li>
          <li><strong>Product Demo (150s)</strong>: <a href="https://youtu.be/RmHduZjUdmw">https://youtu.be/RmHduZjUdmw</a></li>
          <li><strong>Founder Pitch (115s)</strong>: <a href="https://youtu.be/-sfSrBUHJcA">https://youtu.be/-sfSrBUHJcA</a></li>
          <li><strong>Colosseum Arena</strong>: <a href="https://colosseum.com/arena/projects/solguard-cli">Project #18310</a></li>
        </ul>
      </div>
    </div>
  </div>
  <div class="sfoot">
    <span>SolGuard CLI v1.6.0 &middot; Live Verification Proof</span>
    <span>sha256sum -c SHA256SUMS.txt &middot; cargo test --workspace --offline --locked &middot; node --test</span>
  </div>
</section>

<!-- SLIDE 05: SUITE 16 & SARIF DIFF TECHNICAL MOAT -->
<section class="slide">
  <div class="shdr">
    <div>
      <div class="kicker">04 &middot; SUITE 16 &amp; NATIVE --SARIF-DIFF MOAT (v1.6.0 BREAKTHROUGH)</div>
      <h2>DeFi Oracle, Flash-Loan, CEI, AMM &amp; PDA Hardening + Zero-Fatigue PR Regression Gate</h2>
    </div>
    <div class="snum">SLIDE 05 / 10</div>
  </div>
  <div class="sbody">
    <table class="dtbl">
      <thead>
        <tr><th style="width:128px">Rule ID</th><th style="width:104px">Severity</th><th style="width:100px">CWE</th><th style="width:375px">Rule Name</th><th>DeFi Security Surface (0 Marinade/Kamino/CLMM/T22 FP)</th></tr>
      </thead>
      <tbody>{s5_rows}</tbody>
    </table>
    <div class="g2" style="margin-top:18px;">
      <div class="card ro">
        <h3>Suite 16 Fixtures: 5/5 Caught vs 0% FP</h3>
        <p class="desc"><code>vulnerable_defi_vault</code> ({v16_vuln["files_scanned"]} files, {v16_vuln["total_loc"]} LOC): catches <strong>5/5</strong> (3 CRIT / 2 HIGH, SARIF <code>{v16_vuln["sarif_sha256"][:14]}...</code>). <code>safe_defi_vault</code> ({v16_safe["total_loc"]} LOC): <strong>0 findings</strong> (0 FP).</p>
      </div>
      <div class="card hi">
        <h3>Native --sarif-diff PR Gate (3/3 Scenarios Verified)</h3>
        <p class="desc">Legacy debt unchanged -&gt; <strong>exit 0</strong> (<code>unchanged=5, new=0</code>, {sd_bm["legacy_identical_debt_gate"]["wall_ms"]:.2f} ms); Suite 16 regression -&gt; <strong>exit 1</strong> (<code>3 CRIT</code>, {sd_bm["new_suite16_regression_gate"]["wall_ms"]:.2f} ms); Remediation -&gt; <strong>exit 0</strong> (<code>fixed=5</code>, {sd_bm["full_remediation_fixed_gate"]["wall_ms"]:.2f} ms).</p>
      </div>
    </div>
  </div>
  <div class="sfoot">
    <span>SolGuard CLI v1.6.0 &middot; v16_defi_oracle_flashloan_analyzer.rs + v16_sarif_diff_engine.rs</span>
    <span>0 External Crates &middot; action.yml base-sarif Diff Mode (13/13 Adversarial Bash Negatives rc=2)</span>
  </div>
</section>

<!-- SLIDE 06: 6-REPO BENCHMARK (FIG 1 EMBEDDED) -->
<section class="slide">
  <div class="shdr">
    <div>
      <div class="kicker c">05 &middot; REAL-WORLD EMPIRICAL BENCHMARK</div>
      <h2>6 Flagship Solana OSS Repos + 8 Drift IDLs: 402,710 LOC in 3.13s Prod (410 + 2 = 412)</h2>
    </div>
    <div class="snum">SLIDE 06 / 10</div>
  </div>
  <div class="sbody" style="padding:10px 0;">
    <div class="fig-wrap">
      <img src="data:image/png;base64,{fig1_b64}" alt="SolGuard v1.6.0 6-Repo and Suite 16 DeFi 300-DPI Figure">
    </div>
    <div class="triage-s6">
      <strong>Selectable Summary &amp; Candid Audit Triage Note:</strong> 1,049 files (708 prod), 402,710 LOC, <strong>8</strong> Drift IDLs (<strong>124</strong> ix / <strong>610</strong> accounts), <strong>4,558</strong> fns / <strong>5,664</strong> edges (<strong>3,154</strong> x-file), <strong>410 + 2 = 412</strong> prod findings (-68.43%) in 3.13s prod / 5.42s raw (0 crashes, 0 Marinade/Kamino/Whirlpools/Token-2022 Suite 16 FP, +2 Drift Pyth Lazer/TWAP, 11/11 Sealevel &amp; 0/11 rec FP). Findings on mature audited protocols are <strong>heuristic static audit candidates</strong> requiring developer triage -- not claimed zero-day exploits.
    </div>
  </div>
  <div class="sfoot">
    <span>Pinned Telemetry: real_oss_6repo_benchmark_v16.json (b14ff3c8...) &middot; 410 + 2 = 412 Exact</span>
    <span>11/11 Sealevel Recall (0/11 Rec FP) &middot; 0 Marinade/Kamino Suite 16 FP &middot; Candid Triage Embedded</span>
  </div>
</section>

<!-- SLIDE 07: CRYPTOGRAPHIC ARCHITECTURE (FIG 2 EMBEDDED) -->
<section class="slide">
  <div class="shdr">
    <div>
      <div class="kicker p">06 &middot; CRYPTOGRAPHIC CI-TO-CHAIN &amp; PR DIFF ARCHITECTURE</div>
      <h2>140-Byte SGATTEST Binary Standard, Native --sarif-diff &amp; 33/33 WebCrypto Parity</h2>
    </div>
    <div class="snum">SLIDE 07 / 10</div>
  </div>
  <div class="sbody" style="padding:12px 0;">
    <div class="fig-wrap">
      <img src="data:image/png;base64,{fig2_b64}" alt="SolGuard v1.6.0 Suite 16 SARIF Diff and 33-Vector Architecture 300-DPI Figure">
    </div>
  </div>
  <div class="sfoot">
    <span>Verbatim @solguard/verify (0527eba4...) &middot; crates/solguard-attest/src/lib.rs (42627d3a...)</span>
    <span>7 v1.6 (72r) + 7 v1.5 (67r) + 7 v1.4 (62r) + 7 v1.3 (56r) + 5 v1.2 (48r) = 33/33 Verified Bit-Exact</span>
  </div>
</section>

<!-- SLIDE 08: COMPETITIVE LANDSCAPE -->
<section class="slide">
  <div class="shdr">
    <div>
      <div class="kicker">07 &middot; COMPETITIVE LANDSCAPE &amp; DEFENSIBILITY</div>
      <h2>Why SolGuard Wins Continuous Solana DevSecOps</h2>
    </div>
    <div class="snum">SLIDE 08 / 10</div>
  </div>
  <div class="sbody">
    <table class="dtbl">
      <thead>
        <tr>
          <th style="width:280px">Capability</th>
          <th style="width:300px; color:#14f195;">SolGuard CLI v1.6.0</th>
          <th>Manual Audits</th>
          <th>Fuzzers (Trident / Fuzz)</th>
          <th>Generic Linters (Clippy / Semgrep)</th>
        </tr>
      </thead>
      <tbody>
        <tr><td><strong>Full-Workspace Scan Speed</strong></td><td><span class="bdg ok">3.13s Prod (402k LOC)</span></td><td>4-8 Weeks Queue</td><td>Hours / Custom Harnesses</td><td>Seconds (No Call-Graph)</td></tr>
        <tr><td><strong>DeFi + IDL + Cross-File CPI</strong></td><td><span class="bdg ok">Suites 14-16 (72 Rules)</span></td><td>Manual Expert Review</td><td>Requires Target Harness</td><td>Single-File Regex / AST Only</td></tr>
        <tr><td><strong>Semantic PR SARIF Diff Gate</strong></td><td><span class="bdg ok">Native --sarif-diff (0 Fatigue)</span></td><td>Static PDF Report</td><td>CLI Crash Logs Only</td><td>Paid SaaS Add-On Only</td></tr>
        <tr><td><strong>Zero-Dep Offline CI</strong></td><td><span class="bdg ok">0 Crates &middot; 0 npm Deps</span></td><td>N/A</td><td>Heavy Toolchain</td><td>External Rules / SaaS</td></tr>
        <tr><td><strong>On-Chain Proof Standard</strong></td><td><span class="bdg ok">140B SGATTEST (33/33)</span></td><td>None</td><td>None</td><td>None</td></tr>
        <tr><td><strong>Cost Per PR</strong></td><td><span class="bdg ok">$0 Apache-2.0 OSS Core</span></td><td>$50k-$150k / Audit</td><td>Eng-Weeks Maintenance</td><td>$40-$100 / Seat</td></tr>
      </tbody>
    </table>
    <div class="card pu" style="margin-top:20px;">
      <h3>Defensible Moat: Zero-Fatigue PR Diff Wedge + 140-Byte <code>SGATTEST</code> Network Effect</h3>
      <p class="desc">Because <code>action.yml</code> with <code>base-sarif</code> gates ONLY newly introduced PR regressions on Day 1 without legacy alert noise, mature Solana teams adopt SolGuard immediately -- driving widespread <code>SGATTEST</code> verification across wallets, explorers, and DAO multisigs via <code>@solguard/verify</code>.</p>
    </div>
  </div>
  <div class="sfoot">
    <span>SolGuard CLI v1.6.0 &middot; Competitive Positioning</span>
    <span>Complementary Pre-Audit &amp; Continuous PR Regression Gate for Solana Builders</span>
  </div>
</section>

<!-- SLIDE 09: GTM & MONETIZATION -->
<section class="slide">
  <div class="shdr">
    <div>
      <div class="kicker c">08 &middot; OPEN-CORE GTM &amp; MONETIZATION</div>
      <h2>Zero-CAC GitHub Action &amp; PR Diff Wedge Into Recurring Protocol Security ARR</h2>
    </div>
    <div class="snum">SLIDE 09 / 10</div>
  </div>
  <div class="sbody">
    <div class="g3">
      <div class="card hi">
        <div class="klabel">TIER 1 &middot; ZERO-CAC WEDGE</div>
        <div class="bigv">$0 / mo</div>
        <h3>Apache-2.0 OSS Core</h3>
        <ul class="bul" style="font-size:15.5px;">
          <li><code>solguard-v16-cli</code> (72 rules / 16 suites)</li>
          <li><code>action.yml</code> w/ native <code>--sarif-diff</code>, SARIF &amp; LSP</li>
          <li><code>@solguard/verify</code> SDK &amp; Strict-CSP Portal</li>
          <li>Zero-fatigue Day-1 adoption on legacy Solana repos.</li>
        </ul>
      </div>
      <div class="card pu">
        <div class="klabel">TIER 2 &middot; GROWING PROTOCOLS</div>
        <div class="bigv p">$299 / mo</div>
        <h3>Team Pro Cloud</h3>
        <ul class="bul" style="font-size:15.5px;">
          <li>Custom protocol-specific oracle, IDL &amp; invariant rules</li>
          <li>Baseline suppression history &amp; Slack/Discord alerts</li>
          <li>Hosted historical <code>SGATTEST</code> badge dashboard</li>
          <li>Target: 150 active Anchor/Pinocchio/DeFi teams.</li>
        </ul>
      </div>
      <div class="card">
        <div class="klabel">TIER 3 &middot; TVL LEADERS &amp; AUDITORS</div>
        <div class="bigv c">$2,500+ / mo</div>
        <h3>Protocol Enterprise</h3>
        <ul class="bul" style="font-size:15.5px;">
          <li>Multi-repo cross-program CPI &amp; IDL policy engine</li>
          <li>Multisig upgrade-gate webhooks + audit co-signing</li>
          <li>Dedicated SLA, custom SBF attestation policies</li>
          <li>Co-sell partnerships with top Solana audit firms.</li>
        </ul>
      </div>
    </div>
    <div class="card" style="margin-top:22px;">
      <h3>Distribution Flywheel</h3>
      <p class="desc"><strong>1. Drop-In PR Regression Gate Action</strong> (10-line YAML w/ <code>base-sarif</code>, 0 legacy fatigue) -&gt; <strong>2. Verified <code>SGATTEST</code> PR Badge</strong> visible to contributors &amp; investors -&gt; <strong>3. Wallet &amp; Explorer Verification</strong> via <code>@solguard/verify</code> -&gt; <strong>4. Enterprise Upgrade Gate Conversion</strong> ahead of Mainnet deployments.</p>
    </div>
  </div>
  <div class="sfoot">
    <span>SolGuard CLI v1.6.0 &middot; Business Model</span>
    <span>Bottom-Up Developer Adoption + High-ACV Protocol Security Retention</span>
  </div>
</section>

<!-- SLIDE 10: ROADMAP, CAPITAL & HONEST DISCLOSURE -->
<section class="slide">
  <div class="shdr">
    <div>
      <div class="kicker">09 &middot; Q1-Q4 2027 ROADMAP, $250K ALLOCATION &amp; HONEST SCOPE</div>
      <h2>12-Month Execution Plan Toward Solana Ecosystem Standard</h2>
    </div>
    <div class="snum">SLIDE 10 / 10</div>
  </div>
  <div class="sbody">
    <div class="g4">
      <div class="card hi">
        <div class="klabel">Q1 2027</div>
        <h3 style="margin-top:6px;">Devnet &amp; Marketplace</h3>
        <p class="desc" style="font-size:15px;">Deploy <code>solguard-attest</code> SBF to Devnet &amp; Mainnet-Beta; launch GitHub Marketplace Action &amp; VS Code LSP companion; onboard 25 pilot teams.</p>
      </div>
      <div class="card">
        <div class="klabel">Q2 2027</div>
        <h3 style="margin-top:6px;">Multi-Repo MIR + IDL</h3>
        <p class="desc" style="font-size:15px;">Cross-program workspace MIR CPI graphs, live Anchor 0.31+ &amp; Pinocchio rules, 100+ active CI repositories, Team Pro beta.</p>
      </div>
      <div class="card pu">
        <div class="klabel">Q3 2027</div>
        <h3 style="margin-top:6px;">Ecosystem Badges</h3>
        <p class="desc" style="font-size:15px;">Audit-firm co-signed <code>SGATTEST</code> attestations; explorer &amp; multisig UI integrations powered by <code>@solguard/verify</code>.</p>
      </div>
      <div class="card">
        <div class="klabel">Q4 2027</div>
        <h3 style="margin-top:6px;">Enterprise GA</h3>
        <p class="desc" style="font-size:15px;">Continuous pre-upgrade compliance policies, enterprise SLA &amp; audit-partner channel targeting $500k+ ARR run-rate.</p>
      </div>
    </div>

    <div class="g2" style="margin-top:20px;">
      <div class="card">
        <h3>$250k Colosseum Pre-Seed Capital Allocation</h3>
        <ul class="bul" style="font-size:15.5px;">
          <li><strong>55% ($137.5k) Core Security Engineering</strong>: Cross-program MIR/call-graph engine, DeFi/Anchor/Pinocchio/Firedancer rules, LSP server.</li>
          <li><strong>25% ($62.5k) DevRel &amp; Ecosystem GTM</strong>: Pilot integrations with Solana DeFi protocols, audit-firm partnerships, Marketplace launch.</li>
          <li><strong>20% ($50.0k) Security, Infra &amp; Ops</strong>: Third-party formal audit of <code>solguard-attest</code>, CI benchmark infra, legal/IP.</li>
        </ul>
      </div>
      <div class="card">
        <h3>Contact &amp; Live Verification Links</h3>
        <ul class="bul" style="font-size:15.5px;">
          <li><strong>Founder</strong>: Nguyen Quang Huy &middot; Apache-2.0</li>
          <li><strong>Live Workbench</strong>: <a href="https://duongynhi000006-tech.github.io/solguard-cli/">duongynhi000006-tech.github.io/solguard-cli/</a></li>
          <li><strong>Product Demo (150s)</strong>: <a href="https://youtu.be/RmHduZjUdmw">https://youtu.be/RmHduZjUdmw</a></li>
          <li><strong>Founder Pitch (115s)</strong>: <a href="https://youtu.be/-sfSrBUHJcA">https://youtu.be/-sfSrBUHJcA</a></li>
          <li><strong>Repository</strong>: <a href="https://github.com/duongynhi000006-tech/solguard-cli">github.com/duongynhi000006-tech/solguard-cli</a></li>
        </ul>
      </div>
    </div>

    <div class="disc-bar">
      <strong>Honest Solana Devnet Scope Disclosure:</strong> All <code>269/269</code> offline Rust tests, <code>5/5</code> <code>@solguard/verify</code> tests (<code>33/33</code> <code>SGATTEST</code> vectors), <code>116/116</code> self-test corpus (100% P/R), <code>6</code>-repo <code>1,049</code>-file benchmarks (<code>8</code> Drift IDLs, <code>410+2=412</code> in <code>3.13s</code>), native <code>--sarif-diff</code> PR gate benchmarks, and <code>0</code>-finding dogfood scan (<code>rule_count=72</code>) are verified offline. <code>devnet_program_deployed = false</code> &middot; <code>live_mainnet_program_deployed = false</code> &middot; Ephemeral Devnet deployer pubkey: <code>{EXPECTED_DEVNET_PUBKEY}</code> (pending free Devnet SOL faucet funding; cluster RPC <code>requestAirdrop</code> returned HTTP 410 Gone; 0 fabricated TX hashes).
    </div>
  </div>
  <div class="sfoot">
    <span>SolGuard CLI v1.6.0 &middot; Colosseum Eternal Project #18310</span>
    <span>Thank You &middot; Built for Solana Developers &amp; Auditors</span>
  </div>
</section>

</body>
</html>
"""


def render_assets(
    v16_stage: Path,
    v16_pages_data: Path,
    out_dir: Path,
) -> Dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(f"playwright unavailable: {exc}") from exc

    chrome_bin = find_chrome_executable()
    if not chrome_bin:
        raise RuntimeError("Headless Chrome/Chromium binary not found")

    bench_path = v16_stage / "benchmarks" / "real_oss_6repo_benchmark_v16.json"
    actual_bench = sha256_file(bench_path)
    if actual_bench != PINNED_V16_BENCH_SHA256:
        raise RuntimeError(f"Upstream pin mismatch for {bench_path.name}: {actual_bench} != {PINNED_V16_BENCH_SHA256}")

    data = json.loads(v16_pages_data.read_text(encoding="ascii"))

    fig1_html = build_fig1_html(data)
    fig2_html = build_fig2_html(data)

    out_deck_pdf = out_dir / "deck" / "solguard_v16_colosseum_accelerator_deck.pdf"
    out_fig1_png = out_dir / "media" / "fig1_solguard_v16_6repo_and_suite16_defi_300dpi.png"
    out_fig2_png = out_dir / "media" / "fig2_solguard_v16_suite16_sarif_diff_33vectors_300dpi.png"
    docs_fig1_png = out_dir / "docs" / "media" / "fig1_solguard_v16_6repo_and_suite16_defi_300dpi.png"
    docs_fig2_png = out_dir / "docs" / "media" / "fig2_solguard_v16_suite16_sarif_diff_33vectors_300dpi.png"

    prof_dir = tempfile.mkdtemp(prefix="chrome_prof_sg16d_")
    work_dir = tempfile.mkdtemp(prefix="sg16d_html_")
    try:
        f1_html_p = Path(work_dir) / "fig1.html"
        f2_html_p = Path(work_dir) / "fig2.html"
        deck_html_p = Path(work_dir) / "deck.html"
        f1_html_p.write_text(fig1_html, encoding="utf-8", newline="\n")
        f2_html_p.write_text(fig2_html, encoding="utf-8", newline="\n")

        with sync_playwright() as p:
            ctx_fig = p.chromium.launch_persistent_context(
                user_data_dir=prof_dir,
                executable_path=chrome_bin,
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-extensions",
                    "--disable-background-networking",
                    "--disable-sync",
                    "--no-first-run",
                ],
                viewport={"width": 1800, "height": 1050},
                device_scale_factor=2,
            )
            try:
                page = ctx_fig.pages[0] if ctx_fig.pages else ctx_fig.new_page()

                page.goto(f1_html_p.as_uri(), wait_until="load", timeout=30000)
                f1_bytes = inject_png_300dpi_phys(page.screenshot(type="png", full_page=False))
                for dst in (out_fig1_png, docs_fig1_png):
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(f1_bytes)
                    os.chmod(dst, 0o644)

                page.goto(f2_html_p.as_uri(), wait_until="load", timeout=30000)
                f2_bytes = inject_png_300dpi_phys(page.screenshot(type="png", full_page=False))
                for dst in (out_fig2_png, docs_fig2_png):
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(f2_bytes)
                    os.chmod(dst, 0o644)

                deck_html = build_deck_html(
                    data,
                    fig1_b64=base64.b64encode(f1_bytes).decode("ascii"),
                    fig2_b64=base64.b64encode(f2_bytes).decode("ascii"),
                )
                deck_html_p.write_text(deck_html, encoding="utf-8", newline="\n")
                page.set_viewport_size({"width": 1920, "height": 1080})
                page.goto(deck_html_p.as_uri(), wait_until="load", timeout=30000)
                out_deck_pdf.parent.mkdir(parents=True, exist_ok=True)
                page.pdf(
                    path=str(out_deck_pdf),
                    width="20in",
                    height="11.25in",
                    print_background=True,
                    margin={"top": "0in", "right": "0in", "bottom": "0in", "left": "0in"},
                    prefer_css_page_size=True,
                )
                os.chmod(out_deck_pdf, 0o644)
            finally:
                ctx_fig.close()
    finally:
        shutil.rmtree(prof_dir, ignore_errors=True)
        shutil.rmtree(work_dir, ignore_errors=True)

    return {
        "ok": True,
        "status": "SOLGUARD_V16_DECK_AND_FIGURES_GENERATED",
        "deck_pdf": str(out_deck_pdf),
        "deck_pdf_bytes": out_deck_pdf.stat().st_size,
        "deck_pdf_sha256": sha256_file(out_deck_pdf),
        "fig1_png": str(out_fig1_png),
        "fig1_png_bytes": out_fig1_png.stat().st_size,
        "fig1_png_sha256": sha256_file(out_fig1_png),
        "fig2_png": str(out_fig2_png),
        "fig2_png_bytes": out_fig2_png.stat().st_size,
        "fig2_png_sha256": sha256_file(out_fig2_png),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generate SolGuard v1.6.0 10-Slide Accelerator Deck PDF and 300-DPI Figures.")
    parser.add_argument("--v16-stage", type=Path, required=True, help="Read-only path to sealed v1.6 CLI stage.")
    parser.add_argument("--v16-pages-data", type=Path, required=True, help="Path to built docs/data/v16_benchmark_and_vectors.json.")
    parser.add_argument("--out-dir", type=str, required=True, help="Target directory for generated deck/ and media/ assets.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for generation receipt JSON.")
    parser.add_argument("--allow-stage-write", action="store_true", help="Explicitly allow writing into STAGE_ROOT during initial build.")
    args = parser.parse_args(argv)

    try:
        out_dir = validate_safe_out_path(args.out_dir, STAGE_ROOT, allow_in_stage=args.allow_stage_write)
        out_json = validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False) if args.out_json else None
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    res = render_assets(
        v16_stage=args.v16_stage,
        v16_pages_data=args.v16_pages_data,
        out_dir=out_dir,
    )
    rendered = json.dumps(res, indent=2, sort_keys=True) + "\n"
    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(rendered, encoding="ascii", newline="\n")
        os.chmod(out_json, 0o644)
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
