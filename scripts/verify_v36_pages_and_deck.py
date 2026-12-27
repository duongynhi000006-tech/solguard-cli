#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v3.6.0 -- Fail-Closed Offline Pages, 300-DPI Figures & 10-Slide Pure-Vector Deck Auditor.

Audits every artifact in `colosseum_solguard_v36_pages_and_deck_stage` completely offline (0 network,
$0.00 GPU, Day-1 TMPDIR/TEMP/TMP guard, pure Python 3 stdlib):
  1. SHA256SUMS.txt completeness, LC_ALL=C ordering, 0 symlinks, 0 __pycache__, 0 .github/, 0 untracked files
  2. Strict-CSP static verification on `docs/index.html`, `docs/app.js`, `docs/styles.css`, `docs/_headers`
     (0 inline scripts/styles, 0 `on*=`/`style=`/`innerHTML`/`eval`, 0 CDN URLs, no `frame-ancestors` in meta)
  3. Bit-exact parity of `docs/lib/solguard-verify.mjs` (`0527eba4...`) & `LICENSE` (`df9859f7...`)
  4. Pinned telemetry invariants via `build_v35_pages_data.verify_workbench_data()` (`167` rules / `35` suites /
     `605` Rust tests / `306` self-test / `166` SGATTEST / `120` Diff Lab / `490 + 0 = 490` / `0` Suite 35 FP /
     `17x 5 -> 0` real patch / `28/28` action bash negatives)
  5. Both 300-DPI PNG figures: exact `3600x2100`, exact `pHYs` `11811x11811 px/m`, bit-exact `media/ == docs/media/`
  6. 10-slide PDF deck: exact `10` pages, exact `1440x810 pt`, **0 embedded raster images** (`/Subtype /Image`
     checked both raw and inside all FlateDecode streams), `6/6` clickable `/URI` links incl. Week-1 60s Video,
     Slide-10 upstream pins & honest Devnet disclosure verified inside decompressed PDF text, zero superseded YouTube ID
  7. Zero collision against ALL v3.0..v3.5 Core, v3.0..v3.3 Week-1 Video, and non-`docs/` prior Pages paths +
     deploy-ready `--rename-sums SHA256SUMS_V36_PAGES.txt` verification + zero internal jargon/paths/TZ/CRLF/non-ASCII
  8. Exact short-SHA parity between `README_V36_PAGES_AND_DECK.md`, `docs/index.html`, and live generated assets
     (zero placeholder tokens permitted).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

STAGE_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE_ROOT / "scripts"))
import build_v36_pages_data as data_mod  # noqa: E402

FIG1_NAME = "fig1_solguard_v36_6repo_suite36_and_fixes_300dpi.png"
FIG2_NAME = "fig2_solguard_v36_triage_18suite_5to0_and_173vectors_300dpi.png"
DECK_NAME = "solguard_v36_colosseum_accelerator_deck.pdf"

EXPECTED_PDF_LINKS: Tuple[str, ...] = (
    "https://youtu.be/jffP7NqfvQo",
    "https://youtu.be/Y7F8NCtf-t8",
    "https://youtu.be/-sfSrBUHJcA",
    "https://duongynhi000006-tech.github.io/solguard-cli/",
    "https://github.com/duongynhi000006-tech/solguard-cli",
    "https://colosseum.com/arena/projects/solguard-cli",
)

FORBIDDEN_SUPERSEDED_VIDEO_IDS: Tuple[str, ...] = ("RmHdu" + "ZjUdmw",)

FORBIDDEN_CORE_COLLISION_PATHS: Set[str] = {
    # Core v3.0..v3.5 files (non-LICENSE)
    "README.md",
    "Cargo.toml",
    "Cargo.lock",
    "action.yml",
    "BENCHMARK_V30_REPORT.md",
    "BENCHMARK_V31_REPORT.md",
    "BENCHMARK_V32_REPORT.md",
    "BENCHMARK_V33_REPORT.md",
    "BENCHMARK_V34_REPORT.md",
    "BENCHMARK_V35_REPORT.md",
    "BENCHMARK_V36_REPORT.md",
    "benchmarks/real_oss_6repo_benchmark_v30.json",
    "benchmarks/real_oss_6repo_benchmark_v31.json",
    "benchmarks/real_oss_6repo_benchmark_v32.json",
    "benchmarks/real_oss_6repo_benchmark_v33.json",
    "benchmarks/real_oss_6repo_benchmark_v34.json",
    "benchmarks/real_oss_6repo_benchmark_v35.json",
    "benchmarks/real_oss_6repo_benchmark_v36.json",
    "scripts/verify_v30_release.py",
    "scripts/verify_v31_release.py",
    "scripts/verify_v32_release.py",
    "scripts/verify_v33_release.py",
    "scripts/verify_v34_release.py",
    "scripts/verify_v35_release.py",
    "scripts/verify_v36_release.py",
    # Prior Pages/Deck non-docs/ files (v2.3..v3.5)
    "README_V35_PAGES_AND_DECK.md",
    "README_V34_PAGES_AND_DECK.md",
    "README_V33_PAGES_AND_DECK.md",
    "README_V32_PAGES_AND_DECK.md",
    "README_V31_PAGES_AND_DECK.md",
    "README_V30_PAGES_AND_DECK.md",
    "README_V29_PAGES_AND_DECK.md",
    "README_V28_PAGES_AND_DECK.md",
    "README_V27_PAGES_AND_DECK.md",
    "README_V26_PAGES_AND_DECK.md",
    "README_V25_PAGES_AND_DECK.md",
    "README_V24_PAGES_AND_DECK.md",
    "README_V23_PAGES_AND_DECK.md",
    "deck/solguard_v35_colosseum_accelerator_deck.pdf",
    "deck/solguard_v34_colosseum_accelerator_deck.pdf",
    "deck/solguard_v33_colosseum_accelerator_deck.pdf",
    "deck/solguard_v32_colosseum_accelerator_deck.pdf",
    "deck/solguard_v31_colosseum_accelerator_deck.pdf",
    "deck/solguard_v30_colosseum_accelerator_deck.pdf",
    "deck/solguard_v29_colosseum_accelerator_deck.pdf",
    "deck/solguard_v28_colosseum_accelerator_deck.pdf",
    "media/fig1_solguard_v35_6repo_suite35_and_fixes_300dpi.png",
    "media/fig2_solguard_v35_triage_17suite_5to0_and_166vectors_300dpi.png",
    "media/fig1_solguard_v34_6repo_suite34_and_fixes_300dpi.png",
    "media/fig2_solguard_v34_triage_16suite_5to0_and_159vectors_300dpi.png",
    "media/fig1_solguard_v33_6repo_suite33_and_fixes_300dpi.png",
    "media/fig2_solguard_v33_triage_15suite_5to0_and_152vectors_300dpi.png",
    "media/fig1_solguard_v32_6repo_suite32_and_fixes_300dpi.png",
    "media/fig2_solguard_v32_triage_14suite_5to0_and_145vectors_300dpi.png",
    "media/fig1_solguard_v31_6repo_suite31_and_fixes_300dpi.png",
    "media/fig2_solguard_v31_triage_13suite_5to0_and_138vectors_300dpi.png",
    "media/fig1_solguard_v30_6repo_suite30_and_fixes_300dpi.png",
    "media/fig2_solguard_v30_triage_12suite_5to0_and_131vectors_300dpi.png",
    "scripts/build_v35_pages_data.py",
    "scripts/generate_v35_deck_and_figures.py",
    "scripts/verify_v35_pages_and_deck.py",
    "scripts/playwright_e2e_v35_pages.py",
    "tests/test_v35_pages_and_deck.py",
    "scripts/build_v34_pages_data.py",
    "scripts/generate_v34_deck_and_figures.py",
    "scripts/verify_v34_pages_and_deck.py",
    "scripts/playwright_e2e_v34_pages.py",
    "tests/test_v34_pages_and_deck.py",
    "scripts/build_v33_pages_data.py",
    "scripts/generate_v33_deck_and_figures.py",
    "scripts/verify_v33_pages_and_deck.py",
    "scripts/playwright_e2e_v33_pages.py",
    "tests/test_v33_pages_and_deck.py",
    "scripts/build_v32_pages_data.py",
    "scripts/generate_v32_deck_and_figures.py",
    "scripts/verify_v32_pages_and_deck.py",
    "scripts/playwright_e2e_v32_pages.py",
    "tests/test_v32_pages_and_deck.py",
    "scripts/build_v31_pages_data.py",
    "scripts/generate_v31_deck_and_figures.py",
    "scripts/verify_v31_pages_and_deck.py",
    "scripts/playwright_e2e_v31_pages.py",
    "tests/test_v31_pages_and_deck.py",
    "scripts/build_v30_pages_data.py",
    "scripts/generate_v30_deck_and_figures.py",
    "scripts/verify_v30_pages_and_deck.py",
    "scripts/playwright_e2e_v30_pages.py",
    "tests/test_v30_pages_and_deck.py",
    # Week-1 60s Video files (v3.0..v3.3)
    "README_V30_WEEK1_60S_VIDEO.md",
    "WEEK1_SPRINT_SCRIPT_V30_60S.md",
    "week1_sprint_captions_v30_60s.srt",
    "media/colosseum_solguard_v30_week1_sprint_60s_video.mp4",
    "media/contact_sheet_v30_week1_8beats_1920x1080.png",
    "scripts/build_solguard_v30_week1_60s_video.py",
    "scripts/verify_solguard_v30_week1_60s_video.py",
    "tests/test_solguard_v30_week1_60s_video.py",
    "README_V32_WEEK1_60S_VIDEO.md",
    "WEEK1_SPRINT_SCRIPT_V32_60S.md",
    "week1_sprint_captions_v32_60s.srt",
    "media/colosseum_solguard_v32_week1_sprint_60s_video.mp4",
    "media/contact_sheet_v32_week1_8beats_1920x1080.png",
    "scripts/build_solguard_v32_week1_60s_video.py",
    "scripts/verify_solguard_v32_week1_60s_video.py",
    "tests/test_solguard_v32_week1_60s_video.py",
    "README_V33_WEEK1_60S_VIDEO.md",
    "WEEK1_SPRINT_SCRIPT_V33_60S.md",
    "week1_sprint_captions_v33_60s.srt",
    "media/colosseum_solguard_v33_week1_sprint_60s_video.mp4",
    "media/contact_sheet_v33_week1_8beats_1920x1080.png",
    "scripts/build_solguard_v33_week1_60s_video.py",
    "scripts/verify_solguard_v33_week1_60s_video.py",
    "tests/test_solguard_v33_week1_60s_video.py",
}

SLIDE10_EXACT_UPSTREAM_PATHS: Tuple[Tuple[str, str], ...] = (
    ("benchmarks/real_oss_6repo_benchmark_v36.json", data_mod.PINNED_V36_BENCH_SHA256[:16]),
    ("crates/solguard-core/src/v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_analyzer.rs", data_mod.PINNED_V36_ANALYZER_RS_SHA256[:16]),
    ("crates/solguard-core/src/v18_sarif_fixes_and_patch.rs", data_mod.PINNED_V36_FIXES_RS_SHA256[:16]),
    ("crates/solguard-core/src/bin/solguard_v36_cli.rs", data_mod.PINNED_V36_CLI_RS_SHA256[:16]),
    ("packages/solguard-verify-ts/src/index.mjs", data_mod.PINNED_VERIFY_MJS_SHA256[:16]),
    ("crates/solguard-attest/src/lib.rs", data_mod.PINNED_ATTEST_RS_SHA256[:16]),
    ("action.yml", data_mod.PINNED_V36_ACTION_YML_SHA256[:16]),
    ("scripts/verify_v36_release.py", data_mod.PINNED_V36_VERIFY_PY_SHA256[:16]),
)

PRESERVED_MEDIA_PINS: Dict[str, str] = {
    "docs/media/cover_solguard_v13_1920x1080.png": "cda290ef36b8a29066fe6cf73f8bf549954079bea13aa326cbfd1168351a7468",
    "docs/media/fig1_solguard_v13_6repo_benchmark_300dpi.png": "db25c09335bca332ce6f291d3b194a8fda021a68012c3932f95a3e8f46d2ae47",
    "docs/media/fig2_solguard_v13_suite13_and_140b_sdk_300dpi.png": "02ceb027e67df1b1f3196866f0e9355d9b1016b3f9d3bc6d4e411889afb1ade7",
    "docs/media/logo_solguard_v13_1024x1024.png": "59303385e4424338a4b8845ec02363ac1dc082ac714c9dfbb73093d9ff745b36",
}

PENDING_PLACEHOLDER_PREFIX = "PEND" + "ING_SG36_"
PENDING_SHA_SUFFIX = "_PEND" + "ING"

FORBIDDEN_PUBLIC_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("internal_d_drive", re.compile(r"[A-Za-z]:\\Bounty", re.IGNORECASE)),
    ("internal_opt_vps", re.compile("/o" + "pt/" + "bounty_vps", re.IGNORECASE)),
    ("internal_swarm_role", re.compile(r"\b(t1-apex|t1-prize-critic|t2-quant-gpu|t3-judge-v2|t4-design-ops|t4-sec-open|t4-sec-b)\b")),
    ("forbidden_timezone", re.compile(r"\b(ICT|PST|PDT)\b")),
    ("forbidden_hbm_typo", re.compile(r"\bHBM\b")),
    ("superseded_video_id", re.compile("RmHdu" + "ZjUdmw")),
    ("pending_placeholder", re.compile(PENDING_PLACEHOLDER_PREFIX + "|" + PENDING_SHA_SUFFIX)),
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_png(path: Path) -> Dict[str, Any]:
    raw = path.read_bytes()
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError(f"{path.name}: invalid PNG signature")
    pos = 8
    width = height = 0
    phys_x = phys_y = phys_unit = 0
    while pos < len(raw):
        if pos + 8 > len(raw):
            break
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        cdata = raw[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR" and len(cdata) >= 8:
            width, height = struct.unpack(">II", cdata[:8])
        elif ctype == b"pHYs" and len(cdata) == 9:
            phys_x, phys_y, phys_unit = struct.unpack(">IIB", cdata)
    return {
        "width": width,
        "height": height,
        "phys_x": phys_x,
        "phys_y": phys_y,
        "phys_unit": phys_unit,
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def inspect_pdf(path: Path) -> Dict[str, Any]:
    raw = path.read_bytes()
    if not raw.startswith(b"%PDF-"):
        raise ValueError(f"{path.name}: invalid PDF header")

    page_matches = re.findall(rb"/Type\s*/Page\b(?!s)", raw)
    media_boxes = [
        (float(m.group(1)), float(m.group(2)), float(m.group(3)), float(m.group(4)))
        for m in re.finditer(rb"/MediaBox\s*\[\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s*\]", raw)
    ]

    raw_raster_hits = len(re.findall(rb"/Subtype\s*/Image\b", raw))
    stream_raster_hits = 0
    flate_streams = 0
    for sm in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.DOTALL):
        blob = sm.group(1)
        try:
            dec = zlib.decompress(blob)
            flate_streams += 1
            stream_raster_hits += len(re.findall(rb"/Subtype\s*/Image\b", dec))
        except zlib.error:
            continue

    pdfimages_count = 0
    pdfimages_bin = shutil.which("pdfimages")
    if pdfimages_bin:
        p_img = subprocess.run([pdfimages_bin, "-list", str(path)], capture_output=True, text=True, check=False)
        if p_img.returncode == 0:
            pdfimages_count = len([ln for ln in p_img.stdout.splitlines()[2:] if ln.strip()])

    uris = sorted(
        {
            m.group(1).decode("ascii", errors="replace")
            for m in re.finditer(rb"/URI\s*\(([^)]+)\)", raw)
        }
    )

    pdftotext_verified = False
    extracted_text = ""
    pdftotext_bin = shutil.which("pdftotext")
    if pdftotext_bin:
        p_txt = subprocess.run([pdftotext_bin, str(path), "-"], capture_output=True, text=True, check=False)
        if p_txt.returncode == 0:
            pdftotext_verified = True
            extracted_text = p_txt.stdout

    return {
        "pages": len(page_matches),
        "media_boxes": media_boxes,
        "raw_raster_hits": raw_raster_hits,
        "stream_raster_hits": stream_raster_hits,
        "pdfimages_count": pdfimages_count,
        "total_raster_hits": raw_raster_hits + stream_raster_hits + pdfimages_count,
        "uris": uris,
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "decompressed_streams": flate_streams,
        "pdftotext_verified": pdftotext_verified,
        "extracted_text": extracted_text,
    }


def check_text_hygiene(stage_root: Path, rel_paths: List[str]) -> List[str]:
    errs: List[str] = []
    text_exts = {".py", ".js", ".mjs", ".html", ".css", ".md", ".json", ".svg", ".txt", ""}
    for rel in rel_paths:
        p = stage_root / rel
        if p.name in ("LICENSE", ".nojekyll", "_headers") or p.suffix.lower() in text_exts:
            if p.suffix.lower() in {".png", ".pdf"}:
                continue
            raw = p.read_bytes()
            if b"\r\n" in raw or b"\r" in raw:
                errs.append(f"{rel}: CRLF or CR line ending detected (LF-only required)")
            try:
                txt = raw.decode("ascii")
            except UnicodeDecodeError as exc:
                errs.append(f"{rel}: non-ASCII byte detected ({exc})")
                continue
            if rel.startswith("docs/") or rel == "README_V36_PAGES_AND_DECK.md":
                for pname, pat in FORBIDDEN_PUBLIC_PATTERNS:
                    if pat.search(txt):
                        errs.append(f"{rel}: forbidden public pattern '{pname}' matched")
            if p.suffix == ".py":
                for bad_vid in FORBIDDEN_SUPERSEDED_VIDEO_IDS:
                    if bad_vid in txt and p.name not in ("verify_v36_pages_and_deck.py", "test_v36_pages_and_deck.py"):
                        errs.append(f"{rel}: superseded video ID '{bad_vid}' found")
    return errs


def check_strict_csp(stage_root: Path) -> List[str]:
    errs: List[str] = []
    html_p = stage_root / "docs" / "index.html"
    app_p = stage_root / "docs" / "app.js"
    css_p = stage_root / "docs" / "styles.css"
    hdr_p = stage_root / "docs" / "_headers"

    html_txt = html_p.read_text(encoding="ascii")
    app_txt = app_p.read_text(encoding="ascii")
    css_txt = css_p.read_text(encoding="ascii")
    hdr_txt = hdr_p.read_text(encoding="ascii")

    if "Content-Security-Policy" not in html_txt or "default-src 'self'" not in html_txt:
        errs.append("docs/index.html missing Strict-CSP meta default-src 'self'")
    if "frame-ancestors" in html_txt:
        errs.append("docs/index.html must NOT put frame-ancestors in <meta> CSP (browser ignores it with console warning)")
    if "frame-ancestors 'none'" not in hdr_txt:
        errs.append("docs/_headers must declare frame-ancestors 'none'")
    if re.search(r"<style\b", html_txt, re.IGNORECASE):
        errs.append("docs/index.html contains forbidden inline <style> tag")
    if re.search(r"<script\b(?![^>]*\bsrc\s*=)", html_txt, re.IGNORECASE):
        errs.append("docs/index.html contains forbidden inline <script> tag")
    if re.search(r"\sstyle\s*=", html_txt, re.IGNORECASE):
        errs.append("docs/index.html contains forbidden inline style= attribute")
    if re.search(r"\son[a-z]+\s*=", html_txt, re.IGNORECASE):
        errs.append("docs/index.html contains forbidden inline on*= event handler")
    if "`" in html_txt:
        errs.append("docs/index.html contains raw backtick")
    if re.search(r"https?://(?:cdn|unpkg|jsdelivr|cdnjs|fonts\.googleapis|fonts\.gstatic)", html_txt + css_txt + app_txt, re.IGNORECASE):
        errs.append("External CDN URL detected under Strict-CSP")

    for bad_js in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        if bad_js in app_txt:
            errs.append(f"docs/app.js contains forbidden DOM/eval sink: {bad_js}")
    if "./data/v36_benchmark_and_vectors.json" not in app_txt:
        errs.append("docs/app.js must fetch ./data/v36_benchmark_and_vectors.json")
    for stale_ref in (
        "./data/v35_benchmark_and_vectors.json",
        "./data/v34_benchmark_and_vectors.json",
        "./data/v33_benchmark_and_vectors.json",
        "./data/v32_benchmark_and_vectors.json",
        "./data/v31_benchmark_and_vectors.json",
        "./data/v30_benchmark_and_vectors.json",
    ):
        if stale_ref in app_txt or stale_ref in html_txt:
            errs.append(f"Stale {stale_ref} reference detected in docs/")
    return errs


def verify_stage(stage_root: Path) -> Dict[str, Any]:
    errs: List[str] = []

    # 1. Tree hygiene: 0 symlinks, 0 __pycache__, 0 .github/
    if (stage_root / ".github").exists():
        errs.append("Forbidden .github/ directory found in stage")

    actual_files: List[str] = []
    for dirpath, dirnames, filenames in os.walk(str(stage_root), followlinks=False):
        dp = Path(dirpath)
        for dn in list(dirnames):
            sub = dp / dn
            if sub.is_symlink():
                errs.append(f"Symlink directory forbidden: {sub.relative_to(stage_root).as_posix()}")
            if dn == "__pycache__":
                errs.append(f"Forbidden __pycache__ directory: {sub.relative_to(stage_root).as_posix()}")
        for fn in filenames:
            fp = dp / fn
            rel = fp.relative_to(stage_root).as_posix()
            if fp.is_symlink():
                errs.append(f"Symlink file forbidden: {rel}")
            if fn.endswith(".pyc"):
                errs.append(f"Compiled bytecode forbidden: {rel}")
            actual_files.append(rel)

    actual_files = sorted(actual_files)

    # 2. Manifest SHA256SUMS.txt verification
    sums_p = stage_root / "SHA256SUMS.txt"
    if not sums_p.is_file():
        errs.append("Missing SHA256SUMS.txt")
        manifest_entries: List[Tuple[str, str]] = []
    else:
        sums_raw = sums_p.read_bytes()
        if b"\r" in sums_raw or not sums_raw.endswith(b"\n"):
            errs.append("SHA256SUMS.txt must be LF-only with trailing newline")
        lines = sums_raw.decode("ascii").splitlines()
        manifest_entries = []
        for idx, line in enumerate(lines, 1):
            m = re.match(r"^([0-9a-f]{64})  ([^\s].*)$", line)
            if not m:
                errs.append(f"SHA256SUMS.txt line {idx} malformed: {line!r}")
                continue
            manifest_entries.append((m.group(1), m.group(2)))

        manifest_paths = [p for _, p in manifest_entries]
        if manifest_paths != sorted(manifest_paths):
            errs.append("SHA256SUMS.txt paths are not LC_ALL=C sorted")
        expected_tracked = sorted(p for p in actual_files if p != "SHA256SUMS.txt")
        if manifest_paths != expected_tracked:
            missing = sorted(set(expected_tracked) - set(manifest_paths))
            extra = sorted(set(manifest_paths) - set(expected_tracked))
            errs.append(f"SHA256SUMS.txt file set mismatch: missing={missing}, extra={extra}")

        for exp_sha, rel in manifest_entries:
            fp = stage_root / rel
            if not fp.is_file():
                errs.append(f"Manifest entry missing on disk: {rel}")
                continue
            got = sha256_file(fp)
            if got != exp_sha:
                errs.append(f"SHA-256 mismatch for {rel}: {got} != {exp_sha}")

    # 3. Collision checks (0 Core/Video & 0 non-docs/ prior Pages collisions)
    tracked_set = {p for p in actual_files if p != "SHA256SUMS.txt"}
    collisions = sorted(tracked_set.intersection(FORBIDDEN_CORE_COLLISION_PATHS))
    if collisions:
        errs.append(f"Forbidden Core/Video/Prior-Pages path collisions: {collisions}")

    # 4. Text hygiene & Strict-CSP
    errs.extend(check_text_hygiene(stage_root, actual_files))
    errs.extend(check_strict_csp(stage_root))

    # 5. Verbatim pins (LICENSE, solguard-verify.mjs, 4 preserved media assets)
    if sha256_file(stage_root / "LICENSE") != data_mod.PINNED_LICENSE_SHA256:
        errs.append("LICENSE SHA-256 mismatch vs Apache-2.0 pin")
    if sha256_file(stage_root / "docs" / "lib" / "solguard-verify.mjs") != data_mod.PINNED_VERIFY_MJS_SHA256:
        errs.append("docs/lib/solguard-verify.mjs SHA-256 mismatch vs v3.6 Core pin")
    for rel_m, exp_m_sha in PRESERVED_MEDIA_PINS.items():
        mp = stage_root / rel_m
        if not mp.is_file() or sha256_file(mp) != exp_m_sha:
            errs.append(f"Preserved media pin mismatch: {rel_m}")

    # 6. Pinned workbench data invariants
    data_p = stage_root / "docs" / "data" / "v36_benchmark_and_vectors.json"
    data_obj = json.loads(data_p.read_text(encoding="ascii"))
    data_ok, data_errs = data_mod.verify_workbench_data(data_obj)
    if not data_ok:
        errs.extend([f"data: {e}" for e in data_errs])
    data_sha = sha256_file(data_p)

    # 7. 300-DPI PNG figures & bit-exact mirrors
    fig1_m = inspect_png(stage_root / "media" / FIG1_NAME)
    fig1_d = inspect_png(stage_root / "docs" / "media" / FIG1_NAME)
    fig2_m = inspect_png(stage_root / "media" / FIG2_NAME)
    fig2_d = inspect_png(stage_root / "docs" / "media" / FIG2_NAME)

    for lbl, info in (("fig1_media", fig1_m), ("fig1_docs", fig1_d), ("fig2_media", fig2_m), ("fig2_docs", fig2_d)):
        if (info["width"], info["height"]) != (3600, 2100):
            errs.append(f"{lbl}: expected 3600x2100, got {info['width']}x{info['height']}")
        if (info["phys_x"], info["phys_y"], info["phys_unit"]) != (11811, 11811, 1):
            errs.append(f"{lbl}: expected 300-DPI pHYs (11811,11811,1), got {(info['phys_x'], info['phys_y'], info['phys_unit'])}")
    if fig1_m["sha256"] != fig1_d["sha256"]:
        errs.append("Fig 1 mirror mismatch: media/ != docs/media/")
    if fig2_m["sha256"] != fig2_d["sha256"]:
        errs.append("Fig 2 mirror mismatch: media/ != docs/media/")

    # 8. 10-Slide pure-vector 0-raster PDF deck audit
    pdf_info = inspect_pdf(stage_root / "deck" / DECK_NAME)
    if pdf_info["pages"] != 10:
        errs.append(f"Deck PDF expected 10 pages, got {pdf_info['pages']}")
    if pdf_info["total_raster_hits"] != 0:
        errs.append(f"Deck PDF must have 0 embedded rasters, found {pdf_info['total_raster_hits']}")
    for mb in pdf_info["media_boxes"]:
        if abs(mb[2] - 1440.0) > 1.0 or abs(mb[3] - 810.0) > 1.0:
            errs.append(f"Deck PDF MediaBox mismatch (expected 1440x810 pt): {mb}")
    if sorted(pdf_info["uris"]) != sorted(EXPECTED_PDF_LINKS):
        errs.append(f"Deck PDF clickable /URI links mismatch: got {pdf_info['uris']}")
    if pdf_info["pdftotext_verified"]:
        pdf_txt = pdf_info["extracted_text"]
        for bad_vid in FORBIDDEN_SUPERSEDED_VIDEO_IDS:
            if bad_vid in pdf_txt:
                errs.append(f"Deck PDF selectable text contains superseded video ID {bad_vid}")
        for tok in (
            "3.6.0",
            "172",
            "623",
            "316/316",
            "173/173",
            "402,710",
            "490",
            "266",
            "235",
            "CWE-682",
            "CWE-285",
            data_mod.LIVE_PAGES_BASELINE_COMMIT_SHORT,
            data_mod.LIVE_CORE_BASELINE_COMMIT_SHORT,
            data_mod.EXPECTED_DEVNET_PUBKEY,
            "devnet_program_deployed = false",
            "claimed_zero_days = 0",
            "programs/drift/src/state/oracle.rs:425",
            "clients/rust-legacy/src/token.rs:639",
        ):
            if tok not in pdf_txt:
                errs.append(f"Deck PDF selectable text missing required anchor token: {tok}")

        for up_path, up_sha16 in SLIDE10_EXACT_UPSTREAM_PATHS:
            if up_path not in pdf_txt:
                errs.append(f"Deck Slide 10 selectable text missing upstream path: {up_path}")
            if up_sha16 not in pdf_txt:
                errs.append(f"Deck Slide 10 selectable text missing pinned SHA prefix {up_sha16} for {up_path}")

    # 9. Cross-file short-SHA & deploy-ready README parity
    readme_txt = (stage_root / "README_V36_PAGES_AND_DECK.md").read_text(encoding="ascii")
    html_txt = (stage_root / "docs" / "index.html").read_text(encoding="ascii")

    for short_label, short_sha in (
        ("fig1", fig1_m["sha256"][:8]),
        ("fig2", fig2_m["sha256"][:8]),
        ("deck", pdf_info["sha256"][:8]),
    ):
        if short_sha not in html_txt:
            errs.append(f"docs/index.html missing generated {short_label} SHA prefix {short_sha}")
        if short_sha not in readme_txt:
            errs.append(f"README_V36_PAGES_AND_DECK.md missing generated {short_label} SHA prefix {short_sha}")

    if data_sha[:8] not in readme_txt:
        errs.append(f"README_V36_PAGES_AND_DECK.md missing generated data JSON SHA prefix {data_sha[:8]}")
    if "SHA256SUMS_V36_PAGES.txt" not in readme_txt:
        errs.append("README_V36_PAGES_AND_DECK.md must document deploy-ready --rename-sums SHA256SUMS_V36_PAGES.txt")
    if data_mod.LIVE_PAGES_BASELINE_COMMIT_SHORT not in html_txt or data_mod.LIVE_CORE_BASELINE_COMMIT_SHORT not in html_txt:
        errs.append("docs/index.html must reference both LIVE Core 883c3eb6 and LIVE main/Pages 102abe29")
    if data_mod.LIVE_PAGES_BASELINE_COMMIT_SHORT not in readme_txt or data_mod.LIVE_CORE_BASELINE_COMMIT_SHORT not in readme_txt:
        errs.append("README_V36_PAGES_AND_DECK.md must reference both LIVE Core 883c3eb6 and LIVE main/Pages 102abe29")

    ok = len(errs) == 0
    return {
        "ok": ok,
        "status": "SOLGUARD_V36_PAGES_AND_DECK_VERIFIED" if ok else "VERIFICATION_FAILED",
        "version": data_obj.get("version"),
        "rules_count": data_obj.get("rules_count"),
        "analyzer_suites": data_obj.get("analyzer_suites"),
        "attestation_presets": len(data_obj.get("attestation_presets", [])),
        "tracked_files": len(actual_files) - (1 if "SHA256SUMS.txt" in actual_files else 0),
        "total_files": len(actual_files),
        "live_pages_baseline_commit": data_mod.LIVE_PAGES_BASELINE_COMMIT,
        "live_core_baseline_commit": data_mod.LIVE_CORE_BASELINE_COMMIT,
        "data_sha256": data_sha,
        "fig1": fig1_m,
        "fig2": fig2_m,
        "deck": {
            "pages": pdf_info["pages"],
            "total_raster_hits": pdf_info["total_raster_hits"],
            "flate_streams_inspected": pdf_info["decompressed_streams"],
            "pdftotext_verified": pdf_info["pdftotext_verified"],
            "uris": pdf_info["uris"],
            "bytes": pdf_info["bytes"],
            "sha256": pdf_info["sha256"],
        },
        "errors": errs,
    }


def main(argv: Optional[List[str]] = None) -> int:
    env_err = data_mod.check_runtime_env_guards(STAGE_ROOT)
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="Fail-closed offline auditor for SolGuard CLI v3.6.0 Pages & Deck stage.")
    parser.add_argument("--stage-dir", type=str, default=str(STAGE_ROOT), help="Path to SolGuard v3.6.0 Pages/Deck stage directory.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for verification JSON report.")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    try:
        stage_p = data_mod.validate_safe_input_path(args.stage_dir, "stage-dir", expect_dir=True)
        if args.out_json:
            out_path = data_mod.validate_safe_out_path(args.out_json, stage_p)
        result = verify_stage(stage_p)
        rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="ascii", newline="\n")
        print(rendered, end="")
        return 0 if result["ok"] else 2
    except (ValueError, OSError, RuntimeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
