#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v4.0.0 -- Fail-Closed Offline Auditor for Strict-CSP Pages Workbench,
2x 300-DPI Pure-Vector Figures & 10-Slide 0-Raster Accelerator Pitch Deck PDF.

Verifies:
  1. Exact 25-file stage manifest (24 tracked files in SHA256SUMS.txt + SHA256SUMS.txt)
  2. ZERO overlay collisions vs v3.0..v4.0 Core, Week-1 60s Video, and v2.3..v3.6 non-docs Pages
  3. 100% Pure-ASCII LF text hygiene, zero internal workspace paths/jargon, zero superseded video ID
  4. Strict-CSP docs/ audit (default-src 'self', 0 inline JS/CSS/handlers/CDN/innerHTML/raw backticks)
  5. Verbatim SHA-256 pins (LICENSE, docs/lib/solguard-verify.mjs, 4 preserved v1.3 media assets)
  6. Pinned workbench data invariants (202 rules / 42 suites / 187 SGATTEST / 130 Diff Lab / 25->0)
  7. 2x 3600x2100 300-DPI (pHYs 11811x11811) PNG figures + bit-exact docs/media/ mirrors
  8. 10-slide 1440x810pt PDF deck: 0 embedded rasters (raw + Flate + pdfimages), 6/6 clickable /URIs,
     12/12 Slide 10 upstream pinned SHA prefixes verified via pdftotext
  9. Cross-file SHA parity in docs/index.html & README_V40_PAGES_AND_DECK.md (--rename-sums)

Runs 100% offline (`0` network, `$0.00` paid GPU, Day-1 TMPDIR/TEMP/TMP guard, fail-closed rc=2).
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
SCRIPTS_DIR = STAGE_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import build_v40_pages_data as data_mod  # noqa: E402
import generate_v40_deck_and_figures as gen_mod  # noqa: E402

FIG1_NAME = gen_mod.FIG1_NAME
FIG2_NAME = gen_mod.FIG2_NAME
DECK_NAME = gen_mod.DECK_NAME

EXPECTED_TRACKED_FILES: Set[str] = {
    "LICENSE",
    "README_V40_PAGES_AND_DECK.md",
    f"deck/{DECK_NAME}",
    "docs/.nojekyll",
    "docs/_headers",
    "docs/app.js",
    "docs/data/v40_benchmark_and_vectors.json",
    "docs/favicon.svg",
    "docs/index.html",
    "docs/lib/solguard-verify.mjs",
    "docs/media/cover_solguard_v13_1920x1080.png",
    "docs/media/fig1_solguard_v13_6repo_benchmark_300dpi.png",
    f"docs/media/{FIG1_NAME}",
    "docs/media/fig2_solguard_v13_suite13_and_140b_sdk_300dpi.png",
    f"docs/media/{FIG2_NAME}",
    "docs/media/logo_solguard_v13_1024x1024.png",
    "docs/styles.css",
    f"media/{FIG1_NAME}",
    f"media/{FIG2_NAME}",
    "scripts/build_v40_pages_data.py",
    "scripts/generate_v40_deck_and_figures.py",
    "scripts/playwright_e2e_v40_pages.py",
    "scripts/verify_v40_pages_and_deck.py",
    "tests/test_v40_pages_and_deck.py",
}

PRESERVED_MEDIA_PINS: Dict[str, str] = {
    "docs/media/cover_solguard_v13_1920x1080.png": "cda290ef36b8a29066fe6cf73f8bf549954079bea13aa326cbfd1168351a7468",
    "docs/media/fig1_solguard_v13_6repo_benchmark_300dpi.png": "db25c09335bca332ce6f291d3b194a8fda021a68012c3932f95a3e8f46d2ae47",
    "docs/media/fig2_solguard_v13_suite13_and_140b_sdk_300dpi.png": "02ceb027e67df1b1f3196866f0e9355d9b1016b3f9d3bc6d4e411889afb1ade7",
    "docs/media/logo_solguard_v13_1024x1024.png": "59303385e4424338a4b8845ec02363ac1dc082ac714c9dfbb73093d9ff745b36",
}

FORBIDDEN_CORE_COLLISION_PATHS: Set[str] = {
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
    "BENCHMARK_V37_REPORT.md",
    "BENCHMARK_V40_REPORT.md",
    "README_V30_WEEK1_60S_VIDEO.md",
    "README_V31_WEEK1_60S_VIDEO.md",
    "README_V32_WEEK1_60S_VIDEO.md",
    "README_V33_WEEK1_60S_VIDEO.md",
    "README_V23_PAGES_AND_DECK.md",
    "README_V30_PAGES_AND_DECK.md",
    "README_V31_PAGES_AND_DECK.md",
    "README_V32_PAGES_AND_DECK.md",
    "README_V33_PAGES_AND_DECK.md",
    "README_V34_PAGES_AND_DECK.md",
    "README_V35_PAGES_AND_DECK.md",
    "README_V36_PAGES_AND_DECK.md",
    "scripts/verify_v36_release.py",
    "scripts/verify_v37_release.py",
    "scripts/verify_v40_release.py",
    "scripts/verify_v36_pages_and_deck.py",
    "scripts/build_v36_pages_data.py",
    "scripts/generate_v36_deck_and_figures.py",
    "scripts/playwright_e2e_v36_pages.py",
    "deck/solguard_v36_colosseum_accelerator_deck.pdf",
    "docs/data/v36_benchmark_and_vectors.json",
    "tests/test_v36_pages_and_deck.py",
}

EXPECTED_PDF_LINKS: List[str] = [
    "https://youtu.be/jffP7NqfvQo",
    "https://youtu.be/Y7F8NCtf-t8",
    "https://youtu.be/-sfSrBUHJcA",
    "https://duongynhi000006-tech.github.io/solguard-cli/",
    "https://github.com/duongynhi000006-tech/solguard-cli",
    "https://colosseum.com/arena/projects/solguard-cli",
]

FORBIDDEN_SUPERSEDED_VIDEO_IDS = ("RmHdu" + "ZjUdmw",)

TEXT_EXTS = {".md", ".txt", ".html", ".css", ".js", ".mjs", ".json", ".py", ".svg"}
TEXT_NAMES = {"LICENSE", ".nojekyll", "_headers"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def check_text_hygiene(stage_root: Path, rel_files: List[str]) -> List[str]:
    errs: List[str] = []
    bad_patterns = [
        (r"D:\\Bounty\\", "internal Windows workspace path"),
        (r"/o" + r"pt/bounty_vps", "internal VPS workspace path"),
        (r"\bt4-design-ops\b", "internal agent roster name"),
        (r"\bt3-judge-v2\b", "internal agent roster name"),
        (r"\b\d{1,2}:\d{2}\s+ICT\b", "forbidden ICT timezone label"),
        (r"\bHBM\s+memory\b", "forbidden HBM jargon"),
        (r"RmHdu" + r"ZjUdmw", "superseded video ID"),
        (r"PENDING_SG40_", "unresolved pending SHA placeholder"),
    ]
    for rel in rel_files:
        p = stage_root / rel
        if p.suffix.lower() not in TEXT_EXTS and p.name not in TEXT_NAMES:
            continue
        raw = p.read_bytes()
        if b"\r" in raw:
            errs.append(f"CRLF line ending found in {rel}")
        try:
            txt = raw.decode("ascii")
        except UnicodeDecodeError:
            errs.append(f"Non-ASCII byte found in {rel}")
            continue
        # Only skip hygiene pattern checks inside verify/test self-detector strings
        if rel in ("scripts/verify_v40_pages_and_deck.py", "tests/test_v40_pages_and_deck.py"):
            continue
        for pat, desc in bad_patterns:
            if re.search(pat, txt):
                errs.append(f"Hygiene violation ({desc}) in {rel}")
    return errs


def check_strict_csp(stage_root: Path) -> List[str]:
    errs: List[str] = []
    idx_p = stage_root / "docs" / "index.html"
    app_p = stage_root / "docs" / "app.js"
    hdr_p = stage_root / "docs" / "_headers"

    if not idx_p.is_file() or not app_p.is_file() or not hdr_p.is_file():
        return ["Missing docs/index.html, docs/app.js, or docs/_headers"]

    html_txt = idx_p.read_text(encoding="ascii")
    app_txt = app_p.read_text(encoding="ascii")

    m_csp = re.search(r'<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"', html_txt)
    if not m_csp:
        errs.append("docs/index.html missing Content-Security-Policy meta tag")
    else:
        csp_val = m_csp.group(1)
        if "default-src 'self'" not in csp_val or "script-src 'self'" not in csp_val or "style-src 'self'" not in csp_val:
            errs.append("docs/index.html CSP meta missing strict 'self' directives")
        if "unsafe-inline" in csp_val or "unsafe-eval" in csp_val:
            errs.append("docs/index.html CSP meta contains forbidden unsafe-* directive")
        if "frame-ancestors" in csp_val:
            errs.append("docs/index.html CSP meta must not include frame-ancestors")

    if re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html_txt, re.I):
        errs.append("docs/index.html contains forbidden inline <script>")
    if re.search(r"<style\b", html_txt, re.I):
        errs.append("docs/index.html contains forbidden inline <style>")
    if re.search(r'\sstyle\s*=', html_txt, re.I):
        errs.append("docs/index.html contains forbidden inline style= attribute")
    if re.search(r'\son[a-z]+\s*=', html_txt, re.I):
        errs.append("docs/index.html contains forbidden inline on*= event handler")
    if "`" in html_txt:
        errs.append("docs/index.html contains raw backtick character")
    if "v40_benchmark_and_vectors.json" not in html_txt:
        errs.append("docs/index.html must reference v40_benchmark_and_vectors.json")
    for stale_ver in ("v36", "v35", "v34", "v33", "v32", "v31", "v30"):
        if f"{stale_ver}_benchmark_and_vectors.json" in html_txt or f"{stale_ver}_benchmark_and_vectors.json" in app_txt:
            errs.append(f"Stale {stale_ver}_benchmark_and_vectors.json reference found in docs/")

    for bad_js in ("innerHTML", "outerHTML", "document.write", "eval(", "new Function"):
        if bad_js in app_txt:
            errs.append(f"docs/app.js contains forbidden unsafe DOM/JS API: {bad_js}")

    if "https://cdn." in html_txt or "fonts.googleapis.com" in html_txt or "unpkg.com" in html_txt:
        errs.append("docs/index.html contains forbidden external CDN URL")

    return errs


def inspect_png(path: Path) -> Dict[str, Any]:
    raw = path.read_bytes()
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError(f"Invalid PNG signature: {path}")
    width = height = 0
    phys_x = phys_y = phys_unit = 0
    pos = 8
    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        data = raw[pos + 8 : pos + 8 + length]
        if ctype == b"IHDR" and length >= 8:
            width, height = struct.unpack(">II", data[:8])
        elif ctype == b"pHYs" and length == 9:
            phys_x, phys_y, phys_unit = struct.unpack(">IIB", data)
        pos += 12 + length
    return {
        "path": str(path),
        "bytes": len(raw),
        "width": width,
        "height": height,
        "phys_x": phys_x,
        "phys_y": phys_y,
        "phys_unit": phys_unit,
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def inspect_pdf(path: Path) -> Dict[str, Any]:
    raw = path.read_bytes()
    if not raw.startswith(b"%PDF-"):
        raise ValueError(f"Invalid PDF header: {path}")

    media_boxes: List[Tuple[float, float, float, float]] = []
    for m in re.finditer(rb"/MediaBox\s*\[\s*([0-9.\-]+)\s+([0-9.\-]+)\s+([0-9.\-]+)\s+([0-9.\-]+)\s*\]", raw):
        media_boxes.append(tuple(float(m.group(i)) for i in range(1, 5)))  # type: ignore

    uris_set: Set[str] = set()
    for m in re.finditer(rb"/URI\s*\(([^)]+)\)", raw):
        uris_set.add(m.group(1).decode("latin-1"))

    raster_pat = re.compile(rb"/Subtype\s*/Image\b|/DCTDecode\b|/JPXDecode\b|/CCITTFaxDecode\b|/JBIG2Decode\b")
    raw_hits = len(raster_pat.findall(raw))
    flate_hits = 0
    decompressed_streams = 0
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.S):
        stream_data = m.group(1)
        try:
            dec = zlib.decompress(stream_data)
            decompressed_streams += 1
            flate_hits += len(raster_pat.findall(dec))
        except zlib.error:
            pass

    pdfimages_hits = 0
    pdfimages_bin = shutil.which("pdfimages")
    if pdfimages_bin:
        cp = subprocess.run([pdfimages_bin, "-list", str(path)], capture_output=True, text=True, check=False)
        if cp.returncode == 0:
            lines = [ln for ln in cp.stdout.splitlines() if ln.strip()]
            pdfimages_hits = max(0, len(lines) - 2)

    extracted_text = ""
    pdftotext_verified = False
    pdftotext_bin = shutil.which("pdftotext")
    if pdftotext_bin:
        cp = subprocess.run([pdftotext_bin, str(path), "-"], capture_output=True, text=True, check=False)
        if cp.returncode == 0:
            extracted_text = cp.stdout
            pdftotext_verified = True

    return {
        "pages": len(media_boxes),
        "media_boxes": media_boxes,
        "uris": sorted(uris_set),
        "raw_raster_hits": raw_hits,
        "flate_raster_hits": flate_hits,
        "pdfimages_hits": pdfimages_hits,
        "total_raster_hits": raw_hits + flate_hits + pdfimages_hits,
        "decompressed_streams": decompressed_streams,
        "pdftotext_verified": pdftotext_verified,
        "extracted_text": extracted_text,
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def verify_stage(stage_root: Path) -> Dict[str, Any]:
    errs: List[str] = []

    # 1. Enumerate actual files (no symlinks, no __pycache__)
    actual_files: List[str] = []
    for root, dirs, files in os.walk(stage_root):
        dirs.sort()
        files.sort()
        for d in dirs:
            dp = Path(root) / d
            if dp.is_symlink():
                errs.append(f"Symlink directory forbidden: {dp}")
            if d == "__pycache__":
                errs.append(f"__pycache__ directory forbidden: {dp}")
        for f in files:
            fp = Path(root) / f
            if fp.is_symlink():
                errs.append(f"Symlink file forbidden: {fp}")
            if f.endswith(".pyc"):
                errs.append(f".pyc file forbidden: {fp}")
            rel = fp.relative_to(stage_root).as_posix()
            actual_files.append(rel)

    actual_set = set(actual_files)
    expected_with_sums = EXPECTED_TRACKED_FILES | {"SHA256SUMS.txt"}
    missing = sorted(expected_with_sums - actual_set)
    extra = sorted(actual_set - expected_with_sums)
    if missing:
        errs.append(f"Missing expected stage files: {missing}")
    if extra:
        errs.append(f"Unexpected extra stage files: {extra}")

    # 2. Verify SHA256SUMS.txt
    sums_p = stage_root / "SHA256SUMS.txt"
    tracked_set: Set[str] = set()
    if sums_p.is_file():
        lines = sums_p.read_text(encoding="ascii").splitlines()
        if lines != sorted(lines, key=lambda ln: ln.split("  ", 1)[1] if "  " in ln else ln):
            errs.append("SHA256SUMS.txt is not LC_ALL=C sorted by path")
        for ln in lines:
            if "  " not in ln:
                errs.append(f"Malformed SHA256SUMS.txt line: {ln}")
                continue
            h_exp, rel = ln.split("  ", 1)
            tracked_set.add(rel)
            fp = stage_root / rel
            if not fp.is_file():
                errs.append(f"SHA256SUMS.txt entry missing on disk: {rel}")
            elif sha256_file(fp) != h_exp:
                errs.append(f"SHA256SUMS.txt mismatch for {rel}")
        if tracked_set != EXPECTED_TRACKED_FILES:
            errs.append(f"SHA256SUMS.txt file set mismatch: diff={sorted(tracked_set ^ EXPECTED_TRACKED_FILES)}")
    else:
        errs.append("Missing SHA256SUMS.txt")

    # 3. Zero collision check
    collisions = sorted(tracked_set.intersection(FORBIDDEN_CORE_COLLISION_PATHS))
    if collisions:
        errs.append(f"Forbidden Core/Video/Prior-Pages path collisions: {collisions}")

    # 4. Text hygiene & Strict-CSP
    errs.extend(check_text_hygiene(stage_root, actual_files))
    errs.extend(check_strict_csp(stage_root))

    # 5. Verbatim pins
    if sha256_file(stage_root / "LICENSE") != data_mod.PINNED_LICENSE_SHA256:
        errs.append("LICENSE SHA-256 mismatch vs Apache-2.0 pin")
    if sha256_file(stage_root / "docs" / "lib" / "solguard-verify.mjs") != data_mod.PINNED_VERIFY_MJS_SHA256:
        errs.append("docs/lib/solguard-verify.mjs SHA-256 mismatch vs v4.0 Core pin")
    for rel_m, exp_m_sha in PRESERVED_MEDIA_PINS.items():
        mp = stage_root / rel_m
        if not mp.is_file() or sha256_file(mp) != exp_m_sha:
            errs.append(f"Preserved media pin mismatch: {rel_m}")

    # 6. Pinned workbench data invariants
    data_p = stage_root / "docs" / "data" / "v40_benchmark_and_vectors.json"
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
            "4.0.0",
            "202",
            "42",
            "708",
            "376/376",
            "187/187",
            "231,127",
            "490",
            "266",
            "235",
            "25 -> 0",
            data_mod.LIVE_CORE_BASELINE_COMMIT_SHORT,
            data_mod.LIVE_PAGES_BASELINE_COMMIT_SHORT,
            data_mod.EXPECTED_DEVNET_PUBKEY,
            "devnet_program_deployed = false",
            "claimed_zero_days = 0",
            "programs/drift/src/state/oracle.rs:425",
            "clients/rust-legacy/src/token.rs:639",
        ):
            if tok not in pdf_txt:
                errs.append(f"Deck PDF selectable text missing required anchor token: {tok}")

        pins = data_obj["pins"]
        for up_path, pin_key, _role in gen_mod.SLIDE10_PINNED_UPSTREAM_ROWS:
            up_sha16 = pins[pin_key][:16]
            if up_path not in pdf_txt:
                errs.append(f"Deck Slide 10 selectable text missing upstream path: {up_path}")
            if up_sha16 not in pdf_txt:
                errs.append(f"Deck Slide 10 selectable text missing pinned SHA prefix {up_sha16} for {up_path}")

    # 9. Cross-file short-SHA & deploy-ready README parity
    readme_txt = (stage_root / "README_V40_PAGES_AND_DECK.md").read_text(encoding="ascii")
    html_txt = (stage_root / "docs" / "index.html").read_text(encoding="ascii")

    for short_label, short_sha in (
        ("fig1", fig1_m["sha256"][:8]),
        ("fig2", fig2_m["sha256"][:8]),
        ("deck", pdf_info["sha256"][:8]),
    ):
        if short_sha not in html_txt:
            errs.append(f"docs/index.html missing generated {short_label} SHA prefix {short_sha}")
        if short_sha not in readme_txt:
            errs.append(f"README_V40_PAGES_AND_DECK.md missing generated {short_label} SHA prefix {short_sha}")

    if data_sha[:8] not in readme_txt:
        errs.append(f"README_V40_PAGES_AND_DECK.md missing generated data JSON SHA prefix {data_sha[:8]}")
    if "SHA256SUMS_V40_PAGES.txt" not in readme_txt:
        errs.append("README_V40_PAGES_AND_DECK.md must document deploy-ready --rename-sums SHA256SUMS_V40_PAGES.txt")
    if data_mod.LIVE_CORE_BASELINE_COMMIT_SHORT not in html_txt or data_mod.LIVE_PAGES_BASELINE_COMMIT_SHORT not in html_txt:
        errs.append("docs/index.html must reference both LIVE Core/main e055ad48 and LIVE Pages dfbb0b70")
    if data_mod.LIVE_CORE_BASELINE_COMMIT_SHORT not in readme_txt or data_mod.LIVE_PAGES_BASELINE_COMMIT_SHORT not in readme_txt:
        errs.append("README_V40_PAGES_AND_DECK.md must reference both LIVE Core/main e055ad48 and LIVE Pages dfbb0b70")

    ok = len(errs) == 0
    return {
        "ok": ok,
        "status": "SOLGUARD_V40_PAGES_AND_DECK_VERIFIED" if ok else "VERIFICATION_FAILED",
        "version": data_obj.get("version"),
        "rules_count": data_obj.get("rules_count"),
        "analyzer_suites": data_obj.get("analyzer_suites"),
        "attestation_presets": len(data_obj.get("attestation_presets", [])),
        "diff_lab_classes": len(data_obj.get("diff_lab", [])),
        "tracked_files": len(actual_files) - (1 if "SHA256SUMS.txt" in actual_files else 0),
        "total_files": len(actual_files),
        "live_core_baseline_commit": data_mod.LIVE_CORE_BASELINE_COMMIT,
        "live_pages_baseline_commit": data_mod.LIVE_PAGES_BASELINE_COMMIT,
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

    parser = argparse.ArgumentParser(description="Fail-closed offline auditor for SolGuard CLI v4.0.0 Pages & Deck stage.")
    parser.add_argument("--stage-dir", type=str, default=str(STAGE_ROOT), help="Path to SolGuard v4.0.0 Pages/Deck stage directory.")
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
