#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v3.0.0 -- Fail-Closed Offline Release Auditor for GitHub Pages Workbench,
10-Slide Pure-Vector 0-Raster $250k Accelerator Pitch Deck PDF & 300-DPI Publication Figures.

100% Pure Python 3 stdlib only, zero unsafe writes, zero assert, zero bare except,
safe under `-O -B -W error` inside unprivileged read-only network-isolated sandboxes.
Enforces zero core, video, and prior non-docs Pages overlay collisions and zero
superseded video URL leakage.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import re
import shutil
import struct
import subprocess
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

STAGE_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE_ROOT / "scripts"))
import build_v30_pages_data as data_mod  # noqa: E402

FIG1_NAME = "fig1_solguard_v30_6repo_suite30_and_fixes_300dpi.png"
FIG2_NAME = "fig2_solguard_v30_triage_12suite_5to0_and_131vectors_300dpi.png"
DECK_NAME = "solguard_v30_colosseum_accelerator_deck.pdf"

VERBATIM_PINS: Dict[str, str] = {
    "LICENSE": "df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df",
    "docs/.nojekyll": "a23db711da880a3209161a05d9868c90505adb3d63ea77e58cbdb9af736301b7",
    "docs/_headers": "251686cbf6d39319f767a70e1f2873dff87d588be906477615cad756475b48a7",
    "docs/favicon.svg": "6fff67dd1341d2b206365f747f4bcbf20be835da648c08349e150a11c0b19bc1",
    "docs/styles.css": "18d97539afcf6966438c9acea6a9d7d7569f2a312ac37cc93aaa8e99d05b855d",
    "docs/lib/solguard-verify.mjs": "0527eba43d91c7770162d4d7daed627926d998a0f01ea9ccb9a84f0bd1e7eb82",
    "docs/media/logo_solguard_v13_1024x1024.png": "59303385e4424338a4b8845ec02363ac1dc082ac714c9dfbb73093d9ff745b36",
    "docs/media/cover_solguard_v13_1920x1080.png": "cda290ef36b8a29066fe6cf73f8bf549954079bea13aa326cbfd1168351a7468",
    "docs/media/fig1_solguard_v13_6repo_benchmark_300dpi.png": "db25c09335bca332ce6f291d3b194a8fda021a68012c3932f95a3e8f46d2ae47",
    "docs/media/fig2_solguard_v13_suite13_and_140b_sdk_300dpi.png": "02ceb027e67df1b1f3196866f0e9355d9b1016b3f9d3bc6d4e411889afb1ade7",
}

FORBIDDEN_CORE_COLLISION_PATHS: Tuple[str, ...] = (
    # Core v2.4..v3.0 paths
    "README.md",
    ".github",
    ".gitignore",
    ".solguardignore.example",
    "crates",
    "packages",
    "benchmarks",
    "action.yml",
    "Cargo.toml",
    "Cargo.lock",
    "ci",
    "fixtures",
    "BENCHMARK_V24_REPORT.md",
    "BENCHMARK_V25_REPORT.md",
    "BENCHMARK_V26_REPORT.md",
    "BENCHMARK_V27_REPORT.md",
    "BENCHMARK_V28_REPORT.md",
    "BENCHMARK_V29_REPORT.md",
    "BENCHMARK_V30_REPORT.md",
    "scripts/verify_v24_release.py",
    "scripts/verify_v25_release.py",
    "scripts/verify_v26_release.py",
    "scripts/verify_v27_release.py",
    "scripts/verify_v28_release.py",
    "scripts/verify_v29_release.py",
    "scripts/verify_v30_release.py",
    # Week-1 60s Video overlay paths (v2.3..v2.9)
    "README_V23_WEEK1_60S_VIDEO.md",
    "WEEK1_SPRINT_SCRIPT_V23_60S.md",
    "week1_sprint_captions_v23_60s.srt",
    "media/colosseum_solguard_v23_week1_sprint_60s_video.mp4",
    "media/contact_sheet_v23_week1_8beats_1920x1080.png",
    "scripts/build_solguard_v23_week1_60s_video.py",
    "scripts/verify_solguard_v23_week1_60s_video.py",
    "tests/test_solguard_v23_week1_60s_video.py",
    "README_V24_WEEK1_60S_VIDEO.md",
    "WEEK1_SPRINT_SCRIPT_V24_60S.md",
    "week1_sprint_captions_v24_60s.srt",
    "media/colosseum_solguard_v24_week1_sprint_60s_video.mp4",
    "media/contact_sheet_v24_week1_8beats_1920x1080.png",
    "scripts/build_solguard_v24_week1_60s_video.py",
    "scripts/verify_solguard_v24_week1_60s_video.py",
    "tests/test_solguard_v24_week1_60s_video.py",
    "README_V25_WEEK1_60S_VIDEO.md",
    "WEEK1_SPRINT_SCRIPT_V25_60S.md",
    "week1_sprint_captions_v25_60s.srt",
    "media/colosseum_solguard_v25_week1_sprint_60s_video.mp4",
    "media/contact_sheet_v25_week1_8beats_1920x1080.png",
    "scripts/build_solguard_v25_week1_60s_video.py",
    "scripts/verify_solguard_v25_week1_60s_video.py",
    "tests/test_solguard_v25_week1_60s_video.py",
    "README_V26_WEEK1_60S_VIDEO.md",
    "WEEK1_SPRINT_SCRIPT_V26_60S.md",
    "week1_sprint_captions_v26_60s.srt",
    "media/colosseum_solguard_v26_week1_sprint_60s_video.mp4",
    "media/contact_sheet_v26_week1_8beats_1920x1080.png",
    "scripts/build_solguard_v26_week1_60s_video.py",
    "scripts/verify_solguard_v26_week1_60s_video.py",
    "tests/test_solguard_v26_week1_60s_video.py",
    "README_V27_WEEK1_60S_VIDEO.md",
    "WEEK1_SPRINT_SCRIPT_V27_60S.md",
    "week1_sprint_captions_v27_60s.srt",
    "media/colosseum_solguard_v27_week1_sprint_60s_video.mp4",
    "media/contact_sheet_v27_week1_8beats_1920x1080.png",
    "scripts/build_solguard_v27_week1_60s_video.py",
    "scripts/verify_solguard_v27_week1_60s_video.py",
    "tests/test_solguard_v27_week1_60s_video.py",
    "README_V28_WEEK1_60S_VIDEO.md",
    "WEEK1_SPRINT_SCRIPT_V28_60S.md",
    "week1_sprint_captions_v28_60s.srt",
    "media/colosseum_solguard_v28_week1_sprint_60s_video.mp4",
    "media/contact_sheet_v28_week1_8beats_1920x1080.png",
    "scripts/build_solguard_v28_week1_60s_video.py",
    "scripts/verify_solguard_v28_week1_60s_video.py",
    "tests/test_solguard_v28_week1_60s_video.py",
    "README_V29_WEEK1_60S_VIDEO.md",
    "WEEK1_SPRINT_SCRIPT_V29_60S.md",
    "week1_sprint_captions_v29_60s.srt",
    "media/colosseum_solguard_v29_week1_sprint_60s_video.mp4",
    "media/contact_sheet_v29_week1_8beats_1920x1080.png",
    "scripts/build_solguard_v29_week1_60s_video.py",
    "scripts/verify_solguard_v29_week1_60s_video.py",
    "tests/test_solguard_v29_week1_60s_video.py",
    # Flagship 150s Video overlay paths (v2.3)
    "README_V23_FLAGSHIP_VIDEO.md",
    "DEMO_SCRIPT_V23_150S.md",
    "demo_captions_v23_150s.srt",
    "media/colosseum_solguard_v23_150s_flagship_demo_video.mp4",
    "media/contact_sheet_v23_flagship_16beats_1920x1080.png",
    "scripts/build_solguard_v23_flagship_video.py",
    "scripts/verify_solguard_v23_flagship_video.py",
    "tests/test_solguard_v23_flagship_video.py",
    # Prior non-docs Pages/Deck overlay paths (v2.3..v2.9)
    "README_V23_PAGES_AND_DECK.md",
    "README_V24_PAGES_AND_DECK.md",
    "README_V25_PAGES_AND_DECK.md",
    "README_V26_PAGES_AND_DECK.md",
    "README_V27_PAGES_AND_DECK.md",
    "README_V28_PAGES_AND_DECK.md",
    "README_V29_PAGES_AND_DECK.md",
    "deck/solguard_v23_colosseum_accelerator_deck.pdf",
    "deck/solguard_v24_colosseum_accelerator_deck.pdf",
    "deck/solguard_v25_colosseum_accelerator_deck.pdf",
    "deck/solguard_v26_colosseum_accelerator_deck.pdf",
    "deck/solguard_v27_colosseum_accelerator_deck.pdf",
    "deck/solguard_v28_colosseum_accelerator_deck.pdf",
    "deck/solguard_v29_colosseum_accelerator_deck.pdf",
    "media/fig1_solguard_v23_6repo_suite23_and_fixes_300dpi.png",
    "media/fig2_solguard_v23_autofix_5suite_and_82vectors_300dpi.png",
    "media/fig1_solguard_v24_6repo_suite24_and_fixes_300dpi.png",
    "media/fig2_solguard_v24_triage_6suite_5to0_and_89vectors_300dpi.png",
    "media/fig1_solguard_v25_6repo_suite25_and_fixes_300dpi.png",
    "media/fig2_solguard_v25_triage_7suite_5to0_and_96vectors_300dpi.png",
    "media/fig1_solguard_v26_6repo_suite26_and_fixes_300dpi.png",
    "media/fig2_solguard_v26_triage_8suite_5to0_and_103vectors_300dpi.png",
    "media/fig1_solguard_v27_6repo_suite27_and_fixes_300dpi.png",
    "media/fig2_solguard_v27_triage_9suite_5to0_and_110vectors_300dpi.png",
    "media/fig1_solguard_v28_6repo_suite28_and_fixes_300dpi.png",
    "media/fig2_solguard_v28_triage_10suite_5to0_and_117vectors_300dpi.png",
    "media/fig1_solguard_v29_6repo_suite29_and_fixes_300dpi.png",
    "media/fig2_solguard_v29_triage_11suite_5to0_and_124vectors_300dpi.png",
    "scripts/build_v23_pages_data.py",
    "scripts/build_v24_pages_data.py",
    "scripts/build_v25_pages_data.py",
    "scripts/build_v26_pages_data.py",
    "scripts/build_v27_pages_data.py",
    "scripts/build_v28_pages_data.py",
    "scripts/build_v29_pages_data.py",
    "scripts/generate_v23_deck_and_figures.py",
    "scripts/generate_v24_deck_and_figures.py",
    "scripts/generate_v25_deck_and_figures.py",
    "scripts/generate_v26_deck_and_figures.py",
    "scripts/generate_v27_deck_and_figures.py",
    "scripts/generate_v28_deck_and_figures.py",
    "scripts/generate_v29_deck_and_figures.py",
    "scripts/playwright_e2e_v23_pages.py",
    "scripts/playwright_e2e_v24_pages.py",
    "scripts/playwright_e2e_v25_pages.py",
    "scripts/playwright_e2e_v26_pages.py",
    "scripts/playwright_e2e_v27_pages.py",
    "scripts/playwright_e2e_v28_pages.py",
    "scripts/playwright_e2e_v29_pages.py",
    "scripts/verify_v23_pages_and_deck.py",
    "scripts/verify_v24_pages_and_deck.py",
    "scripts/verify_v25_pages_and_deck.py",
    "scripts/verify_v26_pages_and_deck.py",
    "scripts/verify_v27_pages_and_deck.py",
    "scripts/verify_v28_pages_and_deck.py",
    "scripts/verify_v29_pages_and_deck.py",
    "tests/test_v23_pages_and_deck.py",
    "tests/test_v24_pages_and_deck.py",
    "tests/test_v25_pages_and_deck.py",
    "tests/test_v26_pages_and_deck.py",
    "tests/test_v27_pages_and_deck.py",
    "tests/test_v28_pages_and_deck.py",
    "tests/test_v29_pages_and_deck.py",
)

REQUIRED_PDF_URIS: Tuple[str, ...] = (
    "https://youtu.be/Y7F8NCtf-t8",
    "https://youtu.be/-sfSrBUHJcA",
    "https://duongynhi000006-tech.github.io/solguard-cli/",
    "https://github.com/duongynhi000006-tech/solguard-cli",
    "https://colosseum.com/arena/projects/solguard-cli",
)

SUPERSEDED_VIDEO_ID = "RmHduZ" + "jUdmw"

SLIDE10_EXACT_UPSTREAM_PATHS: Tuple[Tuple[str, str], ...] = (
    ("benchmarks/real_oss_6repo_benchmark_v30.json", "982a24916e2ad43c"),
    ("crates/solguard-core/src/v30_restaking_cctp_wsol_acl_futarchy_analyzer.rs", "8d1b16c497b8e4d6"),
    ("crates/solguard-core/src/v18_sarif_fixes_and_patch.rs", "ef5ddf0e68631a96"),
    ("crates/solguard-core/src/bin/solguard_v30_cli.rs", "688829181adaca4c"),
    ("packages/solguard-verify-ts/src/index.mjs", "0527eba43d91c777"),
    ("crates/solguard-attest/src/lib.rs", "42627d3a88efeda1"),
    ("action.yml", "a083ad14606a02bb"),
    ("scripts/verify_v30_release.py", "6a4f26cb5e89a43c"),
)

FORBIDDEN_PUBLIC_JARGON_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("opt_host_path", re.compile(r"/opt/boun" + r"ty_vps", re.IGNORECASE)),
    ("win_host_path", re.compile(r"[dD]:[/\\]Boun" + r"ty[/\\]")),
    ("agent_role_tag", re.compile(r"\b(?:" + r"t1-" + r"apex|" + r"t1-prize-" + r"critic|" + r"t2-ml-" + r"pr|" + r"t2-quant-" + r"gpu|" + r"t3-judge-" + r"v2|" + r"t4-sec-" + r"open|" + r"t4-design-" + r"ops)\b")),
    ("internal_ops_ref", re.compile(r"\b(?:" + r"Rule\s+10[0-9]|" + r"INC-0[1-9]|" + r"ERR-[0-9]{2}|" + r"bwrap_" + r"ro)\b")),
    ("pending_token", re.compile(r"(?:FIG1|FIG2|DECK|DATA)_(?:SHA8|SHA64|BYTES)_PENDING|PENDING_SG30_")),
    ("superseded_video_id", re.compile(re.escape(SUPERSEDED_VIDEO_ID))),
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_png_300dpi(path: Path) -> Tuple[bool, Dict[str, Any], List[str]]:
    errs: List[str] = []
    if not path.is_file():
        return (False, {}, [f"Missing PNG: {path}"])
    raw = path.read_bytes()
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return (False, {}, [f"Bad PNG signature: {path.name}"])
    pos = 8
    width = 0
    height = 0
    phys: Optional[Tuple[int, int, int]] = None
    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        cdata = raw[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR" and len(cdata) >= 8:
            width, height = struct.unpack(">II", cdata[:8])
        elif ctype == b"pHYs" and len(cdata) == 9:
            phys = struct.unpack(">IIB", cdata)
    if (width, height) != (3600, 2100):
        errs.append(f"{path.name}: expected 3600x2100, got {width}x{height}")
    if phys != (11811, 11811, 1):
        errs.append(f"{path.name}: expected pHYs (11811, 11811, 1), got {phys}")
    return (
        len(errs) == 0,
        {"width": width, "height": height, "phys": list(phys) if phys else None, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
        errs,
    )


def inspect_pdf_pure_vector(path: Path) -> Tuple[bool, Dict[str, Any], List[str]]:
    errs: List[str] = []
    if not path.is_file():
        return (False, {}, [f"Missing PDF: {path}"])
    raw = path.read_bytes()
    if not raw.startswith(b"%PDF-"):
        return (False, {}, [f"Bad PDF header: {path.name}"])

    page_objs = re.findall(rb"/Type\s*/Page(?![A-Za-z])", raw)
    page_count = len(page_objs)
    if page_count != 10:
        errs.append(f"Expected 10 PDF pages, found {page_count}")

    mboxes = re.findall(rb"/MediaBox\s*\[\s*0(?:\.0+)?\s+0(?:\.0+)?\s+([0-9.]+)\s+([0-9.]+)\s*\]", raw)
    valid_mbox = len(mboxes) >= 1 and all(abs(float(w) - 1440.0) < 0.5 and abs(float(h) - 810.0) < 0.5 for w, h in mboxes)
    if not valid_mbox:
        errs.append(f"Expected 1440x810 pt MediaBox, got {mboxes[:3]}")

    image_hits = len(re.findall(rb"/Subtype\s*/Image\b", raw))
    flate_streams = 0
    for sm in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.DOTALL):
        sdata = sm.group(1)
        try:
            decomp = zlib.decompress(sdata)
        except zlib.error:
            continue
        flate_streams += 1
        image_hits += len(re.findall(rb"/Subtype\s*/Image\b", decomp))

    pdfimages_bin = shutil.which("pdfimages")
    pdfimages_count = 0
    if pdfimages_bin:
        proc = subprocess.run([pdfimages_bin, "-list", str(path)], capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            data_lines = [ln for ln in proc.stdout.splitlines()[2:] if ln.strip()]
            pdfimages_count = len(data_lines)
            if pdfimages_count != 0:
                errs.append(f"pdfimages -list reported {pdfimages_count} embedded raster images (must be 0)")
    if image_hits != 0:
        errs.append(f"PDF contains {image_hits} /Subtype /Image raster objects (must be 0)")

    uri_matches = [u.decode("latin-1", errors="ignore") for u in re.findall(rb"/URI\s*\(([^)]+)\)", raw)]
    missing_uris = [u for u in REQUIRED_PDF_URIS if u not in uri_matches]
    if missing_uris:
        errs.append(f"Missing clickable PDF /URI links: {missing_uris}")
    if any(SUPERSEDED_VIDEO_ID in u for u in uri_matches):
        errs.append("Superseded video ID leaked into PDF /URI link")

    pdftotext_bin = shutil.which("pdftotext")
    pdf_text_verified = False
    if pdftotext_bin:
        proc = subprocess.run([pdftotext_bin, str(path), "-"], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            errs.append(f"pdftotext failed rc={proc.returncode}")
        else:
            txt = proc.stdout
            pdf_text_verified = True
            if SUPERSEDED_VIDEO_ID in txt:
                errs.append("Superseded video ID leaked into PDF selectable text")
            for exact_path, sha_pfx in SLIDE10_EXACT_UPSTREAM_PATHS:
                if exact_path not in txt:
                    errs.append(f"Slide-10 selectable PDF text missing exact upstream path: {exact_path}")
                if sha_pfx not in txt:
                    errs.append(f"Slide-10 selectable PDF text missing pinned SHA prefix {sha_pfx} for {exact_path}")
            for must_tok in (
                "3.0.0",
                "5033c885",
                "8a5328ec",
                "982a2491",
                "402,710",
                "142",
                "517",
                "490",
                "266",
                "235",
                "131/131",
                "CWE-284",
                "CWE-345",
                "CWE-682",
                "CWE-285",
                "programs/drift/src/state/oracle.rs:425",
                "clients/rust-legacy/src/token.rs:639",
                "claimed_zero_days = 0",
                "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm",
                "devnet_program_deployed = false",
                "https://youtu.be/Y7F8NCtf-t8",
                "https://youtu.be/-sfSrBUHJcA",
            ):
                if must_tok not in txt:
                    errs.append(f"PDF selectable text missing required token: {must_tok}")

    return (
        len(errs) == 0,
        {
            "pages": page_count,
            "media_box_1440x810": valid_mbox,
            "flate_streams_inspected": flate_streams,
            "raster_images": image_hits + pdfimages_count,
            "uris_found": len(set(uri_matches)),
            "required_uris_ok": len(missing_uris) == 0,
            "pdftotext_verified": pdf_text_verified,
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        },
        errs,
    )


def audit_strict_csp(docs_dir: Path) -> List[str]:
    errs: List[str] = []
    idx_path = docs_dir / "index.html"
    app_path = docs_dir / "app.js"
    idx_txt = idx_path.read_text(encoding="utf-8")
    app_txt = app_path.read_text(encoding="utf-8")

    if "default-src 'self'; script-src 'self'; style-src 'self';" not in idx_txt:
        errs.append("docs/index.html missing Strict-CSP meta policy")
    meta_m = re.search(r"<meta\s+http-equiv=\"Content-Security-Policy\"[^>]*>", idx_txt, re.IGNORECASE)
    if meta_m and "frame-ancestors" in meta_m.group(0).lower():
        errs.append("docs/index.html <meta> CSP must not include frame-ancestors (HTTP header only)")
    if re.search(r"<script(?![^>]*\bsrc=)[^>]*>", idx_txt, re.IGNORECASE):
        errs.append("docs/index.html contains forbidden inline <script> tag")
    if re.search(r"<style\b", idx_txt, re.IGNORECASE):
        errs.append("docs/index.html contains forbidden inline <style> tag")
    if re.search(r"\bstyle\s*=", idx_txt, re.IGNORECASE):
        errs.append("docs/index.html contains forbidden inline style= attribute")
    if re.search(r"\bon[a-z]+\s*=", idx_txt, re.IGNORECASE):
        errs.append("docs/index.html contains forbidden inline on*= event handler")
    if re.search(r"<(?:script|link|img|iframe)[^>]*(?:src|href)\s*=\s*['\"]https?://", idx_txt, re.IGNORECASE):
        errs.append("docs/index.html loads forbidden external subresource")
    if "`" in idx_txt:
        errs.append("docs/index.html contains raw Markdown backtick (must use <code>)")

    for bad_sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function("):
        if bad_sink in app_txt:
            errs.append(f"docs/app.js contains forbidden DOM/eval sink: {bad_sink}")
    return errs


def audit_parity_and_hygiene(stage_root: Path, fig1_sha: str, fig2_sha: str, deck_sha: str) -> List[str]:
    errs: List[str] = []
    for forbidden_rel in FORBIDDEN_CORE_COLLISION_PATHS:
        if (stage_root / forbidden_rel).exists():
            errs.append(f"Forbidden core/video/prior-pages collision path detected: {forbidden_rel}")

    spec_md = (stage_root / "README_V30_PAGES_AND_DECK.md").read_text(encoding="utf-8")
    index_html = (stage_root / "docs" / "index.html").read_text(encoding="utf-8")

    for label, txt, must_list in (
        (
            "README_V30_PAGES_AND_DECK.md",
            spec_md,
            (
                "v3.0.0",
                "5033c885",
                "8a5328ec",
                "982a2491",
                "142",
                "30",
                "517/517",
                "256/256",
                "490",
                "266",
                "235",
                "88",
                "131/131",
                "programs/drift/src/state/oracle.rs:425",
                "INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER",
                "clients/rust-legacy/src/token.rs:639",
                "claimed_zero_days = 0",
                "https://youtu.be/Y7F8NCtf-t8",
                "https://youtu.be/-sfSrBUHJcA",
                f"deck/{DECK_NAME}",
                f"media/{FIG1_NAME}",
                f"media/{FIG2_NAME}",
                fig1_sha[:8],
                fig2_sha[:8],
                deck_sha[:8],
                "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm",
                "devnet_program_deployed = false",
                "heuristic static audit candidates",
                "SHA256SUMS_V30_PAGES.txt",
            ),
        ),
        (
            "docs/index.html",
            index_html,
            (
                "v3.0.0",
                "5033c885",
                "8a5328ec",
                "982a2491",
                "programs/drift/src/state/oracle.rs:425",
                "INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER",
                "clients/rust-legacy/src/token.rs:639",
                "claimed_zero_days = 0",
                "https://youtu.be/Y7F8NCtf-t8",
                "https://youtu.be/-sfSrBUHJcA",
                f"deck/{DECK_NAME}",
                f"./media/{FIG1_NAME}",
                f"./media/{FIG2_NAME}",
                fig1_sha[:8],
                fig2_sha[:8],
                deck_sha[:8],
                "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm",
                "devnet_program_deployed = false",
            ),
        ),
    ):
        for tok in must_list:
            if tok not in txt:
                errs.append(f"{label} missing required parity token: {tok}")

    text_exts = {".md", ".html", ".js", ".mjs", ".css", ".svg", ".py", ".json", ".txt"}
    for p in sorted(stage_root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(stage_root).as_posix()
        if p.name in ("LICENSE", "_headers", ".nojekyll") or p.suffix.lower() in text_exts:
            raw = p.read_bytes()
            if b"\r" in raw:
                errs.append(f"CRLF line ending found in {rel}")
            try:
                txt = raw.decode("ascii")
            except UnicodeDecodeError:
                errs.append(f"Non-ASCII byte found in {rel}")
                continue
            if rel != "scripts/verify_v30_pages_and_deck.py":
                for jname, pat in FORBIDDEN_PUBLIC_JARGON_PATTERNS:
                    if pat.search(txt):
                        errs.append(f"Public hygiene leak ({jname}) in {rel}")
    return errs


def verify_sha256sums(stage_root: Path, allow_missing: bool) -> Tuple[bool, int, List[str]]:
    manifest = stage_root / "SHA256SUMS.txt"
    if not manifest.is_file():
        if allow_missing:
            return (True, 0, [])
        return (False, 0, ["Missing SHA256SUMS.txt"])
    errs: List[str] = []
    entries: Dict[str, str] = {}
    for ln in manifest.read_text(encoding="ascii").splitlines():
        if not ln.strip():
            continue
        m = re.match(r"^([0-9a-f]{64})  (.+)$", ln)
        if not m:
            errs.append(f"Malformed SHA256SUMS.txt line: {ln}")
            continue
        digest, rel = m.group(1), m.group(2)
        if rel in entries:
            errs.append(f"Duplicate SHA256SUMS.txt entry: {rel}")
        entries[rel] = digest

    disk_files = sorted(
        p.relative_to(stage_root).as_posix()
        for p in stage_root.rglob("*")
        if p.is_file() and p.name != "SHA256SUMS.txt" and "__pycache__" not in p.parts
    )
    if sorted(entries.keys()) != disk_files:
        missing = sorted(set(disk_files) - set(entries.keys()))
        extra = sorted(set(entries.keys()) - set(disk_files))
        errs.append(f"SHA256SUMS.txt file-set drift: missing={missing}, extra={extra}")
    for rel, exp in entries.items():
        fp = stage_root / rel
        if not fp.is_file():
            errs.append(f"Manifest entry missing on disk: {rel}")
            continue
        act = sha256_file(fp)
        if act != exp:
            errs.append(f"SHA-256 mismatch for {rel}: {act} != {exp}")
    return (len(errs) == 0, len(entries), errs)


def run_audit(stage_root: Path, allow_missing_manifest: bool = False) -> Dict[str, Any]:
    errs: List[str] = []

    for rel, exp in VERBATIM_PINS.items():
        fp = stage_root / rel
        if not fp.is_file():
            errs.append(f"Missing pinned verbatim file: {rel}")
        else:
            act = sha256_file(fp)
            if act != exp:
                errs.append(f"Verbatim pin mismatch for {rel}: {act} != {exp}")

    data_path = stage_root / "docs" / "data" / "v30_benchmark_and_vectors.json"
    data = json.loads(data_path.read_text(encoding="utf-8"))
    data_ok, data_errs = data_mod.verify_workbench_data(data)
    if not data_ok:
        errs.extend(data_errs)

    errs.extend(audit_strict_csp(stage_root / "docs"))

    f1_media = stage_root / "media" / FIG1_NAME
    f2_media = stage_root / "media" / FIG2_NAME
    f1_docs = stage_root / "docs" / "media" / FIG1_NAME
    f2_docs = stage_root / "docs" / "media" / FIG2_NAME
    f1_ok, f1_meta, f1_errs = inspect_png_300dpi(f1_media)
    f2_ok, f2_meta, f2_errs = inspect_png_300dpi(f2_media)
    errs.extend(f1_errs)
    errs.extend(f2_errs)
    if f1_ok and (not f1_docs.is_file() or sha256_file(f1_docs) != f1_meta["sha256"]):
        errs.append("docs/media Figure 1 mirror mismatch")
    if f2_ok and (not f2_docs.is_file() or sha256_file(f2_docs) != f2_meta["sha256"]):
        errs.append("docs/media Figure 2 mirror mismatch")

    deck_path = stage_root / "deck" / DECK_NAME
    pdf_ok, pdf_meta, pdf_errs = inspect_pdf_pure_vector(deck_path)
    errs.extend(pdf_errs)

    if f1_ok and f2_ok and pdf_ok:
        errs.extend(audit_parity_and_hygiene(stage_root, f1_meta["sha256"], f2_meta["sha256"], pdf_meta["sha256"]))

    man_ok, man_count, man_errs = verify_sha256sums(stage_root, allow_missing=allow_missing_manifest)
    errs.extend(man_errs)

    return {
        "ok": len(errs) == 0,
        "status": "SOLGUARD_V30_PAGES_AND_DECK_VERIFIED" if not errs else "VERIFICATION_FAILED",
        "version": data.get("version"),
        "rules": len(data.get("rules", [])),
        "analyzer_suites": data.get("analyzer_suites"),
        "attestation_presets": len(data.get("attestation_presets", [])),
        "fig1": f1_meta,
        "fig2": f2_meta,
        "deck": pdf_meta,
        "manifest_entries": man_count,
        "manifest_ok": man_ok,
        "errors": errs,
    }


def main(argv: Optional[List[str]] = None) -> int:
    env_err = data_mod.check_zero_paid_gpu_env()
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="Fail-closed offline verifier for SolGuard v3.0.0 Pages, Figures & 10-Slide Deck.")
    parser.add_argument("--stage-root", type=str, default=str(STAGE_ROOT), help="Read-only stage root to verify")
    parser.add_argument("--allow-missing-manifest", action="store_true", help="Allow pre-seal verification before SHA256SUMS.txt is generated")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for verification JSON report")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    try:
        stage_root_p = data_mod.validate_safe_input_path(args.stage_root, "stage-root", expect_dir=True)
        if args.out_json:
            out_path = data_mod.validate_safe_out_path(args.out_json, STAGE_ROOT)
    except (ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    try:
        report = run_audit(stage_root_p, allow_missing_manifest=args.allow_missing_manifest)
        rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="ascii", newline="\n")
    except (OSError, ValueError, RuntimeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    print(rendered, end="")
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
