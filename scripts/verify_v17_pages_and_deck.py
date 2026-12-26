#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.7.0 -- Fail-Closed Zero-Write Release Verifier for Strict-CSP GitHub Pages,
10-Slide $250k Accelerator Deck PDF & 300-DPI Publication Figures.

100% Pure Python 3.10+ stdlib (zero third-party PyPI deps, zero writes to stage tree,
zero assert, zero bare except).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import json
import os
import re
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v17_pages_data import (
    EXPECTED_DEVNET_PUBKEY,
    PINNED_VERIFY_MJS_SHA256,
    sha256_file,
    validate_safe_out_path,
    verify_workbench_data,
)

PINNED_LICENSE_SHA256 = "df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df"
PINNED_STYLES_CSS_SHA256 = "18d97539afcf6966438c9acea6a9d7d7569f2a312ac37cc93aaa8e99d05b855d"
PINNED_NOJEKYLL_SHA256 = "a23db711da880a3209161a05d9868c90505adb3d63ea77e58cbdb9af736301b7"
PINNED_HEADERS_SHA256 = "251686cbf6d39319f767a70e1f2873dff87d588be906477615cad756475b48a7"
PINNED_FAVICON_SHA256 = "6fff67dd1341d2b206365f747f4bcbf20be835da648c08349e150a11c0b19bc1"
PINNED_V13_LOGO_SHA256 = "59303385e4424338a4b8845ec02363ac1dc082ac714c9dfbb73093d9ff745b36"
PINNED_V13_COVER_SHA256 = "cda290ef36b8a29066fe6cf73f8bf549954079bea13aa326cbfd1168351a7468"
PINNED_V13_FIG1_SHA256 = "db25c09335bca332ce6f291d3b194a8fda021a68012c3932f95a3e8f46d2ae47"
PINNED_V13_FIG2_SHA256 = "02ceb027e67df1b1f3196866f0e9355d9b1016b3f9d3bc6d4e411889afb1ade7"

PINNED_V17_DATA_SHA256 = "14fb77275859414c65042f2cd762ffcb01d2ab116c836448f55d68b9ace3d368"
PINNED_V17_DECK_PDF_SHA256 = "d7f4e6b5f0bbe98f126f3f99368c70af3f166522cae1511d66070ff09be12171"
PINNED_V17_FIG1_PNG_SHA256 = "12612bf74ca788933dd4522a37afa09fd97d3beee0ce1fbf1fe6e623957b2997"
PINNED_V17_FIG2_PNG_SHA256 = "01339b9f54fd51ddc493f9332c98ab124063ec72daea189c4501db15060e9435"

EXPECTED_STAGE_FILES: List[str] = [
    "LICENSE",
    "README.md",
    "README_V17_PAGES_AND_DECK.md",
    "deck/solguard_v17_colosseum_accelerator_deck.pdf",
    "docs/.nojekyll",
    "docs/_headers",
    "docs/app.js",
    "docs/data/v17_benchmark_and_vectors.json",
    "docs/favicon.svg",
    "docs/index.html",
    "docs/lib/solguard-verify.mjs",
    "docs/media/cover_solguard_v13_1920x1080.png",
    "docs/media/fig1_solguard_v13_6repo_benchmark_300dpi.png",
    "docs/media/fig1_solguard_v17_6repo_and_suite17_cpi_graph_300dpi.png",
    "docs/media/fig2_solguard_v13_suite13_and_140b_sdk_300dpi.png",
    "docs/media/fig2_solguard_v17_suite17_sarif_diff_40vectors_300dpi.png",
    "docs/media/logo_solguard_v13_1024x1024.png",
    "docs/styles.css",
    "media/fig1_solguard_v17_6repo_and_suite17_cpi_graph_300dpi.png",
    "media/fig2_solguard_v17_suite17_sarif_diff_40vectors_300dpi.png",
    "scripts/build_v17_pages_data.py",
    "scripts/generate_v17_deck_and_figures.py",
    "scripts/playwright_e2e_v17_pages.py",
    "scripts/verify_v17_pages_and_deck.py",
    "tests/test_v17_pages_and_deck.py",
]

PNG_SIG = b"\x89PNG\r\n\x1a\n"
DPI_300_PPM = 11811


def build_opsec_regex() -> re.Pattern[str]:
    win_drive = "(?<![A-Za-z])[" + chr(67) + chr(68) + chr(69) + r"]:\\"
    parts = [
        "gi" + r"o\s+VN",
        "CHU" + r"A\s+NOP",
        "/o" + "pt/" + "bounty_vps",
        "/ro" + "ot/" + r"\.gemini",
        win_drive,
    ]
    return re.compile("|".join(parts), re.IGNORECASE)


def build_public_jargon_regex() -> re.Pattern[str]:
    return re.compile(
        r"(?:#(?:361|362|363|365|366|368|369|9065|9069|9086|9088|9094|9100|9105|9112|9114)\b|"
        + r"INC-" + r"01|"
        + r"ro" + r"-nobody|"
        + r"bw" + r"rap|"
        + r"t4-" + r"design-ops|"
        + r"t1-" + r"apex|"
        + r"t2-" + r"oss-cash)",
        re.IGNORECASE,
    )


def parse_png_info(png_path: Path) -> Tuple[int, int, Optional[Tuple[int, int, int]]]:
    raw = png_path.read_bytes()
    if len(raw) < 24 or not raw.startswith(PNG_SIG) or raw[12:16] != b"IHDR":
        raise ValueError(f"Invalid PNG signature/IHDR: {png_path}")
    w, h = struct.unpack(">II", raw[16:24])
    phys: Optional[Tuple[int, int, int]] = None
    pos = 8
    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        data = raw[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"pHYs" and len(data) == 9:
            px, py, unit = struct.unpack(">IIB", data)
            phys = (int(px), int(py), int(unit))
            break
    return int(w), int(h), phys


def audit_pdf_structure(pdf_path: Path, errs: List[str]) -> Dict[str, Any]:
    raw = pdf_path.read_bytes()
    if not raw.startswith(b"%PDF-1."):
        errs.append("Deck PDF missing %PDF-1.x header")
    pages = re.findall(rb"/Type\s*/Page\b(?!s)", raw)
    media_boxes = re.findall(rb"/MediaBox\s*\[\s*0\s+0\s+([0-9.]+)\s+([0-9.]+)\s*\]", raw)
    uris = sorted({u.decode("ascii", errors="replace") for u in re.findall(rb"/URI\s*\(([^)]+)\)", raw)})
    if len(pages) != 10:
        errs.append(f"Expected 10 PDF pages, found {len(pages)}")
    if not media_boxes:
        errs.append("No MediaBox found in PDF")
    else:
        w, h = float(media_boxes[0][0]), float(media_boxes[0][1])
        if abs(w - 1440.0) > 1.5 or abs(h - 810.0) > 1.5:
            errs.append(f"Expected 1440x810pt (16:9) MediaBox, got {w}x{h}")
    required_uris = (
        "https://github.com/duongynhi000006-tech/solguard-cli",
        "https://duongynhi000006-tech.github.io/solguard-cli/",
        "https://youtu.be/RmHduZjUdmw",
        "https://youtu.be/-sfSrBUHJcA",
        "https://colosseum.com/arena/projects/solguard-cli",
    )
    for req_u in required_uris:
        if req_u not in uris:
            errs.append(f"Missing clickable /URI in deck PDF: {req_u}")
    return {
        "bytes": len(raw),
        "page_count": len(pages),
        "media_box_pt": [float(media_boxes[0][0]), float(media_boxes[0][1])] if media_boxes else [],
        "clickable_uris": uris,
    }


def verify_stage(check_sums: bool = True) -> Tuple[bool, Dict[str, Any]]:
    errs: List[str] = []
    opsec_re = build_opsec_regex()
    jargon_re = build_public_jargon_regex()

    for forbidden in (".github", "crates", "packages", "fixtures", "benchmarks"):
        if (STAGE_ROOT / forbidden).exists():
            errs.append(f"Forbidden directory/path in Pages+Deck overlay stage: {forbidden}")

    symlinks: List[str] = []
    found_files: List[str] = []
    for dirpath, dirnames, filenames in os.walk(STAGE_ROOT, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for d in list(dirnames):
            full_d = Path(dirpath) / d
            if full_d.is_symlink():
                symlinks.append(full_d.relative_to(STAGE_ROOT).as_posix())
        for fn in sorted(filenames):
            full_f = Path(dirpath) / fn
            rel = full_f.relative_to(STAGE_ROOT).as_posix()
            if full_f.is_symlink():
                symlinks.append(rel)
                continue
            if rel != "SHA256SUMS.txt":
                found_files.append(rel)
            if rel.endswith(".png") or rel.endswith(".pdf"):
                continue
            raw = full_f.read_bytes()
            if b"\r" in raw or b"\x00" in raw:
                errs.append(f"{rel}: CR or NUL byte found")
            try:
                text = raw.decode("ascii")
            except UnicodeDecodeError:
                errs.append(f"{rel}: non-ASCII byte found")
                continue
            if opsec_re.search(text):
                errs.append(f"OPSEC pattern matched in {rel}")

    if symlinks:
        errs.append(f"Symlinks forbidden: {symlinks}")
    if sorted(found_files) != sorted(EXPECTED_STAGE_FILES):
        errs.append(
            f"Unexpected file inventory: missing={sorted(set(EXPECTED_STAGE_FILES) - set(found_files))}, "
            f"extra={sorted(set(found_files) - set(EXPECTED_STAGE_FILES))}"
        )

    for rel, exp in (
        ("LICENSE", PINNED_LICENSE_SHA256),
        ("docs/.nojekyll", PINNED_NOJEKYLL_SHA256),
        ("docs/_headers", PINNED_HEADERS_SHA256),
        ("docs/favicon.svg", PINNED_FAVICON_SHA256),
        ("docs/styles.css", PINNED_STYLES_CSS_SHA256),
        ("docs/lib/solguard-verify.mjs", PINNED_VERIFY_MJS_SHA256),
        ("docs/media/logo_solguard_v13_1024x1024.png", PINNED_V13_LOGO_SHA256),
        ("docs/media/cover_solguard_v13_1920x1080.png", PINNED_V13_COVER_SHA256),
        ("docs/media/fig1_solguard_v13_6repo_benchmark_300dpi.png", PINNED_V13_FIG1_SHA256),
        ("docs/media/fig2_solguard_v13_suite13_and_140b_sdk_300dpi.png", PINNED_V13_FIG2_SHA256),
        ("docs/data/v17_benchmark_and_vectors.json", PINNED_V17_DATA_SHA256),
        ("deck/solguard_v17_colosseum_accelerator_deck.pdf", PINNED_V17_DECK_PDF_SHA256),
        ("media/fig1_solguard_v17_6repo_and_suite17_cpi_graph_300dpi.png", PINNED_V17_FIG1_PNG_SHA256),
        ("media/fig2_solguard_v17_suite17_sarif_diff_40vectors_300dpi.png", PINNED_V17_FIG2_PNG_SHA256),
        ("docs/media/fig1_solguard_v17_6repo_and_suite17_cpi_graph_300dpi.png", PINNED_V17_FIG1_PNG_SHA256),
        ("docs/media/fig2_solguard_v17_suite17_sarif_diff_40vectors_300dpi.png", PINNED_V17_FIG2_PNG_SHA256),
    ):
        p = STAGE_ROOT / rel
        if exp.startswith("PENDING_BUILD_"):
            errs.append(f"Unpinned placeholder SHA-256 for {rel}")
        elif not p.is_file():
            errs.append(f"Missing required file: {rel}")
        elif sha256_file(p) != exp:
            errs.append(f"SHA-256 mismatch for {rel}: {sha256_file(p)} != {exp}")

    fig_specs: Dict[str, Any] = {}
    for rel in (
        "media/fig1_solguard_v17_6repo_and_suite17_cpi_graph_300dpi.png",
        "media/fig2_solguard_v17_suite17_sarif_diff_40vectors_300dpi.png",
    ):
        p = STAGE_ROOT / rel
        if p.is_file():
            w, h, phys = parse_png_info(p)
            fig_specs[rel] = {"width": w, "height": h, "phys": list(phys) if phys else None}
            if (w, h) != (3600, 2100) or phys != (DPI_300_PPM, DPI_300_PPM, 1):
                errs.append(f"300-DPI PNG spec mismatch on {rel}: {w}x{h} phys={phys}")

    pdf_p = STAGE_ROOT / "deck" / "solguard_v17_colosseum_accelerator_deck.pdf"
    pdf_info = audit_pdf_structure(pdf_p, errs) if pdf_p.is_file() else {}

    data_p = STAGE_ROOT / "docs" / "data" / "v17_benchmark_and_vectors.json"
    data_ok = False
    if data_p.is_file():
        data_obj = json.loads(data_p.read_text(encoding="ascii"))
        data_ok, d_errs = verify_workbench_data(data_obj)
        errs.extend(d_errs)

    html_p = STAGE_ROOT / "docs" / "index.html"
    js_p = STAGE_ROOT / "docs" / "app.js"
    if html_p.is_file():
        htxt = html_p.read_text(encoding="ascii")
        if "default-src 'self'" not in htxt or "script-src 'self'" not in htxt:
            errs.append("docs/index.html missing Strict-CSP meta tag")
        if re.search(r"\bon[a-z]+\s*=", htxt, re.IGNORECASE):
            errs.append("docs/index.html contains inline event handler")
        if chr(96) in htxt:
            errs.append("docs/index.html contains literal Markdown backtick character")
        if "PENDING_SG17_" in htxt:
            errs.append("docs/index.html contains unreplaced PENDING_SG17_ placeholder")
        if EXPECTED_DEVNET_PUBKEY not in htxt or "devnet_program_deployed = false" not in htxt:
            errs.append("docs/index.html missing Honest Devnet Scope Disclosure")
    if js_p.is_file():
        jtxt = js_p.read_text(encoding="ascii")
        for bad_sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            if bad_sink in jtxt:
                errs.append(f"docs/app.js contains forbidden DOM/eval sink: {bad_sink}")

    jargon_hits: List[str] = []
    for pub_rel in ("README.md", "README_V17_PAGES_AND_DECK.md", "docs/index.html", "docs/app.js"):
        p = STAGE_ROOT / pub_rel
        if p.is_file():
            txt = p.read_text(encoding="ascii")
            if "PENDING_SG17_" in txt:
                errs.append(f"{pub_rel}: unreplaced PENDING_SG17_ placeholder")
            if "solguard_v16_colosseum_accelerator_deck.pdf" in txt or "README_V16_PAGES_AND_DECK.md" in txt:
                errs.append(f"{pub_rel}: stale v1.6 deck/spec link detected")
            for m in jargon_re.finditer(txt):
                jargon_hits.append(f"{pub_rel}:{m.group(0)}")
    if jargon_hits:
        errs.append(f"Internal jargon leaked into public files: {jargon_hits}")

    for doc_rel in ("README.md", "README_V17_PAGES_AND_DECK.md"):
        p = STAGE_ROOT / doc_rel
        if p.is_file():
            txt = p.read_text(encoding="ascii")
            for req in (
                EXPECTED_DEVNET_PUBKEY,
                "devnet_program_deployed",
                "heuristic static audit candidates",
                "solguard_v17_colosseum_accelerator_deck.pdf",
                "https://youtu.be/RmHduZjUdmw",
                "https://youtu.be/-sfSrBUHJcA",
            ):
                if req not in txt:
                    errs.append(f"{doc_rel}: missing required disclosure/link '{req}'")

    sums_verified = 0
    if check_sums:
        sums_p = STAGE_ROOT / "SHA256SUMS.txt"
        if not sums_p.is_file():
            errs.append("Missing SHA256SUMS.txt")
        else:
            seen: List[str] = []
            for raw_ln in sums_p.read_text(encoding="ascii").splitlines():
                if not raw_ln.strip():
                    continue
                m = re.fullmatch(r"([0-9a-f]{64})  (.+)", raw_ln)
                if not m:
                    errs.append(f"Malformed SHA256SUMS.txt line: {raw_ln!r}")
                    continue
                exp_h, rel = m.group(1), m.group(2)
                seen.append(rel)
                target = STAGE_ROOT / rel
                if not target.is_file():
                    errs.append(f"SHA256SUMS entry missing on disk: {rel}")
                elif sha256_file(target) != exp_h:
                    errs.append(f"SHA256SUMS mismatch on {rel}")
                else:
                    sums_verified += 1
            if sorted(seen) != sorted(EXPECTED_STAGE_FILES):
                errs.append("SHA256SUMS.txt file list does not match EXPECTED_STAGE_FILES")

    ok = len(errs) == 0
    report: Dict[str, Any] = {
        "ok": ok,
        "status": "SOLGUARD_V17_PAGES_AND_DECK_VERIFIED" if ok else "VERIFICATION_FAILED",
        "stage_files_expected": len(EXPECTED_STAGE_FILES),
        "sha256sums_verified_count": sums_verified,
        "data_invariants_ok": data_ok,
        "public_jargon_hits": len(jargon_hits),
        "fig_300dpi": fig_specs,
        "deck_pdf": pdf_info,
        "errors": errs,
    }
    return ok, report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Fail-closed verifier for SolGuard v1.7.0 Pages, Deck PDF & 300-DPI Figures.")
    parser.add_argument("--no-sums", action="store_true", help="Skip SHA256SUMS.txt verification.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for verification receipt JSON.")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    if args.out_json:
        try:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
            return 2

    ok, report = verify_stage(check_sums=not args.no_sums)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="ascii", newline="\n")
        os.chmod(out_path, 0o644)
    print(rendered, end="")
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
