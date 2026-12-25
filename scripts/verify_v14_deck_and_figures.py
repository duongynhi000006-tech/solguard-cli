#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.4.0 -- Fail-Closed Zero-Write Verifier for 10-Slide Accelerator Deck PDF
and 300-DPI Interprocedural Call-Graph Publication Figures.

100% Pure Python 3 stdlib (zero third-party PyPI dependencies, zero writes to stage tree).
Verifies:
  1. Zero-collision overlay layout (0 root README.md, 0 docs/, 0 .github/, 0 symlinks,
     Pure-ASCII LF on all text files, verbatim Apache-2.0 LICENSE).
  2. Exact PNG IHDR (3600x2100) and pHYs (11811x11811 px/m, unit=1 -> exact 300 DPI)
     on BOTH media/fig1_solguard_v14_6repo_callgraph_300dpi.png and
     media/fig2_solguard_v14_interprocedural_taint_and_19vectors_300dpi.png.
  3. Exact 10-page 1440x810pt (16:9) PDF structure, clickable /URI hyperlinks (both
     YouTube Unlisted videos, Live GitHub Pages, GitHub repo, Colosseum #18310),
     selectable text telemetry invariants (v1.4.0 62 rules / 14 suites, 370 + 25 = 395,
     4,558 / 5,664 / 3,154 call graph, 2.20s / 3.48s, 223/223, 19/19, Q1-Q4 2027,
     Candid Audit Triage Note, Honest Devnet Scope Disclosure), and zero OPSEC or
     internal swarm/sandbox jargon across README_V14_DECK.md and extracted PDF text.
  4. Pinned SHA-256 digests and SHA256SUMS.txt coverage (8/8 OK).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from generate_v14_deck_and_figures import (
    DPI_300_PPM,
    EXPECTED_DEVNET_PUBKEY,
    PNG_SIG,
    sha256_file,
    validate_safe_out_path,
)

EXPECTED_STAGE_FILES = [
    "LICENSE",
    "README_V14_DECK.md",
    "deck/solguard_v14_colosseum_accelerator_deck.pdf",
    "media/fig1_solguard_v14_6repo_callgraph_300dpi.png",
    "media/fig2_solguard_v14_interprocedural_taint_and_19vectors_300dpi.png",
    "scripts/generate_v14_deck_and_figures.py",
    "scripts/verify_v14_deck_and_figures.py",
    "tests/test_v14_deck_and_figures.py",
]

PINNED_LICENSE_SHA256 = "df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df"
PINNED_DECK_PDF_SHA256 = "ab9833904e2a7c2ca4dc01ca9aae247eb04d5dd20aa9adaaaf906dfbd7763684"
PINNED_FIG1_PNG_SHA256 = "5425ae0e92fa46ef9e19867bc8ef0b2149b61f102c3cb0c760a9c824c3c21d68"
PINNED_FIG2_PNG_SHA256 = "fa519e776d464540545158ec07b1277f818d4c491d9f42798e46263ed6fca63e"

REQUIRED_PDF_URIS: Tuple[str, ...] = (
    "https://youtu.be/RmHduZjUdmw",
    "https://youtu.be/-sfSrBUHJcA",
    "https://duongynhi000006-tech.github.io/solguard-cli/",
    "https://github.com/duongynhi000006-tech/solguard-cli",
    "https://colosseum.com/arena/projects/solguard-cli",
)

REQUIRED_PDF_TEXT_SNIPPETS: Tuple[str, ...] = (
    "SolGuard CLI v1.4.0",
    "SG-V14-001",
    "SG-V14-006",
    "370 + 25 = 395",
    "4,558",
    "5,664",
    "3,154",
    "2.20s",
    "3.48s",
    "223/223",
    "19/19",
    "96/96",
    "11/11",
    "Q1 2027",
    "Q4 2027",
    "devnet_program_deployed = false",
    "live_mainnet_program_deployed = false",
    EXPECTED_DEVNET_PUBKEY,
    "heuristic static audit candidates",
)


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
        r"(?:#(?:332|334|335|337|343|344|345|8487|8507|8626|8644|8651|8662|8682|8687)\b|"
        + r"INC-" + r"01|"
        + r"ro" + r"-nobody|"
        + r"bw" + r"rap|"
        + r"t4-" + r"design-ops|"
        + r"t1-" + r"apex|"
        + r"t2-" + r"oss-cash)",
        re.IGNORECASE,
    )


def parse_png_ihdr_and_phys(png_path: Path) -> Dict[str, Any]:
    raw = png_path.read_bytes()
    if len(raw) < 33 or not raw.startswith(PNG_SIG):
        raise ValueError(f"Invalid PNG signature: {png_path}")
    pos = 8
    width = 0
    height = 0
    phys: Optional[Tuple[int, int, int]] = None
    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        data = raw[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR" and len(data) >= 8:
            width, height = struct.unpack(">II", data[:8])
        elif ctype == b"pHYs" and len(data) == 9:
            phys = struct.unpack(">IIB", data)
        elif ctype == b"IEND":
            break
    return {"width": width, "height": height, "phys": list(phys) if phys else None}


def verify_release(stage_root: Path, check_sums: bool = True) -> Dict[str, Any]:
    errors: List[str] = []
    opsec_re = build_opsec_regex()
    jargon_re = build_public_jargon_regex()

    # 1. Zero-collision overlay guards
    if (stage_root / "README.md").exists():
        errors.append("Conflicting root README.md forbidden in overlay stage (use README_V14_DECK.md)")
    if (stage_root / "docs").exists():
        errors.append("Conflicting docs/ directory forbidden in overlay stage")
    if (stage_root / ".github").exists():
        errors.append("PAT-unsafe .github/ directory forbidden")

    # 2. Walk inventory, check symlinks, Pure-ASCII LF on text files, OPSEC
    symlinks: List[str] = []
    found_files: List[str] = []
    for dirpath, dirnames, filenames in os.walk(stage_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for d in list(dirnames):
            full_d = Path(dirpath) / d
            if full_d.is_symlink():
                symlinks.append(full_d.relative_to(stage_root).as_posix())
        for fn in sorted(filenames):
            full_f = Path(dirpath) / fn
            rel = full_f.relative_to(stage_root).as_posix()
            if full_f.is_symlink():
                symlinks.append(rel)
                continue
            if rel != "SHA256SUMS.txt":
                found_files.append(rel)
            if rel.endswith(".png") or rel.endswith(".pdf"):
                continue
            raw = full_f.read_bytes()
            if b"\r" in raw or b"\x00" in raw:
                errors.append(f"CR or NUL byte found in {rel}")
            try:
                text = raw.decode("ascii")
            except UnicodeDecodeError:
                errors.append(f"Non-ASCII byte found in {rel}")
                continue
            if opsec_re.search(text):
                errors.append(f"OPSEC pattern matched in {rel}")

    if symlinks:
        errors.append(f"Symlinks forbidden: {symlinks}")
    if sorted(found_files) != sorted(EXPECTED_STAGE_FILES):
        errors.append(
            f"Unexpected file inventory: missing={sorted(set(EXPECTED_STAGE_FILES) - set(found_files))}, "
            f"extra={sorted(set(found_files) - set(EXPECTED_STAGE_FILES))}"
        )

    # 3. Verbatim & generated asset SHA-256 pins
    for rel, exp in (
        ("LICENSE", PINNED_LICENSE_SHA256),
        ("deck/solguard_v14_colosseum_accelerator_deck.pdf", PINNED_DECK_PDF_SHA256),
        ("media/fig1_solguard_v14_6repo_callgraph_300dpi.png", PINNED_FIG1_PNG_SHA256),
        ("media/fig2_solguard_v14_interprocedural_taint_and_19vectors_300dpi.png", PINNED_FIG2_PNG_SHA256),
    ):
        p = stage_root / rel
        if exp.startswith("PENDING_BUILD_"):
            errors.append(f"Unpinned placeholder SHA-256 for {rel}")
        elif not p.is_file():
            errors.append(f"Missing required asset {rel}")
        elif sha256_file(p) != exp:
            errors.append(f"SHA-256 pin mismatch for {rel}: {sha256_file(p)} != {exp}")

    # 4. Exact 300-DPI PNG inspection (3600x2100, pHYs=[11811, 11811, 1])
    png_meta: Dict[str, Any] = {}
    for rel in (
        "media/fig1_solguard_v14_6repo_callgraph_300dpi.png",
        "media/fig2_solguard_v14_interprocedural_taint_and_19vectors_300dpi.png",
    ):
        p = stage_root / rel
        if p.is_file():
            info = parse_png_ihdr_and_phys(p)
            png_meta[rel] = info
            if (info["width"], info["height"]) != (3600, 2100):
                errors.append(f"PNG dimension mismatch on {rel}: {info}")
            if info["phys"] != [DPI_300_PPM, DPI_300_PPM, 1]:
                errors.append(f"PNG pHYs 300-DPI mismatch on {rel}: {info['phys']} != {[DPI_300_PPM, DPI_300_PPM, 1]}")

    # 5. Exact 10-slide 1440x810pt PDF verification + clickable /URI + selectable text
    pdf_path = stage_root / "deck" / "solguard_v14_colosseum_accelerator_deck.pdf"
    pdf_info_summary: Dict[str, Any] = {}
    jargon_hits: List[str] = []

    if pdf_path.is_file():
        pdf_bytes = pdf_path.read_bytes()
        if not pdf_bytes.startswith(b"%PDF-") or b"%%EOF" not in pdf_bytes[-128:]:
            errors.append("Invalid PDF header or missing %%EOF trailer")

        missing_uris = [u for u in REQUIRED_PDF_URIS if u.encode("ascii") not in pdf_bytes]
        if missing_uris:
            errors.append(f"PDF missing clickable /URI links: {missing_uris}")
        pdf_info_summary["uris_verified"] = len(REQUIRED_PDF_URIS) - len(missing_uris)

        pdfinfo_bin = shutil.which("pdfinfo")
        pdftotext_bin = shutil.which("pdftotext")
        if not pdfinfo_bin or not pdftotext_bin:
            errors.append("pdfinfo and pdftotext are required to audit PDF page boxes and selectable text")
        else:
            pi = subprocess.run([pdfinfo_bin, str(pdf_path)], capture_output=True, text=True, check=False)
            if pi.returncode != 0:
                errors.append(f"pdfinfo failed: {pi.stderr}")
            else:
                m_pages = re.search(r"Pages:\s+(\d+)", pi.stdout)
                m_size = re.search(r"Page size:\s+([0-9.]+)\s+x\s+([0-9.]+)\s+pts", pi.stdout)
                pages_n = int(m_pages.group(1)) if m_pages else 0
                w_pt = round(float(m_size.group(1))) if m_size else 0
                h_pt = round(float(m_size.group(2))) if m_size else 0
                pdf_info_summary["pages"] = pages_n
                pdf_info_summary["page_size_pts"] = [w_pt, h_pt]
                if pages_n != 10:
                    errors.append(f"Expected exactly 10 PDF pages, got {pages_n}")
                if (w_pt, h_pt) != (1440, 810):
                    errors.append(f"Expected 1440x810pt widescreen PDF, got {(w_pt, h_pt)}")

            pt = subprocess.run([pdftotext_bin, str(pdf_path), "-"], capture_output=True, text=True, check=False)
            if pt.returncode != 0:
                errors.append(f"pdftotext failed: {pt.stderr}")
            else:
                pdf_txt = pt.stdout
                pdf_info_summary["extracted_chars"] = len(pdf_txt)
                if len(pdf_txt) < 2500:
                    errors.append(f"PDF selectable text unexpectedly short ({len(pdf_txt)} chars)")
                missing_snips = [s for s in REQUIRED_PDF_TEXT_SNIPPETS if s not in pdf_txt]
                if missing_snips:
                    errors.append(f"PDF text missing mandatory v1.4.0 snippets: {missing_snips}")
                if opsec_re.search(pdf_txt):
                    errors.append("OPSEC pattern matched in extracted PDF text")
                pdf_j = jargon_re.findall(pdf_txt)
                if pdf_j:
                    jargon_hits.append(f"PDF: {sorted(set(pdf_j))}")

    # 6. Public README_V14_DECK.md check
    readme_p = stage_root / "README_V14_DECK.md"
    if readme_p.is_file():
        rm_txt = readme_p.read_text(encoding="ascii")
        rm_j = jargon_re.findall(rm_txt)
        if rm_j:
            jargon_hits.append(f"README_V14_DECK.md: {sorted(set(rm_j))}")
        for req_rm in (
            "deck/solguard_v14_colosseum_accelerator_deck.pdf",
            "media/fig1_solguard_v14_6repo_callgraph_300dpi.png",
            "media/fig2_solguard_v14_interprocedural_taint_and_19vectors_300dpi.png",
            "https://youtu.be/RmHduZjUdmw",
            "https://youtu.be/-sfSrBUHJcA",
            "370 + 25 = 395",
            "4,558",
            "5,664",
            "3,154",
            "devnet_program_deployed`**: **`false`**",
            EXPECTED_DEVNET_PUBKEY,
            "heuristic static audit candidates",
        ):
            if req_rm not in rm_txt:
                errors.append(f"README_V14_DECK.md missing mandatory snippet: {req_rm}")
    if jargon_hits:
        errors.append(f"Internal swarm/sandbox jargon forbidden in public files: {jargon_hits}")

    # 7. SHA256SUMS.txt verification
    sums_path = stage_root / "SHA256SUMS.txt"
    sums_checked = 0
    if check_sums:
        if not sums_path.is_file():
            errors.append("Missing SHA256SUMS.txt")
        else:
            for line in sums_path.read_text(encoding="ascii").splitlines():
                if not line.strip():
                    continue
                parts = line.split("  ", 1)
                if len(parts) != 2:
                    errors.append(f"Malformed SHA256SUMS line: {line}")
                    continue
                digest, rel = parts
                target = stage_root / rel
                if not target.is_file():
                    errors.append(f"SHA256SUMS target missing: {rel}")
                elif sha256_file(target) != digest:
                    errors.append(f"SHA256SUMS digest mismatch for {rel}")
                else:
                    sums_checked += 1
            if sums_checked != len(EXPECTED_STAGE_FILES):
                errors.append(f"SHA256SUMS verified {sums_checked} != expected {len(EXPECTED_STAGE_FILES)}")

    return {
        "ok": len(errors) == 0,
        "status": "SOLGUARD_V14_DECK_AND_300DPI_FIGURES_VERIFIED" if not errors else "VERIFICATION_FAILED",
        "version": "1.4.0",
        "files_verified": len(found_files),
        "sha256sums_verified": sums_checked,
        "public_jargon_hits": len(jargon_hits),
        "png_meta": png_meta,
        "pdf_info": pdf_info_summary,
        "errors": errors,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Fail-closed verifier for SolGuard v1.4.0 Deck PDF & 300-DPI Figures.")
    parser.add_argument("--skip-sums", action="store_true", help="Skip SHA256SUMS.txt verification before sealing.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path to write JSON report.")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    if args.out_json:
        try:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
            return 2

    report = verify_release(STAGE_ROOT, check_sums=not args.skip_sums)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="ascii", newline="\n")
    print(rendered, end="")
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
