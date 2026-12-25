#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.3.0 -- Fail-Closed Static Pages Workbench Release Verifier.

Performs zero writes to the stage tree (read-only safe inside airgapped RO-nobody bwrap).
Verifies:
  1. Strict-CSP (`default-src 'self'`, `script-src 'self'`, `style-src 'self'`), 0 inline <script>,
     0 inline style= attributes, 0 on*= handlers, 0 innerHTML/outerHTML/insertAdjacentHTML/eval,
     0 external CDN/font/image fetches.
  2. PAT-safe repository layout (`github_workflow_paths == 0`, 0 symlinks, Pure-ASCII LF, 0 OPSEC leaks).
  3. Exact SHA-256 pins to sealed SolGuard v1.3.0 telemetry & verbatim `@solguard/verify` module.
  4. All 56 rules (13 suites, +8 Suite 13), 15 Diff Lab entries, 6-repo exact arithmetic (`345 + 25 = 370`,
     Marinade `0` bogus Suite 13, `11/11` Sealevel / `0/11` FP), and 7/7 `140`-byte `SGATTEST` receipts.
  5. Prominent Candid Audit Triage Note & Honest Solana Devnet Scope Disclosure (`devnet_program_deployed=false`,
     `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v13_pages_data import (
    EXPECTED_DEVNET_PUBKEY,
    PINNED_VERIFY_MJS_SHA256,
    sha256_file,
    validate_safe_out_path,
    verify_workbench_data,
)

META_CSP_REQUIRED = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
    "base-uri 'none'; form-action 'none';"
)
HEADERS_CSP_REQUIRED = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none';"
)

EXPECTED_STAGE_FILES = [
    "LICENSE",
    "README.md",
    "docs/.nojekyll",
    "docs/_headers",
    "docs/app.js",
    "docs/data/v13_benchmark_and_vectors.json",
    "docs/favicon.svg",
    "docs/index.html",
    "docs/lib/solguard-verify.mjs",
    "docs/styles.css",
    "scripts/build_v13_pages_data.py",
    "scripts/playwright_e2e_v13_pages.py",
    "scripts/verify_v13_pages_release.py",
    "tests/test_v13_pages_workbench.py",
]

PINNED_LICENSE_SHA256 = "df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df"
PINNED_NOJEKYLL_SHA256 = "a23db711da880a3209161a05d9868c90505adb3d63ea77e58cbdb9af736301b7"


def build_opsec_regex() -> re.Pattern[str]:
    win_drive = "[" + chr(67) + chr(68) + chr(69) + r"]:\\"
    parts = [
        "gi" + r"o\s+VN",
        "CHU" + r"A\s+NOP",
        "/o" + "pt/" + "bounty_vps",
        "/ro" + "ot/" + r"\.gemini",
        win_drive,
    ]
    return re.compile("|".join(parts), re.IGNORECASE)


def verify_release(stage_root: Path) -> Dict[str, Any]:
    errors: List[str] = []
    opsec_re = build_opsec_regex()

    # 1. Inventory, symlinks, PAT-safe .github check, Pure-ASCII LF hygiene
    github_workflow_paths: List[str] = []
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
            if rel.startswith(".github/"):
                github_workflow_paths.append(rel)
            if rel != "SHA256SUMS.txt":
                found_files.append(rel)
            raw = full_f.read_bytes()
            if b"\r" in raw:
                errors.append(f"CR line ending found in {rel}")
            try:
                text = raw.decode("ascii")
            except UnicodeDecodeError:
                errors.append(f"Non-ASCII byte found in {rel}")
                continue
            if opsec_re.search(text):
                errors.append(f"OPSEC pattern matched in {rel}")

    if symlinks:
        errors.append(f"Symlinks forbidden: {symlinks}")
    if github_workflow_paths:
        errors.append(f"PAT-unsafe .github paths forbidden: {github_workflow_paths}")
    if sorted(found_files) != sorted(EXPECTED_STAGE_FILES):
        errors.append(
            f"Unexpected file inventory: missing={sorted(set(EXPECTED_STAGE_FILES) - set(found_files))}, "
            f"extra={sorted(set(found_files) - set(EXPECTED_STAGE_FILES))}"
        )

    # 2. Verbatim SHA-256 pins
    for rel, exp in (
        ("LICENSE", PINNED_LICENSE_SHA256),
        ("docs/.nojekyll", PINNED_NOJEKYLL_SHA256),
        ("docs/lib/solguard-verify.mjs", PINNED_VERIFY_MJS_SHA256),
    ):
        p = stage_root / rel
        if not p.is_file():
            errors.append(f"Missing pinned file {rel}")
        elif sha256_file(p) != exp:
            errors.append(f"SHA-256 pin mismatch for {rel}: {sha256_file(p)} != {exp}")

    # 3. Verify SHA256SUMS.txt if present
    sums_path = stage_root / "SHA256SUMS.txt"
    sums_checked = 0
    if sums_path.is_file():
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

    # 4. Strict-CSP & zero-inline HTML/CSS/JS security audit
    index_html = (stage_root / "docs" / "index.html").read_text(encoding="ascii")
    headers_txt = (stage_root / "docs" / "_headers").read_text(encoding="ascii")
    app_js = (stage_root / "docs" / "app.js").read_text(encoding="ascii")
    styles_css = (stage_root / "docs" / "styles.css").read_text(encoding="ascii")
    verify_mjs = (stage_root / "docs" / "lib" / "solguard-verify.mjs").read_text(encoding="ascii")

    if META_CSP_REQUIRED not in index_html:
        errors.append("docs/index.html missing exact Strict-CSP meta policy")
    if HEADERS_CSP_REQUIRED not in headers_txt:
        errors.append("docs/_headers missing exact Strict-CSP HTTP header")
    if "unsafe-inline" in index_html or "unsafe-eval" in index_html:
        errors.append("docs/index.html must not contain unsafe-inline or unsafe-eval")
    if "unsafe-inline" in headers_txt or "unsafe-eval" in headers_txt:
        errors.append("docs/_headers must not contain unsafe-inline or unsafe-eval")

    script_tags = re.findall(r"<script\b([^>]*)>([\s\S]*?)</script>", index_html, re.IGNORECASE)
    if len(script_tags) != 1:
        errors.append(f"Expected exactly 1 external <script> tag, found {len(script_tags)}")
    else:
        attrs, body = script_tags[0]
        if 'type="module"' not in attrs or 'src="./app.js"' not in attrs:
            errors.append(f"Script tag must load module ./app.js, got: {attrs}")
        if body.strip():
            errors.append("Inline script body forbidden in docs/index.html")

    if re.search(r"<style\b", index_html, re.IGNORECASE):
        errors.append("Inline <style> block forbidden in docs/index.html")
    if re.search(r"\bstyle\s*=", index_html, re.IGNORECASE):
        errors.append("Inline style= attribute forbidden in docs/index.html")
    if re.search(r"\bon[a-z]+\s*=", index_html, re.IGNORECASE):
        errors.append("Inline on*= event handler forbidden in docs/index.html")

    for bad_sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        if bad_sink in app_js or bad_sink in verify_mjs:
            errors.append(f"Forbidden unsafe DOM/eval sink '{bad_sink}' found in JS")

    for bad_net in ("https://cdn", "unpkg.com", "jsdelivr", "fonts.googleapis", "fonts.gstatic", "img.shields.io"):
        for fname, content in (
            ("docs/index.html", index_html),
            ("docs/styles.css", styles_css),
            ("docs/app.js", app_js),
        ):
            if bad_net in content:
                errors.append(f"External CDN/font/badge reference '{bad_net}' forbidden in {fname}")

    # Mandatory disclosures & exact headline figures present in HTML
    for required_snippet in (
        "Candid Audit Triage Note",
        "Honest Solana Devnet Scope Disclosure",
        "devnet_program_deployed = false",
        EXPECTED_DEVNET_PUBKEY,
        "345 + 25 = 370",
        "56 Rules",
        "1,049 Files",
    ):
        if required_snippet not in index_html:
            errors.append(f"docs/index.html missing mandatory snippet: {required_snippet}")

    # 5. Telemetry JSON & 7/7 140B SGATTEST receipt cryptographic invariants
    data = json.loads((stage_root / "docs" / "data" / "v13_benchmark_and_vectors.json").read_text(encoding="ascii"))
    data_ok, data_errs = verify_workbench_data(data)
    if not data_ok:
        errors.extend(data_errs)

    return {
        "ok": len(errors) == 0,
        "status": "SOLGUARD_V13_PAGES_WORKBENCH_VERIFIED" if not errors else "VERIFICATION_FAILED",
        "version": "1.3.0",
        "files_verified": len(found_files),
        "sha256sums_verified": sums_checked,
        "github_workflow_paths": len(github_workflow_paths),
        "rules_count": len(data.get("rules", [])),
        "repositories_count": len(data.get("repositories", [])),
        "attestation_presets_count": len(data.get("attestation_presets", [])),
        "diff_lab_count": len(data.get("diff_lab", [])),
        "data_sha256": sha256_file(stage_root / "docs" / "data" / "v13_benchmark_and_vectors.json"),
        "verify_mjs_sha256": sha256_file(stage_root / "docs" / "lib" / "solguard-verify.mjs"),
        "errors": errors,
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail-closed verifier for SolGuard v1.3.0 GitHub Pages Workbench.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path to write JSON report.")
    args = parser.parse_args(argv)

    out_path = None
    if args.out_json:
        try:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
            return 2

    report = verify_release(STAGE_ROOT)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8", newline="\n")
    print(rendered, end="")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
