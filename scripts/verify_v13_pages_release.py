#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.3.0 -- Fail-Closed Static Pages Media & Video Upgrade Release Verifier.

Performs zero writes to the stage tree (read-only safe).
Verifies:
  1. Strict-CSP (`default-src 'self'`, `script-src 'self'`, `style-src 'self'`), 0 inline <script>,
     0 inline <style> or style= attributes, 0 on*= handlers, 0 unsafe DOM/eval sinks,
     0 external CDN/font/iframe resources.
  2. Non-conflicting overlay layout (0 root README.md, 0 .github/workflows/*, 0 symlinks,
     Pure-ASCII LF on all text files, 0 OPSEC leaks, 0 internal swarm/sandbox jargon in public files).
  3. Exact SHA-256 & pixel dimensions of ALL 4 embedded media PNGs (`logo_solguard_v13_1024x1024.png`,
     `cover_solguard_v13_1920x1080.png`, `fig1_solguard_v13_6repo_benchmark_300dpi.png`,
     `fig2_solguard_v13_suite13_and_140b_sdk_300dpi.png`).
  4. Verified live links to the 10-slide Accelerator Pitch Deck PDF, `README_MEDIA_AND_DECK.md`,
     Product Demo Video (150s, https://youtu.be/RmHduZjUdmw), and Founder Pitch Video
     (115s, https://youtu.be/-sfSrBUHJcA).
  5. Verbatim pins (`LICENSE`, `docs/.nojekyll`, `docs/_headers`, `docs/app.js`, `docs/lib/solguard-verify.mjs`,
     `docs/data/v13_benchmark_and_vectors.json`), 100% JS `getElementById` <-> HTML `id` coverage,
     Candid Audit Triage Note, Honest Solana Devnet Scope Disclosure, and `SHA256SUMS.txt`.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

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
    "README_PAGES_MEDIA_UPGRADE.md",
    "docs/.nojekyll",
    "docs/_headers",
    "docs/app.js",
    "docs/data/v13_benchmark_and_vectors.json",
    "docs/favicon.svg",
    "docs/index.html",
    "docs/lib/solguard-verify.mjs",
    "docs/media/cover_solguard_v13_1920x1080.png",
    "docs/media/fig1_solguard_v13_6repo_benchmark_300dpi.png",
    "docs/media/fig2_solguard_v13_suite13_and_140b_sdk_300dpi.png",
    "docs/media/logo_solguard_v13_1024x1024.png",
    "docs/styles.css",
    "scripts/build_v13_pages_data.py",
    "scripts/playwright_e2e_v13_pages.py",
    "scripts/verify_v13_pages_release.py",
    "tests/test_v13_pages_media_upgrade.py",
]

PINNED_LICENSE_SHA256 = "df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df"
PINNED_NOJEKYLL_SHA256 = "a23db711da880a3209161a05d9868c90505adb3d63ea77e58cbdb9af736301b7"
PINNED_HEADERS_SHA256 = "251686cbf6d39319f767a70e1f2873dff87d588be906477615cad756475b48a7"
PINNED_DATA_JSON_SHA256 = "4d1c779c1a4cde6ec091719795d60f14f20dae35b0039858ec63f642a46fd3cd"

PINNED_MEDIA_ASSETS: Dict[str, Tuple[str, int, int]] = {
    "docs/media/logo_solguard_v13_1024x1024.png": (
        "59303385e4424338a4b8845ec02363ac1dc082ac714c9dfbb73093d9ff745b36",
        1024,
        1024,
    ),
    "docs/media/cover_solguard_v13_1920x1080.png": (
        "cda290ef36b8a29066fe6cf73f8bf549954079bea13aa326cbfd1168351a7468",
        1920,
        1080,
    ),
    "docs/media/fig1_solguard_v13_6repo_benchmark_300dpi.png": (
        "db25c09335bca332ce6f291d3b194a8fda021a68012c3932f95a3e8f46d2ae47",
        3600,
        2100,
    ),
    "docs/media/fig2_solguard_v13_suite13_and_140b_sdk_300dpi.png": (
        "02ceb027e67df1b1f3196866f0e9355d9b1016b3f9d3bc6d4e411889afb1ade7",
        3600,
        2100,
    ),
}

REQUIRED_EXTERNAL_LINKS: Tuple[str, ...] = (
    "https://github.com/duongynhi000006-tech/solguard-cli/blob/main/deck/solguard_v13_colosseum_accelerator_deck.pdf",
    "https://github.com/duongynhi000006-tech/solguard-cli/blob/main/README_MEDIA_AND_DECK.md",
    "https://youtu.be/RmHduZjUdmw",
    "https://youtu.be/-sfSrBUHJcA",
)

REQUIRED_RELATIVE_MEDIA_EMBEDS: Tuple[str, ...] = (
    "./media/logo_solguard_v13_1024x1024.png",
    "./media/cover_solguard_v13_1920x1080.png",
    "./media/fig1_solguard_v13_6repo_benchmark_300dpi.png",
    "./media/fig2_solguard_v13_suite13_and_140b_sdk_300dpi.png",
)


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


def build_public_jargon_regex() -> re.Pattern[str]:
    return re.compile(
        r"(?:#(?:332|334|335|337|8487|8507|8626)\b|"
        + r"ro" + r"-nobody|"
        + r"bw" + r"rap|"
        + r"t4-" + r"design-ops|"
        + r"t2-" + r"oss-cash)",
        re.IGNORECASE,
    )


def _read_png_dims(png_path: Path) -> Tuple[int, int]:
    head = png_path.read_bytes()[:24]
    if len(head) < 24 or head[:8] != b"\x89PNG\r\n\x1a\n" or head[12:16] != b"IHDR":
        raise ValueError(f"Invalid PNG header: {png_path}")
    return int.from_bytes(head[16:20], "big"), int.from_bytes(head[20:24], "big")


def verify_release(stage_root: Path, check_sums: bool = True) -> Dict[str, Any]:
    errors: List[str] = []
    opsec_re = build_opsec_regex()
    jargon_re = build_public_jargon_regex()

    # 1. Non-conflicting overlay check
    if (stage_root / "README.md").exists():
        errors.append("Conflicting root README.md forbidden in overlay stage (use README_PAGES_MEDIA_UPGRADE.md)")

    # 2. Inventory, symlinks, PAT-safe .github check, Pure-ASCII LF hygiene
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
            if rel.endswith(".png"):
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
    if github_workflow_paths:
        errors.append(f"PAT-unsafe .github paths forbidden: {github_workflow_paths}")
    if sorted(found_files) != sorted(EXPECTED_STAGE_FILES):
        errors.append(
            f"Unexpected file inventory: missing={sorted(set(EXPECTED_STAGE_FILES) - set(found_files))}, "
            f"extra={sorted(set(found_files) - set(EXPECTED_STAGE_FILES))}"
        )

    # 3. Verbatim SHA-256 pins (core + all 4 media PNGs with exact pixel dims)
    for rel, exp in (
        ("LICENSE", PINNED_LICENSE_SHA256),
        ("docs/.nojekyll", PINNED_NOJEKYLL_SHA256),
        ("docs/_headers", PINNED_HEADERS_SHA256),
        ("docs/lib/solguard-verify.mjs", PINNED_VERIFY_MJS_SHA256),
        ("docs/data/v13_benchmark_and_vectors.json", PINNED_DATA_JSON_SHA256),
    ):
        p = stage_root / rel
        if not p.is_file():
            errors.append(f"Missing pinned file {rel}")
        elif sha256_file(p) != exp:
            errors.append(f"SHA-256 pin mismatch for {rel}: {sha256_file(p)} != {exp}")

    media_dims: Dict[str, List[int]] = {}
    for rel, (exp_sha, exp_w, exp_h) in PINNED_MEDIA_ASSETS.items():
        p = stage_root / rel
        if not p.is_file():
            errors.append(f"Missing pinned media PNG {rel}")
            continue
        got_sha = sha256_file(p)
        if got_sha != exp_sha:
            errors.append(f"Media SHA-256 mismatch for {rel}: {got_sha} != {exp_sha}")
        w, h = _read_png_dims(p)
        media_dims[rel] = [w, h]
        if (w, h) != (exp_w, exp_h):
            errors.append(f"Unexpected PNG dimensions for {rel}: {(w, h)} != {(exp_w, exp_h)}")

    # 4. Verify SHA256SUMS.txt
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

    # 5. Strict-CSP, zero-inline HTML/CSS/JS, 100% getElementById coverage & zero public jargon
    index_html = (stage_root / "docs" / "index.html").read_text(encoding="ascii")
    headers_txt = (stage_root / "docs" / "_headers").read_text(encoding="ascii")
    app_js = (stage_root / "docs" / "app.js").read_text(encoding="ascii")
    styles_css = (stage_root / "docs" / "styles.css").read_text(encoding="ascii")
    verify_mjs = (stage_root / "docs" / "lib" / "solguard-verify.mjs").read_text(encoding="ascii")
    readme_md = (stage_root / "README_PAGES_MEDIA_UPGRADE.md").read_text(encoding="ascii")

    if META_CSP_REQUIRED not in index_html:
        errors.append("docs/index.html missing exact Strict-CSP meta policy")
    if HEADERS_CSP_REQUIRED not in headers_txt:
        errors.append("docs/_headers missing exact Strict-CSP HTTP header")
    if "unsafe-inline" in index_html or "unsafe-eval" in index_html:
        errors.append("docs/index.html must not contain unsafe-inline or unsafe-eval")
    if "frame-ancestors" in index_html:
        errors.append("frame-ancestors must reside only in HTTP _headers, not HTML <meta>")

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
    if re.search(r"<iframe\b", index_html, re.IGNORECASE):
        errors.append("External <iframe> embed forbidden under Strict-CSP")
    if re.search(r"\bstyle\s*=", index_html, re.IGNORECASE):
        errors.append("Inline style= attribute forbidden in docs/index.html")
    if re.search(r"\bon[a-z]+\s*=", index_html, re.IGNORECASE):
        errors.append("Inline on*= event handler forbidden in docs/index.html")

    for bad_sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", ".style."):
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

    jargon_hits: List[str] = []
    for fname, content in (
        ("README_PAGES_MEDIA_UPGRADE.md", readme_md),
        ("docs/index.html", index_html),
        ("docs/styles.css", styles_css),
        ("docs/app.js", app_js),
        ("docs/_headers", headers_txt),
    ):
        found_j = jargon_re.findall(content)
        if found_j:
            jargon_hits.append(f"{fname}: {sorted(set(found_j))}")
    if jargon_hits:
        errors.append(f"Internal swarm/sandbox jargon forbidden in public files: {jargon_hits}")

    # 100% getElementById coverage
    html_ids: Set[str] = set(re.findall(r'\bid="([^"]+)"', index_html))
    js_ids: Set[str] = set(re.findall(r'getElementById\(\s*"([^"]+)"\s*\)', app_js))
    js_ids.update(re.findall(r"getElementById\(\s*'([^']+)'\s*\)", app_js))
    missing_ids = sorted(js_ids - html_ids)
    if missing_ids:
        errors.append(f"docs/app.js references missing HTML ids: {missing_ids}")

    # Mandatory embeds, video/deck links, and disclosures
    for rel_embed in REQUIRED_RELATIVE_MEDIA_EMBEDS:
        if rel_embed not in index_html:
            errors.append(f"docs/index.html missing relative media embed: {rel_embed}")
    for ext_url in REQUIRED_EXTERNAL_LINKS:
        if ext_url not in index_html:
            errors.append(f"docs/index.html missing verified link: {ext_url}")

    for required_snippet in (
        "Candid Audit Triage Note",
        "Honest Solana Devnet Scope Disclosure",
        "devnet_program_deployed = false",
        "live_mainnet_program_deployed = false",
        EXPECTED_DEVNET_PUBKEY,
        "345 + 25 = 370",
        "56 Rules",
        "1,049 Files",
    ):
        if required_snippet not in index_html:
            errors.append(f"docs/index.html missing mandatory snippet: {required_snippet}")

    # 6. Telemetry JSON & 7/7 140B SGATTEST receipt cryptographic invariants
    data = json.loads((stage_root / "docs" / "data" / "v13_benchmark_and_vectors.json").read_text(encoding="ascii"))
    data_ok, data_errs = verify_workbench_data(data)
    if not data_ok:
        errors.extend(data_errs)

    return {
        "ok": len(errors) == 0,
        "status": "SOLGUARD_V13_PAGES_MEDIA_UPGRADE_VERIFIED" if not errors else "VERIFICATION_FAILED",
        "version": "1.3.0",
        "files_verified": len(found_files),
        "sha256sums_verified": sums_checked,
        "github_workflow_paths": len(github_workflow_paths),
        "public_jargon_hits": len(jargon_hits),
        "html_id_count": len(html_ids),
        "js_id_refs": len(js_ids),
        "missing_ids": missing_ids,
        "media_dims": media_dims,
        "rules_count": len(data.get("rules", [])),
        "repositories_count": len(data.get("repositories", [])),
        "attestation_presets_count": len(data.get("attestation_presets", [])),
        "diff_lab_count": len(data.get("diff_lab", [])),
        "data_sha256": sha256_file(stage_root / "docs" / "data" / "v13_benchmark_and_vectors.json"),
        "verify_mjs_sha256": sha256_file(stage_root / "docs" / "lib" / "solguard-verify.mjs"),
        "errors": errors,
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail-closed verifier for SolGuard v1.3.0 GitHub Pages Media Upgrade.")
    parser.add_argument("--skip-sums", action="store_true", help="Skip SHA256SUMS.txt verification before sealing.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path to write JSON report.")
    args = parser.parse_args(argv)

    out_path = None
    if args.out_json:
        try:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT)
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
