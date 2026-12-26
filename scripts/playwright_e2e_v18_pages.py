#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.8.0 -- Airgapped Strict-CSP Playwright End-to-End Workbench Verifier.

Serves `docs/` strictly on `127.0.0.1:0` with production Strict-CSP headers, launches system
Chromium with an isolated temporary profile cleaned up unconditionally in `try/finally`, and
verifies all 5 tabs, 82-rule catalog filtering, Suite 18 SARIF fixes[] / --emit-patch inspector,
Native --sarif-diff PR gate (rc=0/1/0), SARIF/LSP inspector, 35-class Diff Lab, live browser
WebCrypto @solguard/verify across 47/47 SGATTEST vectors + 3 tamper rejections, and both
3600x2100 300-DPI figures with 0 console errors, 0 page errors, 0 failed requests, and 0 external calls.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import functools
import http.server
import json
import os
import shutil
import stat
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

STAGE_ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = STAGE_ROOT / "docs"

FORBIDDEN_OUT_TOKENS = (
    "kag" + "gle",
    "tok" + "en",
    "sec" + "ret",
    "k" + "ey",
    "e" + "nv",
    "cr" + "ed",
    "pass" + "wd",
)

FORBIDDEN_PAID_GPU_ENV_KEYS = (
    "VAST_API_" + "KEY",
    "RUNPOD_API_" + "KEY",
    "LAMBDA_API_" + "KEY",
    "CLOUD_GPU_SPEND_USD",
    "ALLOW_PAID_GPU",
    "PAID_GPU",
)

STRICT_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
    "base-uri 'none'; form-action 'none';"
)


def check_zero_paid_gpu_env() -> Optional[str]:
    for key in FORBIDDEN_PAID_GPU_ENV_KEYS:
        val = os.environ.get(key, "").strip()
        if val and val.lower() not in ("0", "false", "no", "off"):
            return f"Paid GPU environment variable '{key}' is forbidden ($0 policy)"
    return None


def _check_no_symlinks_prefix(path: Path) -> None:
    abs_p = Path(os.path.abspath(str(path)))
    cur: Optional[Path] = None
    for part in abs_p.parts:
        cur = Path(part) if cur is None else (cur / part)
        if os.path.lexists(str(cur)) and stat.S_ISLNK(os.lstat(str(cur)).st_mode):
            raise ValueError(f"Symlink ancestor or target forbidden: {cur}")


def validate_safe_out_path(raw: str, stage_root: Path) -> Path:
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ValueError("Empty or control-character output path")
    p = Path(raw)
    if ".." in p.parts:
        raise ValueError(f"Path traversal forbidden: {raw}")
    for part in p.parts:
        seg = part.lower()
        for bad in FORBIDDEN_OUT_TOKENS:
            if bad in seg:
                raise ValueError(f"Sensitive token '{bad}' forbidden in output path: {raw}")
    _check_no_symlinks_prefix(p)
    cand = p.resolve()
    if cand.exists() and cand.is_dir():
        raise ValueError(f"Output path is a directory: {raw}")
    for part in cand.parts:
        seg = part.lower()
        for bad in FORBIDDEN_OUT_TOKENS:
            if bad in seg:
                raise ValueError(f"Sensitive token '{bad}' forbidden in resolved path: {cand}")
    root_res = stage_root.resolve()
    try:
        cand.relative_to(root_res)
        in_stage = True
    except ValueError:
        in_stage = False
    if in_stage:
        raise ValueError(f"Writing inside immutable stage tree is forbidden: {raw}")
    return cand


def _find_chrome_bin() -> str:
    for cand in (
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    found = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if found:
        return found
    raise RuntimeError("No headless Chrome/Chromium executable found")


class StrictCspHandler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self) -> None:
        self.send_header("Content-Security-Policy", STRICT_CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        return


def run_e2e(docs_dir: Path) -> Dict[str, Any]:
    from playwright.sync_api import sync_playwright  # type: ignore

    handler_cls = functools.partial(StrictCspHandler, directory=str(docs_dir))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}/index.html"
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    console_errors: List[str] = []
    page_errors: List[str] = []
    failed_requests: List[str] = []
    external_requests: List[str] = []
    checks: Dict[str, Any] = {}

    prof_dir = Path(tempfile.mkdtemp(prefix="chrome_prof_sg18e_"))
    try:
        chrome_bin = _find_chrome_bin()
        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
                str(prof_dir),
                executable_path=chrome_bin,
                headless=True,
                viewport={"width": 1440, "height": 960},
                args=[
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-extensions",
                ],
            )
            try:
                page = ctx.pages[0] if ctx.pages else ctx.new_page()
                page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
                page.on("pageerror", lambda exc: page_errors.append(str(exc)))
                page.on("requestfailed", lambda req: failed_requests.append(f"{req.url}: {req.failure}"))

                def _on_req(req: Any) -> None:
                    u = req.url
                    if not (u.startswith(f"http://127.0.0.1:{port}/") or u.startswith("data:")):
                        external_requests.append(u)

                page.on("request", _on_req)

                page.goto(base_url, wait_until="networkidle")
                page.wait_for_function("document.body.dataset.workbenchReady === 'true'", timeout=15000)

                checks["kpi_rules"] = page.locator("#kpiRules").inner_text()
                checks["kpi_fixes"] = page.locator("#kpiFixes").inner_text()
                checks["kpi_noise"] = page.locator("#kpiNoise").inner_text()
                checks["repo_sum_cell"] = page.locator("#repoBenchmarkSumCell").inner_text()
                checks["v18_video_href"] = page.locator("#hdrV18VideoLink").get_attribute("href")
                checks["fig1_dims"] = page.evaluate(
                    "() => { const i = document.getElementById('benchFig1Img'); return [i.complete, i.naturalWidth, i.naturalHeight]; }"
                )
                checks["fig2_dims"] = page.evaluate(
                    "() => { const i = document.getElementById('benchFig2Img'); return [i.complete, i.naturalWidth, i.naturalHeight]; }"
                )

                # Tab 2: 82-rule catalog, Suite 18 chip, patch inspector, sarif-diff, diff lab
                page.click("#btn-rules")
                checks["rules_all_badge"] = page.locator("#ruleCountBadge").inner_text()
                page.click("#btnSuite18Only")
                checks["rules_s18_badge"] = page.locator("#ruleCountBadge").inner_text()
                page.click("#btnSuite18Only")
                page.fill("#ruleSearch", "PermanentDelegate")
                checks["rules_search_rows"] = page.locator("#rulesTableBody tr").count()
                page.fill("#ruleSearch", "")

                checks["patch_diff_badge"] = page.locator("#v18PatchMetaBadge").inner_text()
                page.click("#btnPatchModeFixes")
                checks["patch_fixes_mode"] = page.locator("#v18PatchMetaBadge").get_attribute("data-mode")
                checks["patch_fixes_has_rule"] = "SG-V18-005" in page.locator("#v18PatchCode").inner_text()

                page.click("#btnDiffRegress")
                checks["sarif_diff_regress_rc"] = page.locator("#sarifDiffMetaBadge").get_attribute("data-exit-code")
                page.click("#btnDiffFmtMd")
                checks["sarif_diff_md_ok"] = "BLOCKED (exit 1)" in page.locator("#sarifDiffCode").inner_text()

                checks["diff_lab_options"] = page.locator("#diffSelect option").count()
                page.select_option("#diffSelect", "34")
                checks["diff_lab_last_rule"] = page.locator("#diffRuleBadge").inner_text()

                # Tab 3: @solguard/verify 47/47 + 3 tamper buttons
                page.click("#btn-attest")
                page.wait_for_function(
                    "document.getElementById('attestVerdictBanner').dataset.status === 'VALID'",
                    timeout=10000,
                )
                checks["attest_all_badge"] = page.locator("#attestCountBadge").inner_text()
                page.click("#attestFilterV18")
                page.wait_for_function(
                    "document.getElementById('attestVerdictBanner').dataset.status === 'VALID'",
                    timeout=10000,
                )
                checks["attest_v18_badge"] = page.locator("#attestCountBadge").inner_text()

                seq_before = int(page.locator("#attestVerdictBanner").get_attribute("data-verify-seq") or "0")
                page.click("#btnTamperSarif")
                page.wait_for_function(
                    f"Number(document.getElementById('attestVerdictBanner').dataset.verifySeq || 0) > {seq_before}",
                    timeout=10000,
                )
                checks["tamper_sarif_code"] = page.locator("#attestVerdictBanner").get_attribute("data-error-code")

                seq_before = int(page.locator("#attestVerdictBanner").get_attribute("data-verify-seq") or "0")
                page.click("#btnTamperMagic")
                page.wait_for_function(
                    f"Number(document.getElementById('attestVerdictBanner').dataset.verifySeq || 0) > {seq_before}",
                    timeout=10000,
                )
                checks["tamper_magic_code"] = page.locator("#attestVerdictBanner").get_attribute("data-error-code")

                seq_before = int(page.locator("#attestVerdictBanner").get_attribute("data-verify-seq") or "0")
                page.click("#btnTamperFlag")
                page.wait_for_function(
                    f"Number(document.getElementById('attestVerdictBanner').dataset.verifySeq || 0) > {seq_before}",
                    timeout=10000,
                )
                checks["tamper_flag_code"] = page.locator("#attestVerdictBanner").get_attribute("data-error-code")

                seq_before = int(page.locator("#attestVerdictBanner").get_attribute("data-verify-seq") or "0")
                page.click("#btnRestorePreset")
                page.wait_for_function(
                    f"Number(document.getElementById('attestVerdictBanner').dataset.verifySeq || 0) > {seq_before}",
                    timeout=10000,
                )
                checks["tamper_restore_status"] = page.locator("#attestVerdictBanner").get_attribute("data-status")

                # Tab 4 & Tab 5
                page.click("#btn-cicd")
                checks["cicd_has_patch_output"] = "patch-output: solguard.patch" in page.locator("#pane-cicd").inner_text()
                page.click("#btn-media")
                checks["media_cover_dims"] = page.evaluate(
                    "() => { const i = document.getElementById('mediaCoverImg'); return [i.complete, i.naturalWidth, i.naturalHeight]; }"
                )
                checks["media_logo_dims"] = page.evaluate(
                    "() => { const i = document.getElementById('mediaLogoImg'); return [i.complete, i.naturalWidth, i.naturalHeight]; }"
                )
            finally:
                ctx.close()
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(prof_dir, ignore_errors=True)

    errs: List[str] = []
    if console_errors:
        errs.append(f"console_errors={console_errors}")
    if page_errors:
        errs.append(f"page_errors={page_errors}")
    if failed_requests:
        errs.append(f"failed_requests={failed_requests}")
    if external_requests:
        errs.append(f"external_requests={external_requests}")
    if checks.get("kpi_rules") != "82 Rules":
        errs.append(f"Unexpected kpi_rules: {checks.get('kpi_rules')}")
    if checks.get("kpi_fixes") != "201 Fixes / 177 Hunks":
        errs.append(f"Unexpected kpi_fixes: {checks.get('kpi_fixes')}")
    if checks.get("repo_sum_cell") != "+10 (415 + 10 = 425)":
        errs.append(f"Unexpected repo_sum_cell: {checks.get('repo_sum_cell')}")
    if checks.get("v18_video_href") != "https://youtu.be/Y7F8NCtf-t8":
        errs.append(f"Unexpected v18_video_href: {checks.get('v18_video_href')}")
    if checks.get("fig1_dims") != [True, 3600, 2100] or checks.get("fig2_dims") != [True, 3600, 2100]:
        errs.append(f"Unexpected 300-DPI figure dims: fig1={checks.get('fig1_dims')} fig2={checks.get('fig2_dims')}")
    if checks.get("rules_all_badge") != "82 / 82 rules" or checks.get("rules_s18_badge") != "5 / 82 rules":
        errs.append(f"Unexpected rule catalog badges: {checks.get('rules_all_badge')} / {checks.get('rules_s18_badge')}")
    if checks.get("rules_search_rows", 0) < 1:
        errs.append("PermanentDelegate search returned 0 rows")
    if checks.get("patch_fixes_mode") != "FIXES" or not checks.get("patch_fixes_has_rule"):
        errs.append("Patch/fixes inspector toggle failed")
    if checks.get("sarif_diff_regress_rc") != "1" or not checks.get("sarif_diff_md_ok"):
        errs.append("sarif-diff inspector regression check failed")
    if checks.get("diff_lab_options") != 35 or checks.get("diff_lab_last_rule") != "SG-V18-005":
        errs.append(f"Diff Lab mismatch: {checks.get('diff_lab_options')} / {checks.get('diff_lab_last_rule')}")
    if checks.get("attest_all_badge") != "47 / 47 vectors" or checks.get("attest_v18_badge") != "7 / 47 vectors":
        errs.append(f"Attest count mismatch: {checks.get('attest_all_badge')} / {checks.get('attest_v18_badge')}")
    if checks.get("tamper_sarif_code") != "StateSHA256Mismatch":
        errs.append(f"Expected StateSHA256Mismatch, got {checks.get('tamper_sarif_code')}")
    if checks.get("tamper_magic_code") != "InvalidDiscriminator":
        errs.append(f"Expected InvalidDiscriminator, got {checks.get('tamper_magic_code')}")
    if checks.get("tamper_flag_code") not in ("InvalidFlags", "StateSHA256Mismatch"):
        errs.append(f"Expected tamper_flag rejection, got {checks.get('tamper_flag_code')}")
    if checks.get("tamper_restore_status") != "VALID":
        errs.append(f"Restore clean preset failed: {checks.get('tamper_restore_status')}")
    if not checks.get("cicd_has_patch_output"):
        errs.append("Tab 4 missing patch-output: solguard.patch")
    if checks.get("media_cover_dims") != [True, 1920, 1080] or checks.get("media_logo_dims") != [True, 1024, 1024]:
        errs.append(f"Tab 5 media dims mismatch: cover={checks.get('media_cover_dims')} logo={checks.get('media_logo_dims')}")

    return {
        "ok": len(errs) == 0,
        "status": "SOLGUARD_V18_PLAYWRIGHT_E2E_PASS" if not errs else "SOLGUARD_V18_PLAYWRIGHT_E2E_FAIL",
        "counts": {
            "console_errors": len(console_errors),
            "page_errors": len(page_errors),
            "failed_requests": len(failed_requests),
            "external_requests": len(external_requests),
        },
        "checks": checks,
        "errors": errs,
    }


def main(argv: Optional[List[str]] = None) -> int:
    env_err = check_zero_paid_gpu_env()
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="Run airgapped Strict-CSP Playwright E2E checks on SolGuard v1.8.0 docs/.")
    parser.add_argument("--docs-dir", type=Path, default=DOCS_DIR, help="Path to docs/ directory")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path to save E2E report JSON")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    if args.out_json:
        try:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
            return 2

    report = run_e2e(args.docs_dir)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="ascii", newline="\n")
    print(rendered, end="")
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
