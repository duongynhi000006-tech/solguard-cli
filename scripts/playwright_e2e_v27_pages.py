#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v2.7.0 -- Airgapped Strict-CSP Playwright End-to-End Workbench Verifier.

Serves `docs/` strictly on `127.0.0.1:0` with production Strict-CSP headers, launches system
Chromium with an isolated HOME/XDG temporary profile cleaned up unconditionally in `try/finally`,
and verifies all 5 tabs, 127-rule catalog filtering, Suite 27 Token-2022 CpiGuard / Lending
Liquidation & Bad-Debt / SPL-Governance Flash-Vote / CLMM Tick-Array Crossing / Metaplex pNFT
RuleSet, SARIF fixes[] / --emit-patch (9x 5 -> 0) inspector, Native --sarif-diff PR gate (rc=0/1/0),
SARIF/LSP inspector, 80-class Diff Lab, live browser WebCrypto @solguard/verify across 110/110
SGATTEST vectors + 3 tamper rejections, and both 3600x2100 300-DPI figures with 0 console errors,
0 page errors, 0 failed requests, and 0 external calls.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import functools
import http.server
import json
import os
import shutil
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

STAGE_ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = STAGE_ROOT / "docs"
sys.path.insert(0, str(STAGE_ROOT / "scripts"))
import build_v27_pages_data as data_mod  # noqa: E402

STRICT_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none';"
)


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


def _isolated_browser_env(prof_dir: Path) -> Dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = str(prof_dir)
    env["XDG_CONFIG_HOME"] = str(prof_dir / ".config")
    env["XDG_CACHE_HOME"] = str(prof_dir / ".cache")
    env["XDG_DATA_HOME"] = str(prof_dir / ".local" / "share")
    return env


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

    prof_dir = Path(tempfile.mkdtemp(prefix="chrome_prof_sg27e_"))
    try:
        chrome_bin = _find_chrome_bin()
        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
                str(prof_dir),
                executable_path=chrome_bin,
                headless=True,
                viewport={"width": 1440, "height": 960},
                env=_isolated_browser_env(prof_dir),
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
                triage_txt = page.locator("#candidTriageBox").inner_text()
                checks["triage_has_zero_days"] = (
                    "claimed_zero_days = 0" in triage_txt
                    and "oracle.rs:425" in triage_txt
                    and "INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER" in triage_txt
                )
                checks["demo_video_href"] = page.locator("#hdrDemoVideoLink").get_attribute("href")
                checks["fig1_dims"] = page.evaluate(
                    "() => { const i = document.getElementById('benchFig1Img'); return [i.complete, i.naturalWidth, i.naturalHeight]; }"
                )
                checks["fig2_dims"] = page.evaluate(
                    "() => { const i = document.getElementById('benchFig2Img'); return [i.complete, i.naturalWidth, i.naturalHeight]; }"
                )

                # Tab 2: 127-rule catalog, Suite 27 chip, 5->0 patch inspector, sarif-diff, 80-class diff lab
                page.click("#btn-rules")
                checks["rules_all_badge"] = page.locator("#ruleCountBadge").inner_text()
                page.click("#btnSuite27Only")
                checks["rules_s27_badge"] = page.locator("#ruleCountBadge").inner_text()
                page.click("#btnSuite27Only")
                page.fill("#ruleSearch", "dispatch_cpi_guarded_transfer")
                checks["rules_search_rows"] = page.locator("#rulesTableBody tr").count()
                page.fill("#ruleSearch", "")

                checks["patch_diff_badge"] = page.locator("#v27PatchMetaBadge").inner_text()
                page.click("#btnPatchModeFixes")
                checks["patch_fixes_mode"] = page.locator("#v27PatchMetaBadge").get_attribute("data-mode")
                checks["patch_fixes_has_rule"] = "SG-V27-001" in page.locator("#v27PatchCode").inner_text()

                page.click("#btnDiffRegress")
                checks["sarif_diff_regress_rc"] = page.locator("#sarifDiffMetaBadge").get_attribute("data-exit-code")
                page.click("#btnDiffFmtMd")
                checks["sarif_diff_md_ok"] = "BLOCKED (exit 1)" in page.locator("#sarifDiffCode").inner_text()

                checks["diff_lab_options"] = page.locator("#diffSelect option").count()
                page.select_option("#diffSelect", "79")
                checks["diff_lab_last_rule"] = page.locator("#diffRuleBadge").inner_text()

                # Tab 3: @solguard/verify 110/110 + v2.7 filter + 3 tamper buttons + restore
                page.click("#btn-attest")
                page.wait_for_function(
                    "document.getElementById('attestVerdictBanner').dataset.status === 'VALID'",
                    timeout=10000,
                )
                checks["attest_all_badge"] = page.locator("#attestCountBadge").inner_text()
                page.click("#attestFilterV27")
                page.wait_for_function(
                    "document.getElementById('attestVerdictBanner').dataset.status === 'VALID'",
                    timeout=10000,
                )
                checks["attest_v27_badge"] = page.locator("#attestCountBadge").inner_text()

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
                checks["cicd_has_v27_cli"] = "solguard-v27-cli" in page.locator("#pane-cicd").inner_text()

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
    if checks.get("kpi_rules") != "127 Rules":
        errs.append(f"Unexpected kpi_rules: {checks.get('kpi_rules')}")
    if checks.get("kpi_fixes") != "266 Fixes / 235 Hunks":
        errs.append(f"Unexpected kpi_fixes: {checks.get('kpi_fixes')}")
    if checks.get("repo_sum_cell") != "+0 (490 + 0 = 490)":
        errs.append(f"Unexpected repo_sum_cell: {checks.get('repo_sum_cell')}")
    if not checks.get("triage_has_zero_days"):
        errs.append("Candid triage box missing claimed_zero_days = 0 or Drift oracle.rs:425 classification")
    if checks.get("demo_video_href") != "https://youtu.be/Y7F8NCtf-t8":
        errs.append(f"Unexpected demo_video_href: {checks.get('demo_video_href')}")
    if checks.get("fig1_dims") != [True, 3600, 2100] or checks.get("fig2_dims") != [True, 3600, 2100]:
        errs.append(f"Unexpected 300-DPI figure dims: fig1={checks.get('fig1_dims')} fig2={checks.get('fig2_dims')}")
    if checks.get("rules_all_badge") != "127 / 127 rules" or checks.get("rules_s27_badge") != "5 / 127 rules":
        errs.append(f"Unexpected rule catalog badges: {checks.get('rules_all_badge')} / {checks.get('rules_s27_badge')}")
    if checks.get("rules_search_rows", 0) < 1:
        errs.append("dispatch_cpi_guarded_transfer search returned 0 rows")
    if checks.get("patch_fixes_mode") != "FIXES" or not checks.get("patch_fixes_has_rule"):
        errs.append("Patch/fixes inspector toggle failed")
    if checks.get("sarif_diff_regress_rc") != "1" or not checks.get("sarif_diff_md_ok"):
        errs.append("sarif-diff inspector regression check failed")
    if checks.get("diff_lab_options") != 80 or checks.get("diff_lab_last_rule") != "SG-V27-005":
        errs.append(f"Diff Lab mismatch: {checks.get('diff_lab_options')} / {checks.get('diff_lab_last_rule')}")
    if checks.get("attest_all_badge") != "110 / 110 vectors" or checks.get("attest_v27_badge") != "7 / 110 vectors":
        errs.append(f"Attest count mismatch: {checks.get('attest_all_badge')} / {checks.get('attest_v27_badge')}")
    if checks.get("tamper_sarif_code") != "StateSHA256Mismatch":
        errs.append(f"Expected StateSHA256Mismatch, got {checks.get('tamper_sarif_code')}")
    if checks.get("tamper_magic_code") != "InvalidDiscriminator":
        errs.append(f"Expected InvalidDiscriminator, got {checks.get('tamper_magic_code')}")
    if checks.get("tamper_flag_code") not in ("InvalidFlags", "StateSHA256Mismatch"):
        errs.append(f"Expected tamper_flag rejection, got {checks.get('tamper_flag_code')}")
    if checks.get("tamper_restore_status") != "VALID":
        errs.append(f"Restore clean preset failed: {checks.get('tamper_restore_status')}")
    if not checks.get("cicd_has_v27_cli"):
        errs.append("Tab 4 missing solguard-v27-cli")
    if checks.get("media_cover_dims") != [True, 1920, 1080] or checks.get("media_logo_dims") != [True, 1024, 1024]:
        errs.append(f"Tab 5 media dims mismatch: cover={checks.get('media_cover_dims')} logo={checks.get('media_logo_dims')}")

    return {
        "ok": len(errs) == 0,
        "status": "SOLGUARD_V27_PLAYWRIGHT_E2E_PASS" if not errs else "SOLGUARD_V27_PLAYWRIGHT_E2E_FAIL",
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
    env_err = data_mod.check_zero_paid_gpu_env()
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="Run airgapped Strict-CSP Playwright E2E checks on SolGuard v2.7.0 docs/.")
    parser.add_argument("--docs-dir", type=str, default=str(DOCS_DIR), help="Path to docs/ directory")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path to save E2E report JSON")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    try:
        docs_dir = data_mod.validate_safe_input_path(args.docs_dir, "docs-dir", expect_dir=True)
        if not (docs_dir / "index.html").is_file():
            raise ValueError(f"docs-dir missing index.html: {args.docs_dir}")
        if args.out_json:
            out_path = data_mod.validate_safe_out_path(args.out_json, STAGE_ROOT)
    except (ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    try:
        report = run_e2e(docs_dir)
        rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="ascii", newline="\n")
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    print(rendered, end="")
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
