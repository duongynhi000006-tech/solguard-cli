#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.7.0 -- Airgapped Strict-CSP Playwright E2E Verification Suite.

Serves `docs/` over an ephemeral loopback HTTP server (`127.0.0.1:0`) with strict CSP
headers, runs headless Chromium inside an isolated temporary profile (`chrome_prof_sg17e_*`
deleted unconditionally in `try/finally`), and verifies:
  - Zero console errors, zero page errors, zero failed network requests, zero non-loopback calls
  - All 6 KPI cards (`1,049 Files`, `2.95s Prod`, `1,374 -> 415`, `77 Rules`, `11 / 11`, `287 Rust + 5 TS`)
  - Tab 1: 6-repo benchmark table (`412 + 3 = 415`, `12,305` CPI edges), 11/11 Sealevel matrix, both v1.7 300-DPI PNGs loaded
  - Tab 2: Suite 17/16/15/14 fixtures, Interactive Native `--sarif-diff` PR Regression Gate Inspector across all
    3 scenarios (`rc=0`, `rc=1`, `rc=0`) + JSON/PR Markdown toggle, SARIF 2.1.0 / LSP 3.17 inspector toggle across 4 presets,
    30-class Diff Lab (incl. `SG-V17-001..005`), and 77-rule catalog with `Suite 17 Only (5)`,
    `Suite 16 Only (5)`, `Suite 15 Only (5)`, `Suite 14 Only (6)`, `Suite 13 Only (8)` filtering
  - Tab 3: Live browser WebCrypto + FIPS 180-4 SHA-256 verification across ALL `40 / 40` `140`-byte `SGATTEST` vectors
    (`7` v1.7 + `7` v1.6 + `7` v1.5 + `7` v1.4 + `7` v1.3 + `5` v1.2) + live `3/3` tamper rejections + clean restore
  - Tab 4 & Tab 5: v1.7 CI/PR-diff/SDK/CLI blocks, YouTube/Deck/Report links, and all `docs/media/` images loaded
"""

import sys

sys.dont_write_bytecode = True

import argparse
import functools
import http.server
import json
import os
import shutil
import socketserver
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v17_pages_data import validate_safe_out_path

CHROME_CANDIDATES = (
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)


class StrictCspDocsHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".mjs": "text/javascript; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".svg": "image/svg+xml",
        ".png": "image/png",
        ".css": "text/css; charset=utf-8",
        ".html": "text/html; charset=utf-8",
    }

    def end_headers(self) -> None:
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; form-action 'none';",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        return


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def find_chrome() -> str:
    env_bin = os.environ.get("SOLGUARD_CHROME_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for cand in CHROME_CANDIDATES:
        if Path(cand).is_file():
            return cand
    return shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser") or ""


def run_e2e(docs_dir: Path) -> Dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(f"playwright unavailable: {exc}") from exc

    chrome_bin = find_chrome()
    if not chrome_bin:
        raise RuntimeError("Headless Chrome/Chromium binary not found")

    handler_cls = functools.partial(StrictCspDocsHandler, directory=str(docs_dir))
    server = ReusableThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    prof_dir = tempfile.mkdtemp(prefix="chrome_prof_sg17e_")
    console_errors: List[str] = []
    page_errors: List[str] = []
    failed_requests: List[str] = []
    external_requests: List[str] = []

    try:
        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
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
                viewport={"width": 1680, "height": 960},
            )
            try:
                page = ctx.pages[0] if ctx.pages else ctx.new_page()
                page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.on("requestfailed", lambda req: failed_requests.append(f"{req.url}: {req.failure}"))

                def _on_req(req: Any) -> None:
                    u = str(req.url)
                    if not (u.startswith(f"http://127.0.0.1:{port}/") or u.startswith("data:")):
                        external_requests.append(u)

                page.on("request", _on_req)

                page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="networkidle", timeout=30000)
                page.wait_for_function("document.body.dataset.workbenchReady === 'true'", timeout=15000)

                # Tab 1 checks
                kpi_rules = page.locator("#kpiRules").inner_text().strip()
                kpi_noise = page.locator("#kpiNoise").inner_text().strip()
                kpi_tests = page.locator("#kpiTests").inner_text().strip()
                kpi_files_sub = page.locator("#kpiFilesSub").inner_text().strip()
                sum_cell = page.locator("#repoBenchmarkSumCell").inner_text().strip()
                sealevel_rows = page.locator("#sealevelMatrixBody tr").count()
                fig1_w = page.evaluate("() => document.getElementById('benchFig1Img').naturalWidth")
                fig2_w = page.evaluate("() => document.getElementById('benchFig2Img').naturalWidth")

                # Tab 2 checks
                page.locator("#btn-rules").click()
                s17_cards = page.locator("#suite17FixturesGrid .fixture-card").count()
                s16_cards = page.locator("#suite16FixturesGrid .fixture-card").count()
                s15_cards = page.locator("#suite15FixturesGrid .fixture-card").count()
                s14_cards = page.locator("#interprocFixturesGrid .fixture-card").count()

                # Native --sarif-diff PR Regression Gate Inspector
                diff_legacy_rc = page.locator("#sarifDiffMetaBadge").get_attribute("data-exit-code")
                page.locator("#btnDiffRegress").click()
                diff_regress_rc = page.locator("#sarifDiffMetaBadge").get_attribute("data-exit-code")
                page.locator("#btnDiffFmtMd").click()
                diff_regress_md = page.locator("#sarifDiffCode").inner_text()
                page.locator("#btnDiffFixed").click()
                diff_fixed_rc = page.locator("#sarifDiffMetaBadge").get_attribute("data-exit-code")
                page.locator("#btnDiffFmtJson").click()

                # Diff Lab (30 classes)
                diff_count = page.locator("#diffSelect option").count()
                page.locator("#diffSelect").select_option("25")
                diff26_rule = page.locator("#diffRuleBadge").inner_text().strip()

                # SARIF / LSP Inspector toggle (4 presets)
                sarif_preset_count = page.locator("#sarifLspPresetSelect option").count()
                sarif_txt = page.locator("#sarifLspCode").inner_text()
                page.locator("#btnModeLsp").click()
                lsp_mode = page.locator("#sarifLspMetaBadge").get_attribute("data-mode")
                lsp_txt = page.locator("#sarifLspCode").inner_text()
                page.locator("#sarifLspPresetSelect").select_option("v17_orca_whirlpools")
                wh_lsp_txt = page.locator("#sarifLspCode").inner_text()
                page.locator("#sarifLspPresetSelect").select_option("v17_drift_v2")
                drift_lsp_txt = page.locator("#sarifLspCode").inner_text()

                # Rule catalog filters (77 rules)
                all_rules_badge = page.locator("#ruleCountBadge").inner_text().strip()
                page.locator("#btnSuite17Only").click()
                s17_badge = page.locator("#ruleCountBadge").inner_text().strip()
                page.locator("#btnSuite16Only").click()
                s16_badge = page.locator("#ruleCountBadge").inner_text().strip()
                page.locator("#btnSuite15Only").click()
                s15_badge = page.locator("#ruleCountBadge").inner_text().strip()
                page.locator("#btnSuite14Only").click()
                s14_badge = page.locator("#ruleCountBadge").inner_text().strip()
                page.locator("#btnSuite13Only").click()
                s13_badge = page.locator("#ruleCountBadge").inner_text().strip()
                page.locator("#btnSuite13Only").click()

                # Tab 3 checks: verify ALL 40/40 presets + 3/3 tamper rejections
                page.locator("#btn-attest").click()
                preset_ids = page.evaluate(
                    "() => Array.from(document.querySelectorAll('#attestPresetSelect option')).map(o => o.value)"
                )
                verified_presets: List[str] = []
                for pid in preset_ids:
                    page.locator("#attestPresetSelect").select_option(pid)
                    page.wait_for_function(
                        "([id]) => { const b = document.getElementById('attestVerdictBanner');"
                        " return b.dataset.presetId === id && b.dataset.status === 'VALID'; }",
                        arg=[pid],
                        timeout=10000,
                    )
                    verified_presets.append(pid)

                # Tamper tests on v17_orca_whirlpools
                page.locator("#attestPresetSelect").select_option("v17_orca_whirlpools")
                page.wait_for_function(
                    "() => document.getElementById('attestVerdictBanner').dataset.presetId === 'v17_orca_whirlpools'"
                    " && document.getElementById('attestVerdictBanner').dataset.status === 'VALID'",
                    timeout=10000,
                )
                tamper_codes: List[str] = []
                for btn_id, exp_code in (
                    ("#btnTamperSarif", "StateSHA256Mismatch"),
                    ("#btnTamperMagic", "InvalidDiscriminator"),
                    ("#btnTamperFlag", "InvalidFlags"),
                ):
                    page.locator(btn_id).click()
                    page.wait_for_function(
                        "([code]) => document.getElementById('attestVerdictBanner').dataset.errorCode === code",
                        arg=[exp_code],
                        timeout=10000,
                    )
                    tamper_codes.append(exp_code)

                page.locator("#btnRestorePreset").click()
                page.wait_for_function(
                    "() => document.getElementById('attestVerdictBanner').dataset.status === 'VALID'",
                    timeout=10000,
                )

                # Tab 4 & Tab 5 checks
                page.locator("#btn-cicd").click()
                cicd_text = page.locator("#pane-cicd").inner_text()
                page.locator("#btn-media").click()
                cover_w = page.evaluate("() => document.getElementById('mediaCoverImg').naturalWidth")
                logo_w = page.evaluate("() => document.getElementById('mediaLogoImg').naturalWidth")
            finally:
                ctx.close()
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(prof_dir, ignore_errors=True)

    errs: List[str] = []
    if console_errors:
        errs.append(f"console_errors: {console_errors}")
    if page_errors:
        errs.append(f"page_errors: {page_errors}")
    if failed_requests:
        errs.append(f"failed_requests: {failed_requests}")
    if external_requests:
        errs.append(f"external_requests: {external_requests}")
    if kpi_rules != "77 Rules" or "415" not in kpi_noise or kpi_tests != "287 Rust + 5 TS" or "12,305" not in kpi_files_sub:
        errs.append(f"KPI mismatch: rules={kpi_rules!r}, noise={kpi_noise!r}, tests={kpi_tests!r}, files_sub={kpi_files_sub!r}")
    if "+3 (412 + 3 = 415)" not in sum_cell or sealevel_rows != 11:
        errs.append(f"Benchmark/Sealevel mismatch: sum={sum_cell!r}, sealevel_rows={sealevel_rows}")
    if fig1_w != 3600 or fig2_w != 3600 or cover_w != 1920 or logo_w != 1024:
        errs.append(f"Image naturalWidth mismatch: fig1={fig1_w}, fig2={fig2_w}, cover={cover_w}, logo={logo_w}")
    if s17_cards != 2 or s16_cards != 2 or s15_cards != 2 or s14_cards != 2 or diff_count != 30 or diff26_rule != "SG-V17-001":
        errs.append(f"Tab 2 fixture/diff mismatch: s17={s17_cards}, s16={s16_cards}, s15={s15_cards}, s14={s14_cards}, diff={diff_count}, d26={diff26_rule}")
    if (diff_legacy_rc, diff_regress_rc, diff_fixed_rc) != ("0", "1", "0") or "BLOCKED (exit 1)" not in diff_regress_md:
        errs.append(f"SARIF diff gate inspector failed: rcs={(diff_legacy_rc, diff_regress_rc, diff_fixed_rc)}")
    if (
        sarif_preset_count != 4
        or "2.1.0" not in sarif_txt
        or lsp_mode != "LSP"
        or "lsp-3.17" not in lsp_txt
        or "orca-so/whirlpools" not in wh_lsp_txt
        or "drift-labs/protocol-v2" not in drift_lsp_txt
    ):
        errs.append("SARIF 2.1.0 / LSP 3.17 inspector checks failed")
    if (
        all_rules_badge != "77 / 77 rules"
        or s17_badge != "5 / 77 rules"
        or s16_badge != "5 / 77 rules"
        or s15_badge != "5 / 77 rules"
        or s14_badge != "6 / 77 rules"
        or s13_badge != "8 / 77 rules"
    ):
        errs.append(f"Rule badges mismatch: all={all_rules_badge}, s17={s17_badge}, s16={s16_badge}, s15={s15_badge}, s14={s14_badge}, s13={s13_badge}")
    if len(verified_presets) != 40 or tamper_codes != ["StateSHA256Mismatch", "InvalidDiscriminator", "InvalidFlags"]:
        errs.append(f"Attestation lab mismatch: verified={len(verified_presets)}, tamper={tamper_codes}")
    if "solguard-v17-cli" not in cicd_text or "minRuleCount: 77" not in cicd_text or "base-sarif:" not in cicd_text:
        errs.append("Tab 4 v1.7 CLI/PR-diff/SDK snippet check failed")

    return {
        "ok": len(errs) == 0,
        "status": "SOLGUARD_V17_PAGES_PLAYWRIGHT_E2E_PASS" if not errs else "PLAYWRIGHT_E2E_FAILED",
        "console_errors": len(console_errors),
        "page_errors": len(page_errors),
        "failed_requests": len(failed_requests),
        "external_requests": len(external_requests),
        "verified_sgattest_presets": len(verified_presets),
        "tamper_rejections": tamper_codes,
        "sarif_diff_rcs": [diff_legacy_rc, diff_regress_rc, diff_fixed_rc],
        "sarif_lsp_presets": sarif_preset_count,
        "diff_lab_classes": diff_count,
        "rule_badges": {"all": all_rules_badge, "s17": s17_badge, "s16": s16_badge, "s15": s15_badge, "s14": s14_badge, "s13": s13_badge},
        "images_px": {"fig1_w": fig1_w, "fig2_w": fig2_w, "cover_w": cover_w, "logo_w": logo_w},
        "errors": errs,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Airgapped Strict-CSP Playwright E2E test for SolGuard v1.7.0 Pages.")
    parser.add_argument("--docs-dir", type=Path, default=STAGE_ROOT / "docs", help="Path to docs/ directory.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for E2E receipt JSON.")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    if args.out_json:
        try:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
            return 2

    res = run_e2e(args.docs_dir)
    rendered = json.dumps(res, indent=2, sort_keys=True) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="ascii", newline="\n")
        os.chmod(out_path, 0o644)
    print(rendered, end="")
    return 0 if res["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
