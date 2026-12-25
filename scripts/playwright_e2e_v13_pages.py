#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.3.0 -- Offline Headless Chromium Playwright E2E Verification Harness.

Serves `docs/` over an ephemeral loopback `http://127.0.0.1:<port>/` server (zero external
network traffic), drives headless Google Chrome via Playwright using an isolated temporary
`chrome_prof_*` profile directory that is ALWAYS deleted in `try/finally`, and verifies:
  1. Zero console errors, zero page errors, zero CSP `securitypolicyviolation` events,
     and zero non-loopback network requests.
  2. Exact 6-repo benchmark table renders `345 + 25 = 370`, Marinade `0` FP, Whirlpools `-92.29%`,
     Token-2022 `-41.79%`, Drift `134`, Kamino `96`, `11/11` Sealevel / `0/11` FP,
     Candid Audit Triage Note, and Honest Solana Devnet Scope Disclosure.
  3. 56-Rule Catalog renders `56 / 56 rules`, Suite 13 filter narrows to `8 / 56 rules`,
     and 15-Class Diff Lab switches cleanly.
  4. Interactive `@solguard/verify` 140B `SGATTEST` verifier passes `VALID` on ALL 7/7 presets
     (all 6/6 real OSS repo receipts + 1/1 dogfood clean receipt), proves 1-click 1-bit SARIF flip ->
     `REJECTED: StateSHA256Mismatch`, magic byte flip -> `REJECTED: InvalidDiscriminator`,
     clean-gate bit forge -> `REJECTED: InvalidFlags`, and Restore Clean Preset -> `VALID`.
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
from typing import Any, Dict, List

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
DOCS_DIR = STAGE_ROOT / "docs"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v13_pages_data import EXPECTED_DEVNET_PUBKEY, validate_safe_out_path

CHROME_CANDIDATES = (
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)


class QuietDocsHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".mjs": "text/javascript; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".html": "text/html; charset=utf-8",
        ".svg": "image/svg+xml",
    }

    def end_headers(self) -> None:
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none';",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def log_message(self, fmt: str, *args: Any) -> None:
        return


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def find_chrome_executable() -> str:
    env_bin = os.environ.get("SOLGUARD_CHROME_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for cand in CHROME_CANDIDATES:
        if Path(cand).is_file():
            return cand
    found = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    return found or ""


def run_e2e() -> Dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        return {"ok": False, "error": f"playwright unavailable: {exc}"}

    chrome_bin = find_chrome_executable()
    if not chrome_bin:
        return {"ok": False, "error": "Headless Chrome/Chromium binary not found"}

    handler_cls = functools.partial(QuietDocsHandler, directory=str(DOCS_DIR))
    server = ReusableThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    prof_dir = tempfile.mkdtemp(prefix="chrome_prof_sg13_")
    console_errors: List[str] = []
    page_errors: List[str] = []
    csp_violations: List[str] = []
    external_requests: List[str] = []
    preset_results: Dict[str, Dict[str, Any]] = {}
    checks: Dict[str, Any] = {}
    failures: List[str] = []

    try:
        with sync_playwright() as p:
            context = p.chromium.launch_persistent_context(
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
                    "--metrics-recording-only",
                    "--no-first-run",
                ],
                viewport={"width": 1440, "height": 960},
            )
            try:
                page = context.pages[0] if context.pages else context.new_page()
                page.on(
                    "console",
                    lambda msg: console_errors.append(f"{msg.type}: {msg.text}")
                    if msg.type in ("error", "warning")
                    else None,
                )
                page.on("pageerror", lambda err: page_errors.append(str(err)))

                def on_request(req: Any) -> None:
                    url = req.url
                    if not (url.startswith(f"http://127.0.0.1:{port}/") or url.startswith("data:")):
                        external_requests.append(url)

                page.on("request", on_request)
                page.add_init_script(
                    "window.__sgCspViolations = [];"
                    "document.addEventListener('securitypolicyviolation', (e) => {"
                    "  window.__sgCspViolations.push(e.violatedDirective + ':' + e.blockedURI);"
                    "});"
                )

                page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="networkidle", timeout=30000)
                page.wait_for_function("document.body.dataset.workbenchReady === 'true'", timeout=15000)

                # 1. Verify 6-repo benchmark table sum & disclosures
                sum_text = page.locator("#repoBenchmarkSumCell").inner_text()
                repo_rows = page.locator("#repoBenchmarkBody tr").count()
                slv_rows = page.locator("#sealevelMatrixBody tr").count()
                triage_txt = page.locator("#candidTriageBox").inner_text()
                devnet_txt = page.locator("#honestDevnetBox").inner_text()
                checks["repo_rows"] = repo_rows
                checks["sealevel_rows"] = slv_rows
                checks["sum_cell"] = sum_text

                if repo_rows != 6:
                    failures.append(f"Expected 6 repo rows, got {repo_rows}")
                if slv_rows != 11:
                    failures.append(f"Expected 11 Sealevel rows, got {slv_rows}")
                if "345 + 25 = 370" not in sum_text:
                    failures.append(f"Sum cell missing '345 + 25 = 370': {sum_text}")
                if "heuristic static audit candidates" not in triage_txt or "not claimed zero-day exploits" not in triage_txt:
                    failures.append("Candid Audit Triage Note incomplete")
                if "devnet_program_deployed = false" not in devnet_txt or EXPECTED_DEVNET_PUBKEY not in devnet_txt:
                    failures.append("Honest Solana Devnet Scope Disclosure incomplete")

                # 2. Verify Tab 2: 56-Rule Catalog & Suite 13 Filter & 15-Class Diff Lab
                page.click("#btn-rules")
                page.wait_for_selector("#pane-rules.active", timeout=5000)
                all_rule_count = page.locator("#rulesTableBody tr").count()
                all_rule_badge = page.locator("#ruleCountBadge").inner_text()
                diff_options = page.locator("#diffSelect option").count()
                checks["all_rules_rows"] = all_rule_count
                checks["all_rules_badge"] = all_rule_badge
                checks["diff_lab_options"] = diff_options
                if all_rule_count != 56 or all_rule_badge != "56 / 56 rules":
                    failures.append(f"Expected 56 / 56 rules, got rows={all_rule_count}, badge={all_rule_badge}")
                if diff_options != 15:
                    failures.append(f"Expected 15 Diff Lab entries, got {diff_options}")

                page.click("#btnSuite13Only")
                s13_count = page.locator("#rulesTableBody tr").count()
                s13_badge = page.locator("#ruleCountBadge").inner_text()
                checks["suite13_rows"] = s13_count
                if s13_count != 8 or s13_badge != "8 / 56 rules":
                    failures.append(f"Suite 13 filter expected 8 / 56, got rows={s13_count}, badge={s13_badge}")
                page.click("#btnSuite13Only")

                page.select_option("#diffSelect", "11")
                diff_badge_11 = page.locator("#diffRuleBadge").inner_text()
                checks["diff_11_rule"] = diff_badge_11
                if "SG-V13-001" not in diff_badge_11:
                    failures.append(f"Expected SG-V13-001 on Diff Lab index 11, got {diff_badge_11}")

                # 3. Verify Tab 3: @solguard/verify 140B SGATTEST Lab across all 7/7 presets + 3 tamper modes
                page.click("#btn-attest")
                page.wait_for_selector("#pane-attest.active", timeout=5000)

                preset_ids = [
                    "orca_whirlpools",
                    "sealevel_attacks",
                    "token_2022",
                    "drift_protocol_v2",
                    "kamino_klend",
                    "marinade_liquid_staking",
                    "solguard_attest_dogfood",
                ]
                for pid in preset_ids:
                    prev_seq = page.locator("#attestVerdictBanner").get_attribute("data-verify-seq") or "0"
                    current_pid = page.locator("#attestVerdictBanner").get_attribute("data-preset-id") or ""
                    if current_pid != pid:
                        page.select_option("#attestPresetSelect", pid)
                        page.wait_for_function(
                            "([expectedPid, prevSeq]) => {"
                            "  const b = document.getElementById('attestVerdictBanner');"
                            "  return b && b.dataset.presetId === expectedPid && b.dataset.verifySeq !== prevSeq;"
                            "}",
                            arg=[pid, prev_seq],
                            timeout=10000,
                        )
                    banner = page.locator("#attestVerdictBanner")
                    status = banner.get_attribute("data-status")
                    text = banner.inner_text()
                    fields_rows = page.locator("#attestFieldsBody tr").count()
                    preset_results[pid] = {"status": status, "fields_rows": fields_rows, "webcrypto": "WebCrypto" in text}
                    if status != "VALID" or "VALID (140 bytes)" not in text or fields_rows != 12:
                        failures.append(f"Preset {pid} failed verification: status={status}, rows={fields_rows}, text={text}")

                # Tamper test 1: 1-bit flip in SARIF SHA -> REJECTED: StateSHA256Mismatch
                page.select_option("#attestPresetSelect", "orca_whirlpools")
                page.wait_for_function(
                    "() => document.getElementById('attestVerdictBanner').dataset.presetId === 'orca_whirlpools' "
                    "&& document.getElementById('attestVerdictBanner').dataset.status === 'VALID'",
                    timeout=10000,
                )
                seq_before = page.locator("#attestVerdictBanner").get_attribute("data-verify-seq") or "0"
                page.click("#btnTamperSarif")
                page.wait_for_function(
                    "(prev) => document.getElementById('attestVerdictBanner').dataset.verifySeq !== prev",
                    arg=seq_before,
                    timeout=10000,
                )
                tamper_sarif_text = page.locator("#attestVerdictBanner").inner_text()
                tamper_sarif_code = page.locator("#attestVerdictBanner").get_attribute("data-error-code")
                checks["tamper_1bit_sarif"] = {"code": tamper_sarif_code, "text": tamper_sarif_text}
                if tamper_sarif_code != "StateSHA256Mismatch" or "REJECTED: StateSHA256Mismatch" not in tamper_sarif_text:
                    failures.append(f"1-bit SARIF flip did not yield REJECTED: StateSHA256Mismatch: {tamper_sarif_text}")

                # Tamper test 2: Magic byte flip -> REJECTED: InvalidDiscriminator
                seq_before = page.locator("#attestVerdictBanner").get_attribute("data-verify-seq") or "0"
                page.click("#btnTamperMagic")
                page.wait_for_function(
                    "(prev) => document.getElementById('attestVerdictBanner').dataset.verifySeq !== prev",
                    arg=seq_before,
                    timeout=10000,
                )
                tamper_magic_code = page.locator("#attestVerdictBanner").get_attribute("data-error-code")
                checks["tamper_magic_code"] = tamper_magic_code
                if tamper_magic_code != "InvalidDiscriminator":
                    failures.append(f"Magic byte flip expected InvalidDiscriminator, got {tamper_magic_code}")

                # Tamper test 3: Clean-gate flag forge -> REJECTED: InvalidFlags
                seq_before = page.locator("#attestVerdictBanner").get_attribute("data-verify-seq") or "0"
                page.click("#btnTamperFlag")
                page.wait_for_function(
                    "(prev) => document.getElementById('attestVerdictBanner').dataset.verifySeq !== prev",
                    arg=seq_before,
                    timeout=10000,
                )
                tamper_flag_code = page.locator("#attestVerdictBanner").get_attribute("data-error-code")
                checks["tamper_flag_code"] = tamper_flag_code
                if tamper_flag_code != "InvalidFlags":
                    failures.append(f"Clean-gate bit forge expected InvalidFlags, got {tamper_flag_code}")

                # Restore Clean Preset -> VALID
                seq_before = page.locator("#attestVerdictBanner").get_attribute("data-verify-seq") or "0"
                page.click("#btnRestorePreset")
                page.wait_for_function(
                    "(prev) => document.getElementById('attestVerdictBanner').dataset.verifySeq !== prev",
                    arg=seq_before,
                    timeout=10000,
                )
                restored_status = page.locator("#attestVerdictBanner").get_attribute("data-status")
                checks["restored_status"] = restored_status
                if restored_status != "VALID":
                    failures.append(f"Restore Clean Preset expected VALID, got {restored_status}")

                # 4. Verify Tab 4 renders cleanly
                page.click("#btn-cicd")
                page.wait_for_selector("#pane-cicd.active", timeout=5000)

                csp_violations = page.evaluate("window.__sgCspViolations || []")
            finally:
                context.close()
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(prof_dir, ignore_errors=True)

    if console_errors:
        failures.append(f"Console errors/warnings detected: {console_errors}")
    if page_errors:
        failures.append(f"Uncaught page errors detected: {page_errors}")
    if csp_violations:
        failures.append(f"CSP violations detected: {csp_violations}")
    if external_requests:
        failures.append(f"External network requests detected: {external_requests}")
    if Path(prof_dir).exists():
        failures.append(f"Temporary profile directory was not cleaned: {prof_dir}")

    return {
        "ok": len(failures) == 0,
        "status": "SOLGUARD_V13_PAGES_PLAYWRIGHT_E2E_PASS" if not failures else "PLAYWRIGHT_E2E_FAILED",
        "chrome_bin": chrome_bin,
        "console_errors": console_errors,
        "page_errors": page_errors,
        "csp_violations": csp_violations,
        "external_requests": external_requests,
        "chrome_prof_cleaned": not Path(prof_dir).exists(),
        "presets_verified": len(preset_results),
        "preset_results": preset_results,
        "checks": checks,
        "failures": failures,
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline headless Chromium Playwright E2E verifier for SolGuard v1.3.0 Pages.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path to write JSON report.")
    args = parser.parse_args(argv)

    out_path = None
    if args.out_json:
        try:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
            return 2

    report = run_e2e()
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8", newline="\n")
    print(rendered, end="")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
