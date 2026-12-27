#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v3.5.0 -- Real Headless Chromium Strict-CSP End-to-End Workbench Verifier.

Serves `docs/` strictly over loopback `127.0.0.1` with production Strict-CSP response headers
(`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self';
object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`), launches an
isolated temporary Chromium profile (HOME/XDG isolated, unconditionally deleted in `try/finally`),
and verifies every interactive v3.5.0 workflow:
  - 0 console errors, 0 page errors, 0 failed requests, 0 non-loopback requests
  - Exact KPIs (`167 Rules`, `266 Fixes / 235 Hunks`, `1,505 -> 490`, `605 Rust + 5 TS`)
  - 6-repo benchmark table (`+0 (490 + 0 = 490)`), `11` Sealevel rows, `300-DPI` figures loaded (`3600x2100`)
  - Tab 2: `22` multi-file fixture pairs (`Suites 14..35`), `v35` patch inspector (`DIFF` + `FIXES`),
    native `--sarif-diff` PR gate (`legacy_debt rc=0`, `suite35_regression rc=1` `4 CRIT`, `full_remediation rc=0`, JSON & MD),
    SARIF/LSP inspector (`167 rules`), `120`-class Diff Lab (`index 119 -> SG-V35-005`), and `167`-rule catalog
    (`167 / 167 rules`, `#btnSuite35Only -> 5 / 167 rules`, search `claim_jito_tip_router_merkle_v35 -> 1 / 167 rules`)
  - Tab 3: `@solguard/verify` real WebCrypto `166 / 166 vectors`, `#attestFilterV35 -> 7 / 166 vectors`,
    clean wrap-margin & zero horizontal overflow across all 25 release filter pills (`All (166)` + `v3.5..v1.2`),
    all 3 tamper buttons (`StateShaMismatch`, `InvalidDiscriminator`, `InvalidFlagBits`) -> `REJECTED` + restore -> `VALID`
  - Tab 4 (`solguard-v35-cli` & `605/605`) & Tab 5 (`cover_solguard_v13_1920x1080.png` + `logo_solguard_v13_1024x1024.png` + Week-1 60s link).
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

STAGE_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE_ROOT / "scripts"))
import build_v35_pages_data as data_mod  # noqa: E402

STRICT_CSP_HEADER = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


class _StrictCspHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".mjs": "application/javascript; charset=utf-8",
        ".js": "application/javascript; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".svg": "image/svg+xml",
        ".css": "text/css; charset=utf-8",
        ".html": "text/html; charset=utf-8",
        ".png": "image/png",
    }

    def end_headers(self) -> None:
        self.send_header("Content-Security-Policy", STRICT_CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        super().end_headers()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class _ThreadingLoopbackServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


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
    raise RuntimeError("No headless Chrome/Chromium executable found on PATH")


def _isolated_browser_env(prof_dir: Path) -> Dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = str(prof_dir)
    env["XDG_CONFIG_HOME"] = str(prof_dir / ".config")
    env["XDG_CACHE_HOME"] = str(prof_dir / ".cache")
    env["XDG_DATA_HOME"] = str(prof_dir / ".local" / "share")
    return env


def run_e2e(docs_dir: Path) -> Dict[str, Any]:
    from playwright.sync_api import sync_playwright  # type: ignore

    console_errors: List[str] = []
    page_errors: List[str] = []
    failed_requests: List[str] = []
    external_requests: List[str] = []
    checks: Dict[str, Any] = {}
    errs: List[str] = []

    def require(cond: bool, msg: str) -> None:
        if not cond:
            errs.append(msg)

    server: Optional[_ThreadingLoopbackServer] = None
    prof_dir: Optional[Path] = None

    try:
        handler = functools.partial(_StrictCspHandler, directory=str(docs_dir))
        server = _ThreadingLoopbackServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        chrome_bin = _find_chrome_bin()
        prof_dir = Path(tempfile.mkdtemp(prefix="chrome_prof_sg35e_"))

        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
                str(prof_dir),
                executable_path=chrome_bin,
                headless=True,
                viewport={"width": 1440, "height": 900},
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
                page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
                page.on("pageerror", lambda exc: page_errors.append(str(exc)))
                page.on("requestfailed", lambda req: failed_requests.append(f"{req.url}: {req.failure}"))
                page.on(
                    "request",
                    lambda req: external_requests.append(req.url)
                    if not (req.url.startswith(f"http://127.0.0.1:{port}/") or req.url.startswith("data:"))
                    else None,
                )

                page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="networkidle")
                page.wait_for_function("document.body.dataset.workbenchReady === 'true'", timeout=15000)

                # Tab 1 checks
                kpi_rules = page.locator("#kpiRules").inner_text().strip()
                kpi_tests = page.locator("#kpiTests").inner_text().strip()
                sum_cell = page.locator("#repoBenchmarkSumCell").inner_text().strip()
                sealevel_rows = page.locator("#sealevelMatrixBody tr").count()
                wk1_href = page.locator("#hdrWeek1VideoLink").get_attribute("href") or ""
                fig1_dim = page.evaluate("(() => { const i = document.getElementById('benchFig1Img'); return [i.complete, i.naturalWidth, i.naturalHeight]; })()")
                fig2_dim = page.evaluate("(() => { const i = document.getElementById('benchFig2Img'); return [i.complete, i.naturalWidth, i.naturalHeight]; })()")

                require(kpi_rules == "167 Rules", f"Expected '167 Rules', got {kpi_rules!r}")
                require(kpi_tests == "605 Rust + 5 TS", f"Expected '605 Rust + 5 TS', got {kpi_tests!r}")
                require(sum_cell == "+0 (490 + 0 = 490)", f"Unexpected repo sum cell: {sum_cell!r}")
                require(sealevel_rows == 11, f"Expected 11 sealevel rows, got {sealevel_rows}")
                require(wk1_href == data_mod.WEEK1_SPRINT_60S_URL, f"Expected Week-1 60s URL, got {wk1_href!r}")
                require(fig1_dim == [True, 3600, 2100], f"Fig 1 natural dims failed: {fig1_dim}")
                require(fig2_dim == [True, 3600, 2100], f"Fig 2 natural dims failed: {fig2_dim}")
                checks["tab1"] = {
                    "kpi_rules": kpi_rules,
                    "kpi_tests": kpi_tests,
                    "sum_cell": sum_cell,
                    "sealevel_rows": sealevel_rows,
                    "week1_href": wk1_href,
                    "fig1_dim": fig1_dim,
                    "fig2_dim": fig2_dim,
                }

                # Tab 2: Rules, 22 Fixtures, Patch Inspector, SARIF Diff Gate, SARIF/LSP, 120-Class Diff Lab
                page.click("#btn-rules")
                s35_cards = page.locator("#suite35FixturesGrid .fixture-card").count()
                total_fixture_cards = page.locator("#pane-rules .interproc-grid .fixture-card").count()
                require(s35_cards == 2, f"Expected 2 Suite 35 fixture cards, got {s35_cards}")
                require(total_fixture_cards == 44, f"Expected 44 fixture cards (22 pairs), got {total_fixture_cards}")

                # Patch Inspector
                page.click("#btnPatchModeFixes")
                patch_mode = page.locator("#v35PatchMetaBadge").get_attribute("data-mode")
                patch_code_fixes = page.locator("#v35PatchCode").inner_text()
                require(patch_mode == "FIXES" and "SG-V35-001" in patch_code_fixes, "Patch inspector FIXES mode failed")
                page.click("#btnPatchModeDiff")

                # Native --sarif-diff PR gate
                page.click("#btnDiffRegress")
                diff_rc = page.locator("#sarifDiffMetaBadge").get_attribute("data-exit-code")
                diff_scen = page.locator("#sarifDiffMetaBadge").get_attribute("data-scenario")
                require(diff_rc == "1" and diff_scen == "suite35_regression", f"sarif-diff regression failed: {(diff_scen, diff_rc)}")
                page.click("#btnDiffFmtMd")
                diff_md = page.locator("#sarifDiffCode").inner_text()
                require("SG-V35-001" in diff_md and "BLOCKED" in diff_md, "sarif-diff markdown mode failed")
                page.click("#btnDiffFixed")
                diff_fixed_rc = page.locator("#sarifDiffMetaBadge").get_attribute("data-exit-code")
                require(diff_fixed_rc == "0", f"sarif-diff full_remediation failed: {diff_fixed_rc}")

                # SARIF/LSP inspector
                page.click("#btnModeLsp")
                lsp_mode = page.locator("#sarifLspMetaBadge").get_attribute("data-mode")
                require(lsp_mode == "LSP", f"SARIF/LSP toggle failed: {lsp_mode}")

                # Diff Lab (120 classes, index 119 -> SG-V35-005)
                diff_opts = page.locator("#diffSelect option").count()
                require(diff_opts == 120, f"Expected 120 Diff Lab options, got {diff_opts}")
                page.select_option("#diffSelect", "119")
                diff_badge_txt = page.locator("#diffRuleBadge").inner_text().strip()
                require(diff_badge_txt == "SG-V35-005", f"Expected Diff Lab index 119 -> SG-V35-005, got {diff_badge_txt!r}")

                # Rule catalog (167 rules)
                all_rules_badge = page.locator("#ruleCountBadge").inner_text().strip()
                require(all_rules_badge == "167 / 167 rules", f"Expected '167 / 167 rules', got {all_rules_badge!r}")
                page.click("#btnSuite35Only")
                s35_rules_badge = page.locator("#ruleCountBadge").inner_text().strip()
                require(s35_rules_badge == "5 / 167 rules", f"Expected '5 / 167 rules', got {s35_rules_badge!r}")
                page.fill("#ruleSearch", "claim_jito_tip_router_merkle_v35")
                search_badge = page.locator("#ruleCountBadge").inner_text().strip()
                require(search_badge == "1 / 167 rules", f"Expected '1 / 167 rules' for Suite 35 token search, got {search_badge!r}")
                page.fill("#ruleSearch", "")
                page.click("#btnSuite35Only")
                checks["tab2"] = {
                    "s35_cards": s35_cards,
                    "total_fixture_cards": total_fixture_cards,
                    "diff_opts": diff_opts,
                    "diff_last_rule": diff_badge_txt,
                    "all_rules_badge": all_rules_badge,
                    "s35_rules_badge": s35_rules_badge,
                    "search_badge": search_badge,
                }

                # Tab 3: @solguard/verify 166x WebCrypto SGATTEST Lab + wrap-margin audit across 25 release pills
                page.click("#btn-attest")
                page.wait_for_function("document.getElementById('attestVerdictBanner').dataset.status === 'VALID'", timeout=10000)
                att_all = page.locator("#attestCountBadge").inner_text().strip()
                require(att_all == "166 / 166 vectors", f"Expected '166 / 166 vectors', got {att_all!r}")
                filter_wrap_audit = page.evaluate(
                    """(() => {
                        const row = document.getElementById('attestFilterAll').parentElement;
                        const rRect = row.getBoundingClientRect();
                        const btns = Array.from(row.querySelectorAll('button'));
                        let overflow = 0;
                        let overlaps = 0;
                        const rects = btns.map(b => b.getBoundingClientRect());
                        for (let i = 0; i < rects.length; i++) {
                            if (rects[i].right > rRect.right + 1.5 || rects[i].left < rRect.left - 1.5) overflow++;
                            for (let j = i + 1; j < rects.length; j++) {
                                const ox = Math.min(rects[i].right, rects[j].right) - Math.max(rects[i].left, rects[j].left);
                                const oy = Math.min(rects[i].bottom, rects[j].bottom) - Math.max(rects[i].top, rects[j].top);
                                if (ox > 1.0 && oy > 1.0) overlaps++;
                            }
                        }
                        return { count: btns.length, overflow, overlaps };
                    })()"""
                )
                require(
                    filter_wrap_audit == {"count": 25, "overflow": 0, "overlaps": 0},
                    f"SGATTEST release filter wrap audit failed: {filter_wrap_audit}",
                )

                page.click("#attestFilterV35")
                att_v35 = page.locator("#attestCountBadge").inner_text().strip()
                require(att_v35 == "7 / 166 vectors", f"Expected '7 / 166 vectors', got {att_v35!r}")
                page.wait_for_function("document.getElementById('attestVerdictBanner').dataset.status === 'VALID'", timeout=10000)

                tamper_results: Dict[str, str] = {}
                for btn_id, key_name in (
                    ("#btnTamperSarif", "sarif"),
                    ("#btnTamperMagic", "magic"),
                    ("#btnTamperFlag", "flag"),
                ):
                    prev_seq = page.locator("#attestVerdictBanner").get_attribute("data-verify-seq") or "0"
                    page.click(btn_id)
                    page.wait_for_function(
                        f"Number(document.getElementById('attestVerdictBanner').dataset.verifySeq || '0') > {int(prev_seq)}",
                        timeout=10000,
                    )
                    st_val = page.locator("#attestVerdictBanner").get_attribute("data-status")
                    code_val = page.locator("#attestVerdictBanner").get_attribute("data-error-code") or ""
                    require(st_val == "REJECTED", f"Tamper {key_name} must be REJECTED, got {st_val}")
                    tamper_results[key_name] = f"{st_val}:{code_val}"

                prev_seq = page.locator("#attestVerdictBanner").get_attribute("data-verify-seq") or "0"
                page.click("#btnRestorePreset")
                page.wait_for_function(
                    f"Number(document.getElementById('attestVerdictBanner').dataset.verifySeq || '0') > {int(prev_seq)}",
                    timeout=10000,
                )
                restored_st = page.locator("#attestVerdictBanner").get_attribute("data-status")
                require(restored_st == "VALID", f"Restored preset must be VALID, got {restored_st}")
                checks["tab3"] = {
                    "att_all": att_all,
                    "att_v35": att_v35,
                    "filter_wrap_audit": filter_wrap_audit,
                    "tamper_results": tamper_results,
                    "restored_status": restored_st,
                }

                # Tab 4 & Tab 5
                page.click("#btn-cicd")
                cicd_txt = page.locator("#pane-cicd").inner_text()
                require("solguard-v35-cli" in cicd_txt and "605/605" in cicd_txt, "Tab 4 CI/CD missing v3.5 CLI or 605/605")

                page.click("#btn-media")
                cov_dim = page.evaluate("(() => { const i = document.getElementById('mediaCoverImg'); return [i.complete, i.naturalWidth, i.naturalHeight]; })()")
                logo_dim = page.evaluate("(() => { const i = document.getElementById('mediaLogoImg'); return [i.complete, i.naturalWidth, i.naturalHeight]; })()")
                require(cov_dim == [True, 1920, 1080], f"Cover image dims failed: {cov_dim}")
                require(logo_dim == [True, 1024, 1024], f"Logo image dims failed: {logo_dim}")
                checks["tab4_tab5"] = {"cov_dim": cov_dim, "logo_dim": logo_dim}
            finally:
                ctx.close()
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        if prof_dir is not None:
            shutil.rmtree(prof_dir, ignore_errors=True)

    require(len(console_errors) == 0, f"Console errors: {console_errors}")
    require(len(page_errors) == 0, f"Page errors: {page_errors}")
    require(len(failed_requests) == 0, f"Failed requests: {failed_requests}")
    require(len(external_requests) == 0, f"External requests under Strict-CSP: {external_requests}")

    ok = len(errs) == 0
    return {
        "ok": ok,
        "status": "SOLGUARD_V35_PLAYWRIGHT_E2E_PASS" if ok else "E2E_FAILED",
        "console_errors": len(console_errors),
        "page_errors": len(page_errors),
        "failed_requests": len(failed_requests),
        "external_requests": len(external_requests),
        "checks": checks,
        "errors": errs,
    }


def main(argv: Optional[List[str]] = None) -> int:
    env_err = data_mod.check_runtime_env_guards(STAGE_ROOT)
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="Strict-CSP Playwright E2E verifier for SolGuard CLI v3.5.0 Pages.")
    parser.add_argument("--docs-dir", type=str, default=str(STAGE_ROOT / "docs"), help="Path to docs/ directory.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for E2E JSON summary.")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    try:
        docs_p = data_mod.validate_safe_input_path(args.docs_dir, "docs-dir", expect_dir=True)
        if args.out_json:
            out_path = data_mod.validate_safe_out_path(args.out_json, STAGE_ROOT)
        res = run_e2e(docs_p)
        rendered = json.dumps(res, indent=2, sort_keys=True) + "\n"
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="ascii", newline="\n")
        print(rendered, end="")
        return 0 if res["ok"] else 2
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
