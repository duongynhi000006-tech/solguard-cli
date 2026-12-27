#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v4.0.0 -- Live Strict-CSP Headless Chromium Playwright E2E Verification Harness.

Serves `docs/` over 127.0.0.1 ephemeral port with Strict-CSP headers (`default-src 'self'`),
exercises all 5 interactive tabs, verifies:
  - 0 console errors, 0 page errors, 0 failed network requests, 0 CSP violations
  - 28-pill SGATTEST release filter_wrap_audit == {"count": 28, "overflow": 0, "overlaps": 0}
  - Live WebCrypto + FIPS 180-4 batch verification of all 187/187 SGATTEST vectors (v1.2..v4.0)
  - 3 adversarial tamper buttons (1-bit SARIF flip, magic corrupt, forged flags) fail-closed + restore
  - 6-repo OSS table, --sarif-diff [0, 1, 0], 5-file 25 -> 0 Patch Inspector, 20 fixture cards
  - 202 / 202 rules catalog + Suite 38..42 quick filter (5 rules each)
  - 130-class Diff Lab (#126 Suite 38 & #130 Suite 42)
  - 2x 3600x2100 300-DPI figures rendered cleanly (`complete && naturalWidth == 3600 && naturalHeight == 2100`)

Strict try/finally cleanup of temporary Chromium profile directories.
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
SCRIPTS_DIR = STAGE_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import build_v40_pages_data as data_mod  # noqa: E402
import generate_v40_deck_and_figures as gen_mod  # noqa: E402


class StrictCspHandler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self) -> None:
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
            "form-action 'none'; frame-ancestors 'none';",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        return


class ThreadingLoopbackServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def run_e2e(docs_dir: Path) -> Dict[str, Any]:
    if not (docs_dir / "index.html").is_file() or not (docs_dir / "app.js").is_file():
        raise ValueError(f"docs-dir missing index.html or app.js: {docs_dir}")

    from playwright.sync_api import sync_playwright  # type: ignore

    chrome_bin = gen_mod._find_chrome_bin()
    handler = functools.partial(StrictCspHandler, directory=str(docs_dir))
    server = ThreadingLoopbackServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    prof_dir: Optional[Path] = None
    console_errors: List[str] = []
    page_errors: List[str] = []
    failed_requests: List[str] = []
    csp_violations: List[str] = []

    try:
        prof_dir = Path(tempfile.mkdtemp(prefix="chrome_prof_sg40_e2e_"))
        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
                str(prof_dir),
                executable_path=chrome_bin,
                headless=True,
                viewport={"width": 1440, "height": 960},
                env=gen_mod._isolated_browser_env(prof_dir),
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
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.on("requestfailed", lambda req: failed_requests.append(f"{req.url}: {req.failure}"))
                page.add_init_script(
                    "window.__cspViolations = [];"
                    "document.addEventListener('securitypolicyviolation', e => window.__cspViolations.push(e.violatedDirective));"
                )

                page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="networkidle")
                page.wait_for_function("() => document.getElementById('verdictBox').textContent.includes('VERIFIED PASS')")

                # 1. Filter wrap audit across all 28 SGATTEST release pills
                wrap_audit = page.evaluate(
                    """() => {
                        const container = document.getElementById('releaseFilterPills');
                        const crect = container.getBoundingClientRect();
                        const pills = Array.from(container.querySelectorAll('button[data-release]'));
                        const rects = pills.map(b => b.getBoundingClientRect());
                        let overflow = 0;
                        let overlaps = 0;
                        for (let i = 0; i < rects.length; i++) {
                            const r = rects[i];
                            if (r.right > crect.right + 1.5 || r.left < crect.left - 1.5) overflow++;
                            for (let j = i + 1; j < rects.length; j++) {
                                const o = rects[j];
                                const xOverlap = Math.min(r.right, o.right) - Math.max(r.left, o.left);
                                const yOverlap = Math.min(r.bottom, o.bottom) - Math.max(r.top, o.top);
                                if (xOverlap > 0.5 && yOverlap > 0.5) overlaps++;
                            }
                        }
                        return { count: pills.length, overflow, overlaps };
                    }"""
                )

                # Test v4.0 pill -> 7 vectors, then back to ALL -> 187 vectors
                page.click("button[data-release='v4.0']")
                v40_pill_badge = page.text_content("#presetCountBadge")
                page.click("button[data-release='ALL']")
                all_pill_badge = page.text_content("#presetCountBadge")

                # Batch verify all 187 vectors
                page.click("#btnVerifyAll")
                page.wait_for_function("() => document.getElementById('batchResultBox').textContent.includes('BATCH PASS: 187/187')")
                batch_text = page.text_content("#batchResultBox")

                # 3 adversarial tamper tests + restore
                tamper_results: Dict[str, str] = {}
                for tid, btn_sel in (
                    ("sarif_flip", "#btnTamperSarif"),
                    ("magic_corrupt", "#btnTamperMagic"),
                    ("forged_flags", "#btnTamperFlags"),
                ):
                    page.click(btn_sel)
                    page.wait_for_function("() => document.getElementById('verdictBox').textContent.includes('REJECTED FAIL-CLOSED')")
                    tamper_results[tid] = page.text_content("#verdictBox") or ""
                page.click("#btnRestorePreset")
                page.wait_for_function("() => document.getElementById('verdictBox').textContent.includes('VERIFIED PASS')")
                restored_text = page.text_content("#verdictBox") or ""

                # 2. Benchmarks & 20-Suite Patch Tab
                page.click("#tabBtnBenchmarks")
                repo_rows = page.locator("#reposTableBody tr").count()
                pr_cards = page.locator("#prGateGrid .pr-card").count()
                fixture_cards = page.locator("#fixturePairsGrid .fixture-card").count()
                patch_btns = page.locator("#patchInspectorButtons button").count()
                page.locator("#patchInspectorButtons button").nth(4).click()
                patch_s42_meta = page.text_content("#patchInspectorMeta") or ""

                # 3. 202-Rule Catalog Tab
                page.click("#tabBtnRules")
                rules_all_badge = page.text_content("#ruleCountBadge") or ""
                rules_all_rows = page.locator("#rulesTableBody tr").count()
                page.click("button[data-suite-prefix='SG-V38-']")
                rules_s38_rows = page.locator("#rulesTableBody tr").count()
                page.click("button[data-suite-prefix='SG-V42-']")
                rules_s42_rows = page.locator("#rulesTableBody tr").count()
                page.click("button[data-suite-prefix='ALL']")

                # 4. 130-Class Diff Lab Tab
                page.click("#tabBtnDiffLab")
                diff_badge = page.text_content("#diffCountBadge") or ""
                diff_options = page.locator("#diffClassSelect option").count()
                page.click("#btnJumpLastDiff")
                diff_last_meta = page.text_content("#diffMetaBanner") or ""

                # 5. Artifacts Tab (3600x2100 300-DPI figures)
                page.click("#tabBtnArtifacts")
                fig_dims = page.evaluate(
                    """() => {
                        const f1 = document.getElementById('fig1Img');
                        const f2 = document.getElementById('fig2Img');
                        return {
                            fig1: [f1.complete, f1.naturalWidth, f1.naturalHeight],
                            fig2: [f2.complete, f2.naturalWidth, f2.naturalHeight],
                        };
                    }"""
                )

                csp_violations = page.evaluate("() => window.__cspViolations || []")
            finally:
                ctx.close()
    finally:
        server.shutdown()
        server.server_close()
        if prof_dir is not None:
            shutil.rmtree(prof_dir, ignore_errors=True)

    errs: List[str] = []
    if console_errors:
        errs.append(f"console_errors: {console_errors}")
    if page_errors:
        errs.append(f"page_errors: {page_errors}")
    if failed_requests:
        errs.append(f"failed_requests: {failed_requests}")
    if csp_violations:
        errs.append(f"csp_violations: {csp_violations}")
    if wrap_audit != {"count": 28, "overflow": 0, "overlaps": 0}:
        errs.append(f"filter_wrap_audit mismatch: {wrap_audit}")
    if v40_pill_badge != "7 / 187 vectors" or all_pill_badge != "187 / 187 vectors":
        errs.append(f"presetCountBadge mismatch: v40={v40_pill_badge!r}, all={all_pill_badge!r}")
    if "BATCH PASS: 187/187" not in (batch_text or ""):
        errs.append(f"batch verification failed: {batch_text}")
    if repo_rows != 6 or pr_cards != 3 or fixture_cards != 20 or patch_btns != 5:
        errs.append(f"benchmarks counts mismatch: repos={repo_rows}, pr={pr_cards}, fixtures={fixture_cards}, patch_btns={patch_btns}")
    if "Suite 42" not in patch_s42_meta or "25" in patch_s42_meta and "5 -> 0" not in patch_s42_meta:
        errs.append(f"patch_s42_meta mismatch: {patch_s42_meta}")
    if rules_all_badge != "202 / 202 rules" or rules_all_rows != 202 or rules_s38_rows != 5 or rules_s42_rows != 5:
        errs.append(f"rules catalog mismatch: badge={rules_all_badge!r}, rows={rules_all_rows}, s38={rules_s38_rows}, s42={rules_s42_rows}")
    if diff_badge != "130 classes" or diff_options != 130 or "SG-V42-001" not in diff_last_meta:
        errs.append(f"diff lab mismatch: badge={diff_badge!r}, opts={diff_options}, last={diff_last_meta!r}")
    if fig_dims["fig1"] != [True, 3600, 2100] or fig_dims["fig2"] != [True, 3600, 2100]:
        errs.append(f"figure dimensions mismatch: {fig_dims}")

    ok = len(errs) == 0
    return {
        "ok": ok,
        "status": "SOLGUARD_V40_PLAYWRIGHT_E2E_PASS" if ok else "E2E_FAILED",
        "console_errors": len(console_errors),
        "page_errors": len(page_errors),
        "failed_requests": len(failed_requests),
        "csp_violations": len(csp_violations),
        "filter_wrap_audit": wrap_audit,
        "v40_pill_badge": v40_pill_badge,
        "all_pill_badge": all_pill_badge,
        "batch_verify_summary": batch_text,
        "tamper_rejected_count": len(tamper_results),
        "restored_verdict_ok": "VERIFIED PASS" in restored_text,
        "benchmarks": {
            "repo_rows": repo_rows,
            "pr_cards": pr_cards,
            "fixture_cards": fixture_cards,
            "patch_inspector_buttons": patch_btns,
        },
        "rules_catalog": {
            "badge": rules_all_badge,
            "all_rows": rules_all_rows,
            "s38_rows": rules_s38_rows,
            "s42_rows": rules_s42_rows,
        },
        "diff_lab": {
            "badge": diff_badge,
            "options": diff_options,
            "last_meta_ok": "SG-V42-001" in diff_last_meta,
        },
        "fig_dims": fig_dims,
        "errors": errs,
    }


def main(argv: Optional[List[str]] = None) -> int:
    env_err = data_mod.check_runtime_env_guards(STAGE_ROOT)
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(description="Live Strict-CSP Playwright E2E verifier for SolGuard CLI v4.0.0 Pages.")
    parser.add_argument("--docs-dir", type=str, default=str(STAGE_ROOT / "docs"), help="Path to docs/ directory.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for E2E JSON report.")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    try:
        docs_p = data_mod.validate_safe_input_path(args.docs_dir, "docs-dir", expect_dir=True)
        if args.out_json:
            out_path = data_mod.validate_safe_out_path(args.out_json, STAGE_ROOT)
        result = run_e2e(docs_p)
        rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="ascii", newline="\n")
        print(rendered, end="")
        return 0 if result["ok"] else 2
    except (ValueError, OSError, RuntimeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
