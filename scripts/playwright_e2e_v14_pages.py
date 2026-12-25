#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.4.0 -- Offline Headless Chromium Playwright E2E Harness.

Serves `docs/` over an ephemeral loopback `http://127.0.0.1:<port>/` server with Strict-CSP
HTTP headers (zero external network traffic), drives headless Chromium via Playwright using an
isolated temporary `chrome_prof_sg14_*` profile directory unconditionally deleted in `try/finally`,
and verifies:
  1. Zero console errors/warnings, zero page errors, zero CSP `securitypolicyviolation` events,
     zero non-loopback network requests, zero horizontal overflow, and dark root html background.
  2. All 4 embedded media PNGs (`logo_solguard_v13_1024x1024.png`, `fig1_solguard_v13_6repo_benchmark_300dpi.png`,
     `fig2_solguard_v13_suite13_and_140b_sdk_300dpi.png`, `cover_solguard_v13_1920x1080.png`) load
     cleanly with exact pixel dimensions (`1024x1024`, `3600x2100`, `3600x2100`, `1920x1080`).
  3. Live Pitch Deck PDF + BENCHMARK_V14_REPORT.md + Product Demo (`RmHduZjUdmw`) + Founder Pitch
     (`-sfSrBUHJcA`) links exist.
  4. All 6-repo (`370 + 25 = 395`, `4,558 / 5,664 / 3,154` call graph), 11/11 Sealevel,
     62-rule / Suite 14 (`6/62`) / Suite 13 (`8/62`), Multi-File Interprocedural Fixtures (`6/6` vs `0 FP`),
     15-class Diff Lab, ALL 19/19 `140B` `SGATTEST` verifier presets + release filter buttons +
     3 tamper tests (`StateSHA256Mismatch`, `InvalidDiscriminator`, `InvalidFlags`) + Restore Clean Preset,
     and Tab 5 Media & Videos switch pass.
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
DOCS_DIR = STAGE_ROOT / "docs"
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_v14_pages_data import EXPECTED_DEVNET_PUBKEY, validate_safe_out_path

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
        ".css": "text/css; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".html": "text/html; charset=utf-8",
        ".svg": "image/svg+xml",
        ".png": "image/png",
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


def run_e2e(screenshot_dir: Optional[Path] = None) -> Dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        return {"ok": False, "error": f"playwright unavailable: {exc}"}

    chrome_bin = find_chrome_executable()
    if not chrome_bin:
        return {"ok": False, "error": "Headless Chrome/Chromium binary not found"}

    if screenshot_dir is not None:
        screenshot_dir.mkdir(parents=True, exist_ok=True)

    handler_cls = functools.partial(StrictCspDocsHandler, directory=str(DOCS_DIR))
    server = ReusableThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    prof_dir = tempfile.mkdtemp(prefix="chrome_prof_sg14_")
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

                # 0. Root background and zero horizontal overflow
                layout_meta = page.evaluate(
                    "() => ({"
                    "  htmlBg: getComputedStyle(document.documentElement).backgroundColor,"
                    "  overflowX: document.documentElement.scrollWidth > window.innerWidth"
                    "})"
                )
                checks["layout"] = layout_meta
                if layout_meta.get("htmlBg") != "rgb(7, 11, 20)":
                    failures.append(f"Unexpected html backgroundColor: {layout_meta.get('htmlBg')}")
                if layout_meta.get("overflowX"):
                    failures.append("Horizontal overflow detected on Tab 1")

                # 1. Verify header logo & BOTH 300-DPI figures on Tab 1
                img_dims = page.evaluate(
                    "() => {"
                    "  const ids = ['headerLogoImg', 'benchFig1Img', 'benchFig2Img'];"
                    "  const out = {};"
                    "  for (const id of ids) {"
                    "    const el = document.getElementById(id);"
                    "    out[id] = { complete: el.complete, w: el.naturalWidth, h: el.naturalHeight };"
                    "  }"
                    "  return out;"
                    "}"
                )
                checks["tab1_images"] = img_dims
                expected_tab1 = {
                    "headerLogoImg": (1024, 1024),
                    "benchFig1Img": (3600, 2100),
                    "benchFig2Img": (3600, 2100),
                }
                for img_id, (ew, eh) in expected_tab1.items():
                    info = img_dims.get(img_id, {})
                    if not (info.get("complete") and info.get("w") == ew and info.get("h") == eh):
                        failures.append(f"Tab 1 image {img_id} failed load/dims: {info} != {(ew, eh)}")

                # Verify YouTube, Deck PDF & Benchmark Report links in header
                hrefs = page.evaluate(
                    "() => ({"
                    "  deck: document.getElementById('hdrDeckLink').href,"
                    "  demo: document.getElementById('hdrDemoVideoLink').href,"
                    "  pitch: document.getElementById('hdrPitchVideoLink').href,"
                    "  bench: document.getElementById('hdrBenchReportLink').href"
                    "})"
                )
                checks["header_links"] = hrefs
                if "solguard_v13_colosseum_accelerator_deck.pdf" not in hrefs.get("deck", ""):
                    failures.append(f"Unexpected deck href: {hrefs.get('deck')}")
                if "youtu.be/RmHduZjUdmw" not in hrefs.get("demo", ""):
                    failures.append(f"Unexpected demo video href: {hrefs.get('demo')}")
                if "youtu.be/-sfSrBUHJcA" not in hrefs.get("pitch", ""):
                    failures.append(f"Unexpected pitch video href: {hrefs.get('pitch')}")
                if "BENCHMARK_V14_REPORT.md" not in hrefs.get("bench", ""):
                    failures.append(f"Unexpected benchmark report href: {hrefs.get('bench')}")

                # 2. Verify 6-repo v1.4 benchmark table sum, call graph & disclosures
                sum_text = page.locator("#repoBenchmarkSumCell").inner_text()
                foot_text = page.locator("#repoBenchmarkFoot").inner_text()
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
                if "370 + 25 = 395" not in sum_text:
                    failures.append(f"Unexpected benchmark sum cell: {sum_text}")
                if "4,558 / 5,664 / 3,154" not in foot_text:
                    failures.append(f"Missing call-graph totals in footer: {foot_text}")
                if "heuristic static audit candidates" not in triage_txt:
                    failures.append("Candid Audit Triage Note missing")
                if "devnet_program_deployed = false" not in devnet_txt or EXPECTED_DEVNET_PUBKEY not in devnet_txt:
                    failures.append("Honest Solana Devnet Scope Disclosure incomplete")

                if screenshot_dir is not None:
                    page.screenshot(path=str(screenshot_dir / "sg14_tab1_bench_and_charts.png"), full_page=True)

                # 3. Tab 2: Multi-File Interprocedural Fixtures, 15-Class Diff Lab & 62-Rule Catalog
                page.locator("#btn-rules").click()
                interproc_txt = page.locator("#interprocFixturesGrid").inner_text()
                all_rules_txt = page.locator("#ruleCountBadge").inner_text()
                page.locator("#btnSuite14Only").click()
                s14_rules_txt = page.locator("#ruleCountBadge").inner_text()
                page.locator("#btnSuite13Only").click()
                s13_rules_txt = page.locator("#ruleCountBadge").inner_text()
                page.locator("#btnSuite13Only").click()
                diff_count = page.locator("#diffSelect option").count()
                page.locator("#diffSelect").select_option("14")
                diff_badge = page.locator("#diffRuleBadge").inner_text()
                checks["rules_all"] = all_rules_txt
                checks["rules_suite14"] = s14_rules_txt
                checks["rules_suite13"] = s13_rules_txt
                checks["diff_count"] = diff_count
                checks["diff_last_badge"] = diff_badge
                if "6/6 SG-V14-001..006 Caught" not in interproc_txt or "0 Findings (0 FP)" not in interproc_txt:
                    failures.append("Interprocedural fixtures comparison card missing expected verdicts")
                if all_rules_txt != "62 / 62 rules" or s14_rules_txt != "6 / 62 rules" or s13_rules_txt != "8 / 62 rules":
                    failures.append(f"Rule catalog filter mismatch: all={all_rules_txt}, s14={s14_rules_txt}, s13={s13_rules_txt}")
                if diff_count != 15:
                    failures.append(f"Expected 15 Diff Lab entries, got {diff_count}")

                if screenshot_dir is not None:
                    page.screenshot(path=str(screenshot_dir / "sg14_tab2_rules_and_interproc.png"), full_page=True)

                # 4. Tab 3: @solguard/verify 19/19 140B SGATTEST Lab + Release Filters + 3 Tamper Tests
                page.locator("#btn-attest").click()

                # Check release filter buttons
                filter_counts: Dict[str, str] = {}
                for btn_sel, key, exp_txt in (
                    ("#attestFilterV14", "v1.4", "7 / 19 vectors"),
                    ("#attestFilterV13", "v1.3", "7 / 19 vectors"),
                    ("#attestFilterV12", "v1.2", "5 / 19 vectors"),
                    ("#attestFilterAll", "all", "19 / 19 vectors"),
                ):
                    page.locator(btn_sel).click()
                    cnt_txt = page.locator("#attestCountBadge").inner_text()
                    filter_counts[key] = cnt_txt
                    if cnt_txt != exp_txt:
                        failures.append(f"Attest release filter {key} mismatch: {cnt_txt} != {exp_txt}")
                checks["attest_filter_counts"] = filter_counts

                preset_ids = page.evaluate(
                    "() => Array.from(document.querySelectorAll('#attestPresetSelect option')).map(o => o.value)"
                )
                checks["preset_count"] = len(preset_ids)
                if len(preset_ids) != 19:
                    failures.append(f"Expected 19 attestation presets, got {len(preset_ids)}")

                for pid in preset_ids:
                    page.locator("#attestPresetSelect").select_option(pid)
                    page.wait_for_function(
                        "(expected) => {"
                        "  const b = document.getElementById('attestVerdictBanner');"
                        "  return b && b.dataset.presetId === expected && b.dataset.status === 'VALID';"
                        "}",
                        arg=pid,
                        timeout=10000,
                    )
                    btxt = page.locator("#attestVerdictBanner").inner_text()
                    preset_results[pid] = {"status": "VALID", "banner": btxt[:90]}

                # Select v1.4 dogfood PASS preset for clean visual screenshot, then run 3 tamper checks
                page.locator("#attestPresetSelect").select_option("v14_solguard_attest_dogfood")
                page.wait_for_function(
                    "() => document.getElementById('attestVerdictBanner').dataset.presetId === 'v14_solguard_attest_dogfood'"
                    " && document.getElementById('attestVerdictBanner').dataset.status === 'VALID'",
                    timeout=10000,
                )
                if screenshot_dir is not None:
                    page.screenshot(path=str(screenshot_dir / "sg14_tab3_attest_19vectors.png"), full_page=True)

                page.locator("#attestPresetSelect").select_option(preset_ids[0])
                page.wait_for_function(
                    "(expected) => document.getElementById('attestVerdictBanner').dataset.presetId === expected"
                    " && document.getElementById('attestVerdictBanner').dataset.status === 'VALID'",
                    arg=preset_ids[0],
                    timeout=10000,
                )

                for btn_id, exp_code in (
                    ("#btnTamperSarif", "StateSHA256Mismatch"),
                    ("#btnTamperMagic", "InvalidDiscriminator"),
                    ("#btnTamperFlag", "InvalidFlags"),
                ):
                    page.locator(btn_id).click()
                    page.wait_for_function(
                        "(code) => {"
                        "  const b = document.getElementById('attestVerdictBanner');"
                        "  return b && b.dataset.status === 'REJECTED' && b.dataset.errorCode === code;"
                        "}",
                        arg=exp_code,
                        timeout=10000,
                    )
                page.locator("#btnRestorePreset").click()
                page.wait_for_function(
                    "() => document.getElementById('attestVerdictBanner').dataset.status === 'VALID'",
                    timeout=10000,
                )
                checks["attest_tamper_3_of_3_and_restore_ok"] = True

                # 5. Tab 5: Demo Videos, Pitch Deck & Media Kit
                page.locator("#btn-media").click()
                media_imgs = page.evaluate(
                    "() => {"
                    "  const ids = ['mediaCoverImg', 'mediaLogoImg'];"
                    "  const out = {};"
                    "  for (const id of ids) {"
                    "    const el = document.getElementById(id);"
                    "    out[id] = { complete: el.complete, w: el.naturalWidth, h: el.naturalHeight };"
                    "  }"
                    "  return out;"
                    "}"
                )
                checks["tab5_images"] = media_imgs
                if not (
                    media_imgs.get("mediaCoverImg", {}).get("complete")
                    and media_imgs.get("mediaCoverImg", {}).get("w") == 1920
                    and media_imgs.get("mediaCoverImg", {}).get("h") == 1080
                ):
                    failures.append(f"Tab 5 cover image failed: {media_imgs.get('mediaCoverImg')}")
                if not (
                    media_imgs.get("mediaLogoImg", {}).get("complete")
                    and media_imgs.get("mediaLogoImg", {}).get("w") == 1024
                    and media_imgs.get("mediaLogoImg", {}).get("h") == 1024
                ):
                    failures.append(f"Tab 5 logo image failed: {media_imgs.get('mediaLogoImg')}")

                if screenshot_dir is not None:
                    page.screenshot(path=str(screenshot_dir / "sg14_tab5_media_and_videos.png"), full_page=True)

                csp_violations.extend(page.evaluate("() => window.__sgCspViolations || []"))
            finally:
                context.close()
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(prof_dir, ignore_errors=True)

    if console_errors:
        failures.append(f"Console errors/warnings: {console_errors}")
    if page_errors:
        failures.append(f"Page errors: {page_errors}")
    if csp_violations:
        failures.append(f"CSP violations: {csp_violations}")
    if external_requests:
        failures.append(f"External network requests: {external_requests}")

    return {
        "status": "SOLGUARD_V14_PAGES_PLAYWRIGHT_E2E_PASS" if not failures else "PLAYWRIGHT_E2E_FAIL",
        "ok": len(failures) == 0,
        "chrome_bin": chrome_bin,
        "console_errors": len(console_errors),
        "page_errors": len(page_errors),
        "csp_violations": len(csp_violations),
        "external_requests": len(external_requests),
        "presets_verified": len(preset_results),
        "checks": checks,
        "failures": failures,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SolGuard v1.4.0 Offline Headless Chromium Playwright E2E")
    parser.add_argument("--screenshot-dir", type=str, default="", help="Optional safe external dir for visual QA PNGs")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for JSON E2E receipt")
    args = parser.parse_args(argv)

    try:
        shot_dir: Optional[Path] = validate_safe_out_path(args.screenshot_dir, STAGE_ROOT) if args.screenshot_dir else None
        out_path: Optional[Path] = validate_safe_out_path(args.out_json, STAGE_ROOT) if args.out_json else None
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    res = run_e2e(screenshot_dir=shot_dir)
    rendered = json.dumps(res, indent=2, sort_keys=True) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="ascii", newline="\n")
    print(rendered, end="")
    return 0 if res.get("ok") else 2


if __name__ == "__main__":
    raise SystemExit(main())
