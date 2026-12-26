#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.7.0 -- Offline Verification Suite for Strict-CSP Pages,
10-Slide Accelerator Deck PDF & 300-DPI Publication Figures.

100% Pure Python 3.10+ stdlib (zero third-party PyPI deps, zero assert, zero bare except).
"""

import sys

sys.dont_write_bytecode = True

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
STAGE_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = STAGE_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from build_v17_pages_data import FORBIDDEN_OUT_TOKENS, verify_workbench_data
from verify_v17_pages_and_deck import (
    DPI_300_PPM,
    EXPECTED_STAGE_FILES,
    parse_png_info,
    verify_stage,
)


class TestSolGuardV17PagesAndDeck(unittest.TestCase):
    def test_01_full_stage_verifier_passes_with_sums_and_zero_jargon(self) -> None:
        ok, report = verify_stage(check_sums=True)
        self.assertTrue(ok, msg=f"verify_stage failed: {report.get('errors')}")
        self.assertEqual(report["status"], "SOLGUARD_V17_PAGES_AND_DECK_VERIFIED")
        self.assertEqual(report["sha256sums_verified_count"], 25)
        self.assertEqual(report["public_jargon_hits"], 0)
        self.assertTrue(report["data_invariants_ok"])

    def test_02_v17_data_manifest_77_rules_40_vectors_30_diffs_4_sarif_lsp_and_data_driven_gen(self) -> None:
        data_p = STAGE_ROOT / "docs" / "data" / "v17_benchmark_and_vectors.json"
        data = json.loads(data_p.read_text(encoding="ascii"))
        ok, errs = verify_workbench_data(data)
        self.assertTrue(ok, msg=f"data invariants failed: {errs}")
        self.assertEqual(len(data["rules"]), 77)
        self.assertEqual(data["analyzer_suites"], 17)
        self.assertEqual(len(data["attestation_presets"]), 40)
        self.assertEqual(len(data["diff_lab"]), 30)
        self.assertEqual(len(data["sarif_diff_pr_gate_samples"]), 3)
        self.assertEqual(len(data["sarif_lsp_samples"]), 4)
        self.assertEqual(data["corpus_totals"]["v17_prod_cpi_call_edges"], 12305)
        self.assertEqual(data["corpus_totals"]["v17_prod_cross_file_cpi_edges"], 9228)
        self.assertEqual(data["corpus_totals"]["v17_prod_max_transitive_depth"], 5)
        self.assertEqual(data["corpus_totals"]["v17_prod_remaining_accounts_handlers"], 163)
        self.assertEqual(data["corpus_totals"]["anchor_idl_prod_files_parsed"], 8)
        self.assertEqual(data["corpus_totals"]["total_prod_findings"], 415)

        gen_src = (SCRIPTS_DIR / "generate_v17_deck_and_figures.py").read_text(encoding="ascii")
        self.assertIn("v17_cpi_call_edges", gen_src)
        self.assertIn("Four Solana Security", gen_src)
        self.assertIn("Four Zero-Dependency Pillars", gen_src)

    def test_03_deck_pdf_10_pages_16x9_and_5_clickable_uris(self) -> None:
        ok, report = verify_stage(check_sums=True)
        self.assertTrue(ok, msg=f"verify_stage failed: {report.get('errors')}")
        pdf = report["deck_pdf"]
        self.assertEqual(pdf["page_count"], 10)
        self.assertAlmostEqual(pdf["media_box_pt"][0], 1440.0, delta=1.5)
        self.assertAlmostEqual(pdf["media_box_pt"][1], 810.0, delta=1.5)
        self.assertGreaterEqual(len(pdf["clickable_uris"]), 5)
        self.assertGreater(pdf["bytes"], 100_000)

    def test_04_two_300dpi_figures_3600x2100_and_docs_media_mirror_parity(self) -> None:
        for nm in (
            "fig1_solguard_v17_6repo_and_suite17_cpi_graph_300dpi.png",
            "fig2_solguard_v17_suite17_sarif_diff_40vectors_300dpi.png",
        ):
            p_media = STAGE_ROOT / "media" / nm
            p_docs = STAGE_ROOT / "docs" / "media" / nm
            w, h, phys = parse_png_info(p_media)
            self.assertEqual((w, h), (3600, 2100))
            self.assertEqual(phys, (DPI_300_PPM, DPI_300_PPM, 1))
            self.assertEqual(p_media.read_bytes(), p_docs.read_bytes())

    def test_05_zero_collision_overlay_no_github_no_crates_pure_ascii_lf_no_html_backticks(self) -> None:
        for forbidden in (".github", "crates", "packages", "fixtures", "benchmarks"):
            self.assertFalse((STAGE_ROOT / forbidden).exists(), msg=f"Forbidden path exists: {forbidden}")
        for rel in EXPECTED_STAGE_FILES:
            if rel.endswith(".png") or rel.endswith(".pdf"):
                continue
            raw = (STAGE_ROOT / rel).read_bytes()
            self.assertNotIn(b"\r", raw, msg=f"CR byte in {rel}")
            self.assertNotIn(b"\x00", raw, msg=f"NUL byte in {rel}")
            raw.decode("ascii")
        html_txt = (STAGE_ROOT / "docs" / "index.html").read_text(encoding="ascii")
        self.assertNotIn(chr(96), html_txt)

    def test_06_docs_js_syntax_check_if_node_available(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            return
        for rel in ("docs/app.js", "docs/lib/solguard-verify.mjs"):
            proc = subprocess.run(
                [node_bin, "--check", str(STAGE_ROOT / rel)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"node --check failed for {rel}: {proc.stderr}")

    def test_07_negative_output_guards_fail_fast_across_all_scripts(self) -> None:
        verifier = str(SCRIPTS_DIR / "verify_v17_pages_and_deck.py")
        data_builder = str(SCRIPTS_DIR / "build_v17_pages_data.py")
        deck_gen = str(SCRIPTS_DIR / "generate_v17_deck_and_figures.py")
        e2e = str(SCRIPTS_DIR / "playwright_e2e_v17_pages.py")

        with tempfile.TemporaryDirectory(prefix="sg17_neg_") as tmpdir:
            td = Path(tmpdir)
            for tok in FORBIDDEN_OUT_TOKENS:
                r1 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"out_{tok}.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r1.returncode, 2, msg=f"Verifier leaf token '{tok}' not rejected")
                r2 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"dir_{tok}" / "clean.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r2.returncode, 2, msg=f"Verifier parent dir token '{tok}' not rejected")

            for bad_out in (str(td / "a" / ".." / "b.json"), str(STAGE_ROOT / "forbidden.json"), str(td)):
                for script_cmd in (
                    [sys.executable, "-O", "-B", verifier, "--out-json", bad_out],
                    [sys.executable, "-O", "-B", data_builder, "--verify-only", "--out-json", bad_out],
                    [sys.executable, "-O", "-B", e2e, "--out-json", bad_out],
                ):
                    rb = subprocess.run(script_cmd, capture_output=True, text=True, check=False)
                    self.assertEqual(rb.returncode, 2, msg=f"Bad out not rejected by {script_cmd[3]}: {bad_out}")

            real_f = td / "real.json"
            real_f.write_text("{}", encoding="ascii")
            sym_f = td / "sym.json"
            os.symlink(real_f, sym_f)
            r_sf = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(sym_f)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_sf.returncode, 2)

            real_d = td / "real_d"
            real_d.mkdir()
            sym_d = td / "sym_d"
            os.symlink(real_d, sym_d)
            r_sd = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(sym_d / "clean.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_sd.returncode, 2)

            r_dg = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    deck_gen,
                    "--v17-stage",
                    str(td),
                    "--v17-pages-data",
                    str(td / "missing.json"),
                    "--out-dir",
                    str(STAGE_ROOT),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_dg.returncode, 2)

    def test_08_cli_verifiers_emit_safe_external_receipts(self) -> None:
        verifier = str(SCRIPTS_DIR / "verify_v17_pages_and_deck.py")
        data_builder = str(SCRIPTS_DIR / "build_v17_pages_data.py")
        with tempfile.TemporaryDirectory(prefix="sg17_ok_") as tmpdir:
            td = Path(tmpdir)
            out1 = td / "v17_stage_audit.json"
            out2 = td / "v17_data_audit.json"
            p1 = subprocess.run([sys.executable, "-O", "-B", verifier, "--out-json", str(out1)], capture_output=True, text=True, check=False)
            self.assertEqual(p1.returncode, 0, msg=p1.stderr)
            self.assertEqual(json.loads(out1.read_text(encoding="ascii"))["status"], "SOLGUARD_V17_PAGES_AND_DECK_VERIFIED")
            p2 = subprocess.run([sys.executable, "-O", "-B", data_builder, "--verify-only", "--out-json", str(out2)], capture_output=True, text=True, check=False)
            self.assertEqual(p2.returncode, 0, msg=p2.stderr)
            self.assertEqual(json.loads(out2.read_text(encoding="ascii"))["status"], "SOLGUARD_V17_PAGES_DATA_VERIFIED")


if __name__ == "__main__":
    unittest.main()
