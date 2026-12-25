#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.4.0 -- Offline Verification Test Suite for 10-Slide Accelerator Deck PDF
and 300-DPI Interprocedural Call-Graph Publication Figures.

100% Pure Python 3.10+ stdlib (zero third-party dependencies, zero assert, zero bare except).
"""

import sys

sys.dont_write_bytecode = True

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
STAGE_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = STAGE_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from generate_v14_deck_and_figures import DPI_300_PPM, FORBIDDEN_OUT_TOKENS
from verify_v14_deck_and_figures import (
    PINNED_LICENSE_SHA256,
    REQUIRED_PDF_URIS,
    parse_png_ihdr_and_phys,
    sha256_file,
    verify_release,
)


class TestSolGuardV14DeckAndFigures(unittest.TestCase):
    def test_01_verify_v14_deck_and_figures_passes(self) -> None:
        report = verify_release(STAGE_ROOT, check_sums=True)
        self.assertTrue(report["ok"], msg=f"verify_release failed: {report.get('errors')}")
        self.assertEqual(report["status"], "SOLGUARD_V14_DECK_AND_300DPI_FIGURES_VERIFIED")
        self.assertEqual(report["files_verified"], 8)
        self.assertEqual(report["sha256sums_verified"], 8)
        self.assertEqual(report["public_jargon_hits"], 0)
        self.assertEqual(report["pdf_info"]["pages"], 10)
        self.assertEqual(report["pdf_info"]["page_size_pts"], [1440, 810])
        self.assertEqual(report["pdf_info"]["uris_verified"], len(REQUIRED_PDF_URIS))

    def test_02_both_300dpi_pngs_exact_dimensions_and_phys(self) -> None:
        for rel in (
            "media/fig1_solguard_v14_6repo_callgraph_300dpi.png",
            "media/fig2_solguard_v14_interprocedural_taint_and_19vectors_300dpi.png",
        ):
            info = parse_png_ihdr_and_phys(STAGE_ROOT / rel)
            self.assertEqual((info["width"], info["height"]), (3600, 2100), msg=rel)
            self.assertEqual(info["phys"], [DPI_300_PPM, DPI_300_PPM, 1], msg=rel)

    def test_03_zero_collision_overlay_and_verbatim_license(self) -> None:
        self.assertFalse((STAGE_ROOT / "README.md").exists())
        self.assertFalse((STAGE_ROOT / "docs").exists())
        self.assertFalse((STAGE_ROOT / ".github").exists())
        self.assertTrue((STAGE_ROOT / "README_V14_DECK.md").is_file())
        self.assertEqual(sha256_file(STAGE_ROOT / "LICENSE"), PINNED_LICENSE_SHA256)

    def test_04_negative_output_path_guards_verifier_and_generator(self) -> None:
        verifier = str(SCRIPTS_DIR / "verify_v14_deck_and_figures.py")
        generator = str(SCRIPTS_DIR / "generate_v14_deck_and_figures.py")
        with tempfile.TemporaryDirectory(prefix="sg14d_neg_") as tmpdir:
            td = Path(tmpdir)
            for tok in FORBIDDEN_OUT_TOKENS:
                r1 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"out_{tok}.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r1.returncode, 2, msg=f"Verifier filename token '{tok}' not rejected")

                r2 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"dir_{tok}" / "clean.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r2.returncode, 2, msg=f"Verifier parent dir token '{tok}' not rejected")

            # Traversal '..'
            r_trav = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(td / "a" / ".." / "b.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_trav.returncode, 2)

            # Pre-resolve symlink target and symlink parent dir
            real_f = td / "real.json"
            real_f.write_text("{}", encoding="ascii")
            sym_f = td / "sym.json"
            os.symlink(real_f, sym_f)
            r_sym = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(sym_f)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_sym.returncode, 2)

            real_d = td / "real_d"
            real_d.mkdir()
            sym_d = td / "sym_d"
            os.symlink(real_d, sym_d)
            r_symd = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(sym_d / "clean.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_symd.returncode, 2)

            # Protected stage writes rejected on BOTH verifier and generator (fail-fast BEFORE Chromium)
            r_ver_st = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(STAGE_ROOT / "bad.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ver_st.returncode, 2)

            r_gen_st = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    generator,
                    "--v14-stage",
                    str(td),
                    "--v14-pages-stage",
                    str(td),
                    "--out-dir",
                    str(STAGE_ROOT),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_gen_st.returncode, 2)

            r_gen_tok = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    generator,
                    "--v14-stage",
                    str(td),
                    "--v14-pages-stage",
                    str(td),
                    "--out-dir",
                    str(td / "dir_secret"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_gen_tok.returncode, 2)

    def test_05_pdf_clickable_uris_and_magic_header(self) -> None:
        pdf_bytes = (STAGE_ROOT / "deck" / "solguard_v14_colosseum_accelerator_deck.pdf").read_bytes()
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertIn(b"%%EOF", pdf_bytes[-128:])
        for uri in REQUIRED_PDF_URIS:
            self.assertIn(uri.encode("ascii"), pdf_bytes, msg=f"Missing URI {uri}")

    def test_06_pure_ascii_lf_on_all_text_files(self) -> None:
        for rel in (
            "LICENSE",
            "README_V14_DECK.md",
            "SHA256SUMS.txt",
            "scripts/generate_v14_deck_and_figures.py",
            "scripts/verify_v14_deck_and_figures.py",
            "tests/test_v14_deck_and_figures.py",
        ):
            raw = (STAGE_ROOT / rel).read_bytes()
            self.assertNotIn(b"\r", raw, msg=f"CR byte in {rel}")
            self.assertNotIn(b"\x00", raw, msg=f"NUL byte in {rel}")
            raw.decode("ascii")


if __name__ == "__main__":
    unittest.main()
