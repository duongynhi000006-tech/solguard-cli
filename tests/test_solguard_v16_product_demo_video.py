#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.6.0 -- Clean-Room Unit Test Suite for 150-Second Product Demo Video Stage.
100% Pure Python 3.10+ stdlib (zero writes to stage tree, zero bare except).
"""

import sys

sys.dont_write_bytecode = True

import json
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

import build_solguard_v16_product_demo_video as bmod
import verify_solguard_v16_product_demo_video as vmod


class TestSolGuardV16ProductDemo150s(unittest.TestCase):
    def test_01_full_verifier_passes_with_sums_and_zero_jargon(self) -> None:
        ok, rep = vmod.verify_stage(check_sums=True)
        self.assertTrue(ok, f"Verifier failed: {rep.get('errors')}")
        self.assertEqual(rep["status"], "SOLGUARD_V16_PRODUCT_DEMO_150S_VERIFIED")
        self.assertEqual(rep["stage_files_expected"], 15)
        self.assertEqual(rep["sha256sums_verified_count"], 15)
        self.assertEqual(rep["png_count_1920x1080"], 7)
        self.assertEqual(rep["public_jargon_hits"], 0)
        self.assertEqual(rep["errors"], [])

    def test_02_mp4_stream_faststart_150s_duration_and_10mib_cap(self) -> None:
        ok, rep = vmod.verify_stage(check_sums=True)
        self.assertTrue(ok)
        mp4 = rep["mp4"]
        self.assertTrue(mp4["moov_early_faststart"])
        self.assertLessEqual(mp4["bytes"], vmod.MAX_MP4_BYTES)
        self.assertAlmostEqual(mp4["duration_sec"], 150.0, delta=0.25)
        self.assertEqual(mp4["video"]["codec"], "h264")
        self.assertEqual(mp4["video"]["pix_fmt"], "yuv420p")
        self.assertEqual(mp4["video"]["width"], 1920)
        self.assertEqual(mp4["video"]["height"], 1080)
        self.assertEqual(mp4["video"]["r_frame_rate"], "30/1")
        self.assertEqual(mp4["audio"]["codec"], "aac")
        self.assertEqual(mp4["audio"]["sample_rate"], 48000)
        self.assertEqual(mp4["audio"]["channels"], 2)

    def test_03_audio_loudness_zero_clipping_zero_silence_zero_black(self) -> None:
        ok, rep = vmod.verify_stage(check_sums=True)
        self.assertTrue(ok)
        aq = rep["mp4"]["audio_quality"]
        self.assertGreaterEqual(aq["mean_volume_db"], -18.0)
        self.assertLessEqual(aq["mean_volume_db"], -16.0)
        self.assertLessEqual(aq["max_volume_db"], -0.1)
        self.assertEqual(aq["dead_silence_segments_ge_2s"], 0)
        self.assertEqual(aq["black_segments_ge_0p5s"], 0)

    def test_04_srt_16_monotonic_cues_and_7_pngs_1920x1080(self) -> None:
        ok, rep = vmod.verify_stage(check_sums=True)
        self.assertTrue(ok)
        self.assertEqual(rep["srt"]["cue_count"], 16)
        self.assertLessEqual(rep["srt"]["first_start_ms"], 1000)
        self.assertGreaterEqual(rep["srt"]["last_end_ms"], 145000)
        self.assertLessEqual(rep["srt"]["last_end_ms"], 150100)
        self.assertEqual(rep["png_count_1920x1080"], 7)

    def test_05_zero_collision_overlay_no_github_and_pure_ascii_lf(self) -> None:
        for forbidden in vmod.FORBIDDEN_OVERLAY_PATHS:
            self.assertFalse((STAGE_ROOT / forbidden).exists(), f"Forbidden collision: {forbidden}")
        for rel in vmod.EXPECTED_STAGE_FILES + ["SHA256SUMS.txt"]:
            if rel.endswith(".png") or rel.endswith(".mp4"):
                continue
            raw = (STAGE_ROOT / rel).read_bytes()
            self.assertNotIn(b"\r", raw, f"CR found in {rel}")
            self.assertNotIn(b"\x00", raw, f"NUL found in {rel}")
            raw.decode("ascii")

    def test_06_honest_devnet_and_candid_triage_present_in_docs(self) -> None:
        for rel in ("README_V16_PRODUCT_DEMO_VIDEO.md", "DEMO_SCRIPT_V16_150S.md"):
            txt = (STAGE_ROOT / rel).read_text(encoding="ascii")
            self.assertIn("devnet_program_deployed = false", txt)
            self.assertIn(bmod.EXPECTED_DEVNET_PUBKEY, txt)
            self.assertIn("heuristic static audit candidates", txt)
            self.assertNotIn("PENDING_D16_V16_", txt)

    def test_07_negative_output_guards_verifier_and_builder_fail_fast(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg16d_neg_") as td:
            td_p = Path(td)
            for tok in bmod.FORBIDDEN_OUT_TOKENS:
                bad = td_p / f"out_{tok}.json"
                r = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", str(SCRIPTS_DIR / "verify_solguard_v16_product_demo_video.py"), "--out-json", str(bad)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r.returncode, 2, f"Expected rc=2 for token '{tok}', got {r.returncode}")

            sym = td_p / "sym_out.json"
            os.symlink(str(td_p / "real.json"), str(sym))
            for bad_arg in (str(td_p / ".." / "escape.json"), str(sym), str(STAGE_ROOT / "in_stage.json"), str(td_p)):
                r = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", str(SCRIPTS_DIR / "verify_solguard_v16_product_demo_video.py"), "--out-json", bad_arg],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r.returncode, 2, f"Expected rc=2 for {bad_arg}, got {r.returncode}")

            rb = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    "-W",
                    "error",
                    str(SCRIPTS_DIR / "build_solguard_v16_product_demo_video.py"),
                    "--v16-cli-stage",
                    str(STAGE_ROOT),
                    "--v16-pages-stage",
                    str(STAGE_ROOT),
                    "--out-dir",
                    str(STAGE_ROOT / "forbidden_in_stage"),
                    "--piper-model",
                    str(td_p / "missing.onnx"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(rb.returncode, 2)

    def test_08_cli_verifier_writes_safe_external_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg16d_ok_") as td:
            out_p = Path(td) / "clean.json"
            r = subprocess.run(
                [sys.executable, "-O", "-B", "-W", "error", str(SCRIPTS_DIR / "verify_solguard_v16_product_demo_video.py"), "--out-json", str(out_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, f"CLI verifier failed: {r.stderr}")
            data = json.loads(out_p.read_text(encoding="ascii"))
            self.assertTrue(data["ok"])
            self.assertEqual(data["status"], "SOLGUARD_V16_PRODUCT_DEMO_150S_VERIFIED")
            self.assertEqual(data["sha256sums_verified_count"], 15)


if __name__ == "__main__":
    unittest.main()
