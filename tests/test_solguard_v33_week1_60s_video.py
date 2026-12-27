#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v3.3.0 -- Clean-Room Unit Test Suite for 60-Second Colosseum Eternal
Week-1 Sprint Upgrade & Live Product Proof Video Stage.

100% Pure Python 3.10+ stdlib (zero writes to stage tree, zero bare except, zero assert,
includes Day-1 TMPDIR/TEMP/TMP env adversarial negative coverage).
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

import build_solguard_v33_week1_60s_video as bmod
import verify_solguard_v33_week1_60s_video as vmod


class TestSolGuardV33Week1Sprint60sVideo(unittest.TestCase):
    def test_01_full_verifier_passes_with_sums_and_zero_jargon(self) -> None:
        ok, rep = vmod.verify_stage(check_sums=True)
        self.assertTrue(ok, f"Verifier failed: {rep.get('errors')}")
        self.assertEqual(rep["status"], "SOLGUARD_V33_WEEK1_SPRINT_60S_VIDEO_VERIFIED")
        self.assertEqual(rep["stage_files_expected"], 17)
        self.assertEqual(rep["sha256sums_verified_count"], 17)
        self.assertEqual(rep["png_count_1920x1080"], 9)
        self.assertEqual(rep["public_jargon_hits"], 0)
        self.assertEqual(rep["errors"], [])

    def test_02_mp4_stream_faststart_exact_1800_frames_60s_and_5mib_cap(self) -> None:
        ok, rep = vmod.verify_stage(check_sums=True)
        self.assertTrue(ok)
        mp4 = rep["mp4"]
        self.assertTrue(mp4["moov_early_faststart"])
        self.assertLessEqual(mp4["bytes"], vmod.MAX_MP4_BYTES)
        self.assertLessEqual(mp4["duration_sec"], 60.05)
        self.assertAlmostEqual(mp4["duration_sec"], 60.0, delta=0.15)
        self.assertEqual(mp4["video"]["codec"], "h264")
        self.assertEqual(mp4["video"]["pix_fmt"], "yuv420p")
        self.assertEqual(mp4["video"]["width"], 1920)
        self.assertEqual(mp4["video"]["height"], 1080)
        self.assertEqual(mp4["video"]["r_frame_rate"], "30/1")
        self.assertEqual(mp4["video"]["nb_frames"], 1800)
        self.assertAlmostEqual(mp4["video"]["duration_sec"], 60.0, delta=0.15)
        self.assertEqual(mp4["audio"]["codec"], "aac")
        self.assertEqual(mp4["audio"]["sample_rate"], 48000)
        self.assertEqual(mp4["audio"]["channels"], 2)
        self.assertAlmostEqual(mp4["audio"]["duration_sec"], 60.0, delta=0.15)

    def test_03_audio_loudness_zero_clipping_zero_silence_zero_black(self) -> None:
        ok, rep = vmod.verify_stage(check_sums=True)
        self.assertTrue(ok)
        aq = rep["mp4"]["audio_quality"]
        self.assertGreaterEqual(aq["mean_volume_db"], -18.0)
        self.assertLessEqual(aq["mean_volume_db"], -16.0)
        self.assertLessEqual(aq["max_volume_db"], -1.0)
        self.assertEqual(aq["dead_silence_segments_ge_2s"], 0)
        self.assertEqual(aq["black_segments_ge_0p5s"], 0)

    def test_04_srt_8_monotonic_cues_and_9_pngs_1920x1080(self) -> None:
        ok, rep = vmod.verify_stage(check_sums=True)
        self.assertTrue(ok)
        self.assertEqual(rep["srt"]["cue_count"], 8)
        self.assertLessEqual(rep["srt"]["first_start_ms"], 1000)
        self.assertGreaterEqual(rep["srt"]["last_end_ms"], 59000)
        self.assertLessEqual(rep["srt"]["last_end_ms"], 60100)
        self.assertEqual(rep["png_count_1920x1080"], 9)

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

    def test_06_honest_git_state_devnet_candid_triage_and_v33_anchors(self) -> None:
        for rel in ("README_V33_WEEK1_60S_VIDEO.md", bmod.SCRIPT_MD_REL):
            txt = (STAGE_ROOT / rel).read_text(encoding="ascii")
            self.assertIn("devnet_program_deployed = false", txt)
            self.assertIn("claimed_zero_days = 0", txt)
            self.assertIn("programs/drift/src/state/oracle.rs:425", txt)
            self.assertIn("INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER", txt)
            self.assertIn("clients/rust-legacy/src/token.rs:639", txt)
            self.assertIn(bmod.EXPECTED_DEVNET_PUBKEY, txt)
            self.assertIn("heuristic static audit candidates", txt)
            self.assertIn("staged", txt)
            self.assertIn(bmod.LIVE_CORE_COMMIT_SHORT, txt)
            self.assertIn(bmod.LIVE_PAGES_COMMIT_SHORT, txt)
            self.assertIn(bmod.LIVE_DEMO_YT_ID, txt)
            self.assertIn(bmod.LIVE_PITCH_YT_ID, txt)
            self.assertIn(bmod.PINNED_V33_CORE_SHA256SUMS_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V33_BENCH_JSON_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V33_ANALYZER_RS_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V33_ACTION_YML_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V33_LIVE_DECK_PDF_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V33_LIVE_PAGES_DATA_SHA256[:8], txt)
            self.assertIn(bmod.PINNED_V33_LIVE_PAGES_SHA256SUMS_SHA256[:8], txt)
            self.assertIn(bmod.EXPECTED_SUITE33_PATCH_SHA256_PREFIX[:8], txt)
            self.assertIn(bmod.EXPECTED_DOGFOOD_STATE_SHA256_PREFIX[:8], txt)
            self.assertIn("5 -> 0", txt)
            self.assertIn("28/28", txt)
            self.assertIn("TMPDIR", txt)
            self.assertNotIn("PENDING_W1_V33_BUILD_", txt)
            self.assertNotIn(vmod.STALE_YT_TOKEN, txt)

    def test_07_adversarial_negative_guards_ascii_strip_slashes_ro_parent_symlinks_tmpdir_and_paid_gpu_envs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg33w1_neg_") as td:
            td_p = Path(td)
            victim = td_p / "victim.json"
            victim.write_text("VICTIM_INTACT\n", encoding="ascii")

            sym = td_p / "sym_out.json"
            os.symlink(str(victim), str(sym))

            sym_dir = td_p / "sym_dir"
            real_sub = td_p / "real_sub"
            real_sub.mkdir()
            os.symlink(str(real_sub), str(sym_dir))

            ro_parent = td_p / "ro_parent"
            ro_parent.mkdir()
            os.chmod(ro_parent, 0o555)
            checked = 0
            try:
                bad_paths = [
                    *[str(td_p / f"out_{tok}.json") for tok in bmod.FORBIDDEN_OUT_TOKENS],
                    str(td_p / ".." / "escape.json"),
                    "/tmp/../etc/shadow_test.json",
                    "/root/forbidden_out.json",
                    "//root/forbidden_out.json",
                    "///root/.ssh/forbidden_out.json",
                    "/run/forbidden_out.json",
                    "///run/forbidden_out.json",
                    "/etc/forbidden_out.json",
                    "/opt/forbidden_out.json",
                    str(sym),
                    str(sym_dir / "nested.json"),
                    str(STAGE_ROOT / "in_stage.json"),
                    str(td_p),
                    str(ro_parent / "new_sub" / "clean.json"),
                    str(td_p / ("caf" + chr(0xE9) + ".json")),
                    " " + str(td_p / "lead_space.json"),
                    str(td_p / "trail_space.json") + " ",
                ]
                for bad_arg in bad_paths:
                    r = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "verify_solguard_v33_week1_60s_video.py"),
                            "--out-json",
                            bad_arg,
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(r.returncode, 2, f"Expected rc=2 for {bad_arg!r}, got {r.returncode}")
                    self.assertNotIn("Traceback", r.stderr)
                    checked += 1

                for bad_stage in (
                    "/root",
                    "//root",
                    "///run",
                    " " + str(STAGE_ROOT),
                    str(STAGE_ROOT) + " ",
                    str(td_p / ("caf" + chr(0xE9))),
                ):
                    rs = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "verify_solguard_v33_week1_60s_video.py"),
                            "--stage-root",
                            bad_stage,
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(rs.returncode, 2, f"Expected rc=2 for --stage-root {bad_stage!r}")
                    self.assertNotIn("Traceback", rs.stderr)
                    checked += 1

                self.assertEqual(victim.read_text(encoding="ascii"), "VICTIM_INTACT\n")

                rb_ro = subprocess.run(
                    [
                        sys.executable,
                        "-O",
                        "-B",
                        "-W",
                        "error",
                        str(SCRIPTS_DIR / "build_solguard_v33_week1_60s_video.py"),
                        "--v33-cli-stage",
                        str(STAGE_ROOT),
                        "--v33-live-pages-stage",
                        str(STAGE_ROOT),
                        "--out-dir",
                        str(ro_parent / "new_sub_out"),
                        "--piper-model",
                        str(td_p / "missing.onnx"),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(rb_ro.returncode, 2, f"Expected rc=2 for unwritable out-dir, got {rb_ro.returncode}")
                checked += 1

                for bad_out_dir in (
                    *[str(td_p / f"dir_{tok}") for tok in bmod.FORBIDDEN_OUT_TOKENS],
                    str(td_p / ("caf" + chr(0xE9) + "_out")),
                    " " + str(td_p / "sp_out"),
                ):
                    rb_od = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "build_solguard_v33_week1_60s_video.py"),
                            "--v33-cli-stage",
                            str(STAGE_ROOT),
                            "--v33-live-pages-stage",
                            str(STAGE_ROOT),
                            "--out-dir",
                            bad_out_dir,
                            "--piper-model",
                            str(td_p / "missing.onnx"),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(rb_od.returncode, 2, f"Expected rc=2 for builder out-dir {bad_out_dir!r}")
                    self.assertNotIn("Traceback", rb_od.stderr)
                    checked += 1

                for env_k in bmod.FORBIDDEN_PAID_GPU_ENV_KEYS:
                    env_bad = dict(os.environ)
                    env_bad[env_k] = "1"
                    rv = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "verify_solguard_v33_week1_60s_video.py"),
                        ],
                        env=env_bad,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(rv.returncode, 2, f"Expected rc=2 for verifier paid-GPU env {env_k}")
                    checked += 1

                    rb_env = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "build_solguard_v33_week1_60s_video.py"),
                            "--v33-cli-stage",
                            str(STAGE_ROOT),
                            "--v33-live-pages-stage",
                            str(STAGE_ROOT),
                            "--out-dir",
                            str(td_p / "out_dir"),
                            "--piper-model",
                            str(td_p / "missing.onnx"),
                        ],
                        env=env_bad,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(rb_env.returncode, 2, f"Expected rc=2 for builder paid-GPU env {env_k}")
                    checked += 1

                bad_tmp_vals = (
                    "/root",
                    "//root",
                    "///run",
                    str(td_p / ".." / "escape_tmp"),
                    str(sym_dir),
                    str(ro_parent),
                    str(victim),
                    " " + str(td_p),
                    str(td_p / ("caf" + chr(0xE9) + "_tmp")),
                    str(td_p / "missing_tmp_dir"),
                )
                for tk_idx, bad_tmp in enumerate(bad_tmp_vals):
                    tmp_k = bmod.TMP_ENV_KEYS[tk_idx % len(bmod.TMP_ENV_KEYS)]
                    env_tmp = dict(os.environ)
                    env_tmp[tmp_k] = bad_tmp
                    rv_t = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "verify_solguard_v33_week1_60s_video.py"),
                        ],
                        env=env_tmp,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(rv_t.returncode, 2, f"Expected rc=2 for verifier {tmp_k}={bad_tmp!r}")
                    self.assertNotIn("Traceback", rv_t.stderr)
                    checked += 1

                    rb_t = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "build_solguard_v33_week1_60s_video.py"),
                            "--v33-cli-stage",
                            str(STAGE_ROOT),
                            "--v33-live-pages-stage",
                            str(STAGE_ROOT),
                            "--out-dir",
                            str(td_p / "out_dir"),
                            "--piper-model",
                            str(td_p / "missing.onnx"),
                        ],
                        env=env_tmp,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(rb_t.returncode, 2, f"Expected rc=2 for builder {tmp_k}={bad_tmp!r}")
                    self.assertNotIn("Traceback", rb_t.stderr)
                    checked += 1

                for bad_in in (
                    "/root/nonexistent_dir",
                    "//root/nonexistent_dir",
                    "/run/nonexistent_dir",
                    "///run/nonexistent_dir",
                    " " + str(STAGE_ROOT),
                    str(td_p / ("caf" + chr(0xE9) + "_in")),
                    str(STAGE_ROOT / "forbidden_in_stage"),
                ):
                    rb_bad = subprocess.run(
                        [
                            sys.executable,
                            "-O",
                            "-B",
                            "-W",
                            "error",
                            str(SCRIPTS_DIR / "build_solguard_v33_week1_60s_video.py"),
                            "--v33-cli-stage",
                            bad_in,
                            "--v33-live-pages-stage",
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
                    self.assertEqual(rb_bad.returncode, 2, f"Expected rc=2 for builder bad arg {bad_in!r}")
                    checked += 1

                self.assertGreaterEqual(checked, 95)
            finally:
                os.chmod(ro_parent, 0o755)

    def test_08_cli_verifier_writes_safe_external_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg33w1_ok_") as td:
            out_p = Path(td) / "clean.json"
            r = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    "-W",
                    "error",
                    str(SCRIPTS_DIR / "verify_solguard_v33_week1_60s_video.py"),
                    "--out-json",
                    str(out_p),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, f"CLI verifier failed: {r.stderr}")
            data = json.loads(out_p.read_text(encoding="ascii"))
            self.assertTrue(data["ok"])
            self.assertEqual(data["status"], "SOLGUARD_V33_WEEK1_SPRINT_60S_VIDEO_VERIFIED")
            self.assertEqual(data["sha256sums_verified_count"], 17)

    def test_09_one_byte_mp4_tamper_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg33w1_tamper_") as td:
            copy_root = Path(td) / "stage_copy"
            shutil.copytree(STAGE_ROOT, copy_root)
            mp4_copy = copy_root / bmod.MP4_REL
            raw = bytearray(mp4_copy.read_bytes())
            self.assertGreater(len(raw), 1024)
            raw[-1] ^= 0x01
            mp4_copy.write_bytes(bytes(raw))
            ok, rep = vmod.verify_stage(check_sums=True, stage_root=copy_root)
            self.assertFalse(ok)
            self.assertTrue(any("SHA-256" in e or "SHA256SUMS" in e for e in rep["errors"]))


if __name__ == "__main__":
    unittest.main()
