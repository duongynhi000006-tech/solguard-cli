#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v3.0.0 -- Offline Unit, Canary-Mutation, Overlay-Collision, Parity & Adversarial CLI Test Suite.

Runs 100% offline with Pure Python 3 stdlib only (`-O -B -W error`, read-only stage tree).
"""

import sys

sys.dont_write_bytecode = True

import copy
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

STAGE_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE_ROOT / "scripts"))

import build_v30_pages_data as data_mod  # noqa: E402
import generate_v30_deck_and_figures as gen_mod  # noqa: E402
import verify_v30_pages_and_deck as ver_mod  # noqa: E402


class SolGuardV30PagesAndDeckTests(unittest.TestCase):
    def test_01_live_stage_verifier_passes(self) -> None:
        report = ver_mod.run_audit(STAGE_ROOT, allow_missing_manifest=False)
        self.assertTrue(report["ok"], msg=f"Live verifier failed: {report['errors']}")
        self.assertEqual(report["status"], "SOLGUARD_V30_PAGES_AND_DECK_VERIFIED")
        self.assertEqual(report["rules"], 142)
        self.assertEqual(report["analyzer_suites"], 30)
        self.assertEqual(report["attestation_presets"], 131)
        self.assertEqual(report["deck"]["pages"], 10)
        self.assertEqual(report["deck"]["raster_images"], 0)
        self.assertTrue(report["deck"]["required_uris_ok"])

    def test_02_raw_sum_and_131_sgattest_recomputation(self) -> None:
        data_path = STAGE_ROOT / "docs" / "data" / "v30_benchmark_and_vectors.json"
        data = json.loads(data_path.read_text(encoding="utf-8"))
        ok, errs = data_mod.verify_workbench_data(data)
        self.assertTrue(ok, msg=f"verify_workbench_data failed: {errs}")
        repos = data["repositories"]
        self.assertEqual(sum(r["v29_prod_findings"] for r in repos), 490)
        self.assertEqual(sum(r["suite30_prod_delta"] for r in repos), 0)
        self.assertEqual(sum(r["prod_findings"] for r in repos), 490)
        self.assertEqual(sum(r["v30_sarif_fixes"] for r in repos), 266)
        self.assertEqual(sum(r["v30_patch_hunks"] for r in repos), 235)
        self.assertEqual(sum(r["v30_patch_files"] for r in repos), 88)
        self.assertEqual(len(data["attestation_presets"]), 131)
        self.assertEqual(data["token2022_deep_triage"]["claimed_zero_days"], 0)
        for s_idx in range(24, 31):
            self.assertEqual(data["token2022_deep_triage"][f"suite{s_idx}_spl_internal_false_positives"], 0)
        self.assertEqual(
            data["suite25_drift_oracle_triage"]["classification"],
            "INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER",
        )

    def test_03_canary_mutation_proves_zero_hardcoded_metrics_in_svgs_and_deck(self) -> None:
        data_path = STAGE_ROOT / "docs" / "data" / "v30_benchmark_and_vectors.json"
        base = json.loads(data_path.read_text(encoding="utf-8"))
        mut = copy.deepcopy(base)
        mut["corpus_totals"]["total_prod_findings"] = 997
        mut["corpus_totals"]["total_prod_sarif_fixes"] = 781
        mut["corpus_totals"]["total_prod_patch_hunks"] = 563
        mut["repositories"][3]["v30_sarif_fixes"] = 347
        mut["repositories"][3]["prod_findings"] = 459

        svg1 = gen_mod.build_fig1_svg(mut)
        svg2 = gen_mod.build_fig2_svg(mut)
        deck_html = gen_mod.build_deck_html(mut)

        self.assertIn("997", svg1)
        self.assertIn("781", svg1)
        self.assertIn("563", svg1)
        self.assertIn("459", svg1)
        self.assertIn("781", svg2)
        self.assertIn("563", svg2)
        self.assertIn("347", svg2)
        self.assertIn("997", deck_html)
        self.assertIn("781", deck_html)
        self.assertIn("563", deck_html)
        self.assertNotIn("<img ", deck_html.lower())

    def test_04_strict_csp_rejects_inline_script_raw_backtick_and_innerhtml(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg30_csp_") as td:
            d = Path(td)
            shutil.copy(STAGE_ROOT / "docs" / "index.html", d / "index.html")
            shutil.copy(STAGE_ROOT / "docs" / "app.js", d / "app.js")
            self.assertEqual(ver_mod.audit_strict_csp(d), [])

            bad_html = (d / "index.html").read_text(encoding="utf-8").replace(
                "</body>", "<script>window.x=1;</script></body>"
            )
            (d / "index.html").write_text(bad_html, encoding="utf-8")
            errs_html = ver_mod.audit_strict_csp(d)
            self.assertTrue(any("inline <script>" in e for e in errs_html))

            bt_html = (STAGE_ROOT / "docs" / "index.html").read_text(encoding="utf-8").replace(
                "</body>", "<p>`raw_backtick`</p></body>"
            )
            (d / "index.html").write_text(bt_html, encoding="utf-8")
            errs_bt = ver_mod.audit_strict_csp(d)
            self.assertTrue(any("backtick" in e for e in errs_bt))

            shutil.copy(STAGE_ROOT / "docs" / "index.html", d / "index.html")
            (d / "app.js").write_text("document.body.innerHTML = 'bad';\n", encoding="utf-8")
            errs_js = ver_mod.audit_strict_csp(d)
            self.assertTrue(any("innerHTML" in e for e in errs_js))

    def test_05_parity_zero_core_video_and_prior_pages_collision_and_video_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg30_par_") as td:
            root = Path(td)
            (root / "docs").mkdir()
            shutil.copy(STAGE_ROOT / "README_V30_PAGES_AND_DECK.md", root / "README_V30_PAGES_AND_DECK.md")
            shutil.copy(STAGE_ROOT / "docs" / "index.html", root / "docs" / "index.html")

            f1_sha = ver_mod.sha256_file(STAGE_ROOT / "media" / ver_mod.FIG1_NAME)
            f2_sha = ver_mod.sha256_file(STAGE_ROOT / "media" / ver_mod.FIG2_NAME)
            dk_sha = ver_mod.sha256_file(STAGE_ROOT / "deck" / ver_mod.DECK_NAME)
            self.assertEqual(ver_mod.audit_parity_and_hygiene(root, f1_sha, f2_sha, dk_sha), [])

            for col_rel in (
                "README.md",
                "BENCHMARK_V30_REPORT.md",
                "README_V28_WEEK1_60S_VIDEO.md",
                "README_V23_FLAGSHIP_VIDEO.md",
                "README_V29_PAGES_AND_DECK.md",
            ):
                (root / col_rel).write_text("# colliding path\n", encoding="ascii")
                errs_col = ver_mod.audit_parity_and_hygiene(root, f1_sha, f2_sha, dk_sha)
                self.assertTrue(any(col_rel in e for e in errs_col), msg=f"Collision {col_rel} not rejected")
                (root / col_rel).unlink()

            drifted = (root / "README_V30_PAGES_AND_DECK.md").read_text(encoding="utf-8").replace(
                "https://youtu.be/Y7F8NCtf-t8", "https://example.invalid"
            )
            (root / "README_V30_PAGES_AND_DECK.md").write_text(drifted, encoding="utf-8")
            errs_vid = ver_mod.audit_parity_and_hygiene(root, f1_sha, f2_sha, dk_sha)
            self.assertTrue(any("https://youtu.be/Y7F8NCtf-t8" in e for e in errs_vid))

    def test_06_jargon_and_superseded_video_leak_detector_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sg30_hyg_") as td:
            root = Path(td)
            (root / "docs").mkdir()
            shutil.copy(STAGE_ROOT / "README_V30_PAGES_AND_DECK.md", root / "README_V30_PAGES_AND_DECK.md")
            shutil.copy(STAGE_ROOT / "docs" / "index.html", root / "docs" / "index.html")
            (root / "docs" / "leak.txt").write_text("bad " + "FIG1_" + "SHA8_" + "PENDING" + "\n", encoding="ascii")

            f1_sha = ver_mod.sha256_file(STAGE_ROOT / "media" / ver_mod.FIG1_NAME)
            f2_sha = ver_mod.sha256_file(STAGE_ROOT / "media" / ver_mod.FIG2_NAME)
            dk_sha = ver_mod.sha256_file(STAGE_ROOT / "deck" / ver_mod.DECK_NAME)
            errs = ver_mod.audit_parity_and_hygiene(root, f1_sha, f2_sha, dk_sha)
            self.assertTrue(any("pending_token" in e for e in errs))

            (root / "docs" / "leak.txt").write_text("https://youtu.be/" + ver_mod.SUPERSEDED_VIDEO_ID + "\n", encoding="ascii")
            errs_sup = ver_mod.audit_parity_and_hygiene(root, f1_sha, f2_sha, dk_sha)
            self.assertTrue(any("superseded_video_id" in e for e in errs_sup))

    def test_07_adversarial_cli_paths_ascii_strip_protected_ro_and_13_paid_gpu_envs_rc2(self) -> None:
        ver_script = str(STAGE_ROOT / "scripts" / "verify_v30_pages_and_deck.py")
        bld_script = str(STAGE_ROOT / "scripts" / "build_v30_pages_data.py")
        gen_script = str(STAGE_ROOT / "scripts" / "generate_v30_deck_and_figures.py")
        e2e_script = str(STAGE_ROOT / "scripts" / "playwright_e2e_v30_pages.py")

        self.assertEqual(len(data_mod.FORBIDDEN_PAID_GPU_ENV_KEYS), 13)

        with tempfile.TemporaryDirectory(prefix="sg30_adv_") as td:
            tdir = Path(td)
            real_tgt = tdir / "victim.txt"
            real_tgt.write_text("KEEP_INTACT\n", encoding="ascii")
            sym_out = tdir / "out_sym.json"
            os.symlink(str(real_tgt), str(sym_out))
            dir_out = tdir / "subdir"
            dir_out.mkdir()
            ro_parent = tdir / "ro_parent"
            ro_parent.mkdir()
            os.chmod(ro_parent, 0o555)

            bad_paths = [
                str(tdir / ".." / "escape.json"),
                str(sym_out),
                str(dir_out),
                str(STAGE_ROOT / "inside_stage.json"),
                "/root/sg30_blocked.json",
                "//root/sg30_blocked.json",
                "/run/sg30_blocked.json",
                "///run/sg30_blocked.json",
                "/etc/sg30_blocked.json",
                str(ro_parent / "nested" / "blocked.json"),
                str(tdir / ("bad_" + "kag" + "gle.json")),
                str(tdir / ("bad_" + "tok" + "en.json")),
                str(tdir / ("bad_" + "sec" + "ret.json")),
                str(tdir / ("bad_" + "k" + "ey.json")),
                str(tdir / ("bad_" + "e" + "nv.json")),
                str(tdir / ("bad_" + "cr" + "ed.json")),
                str(tdir / ("bad_" + "pass" + "wd.json")),
                str(tdir / "bad\nline.json"),
                " " + str(tdir / "padded.json"),
                str(tdir / ("caf" + chr(0xE9) + ".json")),
            ]

            try:
                checked = 0
                for bp in bad_paths:
                    p1 = subprocess.run([sys.executable, "-O", "-B", "-W", "error", ver_script, "--out-json", bp], capture_output=True, text=True, check=False)
                    self.assertEqual(p1.returncode, 2, msg=f"verify did not reject {bp!r}: rc={p1.returncode}")
                    self.assertNotIn("Traceback", p1.stderr)
                    checked += 1

                for bp in bad_paths:
                    p2 = subprocess.run([sys.executable, "-O", "-B", "-W", "error", bld_script, "--verify-only", "--out-json", bp], capture_output=True, text=True, check=False)
                    self.assertEqual(p2.returncode, 2, msg=f"build did not reject {bp!r}: rc={p2.returncode}")
                    self.assertNotIn("Traceback", p2.stderr)
                    checked += 1

                for bp in bad_paths[:12]:
                    p3 = subprocess.run([sys.executable, "-O", "-B", "-W", "error", e2e_script, "--out-json", bp], capture_output=True, text=True, check=False)
                    self.assertEqual(p3.returncode, 2, msg=f"e2e did not reject {bp!r}: rc={p3.returncode}")
                    self.assertNotIn("Traceback", p3.stderr)
                    checked += 1

                in_bad_cases = [
                    (e2e_script, ["--docs-dir", "/root"]),
                    (e2e_script, ["--docs-dir", "//root"]),
                    (e2e_script, ["--docs-dir", "///run"]),
                    (e2e_script, ["--docs-dir", str(tdir / ".." / "escape_docs")]),
                    (e2e_script, ["--docs-dir", str(dir_out)]),
                    (e2e_script, ["--docs-dir", " " + str(STAGE_ROOT / "docs")]),
                    (ver_script, ["--stage-root", "/root"]),
                    (ver_script, ["--stage-root", "//root"]),
                    (ver_script, ["--stage-root", "///run"]),
                    (ver_script, ["--stage-root", " " + str(STAGE_ROOT)]),
                    (ver_script, ["--stage-root", str(tdir / ("caf" + chr(0xE9)))]),
                    (bld_script, ["--v30-stage", "/root", "--v29-pages-stage", str(STAGE_ROOT)]),
                    (bld_script, ["--v30-stage", "//root", "--v29-pages-stage", str(STAGE_ROOT)]),
                    (gen_script, ["--data-json", "/root/data.json"]),
                    (gen_script, ["--data-json", "//root/data.json"]),
                    (gen_script, ["--data-json", " " + str(STAGE_ROOT / "docs" / "data" / "v30_benchmark_and_vectors.json")]),
                    (gen_script, ["--media-dir", "/root/media"]),
                    (gen_script, ["--media-dir", "//root/media"]),
                    (gen_script, ["--media-dir", str(ro_parent / "new_media")]),
                    (gen_script, ["--media-dir", str(tdir / ("bad_" + "tok" + "en_dir"))]),
                    (gen_script, ["--media-dir", str(tdir / ("bad_" + "sec" + "ret_dir"))]),
                    (gen_script, ["--media-dir", str(tdir / ("caf" + chr(0xE9) + "_dir"))]),
                    (gen_script, ["--media-dir", str(tdir / "ok_m"), "--docs-media-dir", str(ro_parent / "new_docs_media")]),
                    (gen_script, ["--media-dir", str(tdir / "ok_m"), "--docs-media-dir", str(tdir / "ok_dm"), "--deck-dir", str(ro_parent / "new_deck")]),
                ]
                for scr, extra_args in in_bad_cases:
                    pr = subprocess.run(
                        [sys.executable, "-O", "-B", "-W", "error", scr] + extra_args,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(pr.returncode, 2, msg=f"{scr} {extra_args} expected rc=2, got {pr.returncode}: {pr.stderr}")
                    self.assertNotIn("Traceback", pr.stderr)
                    checked += 1

                for idx, env_var in enumerate(data_mod.FORBIDDEN_PAID_GPU_ENV_KEYS):
                    env_copy = dict(os.environ)
                    env_copy[env_var] = "1"
                    p4 = subprocess.run(
                        [sys.executable, "-O", "-B", "-W", "error", ver_script, "--out-json", str(tdir / f"paid_chk_{idx}.json")],
                        env=env_copy,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(p4.returncode, 2, msg=f"verify did not reject paid GPU env {env_var}")
                    checked += 1

                env_gen = dict(os.environ)
                env_gen[data_mod.FORBIDDEN_PAID_GPU_ENV_KEYS[0]] = "1"
                p5 = subprocess.run(
                    [sys.executable, "-O", "-B", "-W", "error", gen_script, "--help"],
                    env=env_gen,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p5.returncode, 2, msg="generator did not reject paid GPU env")
                checked += 1

                self.assertGreaterEqual(checked, 90)
                self.assertEqual(real_tgt.read_text(encoding="ascii"), "KEEP_INTACT\n")
            finally:
                os.chmod(ro_parent, 0o755)

    def test_08_safe_external_out_json_writes_verified_summary_rc0(self) -> None:
        ver_script = str(STAGE_ROOT / "scripts" / "verify_v30_pages_and_deck.py")
        bld_script = str(STAGE_ROOT / "scripts" / "build_v30_pages_data.py")
        with tempfile.TemporaryDirectory(prefix="sg30_safe_") as td:
            out_v = Path(td) / "safe_verify_report.json"
            out_b = Path(td) / "safe_data_report.json"
            pv = subprocess.run([sys.executable, "-O", "-B", "-W", "error", ver_script, "--out-json", str(out_v)], capture_output=True, text=True, check=False)
            self.assertEqual(pv.returncode, 0, msg=pv.stderr)
            jv = json.loads(out_v.read_text(encoding="ascii"))
            self.assertTrue(jv["ok"])
            self.assertEqual(jv["status"], "SOLGUARD_V30_PAGES_AND_DECK_VERIFIED")

            pb = subprocess.run([sys.executable, "-O", "-B", "-W", "error", bld_script, "--verify-only", "--out-json", str(out_b)], capture_output=True, text=True, check=False)
            self.assertEqual(pb.returncode, 0, msg=pb.stderr)
            jb = json.loads(out_b.read_text(encoding="ascii"))
            self.assertTrue(jb["ok"])
            self.assertEqual(jb["status"], "SOLGUARD_V30_PAGES_DATA_VERIFIED")


if __name__ == "__main__":
    unittest.main()
