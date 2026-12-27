#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v4.0.0 -- Offline Unit & Adversarial Security Test Suite (8 Tests, 110+ CLI Negatives).

Runs 100% offline under airgapped RO-nobody bwrap (`-O -B -W error`, 0 network, $0.00 paid GPU,
Day-1 TMPDIR/TEMP/TMP env guard).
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
SCRIPTS_DIR = STAGE_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import build_v40_pages_data as data_mod  # noqa: E402
import generate_v40_deck_and_figures as gen_mod  # noqa: E402
import verify_v40_pages_and_deck as ver_mod  # noqa: E402


def _run_py(script_name: str, args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPTS_DIR / script_name)] + args,
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )


class TestSolGuardV40PagesAndDeck(unittest.TestCase):
    def test_01_data_invariants_and_187_vectors(self) -> None:
        data_p = STAGE_ROOT / "docs" / "data" / "v40_benchmark_and_vectors.json"
        data = json.loads(data_p.read_text(encoding="ascii"))
        ok, errs = data_mod.verify_workbench_data(data)
        self.assertTrue(ok, f"Workbench data invariant failed: {errs}")
        self.assertEqual(data["version"], "4.0.0")
        self.assertEqual(data["rules_count"], 202)
        self.assertEqual(data["analyzer_suites"], 42)
        self.assertEqual(len(data["rules"]), 202)
        self.assertEqual(len(data["diff_lab"]), 130)
        self.assertEqual(len(data["attestation_presets"]), 187)
        self.assertEqual(data["quality_gates"]["cargo_tests_passed"], 708)
        self.assertEqual(data["quality_gates"]["cargo_tests_core"], 703)
        self.assertEqual(data["quality_gates"]["cargo_tests_attest"], 5)
        self.assertEqual(data["quality_gates"]["action_bash_negatives_blocked"], 28)
        self.assertEqual(data["quality_gates"]["multi_file_real_patch_suites_passed"], 20)
        self.assertEqual(data["self_test"]["fixtures"], 376)
        self.assertEqual(data["corpus_totals"]["total_v37_baseline_prod_findings"], 490)
        self.assertEqual(data["corpus_totals"]["total_v40_suites38_42_prod_findings"], 0)
        self.assertEqual(data["corpus_totals"]["total_prod_findings"], 490)
        t22 = data["token2022_deep_triage"]
        for s in range(24, 43):
            self.assertEqual(t22[f"suite{s}_spl_internal_false_positives"], 0)
        self.assertEqual(t22["claimed_zero_days"], 0)

    def test_02_verify_stage_passes_and_zero_rasters(self) -> None:
        res = ver_mod.verify_stage(STAGE_ROOT)
        self.assertTrue(res["ok"], f"verify_stage failed: {res['errors']}")
        self.assertEqual(res["status"], "SOLGUARD_V40_PAGES_AND_DECK_VERIFIED")
        self.assertEqual(res["deck"]["pages"], 10)
        self.assertEqual(res["deck"]["total_raster_hits"], 0)
        self.assertEqual(sorted(res["deck"]["uris"]), sorted(ver_mod.EXPECTED_PDF_LINKS))
        self.assertEqual((res["fig1"]["width"], res["fig1"]["height"]), (3600, 2100))
        self.assertEqual((res["fig2"]["width"], res["fig2"]["height"]), (3600, 2100))
        self.assertEqual(res["fig1"]["phys_x"], 11811)
        self.assertEqual(res["fig2"]["phys_x"], 11811)

    def test_03_canary_mutation_rejected(self) -> None:
        data_p = STAGE_ROOT / "docs" / "data" / "v40_benchmark_and_vectors.json"
        base = json.loads(data_p.read_text(encoding="ascii"))

        m1 = copy.deepcopy(base)
        m1["rules_count"] = 177
        ok1, _ = data_mod.verify_workbench_data(m1)
        self.assertFalse(ok1)

        m2 = copy.deepcopy(base)
        m2["honest_devnet_disclosure"]["claimed_zero_days"] = 1
        ok2, _ = data_mod.verify_workbench_data(m2)
        self.assertFalse(ok2)

        m3 = copy.deepcopy(base)
        orig_hex = m3["attestation_presets"][0]["receipt"]["raw_140b_hex"]
        m3["attestation_presets"][0]["receipt"]["raw_140b_hex"] = ("00" if not orig_hex.startswith("00") else "ff") + orig_hex[2:]
        ok3, _ = data_mod.verify_workbench_data(m3)
        self.assertFalse(ok3)

    def test_04_strict_csp_and_no_stale_v36_through_v30(self) -> None:
        self.assertEqual(ver_mod.check_strict_csp(STAGE_ROOT), [])
        tmp = Path(tempfile.mkdtemp(prefix="sg40t_csp_"))
        try:
            shutil.copytree(STAGE_ROOT / "docs", tmp / "docs")
            idx = tmp / "docs" / "index.html"
            orig = idx.read_text(encoding="ascii")

            for bad_payload in (
                orig.replace("</body>", "<script>alert(1)</script></body>"),
                orig.replace("<body>", '<body style="color:red">'),
                orig.replace("<body>", '<body onclick="x()">'),
                orig.replace("v40_benchmark_and_vectors.json", "v36_benchmark_and_vectors.json"),
                orig.replace("v40_benchmark_and_vectors.json", "v35_benchmark_and_vectors.json"),
                orig.replace("v40_benchmark_and_vectors.json", "v34_benchmark_and_vectors.json"),
                orig.replace("v40_benchmark_and_vectors.json", "v33_benchmark_and_vectors.json"),
                orig.replace("v40_benchmark_and_vectors.json", "v32_benchmark_and_vectors.json"),
                orig.replace("v40_benchmark_and_vectors.json", "v31_benchmark_and_vectors.json"),
                orig.replace("v40_benchmark_and_vectors.json", "v30_benchmark_and_vectors.json"),
                orig.replace("default-src 'self';", "default-src 'self'; frame-ancestors 'none';"),
            ):
                idx.write_text(bad_payload, encoding="ascii", newline="\n")
                self.assertTrue(len(ver_mod.check_strict_csp(tmp)) > 0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_05_collision_and_deploy_readme_parity(self) -> None:
        sums_lines = (STAGE_ROOT / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines()
        tracked = {line.split("  ", 1)[1] for line in sums_lines}
        self.assertEqual(tracked.intersection(ver_mod.FORBIDDEN_CORE_COLLISION_PATHS), set())
        for must_be_forbidden in (
            "README_V36_PAGES_AND_DECK.md",
            "README_V35_PAGES_AND_DECK.md",
            "README_V33_WEEK1_60S_VIDEO.md",
            "BENCHMARK_V40_REPORT.md",
            "scripts/verify_v40_release.py",
        ):
            self.assertIn(must_be_forbidden, ver_mod.FORBIDDEN_CORE_COLLISION_PATHS)
        readme = (STAGE_ROOT / "README_V40_PAGES_AND_DECK.md").read_text(encoding="ascii")
        self.assertIn("SHA256SUMS_V40_PAGES.txt", readme)
        self.assertIn(data_mod.LIVE_CORE_BASELINE_COMMIT_SHORT, readme)
        self.assertIn(data_mod.LIVE_PAGES_BASELINE_COMMIT_SHORT, readme)

    def test_06_jargon_and_superseded_video_detector(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="sg40t_hyg_"))
        stale_tok = "RmHdu" + "ZjUdmw"
        pending_tok = "PEND" + "ING_SG40_FIG1_SHA"
        try:
            (tmp / "docs").mkdir()
            for sample in (
                "D:\\Bounty\\leak",
                "/o" + "pt/" + "bounty_vps/leak",
                "t4-design-ops internal",
                "12:00 ICT",
                "HBM memory",
                "https://youtu.be/" + stale_tok,
                pending_tok,
            ):
                f = tmp / "docs" / "sample.html"
                f.write_text(sample + "\n", encoding="ascii", newline="\n")
                errs = ver_mod.check_text_hygiene(tmp, ["docs/sample.html"])
                self.assertTrue(len(errs) > 0, f"Hygiene detector missed: {sample}")

            crlf_f = tmp / "docs" / "crlf.html"
            crlf_f.write_bytes(b"hello\r\n")
            self.assertTrue(len(ver_mod.check_text_hygiene(tmp, ["docs/crlf.html"])) > 0)

            utf_f = tmp / "docs" / "utf.html"
            utf_f.write_bytes("caf\u00e9\n".encode("utf-8"))
            self.assertTrue(len(ver_mod.check_text_hygiene(tmp, ["docs/utf.html"])) > 0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_07_pure_vector_svg_generators_data_driven(self) -> None:
        data = json.loads((STAGE_ROOT / "docs" / "data" / "v40_benchmark_and_vectors.json").read_text(encoding="ascii"))
        shield = gen_mod.build_brand_shield_svg("v4.0.0")
        fig1 = gen_mod.build_fig1_svg(data)
        fig2 = gen_mod.build_fig2_svg(data)
        deck = gen_mod.build_deck_html(data)
        stale_tok = "RmHdu" + "ZjUdmw"

        self.assertIn("v4.0.0", shield)
        self.assertIn("202-Rule", fig1)
        self.assertIn("27 releases", fig2)
        self.assertIn(">v4.0<", fig2)
        self.assertIn("202r", fig2)
        self.assertNotIn("<img", deck.lower())
        self.assertIn("Suites 38-42", deck)
        self.assertIn("25 -&gt; 0", deck)
        self.assertIn("https://youtu.be/jffP7NqfvQo", deck)
        self.assertNotIn(stale_tok, fig1 + fig2 + deck)

    def test_08_adversarial_cli_negatives_110plus(self) -> None:
        neg_count = 0
        tmp = Path(tempfile.mkdtemp(prefix="sg40t_neg_"))
        ro_dir = tmp / "ro_555"
        ro_dir.mkdir(mode=0o755)
        sym_target = tmp / "real_target.json"
        sym_target.write_text('{"intact":true}\n', encoding="ascii", newline="\n")
        sym_link = tmp / "sym_out.json"
        os.symlink(str(sym_target), str(sym_link))
        sym_dir = tmp / "sym_dir"
        os.symlink("/tmp", str(sym_dir))
        dir_as_file = tmp / "dir_out"
        dir_as_file.mkdir()

        try:
            script_cmds = [
                ("build_v40_pages_data.py", ["--verify-only"]),
                ("generate_v40_deck_and_figures.py", ["--data-json", str(STAGE_ROOT / "docs" / "data" / "v40_benchmark_and_vectors.json")]),
                ("verify_v40_pages_and_deck.py", ["--stage-dir", str(STAGE_ROOT)]),
                ("playwright_e2e_v40_pages.py", ["--docs-dir", str(STAGE_ROOT / "docs")]),
            ]
            # 1. 13/13 paid-GPU environment variables blocked across all 4 scripts (52 checks)
            for env_k in data_mod.FORBIDDEN_PAID_GPU_ENV_KEYS:
                for sc_name, sc_args in script_cmds:
                    cp = _run_py(sc_name, sc_args, extra_env={env_k: "1"})
                    self.assertEqual(cp.returncode, 2, f"{sc_name} failed to block {env_k}=1 (rc={cp.returncode})")
                    neg_count += 1

            # 2. Day-1 TMPDIR/TEMP/TMP env guard across all 4 scripts (16 checks)
            bad_tmps = [
                ("TMPDIR", "//root"),
                ("TEMP", str(STAGE_ROOT)),
                ("TMP", str(sym_dir)),
                ("TMPDIR", f"{tmp}/caf\u00e9"),
            ]
            for env_k, env_v in bad_tmps:
                for sc_name, sc_args in script_cmds:
                    cp = _run_py(sc_name, sc_args, extra_env={env_k: env_v})
                    self.assertEqual(cp.returncode, 2, f"{sc_name} failed to block {env_k}={env_v!r} (rc={cp.returncode})")
                    neg_count += 1

            # 3. 7/7 INC-01 forbidden output tokens on verify & build (14 checks)
            for tok in data_mod.FORBIDDEN_OUT_TOKENS:
                bad_p = str(tmp / f"report_{tok}_out.json")
                for sc_name, sc_args in (
                    ("verify_v40_pages_and_deck.py", ["--stage-dir", str(STAGE_ROOT), "--out-json", bad_p]),
                    ("build_v40_pages_data.py", ["--verify-only", "--out-json", bad_p]),
                ):
                    cp = _run_py(sc_name, sc_args)
                    self.assertEqual(cp.returncode, 2, f"{sc_name} allowed INC-01 token {tok}")
                    neg_count += 1

            # 4. Protected system prefixes, traversal, stage-internal write, whitespace, non-ASCII, symlink, dir-as-file
            bad_out_paths = [
                "//etc/sg40_bad.json",
                "///root/sg40_bad.json",
                "/proc/sg40_bad.json",
                "/sys/sg40_bad.json",
                "/run/sg40_bad.json",
                "/opt/sg40_bad.json",
                str(tmp / ".." / "escape_sg40.json"),
                str(STAGE_ROOT / "bad_internal.json"),
                f" {tmp}/padded.json",
                f"{tmp}/padded.json ",
                f"{tmp}/caf\u00e9.json",
                str(sym_link),
                str(dir_as_file),
            ]
            for bad_out in bad_out_paths:
                cp1 = _run_py("verify_v40_pages_and_deck.py", ["--stage-dir", str(STAGE_ROOT), "--out-json", bad_out])
                self.assertEqual(cp1.returncode, 2, f"verify allowed bad out-json: {bad_out!r}")
                neg_count += 1
                cp2 = _run_py("build_v40_pages_data.py", ["--verify-only", "--out-json", bad_out])
                self.assertEqual(cp2.returncode, 2, f"build allowed bad out-json: {bad_out!r}")
                neg_count += 1

            # 5. Read-only directory chmod 555 blocked cleanly without crashing
            os.chmod(ro_dir, 0o555)
            for sc_name, sc_args in (
                ("verify_v40_pages_and_deck.py", ["--stage-dir", str(STAGE_ROOT), "--out-json", str(ro_dir / "r.json")]),
                ("build_v40_pages_data.py", ["--verify-only", "--out-json", str(ro_dir / "r.json")]),
                ("generate_v40_deck_and_figures.py", ["--media-dir", str(ro_dir)]),
                ("playwright_e2e_v40_pages.py", ["--docs-dir", str(STAGE_ROOT / "docs"), "--out-json", str(ro_dir / "r.json")]),
            ):
                cp = _run_py(sc_name, sc_args)
                self.assertEqual(cp.returncode, 2, f"{sc_name} did not reject chmod 555 output")
                neg_count += 1

            # 6. Bad input paths across scripts
            bad_inputs = [
                ("verify_v40_pages_and_deck.py", ["--stage-dir", "/etc"]),
                ("verify_v40_pages_and_deck.py", ["--stage-dir", "///root"]),
                ("verify_v40_pages_and_deck.py", ["--stage-dir", str(tmp / "nonexistent_stage")]),
                ("build_v40_pages_data.py", []),
                ("build_v40_pages_data.py", ["--v40-stage", "/etc", "--v36-pages-stage", str(STAGE_ROOT)]),
                ("generate_v40_deck_and_figures.py", ["--data-json", "/etc/passwd"]),
                ("generate_v40_deck_and_figures.py", ["--deck-dir", "/etc/bad_deck"]),
                ("playwright_e2e_v40_pages.py", ["--docs-dir", "/etc"]),
                ("playwright_e2e_v40_pages.py", ["--docs-dir", str(tmp / "missing_docs")]),
                ("playwright_e2e_v40_pages.py", ["--docs-dir", f" {STAGE_ROOT / 'docs'} "]),
            ]
            for sc_name, sc_args in bad_inputs:
                cp = _run_py(sc_name, sc_args)
                self.assertEqual(cp.returncode, 2, f"{sc_name} allowed bad input {sc_args!r}")
                neg_count += 1

            self.assertEqual(sym_target.read_text(encoding="ascii"), '{"intact":true}\n')
            self.assertGreaterEqual(neg_count, 110)
        finally:
            os.chmod(ro_dir, 0o755)
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
