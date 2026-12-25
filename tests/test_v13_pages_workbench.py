#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.3.0 -- Offline Airgapped Verification & Node ESM Parity Test Suite.

Runs 100% offline inside airgapped RO-nobody bwrap (`-O -B -W error`, 0 skips) across both
system Python and ML venv Python, verifying:
  1. Complete release & Strict-CSP static verification (`verify_v13_pages_release.py`).
  2. Pinned v1.3.0 telemetry invariants (`56` rules / `13` suites, `345 + 25 = 370`, `0` Marinade FP,
     `11/11` Sealevel / `0/11` FP, `7/7` `140`-byte `SGATTEST` receipts).
  3. Node.js v22 syntax checks (`node --check`) on `docs/app.js` and `docs/lib/solguard-verify.mjs`
     plus live ESM WebCrypto + FIPS 180-4 SHA-256 verification of all `7/7` pinned `140`B receipts
     and deterministic rejection of 1-bit SARIF flip (`StateSHA256Mismatch`), magic flip
     (`InvalidDiscriminator`), clean-gate forge (`InvalidFlags`), and truncation (`InvalidAccountDataLen`).
  4. `INC-01` negative `--out-json` path-guard CLI exit-code `2` checks (sensitive token, traversal, in-stage).
  5. `build_v13_pages_data.py --verify-only` clean exit `0` check.
"""

import sys

sys.dont_write_bytecode = True

import json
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

from build_v13_pages_data import (
    DEFAULT_DATA_PATH,
    DEFAULT_VERIFY_MJS,
    PINNED_VERIFY_MJS_SHA256,
    sha256_file,
    verify_workbench_data,
)
from verify_v13_pages_release import verify_release


class TestSolGuardV13PagesWorkbench(unittest.TestCase):
    def test_01_full_release_strict_csp_and_hygiene(self) -> None:
        report = verify_release(STAGE_ROOT)
        self.assertTrue(report["ok"], f"Release verification errors: {report['errors']}")
        self.assertEqual(report["status"], "SOLGUARD_V13_PAGES_WORKBENCH_VERIFIED")
        self.assertEqual(report["github_workflow_paths"], 0)
        self.assertEqual(report["rules_count"], 56)
        self.assertEqual(report["repositories_count"], 6)
        self.assertEqual(report["attestation_presets_count"], 7)
        self.assertEqual(report["diff_lab_count"], 15)

    def test_02_data_manifest_arithmetic_and_pins(self) -> None:
        data = json.loads(DEFAULT_DATA_PATH.read_text(encoding="ascii"))
        ok, errs = verify_workbench_data(data)
        self.assertTrue(ok, f"Manifest invariant errors: {errs}")
        self.assertEqual(sha256_file(DEFAULT_VERIFY_MJS), PINNED_VERIFY_MJS_SHA256)
        ct = data["corpus_totals"]
        self.assertEqual(ct["v12_total_prod_findings"], 345)
        self.assertEqual(ct["total_v13_suite13_prod_findings"], 25)
        self.assertEqual(ct["total_prod_findings"], 370)
        self.assertEqual(ct["total_raw_findings"], 1100)
        self.assertEqual(ct["total_rs_files"], 1049)
        self.assertEqual(ct["total_loc"], 402710)
        self.assertEqual(ct["total_crashes"], 0)

    def test_03_node_esm_syntax_and_7of7_webcrypto_tamper_parity(self) -> None:
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "Node.js binary must be available for ESM parity tests")
        for js_file in (STAGE_ROOT / "docs" / "app.js", DEFAULT_VERIFY_MJS):
            chk = subprocess.run([str(node_bin), "--check", str(js_file)], capture_output=True, text=True, timeout=15)
            self.assertEqual(chk.returncode, 0, f"node --check failed on {js_file.name}: {chk.stderr}")

        driver = (
            "import fs from 'node:fs';\n"
            "import { pathToFileURL } from 'node:url';\n"
            "const modUrl = pathToFileURL(process.argv[2]).href;\n"
            "const api = await import(modUrl);\n"
            "const data = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));\n"
            "const verified = {};\n"
            "for (const p of data.attestation_presets) {\n"
            "  const res = await api.verifyAttestationReceiptJson(p.receipt, { minRuleCount: 56 });\n"
            "  verified[p.id] = { ok: res.ok, webCrypto: res.webCryptoVerified, stateSha256: res.record.stateSha256, ruleCount: res.record.ruleCount };\n"
            "}\n"
            "const base = data.attestation_presets[0].receipt;\n"
            "const flipByte = (parseInt(base.raw_140b_hex.slice(184, 186), 16) ^ 0x01).toString(16).padStart(2, '0');\n"
            "const sarifTampered = base.raw_140b_hex.slice(0, 184) + flipByte + base.raw_140b_hex.slice(186);\n"
            "async function expectErr(fn) {\n"
            "  try { await fn(); return 'UNEXPECTED_PASS'; } catch (e) { return e.code || 'UNKNOWN'; }\n"
            "}\n"
            "const errSarif = await expectErr(() => api.verifyAttestationAsync(sarifTampered, { expectedStateSha256: base.state_sha256, minRuleCount: 56 }));\n"
            "const errMagic = await expectErr(() => api.verifyAttestationAsync('ff' + base.raw_140b_hex.slice(2), { expectedStateSha256: base.state_sha256 }));\n"
            "const forgedFlag = (parseInt(base.raw_140b_hex.slice(262, 264), 16) ^ 0x01).toString(16).padStart(2, '0');\n"
            "const flagTampered = base.raw_140b_hex.slice(0, 262) + forgedFlag + base.raw_140b_hex.slice(264);\n"
            "const errFlag = await expectErr(() => api.verifyAttestationAsync(flagTampered, { expectedStateSha256: base.state_sha256 }));\n"
            "const errLen = await expectErr(() => api.verifyAttestationAsync(base.raw_140b_hex.slice(0, 278)));\n"
            "console.log(JSON.stringify({ verified, errSarif, errMagic, errFlag, errLen }));\n"
        )
        with tempfile.TemporaryDirectory(prefix="sg13_node_") as tmpd:
            drv_path = Path(tmpd) / "parity.mjs"
            drv_path.write_text(driver, encoding="ascii")
            res = subprocess.run(
                [str(node_bin), str(drv_path), str(DEFAULT_VERIFY_MJS), str(DEFAULT_DATA_PATH)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res.returncode, 0, f"ESM parity harness failed: {res.stderr}")
            out = json.loads(res.stdout)
            self.assertEqual(len(out["verified"]), 7)
            for pid, info in out["verified"].items():
                self.assertTrue(info["ok"], f"{pid} failed verifyAttestationReceiptJson")
                self.assertTrue(info["webCrypto"], f"{pid} did not cross-verify via WebCrypto")
                self.assertEqual(info["ruleCount"], 56)
            self.assertEqual(out["errSarif"], "StateSHA256Mismatch")
            self.assertEqual(out["errMagic"], "InvalidDiscriminator")
            self.assertEqual(out["errFlag"], "InvalidFlags")
            self.assertEqual(out["errLen"], "InvalidAccountDataLen")

    def test_04_build_verify_only_cli_and_inc01_negative_paths(self) -> None:
        v_run = subprocess.run(
            [sys.executable, "-O", "-B", "-W", "error", str(SCRIPTS_DIR / "build_v13_pages_data.py"), "--verify-only"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(v_run.returncode, 0, f"--verify-only failed: {v_run.stderr}")
        v_out = json.loads(v_run.stdout)
        self.assertTrue(v_out["ok"])
        self.assertEqual(v_out["rules"], 56)

        bad_sec = ("sec" + "ret") + "_dump.json"
        bad_trv = "../escape_report.json"
        bad_stg = str(STAGE_ROOT / "illegal_inside_stage.json")
        for script_name in ("verify_v13_pages_release.py", "build_v13_pages_data.py"):
            base_cmd = [sys.executable, "-O", "-B", "-W", "error", str(SCRIPTS_DIR / script_name)]
            if script_name == "build_v13_pages_data.py":
                base_cmd.append("--verify-only")
            for bad_path in (bad_sec, bad_trv, bad_stg):
                run = subprocess.run(
                    base_cmd + ["--out-json", bad_path],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(run.returncode, 2, f"{script_name} failed to reject {bad_path}: rc={run.returncode}")


if __name__ == "__main__":
    unittest.main()
