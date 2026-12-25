#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.2.0 -- Airgapped Clean-Room Verification, 140-Byte Borsh & SHA-256 Parity Suite.
"""

import sys

sys.dont_write_bytecode = True

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from solguard_v12_portal_builder import (
    CSP_POLICY,
    STAGE_ROOT,
    render_portal_html,
    validate_safe_output_path,
    verify_manifest_invariants,
)


class TestSolGuardV12Portal(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest_path = STAGE_ROOT / "artifacts" / "solguard_v12_pinned_manifest.json"
        cls.manifest = json.loads(cls.manifest_path.read_text(encoding="utf-8"))
        cls.index_html = (STAGE_ROOT / "docs" / "index.html").read_text(encoding="utf-8")

    def test_01_pinned_manifest_and_48_rule_invariants(self) -> None:
        ok, errs = verify_manifest_invariants(self.manifest)
        self.assertTrue(ok, f"Invariant failures: {errs}")
        self.assertEqual(len(self.manifest["rules_catalog"]), 48)
        self.assertEqual(len(self.manifest["sealevel_diff_lab"]), 11)

    def test_02_strict_csp_determinism_and_hygiene(self) -> None:
        hdr = (STAGE_ROOT / "docs" / "_headers").read_text(encoding="utf-8")
        noj = (STAGE_ROOT / "docs" / ".nojekyll").read_text(encoding="utf-8")
        self.assertIn(CSP_POLICY, self.index_html)
        self.assertIn(CSP_POLICY, hdr)
        self.assertIn("GitHub Pages", noj)
        self.assertEqual(render_portal_html(self.manifest).replace("\r\n", "\n"), self.index_html)
        for bad in ("https://cdn", "unpkg.com", "jsdelivr", "fonts.googleapis", "fetch("):
            self.assertNotIn(bad, self.index_html)
        for tab_id in ("pane-bench", "pane-rules", "pane-attest", "pane-cicd"):
            self.assertIn(f'id="{tab_id}"', self.index_html)
        self.assertNotRegex(
            self.index_html,
            re.compile(r"gio\s+VN|CHUA\s+NOP|/opt/[a-z0-9_]+|C:\\\\", re.IGNORECASE),
        )

    def test_03_inline_js_node_check_and_140b_borsh_sha256_parity(self) -> None:
        scripts = re.findall(r"<script[^>]*>([\s\S]*?)</script>", self.index_html)
        self.assertEqual(len(scripts), 1)
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node binary unavailable")
        with tempfile.TemporaryDirectory(prefix="sg12_js_") as tmpd:
            mod_js = Path(tmpd) / "portal_core.js"
            mod_js.write_text(scripts[0], encoding="utf-8")
            chk = subprocess.run([node_bin, "--check", str(mod_js)], capture_output=True, text=True, timeout=15)
            self.assertEqual(chk.returncode, 0, f"node --check failed: {chk.stderr}")

            harness = Path(tmpd) / "verify_140b.js"
            harness.write_text(
                "const api = require('./portal_core.js');\n"
                "const ps = api.DATA.attest_presets;\n"
                "const dSlv = api.decodeAttestation140B(ps.sealevel.raw_140b_hex, ps.sealevel.expected_state_sha256);\n"
                "const dWh  = api.decodeAttestation140B(ps.whirlpools.raw_140b_hex, ps.whirlpools.expected_state_sha256);\n"
                "const dCln = api.decodeAttestation140B(ps.clean_pass.raw_140b_hex, ps.clean_pass.expected_state_sha256);\n"
                "// Tamper 1: flip discriminator byte\n"
                "const tMagic = api.decodeAttestation140B('ff' + ps.sealevel.raw_140b_hex.slice(2), ps.sealevel.expected_state_sha256);\n"
                "// Tamper 2: forge clean gate flag on critical_count=11\n"
                "const tFlagHex = ps.sealevel.raw_140b_hex.slice(0, 262) + '01' + ps.sealevel.raw_140b_hex.slice(264);\n"
                "const tFlag = api.decodeAttestation140B(tFlagHex, ps.sealevel.expected_state_sha256);\n"
                "// Tamper 3: flip 1 bit in sarif_sha256 -> state_sha256 mismatch\n"
                "const flipC = ps.whirlpools.raw_140b_hex[184] === '0' ? '1' : '0';\n"
                "const tSarifHex = ps.whirlpools.raw_140b_hex.slice(0, 184) + flipC + ps.whirlpools.raw_140b_hex.slice(185);\n"
                "const tSarif = api.decodeAttestation140B(tSarifHex, ps.whirlpools.expected_state_sha256);\n"
                "// Tamper 4: truncated 139 bytes\n"
                "const tLen = api.decodeAttestation140B(ps.sealevel.raw_140b_hex.slice(0, 278));\n"
                "console.log(JSON.stringify({dSlv, dWh, dCln, tMagic, tFlag, tSarif, tLen, rulesCount: api.DATA.rules.length, diffCount: api.DATA.diff_lab.length}));\n",
                encoding="utf-8",
            )
            run = subprocess.run([node_bin, str(harness)], cwd=tmpd, capture_output=True, text=True, timeout=20)
            self.assertEqual(run.returncode, 0, f"JS parity harness failed: {run.stderr}")
            out = json.loads(run.stdout)
            self.assertEqual(out["rulesCount"], 48)
            self.assertEqual(out["diffCount"], 11)
            self.assertTrue(out["dSlv"]["ok"])
            self.assertEqual(out["dSlv"]["discriminator"], "SGATTEST")
            self.assertEqual(out["dSlv"]["rule_count"], 48)
            self.assertEqual(out["dSlv"]["critical_count"], 11)
            self.assertEqual(out["dSlv"]["high_count"], 4)
            self.assertEqual(out["dSlv"]["slot"], "312450000")
            self.assertFalse(out["dSlv"]["clean_critical_gate_passed"])
            self.assertEqual(out["dSlv"]["state_sha256"], "88088764000aa302a1d5e1f0ae99fd339bc6b6cbc1838d43a32211813e8ddb0c")

            self.assertTrue(out["dWh"]["ok"])
            self.assertEqual(out["dWh"]["critical_count"], 27)
            self.assertEqual(out["dWh"]["high_count"], 27)
            self.assertEqual(out["dWh"]["slot"], "312450100")
            self.assertEqual(out["dWh"]["state_sha256"], "568f3563c93155b88391f2deb50c0000e51a072a2c928fbea2dba7dc601b371a")

            self.assertTrue(out["dCln"]["ok"])
            self.assertTrue(out["dCln"]["clean_critical_gate_passed"])

            self.assertFalse(out["tMagic"]["ok"])
            self.assertIn("InvalidDiscriminator", out["tMagic"]["error"])
            self.assertFalse(out["tFlag"]["ok"])
            self.assertIn("InvalidFlags", out["tFlag"]["error"])
            self.assertFalse(out["tSarif"]["ok"])
            self.assertIn("StateSHA256Mismatch", out["tSarif"]["error"])
            self.assertFalse(out["tLen"]["ok"])
            self.assertIn("InvalidAccountDataLen", out["tLen"]["error"])

    def test_04_honest_devnet_disclosure_and_no_fabricated_program_id(self) -> None:
        disc = self.manifest["honest_devnet_disclosure"]
        self.assertIs(disc["devnet_program_deployed"], False)
        self.assertIs(disc["live_mainnet_program_deployed"], False)
        self.assertEqual(disc["ephemeral_devnet_deployer_pubkey"], "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm")
        self.assertIn("DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm", self.index_html)
        self.assertIn("devnet_program_deployed = false", self.index_html)

    def test_05_cli_fail_closed_inc01_and_stage_protection(self) -> None:
        for bad in (
            "/tmp/kaggle_out.json",
            "/tmp/token_out.json",
            "/tmp/secret_out.json",
            "/tmp/key_out.json",
            "/tmp/env_out.json",
            "/tmp/cred_out.json",
            "/tmp/passwd_out.json",
            "/tmp/../escape.json",
        ):
            with self.assertRaises(ValueError):
                validate_safe_output_path(bad)

        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        with tempfile.TemporaryDirectory(prefix="sg12_cli_") as tmpd:
            tampered = json.loads(json.dumps(self.manifest))
            tampered["honest_devnet_disclosure"]["devnet_program_deployed"] = True
            tp = Path(tmpd) / "bad_manifest.json"
            tp.write_text(json.dumps(tampered), encoding="utf-8")
            r1 = subprocess.run(
                [sys.executable, "-O", "-B", "-W", "error", "solguard_v12_portal_builder.py", "--verify-pinned", "--manifest", str(tp)],
                cwd=str(STAGE_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(r1.returncode, 2)

            r2 = subprocess.run(
                [sys.executable, "-O", "-B", "-W", "error", "solguard_v12_portal_builder.py", "--build-docs", str(STAGE_ROOT / "docs")],
                cwd=str(STAGE_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(r2.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
