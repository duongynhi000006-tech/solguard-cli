#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.4.0 -- Offline Self-Contained Verification & Cross-Runtime Parity Test Suite.

100% Pure Python 3.10+ stdlib (zero third-party dependencies, zero assert, zero bare except).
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

from build_v14_pages_data import FORBIDDEN_OUT_TOKENS
from verify_v14_pages_release import verify_release


class TestSolGuardV14PagesAndDeckUpgrade(unittest.TestCase):
    def test_01_verify_v14_pages_release_passes(self) -> None:
        report = verify_release(STAGE_ROOT, check_sums=True)
        self.assertTrue(report["ok"], msg=f"verify_release failed: {report.get('errors')}")
        self.assertEqual(report["status"], "SOLGUARD_V14_PAGES_AND_DECK_UPGRADE_VERIFIED")
        self.assertEqual(report["public_jargon_hits"], 0)
        self.assertEqual(report["github_workflow_paths"], 0)
        self.assertEqual(report["missing_ids"], [])
        self.assertEqual(report["sha256sums_verified"], 19)
        self.assertEqual(report["rules_count"], 62)
        self.assertEqual(report["analyzer_suites"], 14)
        self.assertEqual(report["repositories_count"], 6)
        self.assertEqual(report["attestation_presets_count"], 19)
        self.assertEqual(report["diff_lab_count"], 15)

    def test_02_builder_verify_only_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-O", "-B", str(SCRIPTS_DIR / "build_v14_pages_data.py"), "--verify-only"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["status"], "SOLGUARD_V14_PAGES_DATA_VERIFIED")
        self.assertEqual(parsed["rules"], 62)
        self.assertEqual(parsed["analyzer_suites"], 14)
        self.assertEqual(parsed["repositories"], 6)
        self.assertEqual(parsed["attestation_presets"], 19)
        self.assertEqual(parsed["diff_lab"], 15)

    def test_03_js_syntax_and_node_solguard_verify_19_presets_parity(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.fail("node binary required for ESM syntax and @solguard/verify cross-runtime parity check")

        for rel_js in ("docs/lib/solguard-verify.mjs", "docs/app.js"):
            chk = subprocess.run(
                [node_bin, "--check", str(STAGE_ROOT / rel_js)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(chk.returncode, 0, msg=f"node --check failed for {rel_js}: {chk.stderr}")

        node_esm = r"""
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const root = process.argv[1];
const mod = await import(pathToFileURL(path.join(root, 'docs', 'lib', 'solguard-verify.mjs')).href);
const data = JSON.parse(fs.readFileSync(path.join(root, 'docs', 'data', 'v14_benchmark_and_vectors.json'), 'utf8'));

let verified = 0;
const byRelease = { 'v1.4': 0, 'v1.3': 0, 'v1.2': 0 };
for (const p of data.attestation_presets) {
  const res = await mod.verifyAttestationReceiptJson(p.receipt, {
    minRuleCount: p.receipt.rule_count,
    requireCleanGate: p.kind === 'dogfood_clean',
  });
  if (!res.ok || !res.webCryptoVerified) {
    throw new Error('Preset failed verification: ' + p.id);
  }
  verified += 1;
  byRelease[p.release] = (byRelease[p.release] || 0) + 1;
}

// Negative tamper test: 1-bit flip in SARIF SHA -> StateSHA256Mismatch
const hex0 = data.attestation_presets[0].receipt.raw_140b_hex;
const b92 = parseInt(hex0.slice(184, 186), 16);
const tampered = hex0.slice(0, 184) + (b92 ^ 1).toString(16).padStart(2, '0') + hex0.slice(186);
let tamperCode = '';
try {
  await mod.verifyAttestationAsync(tampered, {
    expectedStateSha256: data.attestation_presets[0].receipt.state_sha256,
    minRuleCount: 62,
  });
} catch (err) {
  tamperCode = err && err.code ? err.code : String(err);
}
if (tamperCode !== 'StateSHA256Mismatch') {
  throw new Error('Expected StateSHA256Mismatch, got: ' + tamperCode);
}
console.log(JSON.stringify({ status: 'NODE_SOLGUARD_V14_VERIFY_19_PARITY_PASS', verified, byRelease, tamperCode }));
"""
        proc = subprocess.run(
            [node_bin, "--input-type=module", "-e", node_esm, str(STAGE_ROOT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"Node ESM @solguard/verify failed: {proc.stderr}")
        out = json.loads(proc.stdout)
        self.assertEqual(out["status"], "NODE_SOLGUARD_V14_VERIFY_19_PARITY_PASS")
        self.assertEqual(out["verified"], 19)
        self.assertEqual(out["byRelease"], {"v1.4": 7, "v1.3": 7, "v1.2": 5})

    def test_04_negative_output_path_filename_parent_traversal_symlink_and_protected_stage(self) -> None:
        verifier = str(SCRIPTS_DIR / "verify_v14_pages_release.py")
        builder = str(SCRIPTS_DIR / "build_v14_pages_data.py")
        pw_script = str(SCRIPTS_DIR / "playwright_e2e_v14_pages.py")
        with tempfile.TemporaryDirectory(prefix="sg14_neg_") as tmpdir:
            td = Path(tmpdir)
            for tok in FORBIDDEN_OUT_TOKENS:
                r1 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"out_{tok}.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r1.returncode, 2, msg=f"Filename token '{tok}' not rejected")

                r2 = subprocess.run(
                    [sys.executable, "-O", "-B", verifier, "--out-json", str(td / f"dir_{tok}" / "clean.json")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r2.returncode, 2, msg=f"Parent dir token '{tok}' not rejected")

            # Traversal '..'
            r_trav = subprocess.run(
                [sys.executable, "-O", "-B", verifier, "--out-json", str(td / "a" / ".." / "b.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_trav.returncode, 2)

            # Pre-resolve symlink target and symlink parent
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

            # Builder --verify-only and Playwright fail-fast guard checks
            r_bld = subprocess.run(
                [sys.executable, "-O", "-B", builder, "--verify-only", "--out-json", str(STAGE_ROOT / "bad.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_bld.returncode, 2)

            r_pw_stage = subprocess.run(
                [sys.executable, "-O", "-B", pw_script, "--out-json", str(STAGE_ROOT / "forbidden.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_pw_stage.returncode, 2)

            r_pw_tok = subprocess.run(
                [sys.executable, "-O", "-B", pw_script, "--screenshot-dir", str(td / "dir_secret")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_pw_tok.returncode, 2)

    def test_05_synced_root_docs_and_zero_github_workflows(self) -> None:
        self.assertFalse((STAGE_ROOT / ".github").exists())
        readme = (STAGE_ROOT / "README.md").read_text(encoding="ascii")
        bench = (STAGE_ROOT / "BENCHMARK_V14_REPORT.md").read_text(encoding="ascii")
        self.assertNotIn("11`-Class", readme)
        self.assertNotIn("11-Class", readme)
        self.assertIn("15`-Class", readme)
        self.assertIn("deck/solguard_v13_colosseum_accelerator_deck.pdf", readme)
        self.assertIn("https://youtu.be/RmHduZjUdmw", readme)
        self.assertIn("https://youtu.be/-sfSrBUHJcA", readme)
        self.assertNotIn("14` call edges", bench)
        self.assertNotIn("14 call edges", bench)
        self.assertIn("`15` functions, `11` call edges", bench)

    def test_06_all_4_media_pngs_present_with_exact_ihdr_dims(self) -> None:
        expected = {
            "docs/media/logo_solguard_v13_1024x1024.png": (1024, 1024),
            "docs/media/cover_solguard_v13_1920x1080.png": (1920, 1080),
            "docs/media/fig1_solguard_v13_6repo_benchmark_300dpi.png": (3600, 2100),
            "docs/media/fig2_solguard_v13_suite13_and_140b_sdk_300dpi.png": (3600, 2100),
        }
        for rel, (ew, eh) in expected.items():
            head = (STAGE_ROOT / rel).read_bytes()[:24]
            self.assertEqual(head[:8], b"\x89PNG\r\n\x1a\n")
            w = int.from_bytes(head[16:20], "big")
            h = int.from_bytes(head[20:24], "big")
            self.assertEqual((w, h), (ew, eh), msg=f"PNG dim mismatch on {rel}")


if __name__ == "__main__":
    unittest.main()
