#!/usr/bin/env python3
"""
Offline stdlib verification suite for SolGuard CLI v10.0.0 Capstone Strict-CSP Pages Workbench,
2x 300-DPI Figures, 10-Slide Pure-Vector Deck, and Flagship README.md.
Zero ast.Assert statements (100% safe under python3 -O).
"""
from __future__ import annotations

import ast
import hashlib
import json
import pathlib
import re
import struct
import unittest
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIVE_CORE_COMMIT = "84d3867dff8537cd5b3585447243a8b61256ddb8"
FIG1_NAME = "fig1_solguard_v100_352rule_8bit_22hazards_300dpi.png"
FIG2_NAME = "fig2_solguard_v100_6repo_oss_week2_229vec_300dpi.png"
DECK_NAME = "solguard_v100_colosseum_capstone_deck.pdf"

EXPECTED_TRACKED = sorted([
    "README.md",
    f"deck/{DECK_NAME}",
    "docs/.nojekyll",
    "docs/_headers",
    "docs/app.js",
    "docs/data/solguard_v100_portal_data.json",
    f"docs/deck/{DECK_NAME}",
    "docs/favicon.svg",
    "docs/index.html",
    "docs/lib/solguard-verify.mjs",
    f"docs/media/{FIG1_NAME}",
    f"docs/media/{FIG2_NAME}",
    "docs/styles.css",
    f"media/{FIG1_NAME}",
    f"media/{FIG2_NAME}",
    "tests/test_v100_pages_and_deck.py",
])


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extract_pdf_stream_text(pdf_bytes: bytes) -> str:
    chunks = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf_bytes, re.DOTALL):
        raw = m.group(1)
        try:
            dec = zlib.decompress(raw)
        except Exception:
            dec = raw
        if b"BT\n" in dec or b"\nET\n" in dec or b" Tj" in dec or b" TJ" in dec:
            chunks.append(dec.decode("latin1", errors="ignore"))
    return "\n".join(chunks)


def read_png_info(path: pathlib.Path):
    data = path.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError(f"Invalid PNG signature in {path.name}")
    pos = 8
    w = h = 0
    dpi_x = dpi_y = 0.0
    while pos < len(data):
        length = struct.unpack(">I", data[pos:pos+4])[0]
        ctype = data[pos+4:pos+8]
        cdata = data[pos+8:pos+8+length]
        pos += 12 + length
        if ctype == b"IHDR":
            w, h = struct.unpack(">II", cdata[:8])
        elif ctype == b"pHYs" and length == 9:
            px, py, unit = struct.unpack(">IIB", cdata)
            if unit == 1:
                dpi_x = px * 0.0254
                dpi_y = py * 0.0254
    return w, h, dpi_x, dpi_y


class TestSolGuardV100PagesAndDeck(unittest.TestCase):
    def test_01_strict_csp_and_zero_inline_or_external_assets(self):
        html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        headers = (ROOT / "docs" / "_headers").read_text(encoding="utf-8")
        js = (ROOT / "docs" / "app.js").read_text(encoding="utf-8")
        self.assertIn("default-src 'self'", html)
        self.assertIn("script-src 'self'", html)
        self.assertIn("style-src 'self'", html)
        self.assertIn("default-src 'self'", headers)
        self.assertIn(f'href="deck/{DECK_NAME}"', html)
        self.assertNotIn("../deck/", html)
        self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)")
        self.assertNotRegex(html, r"<style\b")
        self.assertNotRegex(html, r"\son[a-z]+\s*=")
        self.assertNotRegex(html, r"\sstyle\s*=")
        self.assertNotIn("innerHTML", js)
        self.assertNotIn("outerHTML", js)
        self.assertNotIn("document.write", js)
        self.assertIn("verifyWeek2V100AttestationArtifactAsync", js)
        self.assertNotIn("https://cdn", html)
        self.assertNotIn("fonts.googleapis.com", html)

    def test_02_portal_json_exact_v100_core_parity_and_5layer_sums(self):
        data = json.loads((ROOT / "docs" / "data" / "solguard_v100_portal_data.json").read_text(encoding="utf-8"))
        self.assertEqual(data["version"], "10.0.0")
        self.assertEqual(data["live_core_commit"], LIVE_CORE_COMMIT)
        k = data["kpis"]
        self.assertEqual(k["rules_total"], 352)
        self.assertEqual(k["suites_total"], 72)
        self.assertEqual(k["rules_v100_new"], 25)
        self.assertEqual(k["cargo_tests_passed"], 963)
        self.assertEqual(k["cargo_attest_tests"], 30)
        self.assertEqual(k["cargo_core_tests"], 933)
        self.assertEqual(k["self_test_fixtures"], 676)
        self.assertEqual(k["self_test_tp"], 344)
        self.assertEqual(k["self_test_tn"], 332)
        self.assertEqual(k["self_test_fp"], 0)
        self.assertEqual(k["self_test_fn"], 0)
        self.assertEqual(k["provenance_bits"], 8)
        self.assertEqual(k["provenance_mask_hex"], "0xff")
        self.assertEqual(k["hazard_detectors_total"], 22)
        self.assertEqual(k["sgattest_vectors_total"], 229)
        self.assertEqual(k["verify_sdk_tests"], 15)
        self.assertEqual(k["gnu_patch_suites"], 26)
        self.assertEqual(len(data["provenance_bits"]), 8)
        self.assertEqual([b["hex"] for b in data["provenance_bits"]], ["0x01", "0x02", "0x04", "0x08", "0x10", "0x20", "0x40", "0x80"])
        self.assertEqual(len(data["hazards_22"]), 22)
        self.assertEqual(len(data["suites_68_72_rules"]), 25)
        repos = data["repositories"]
        self.assertEqual(len(repos), 6)
        self.assertEqual(sum(r["prod_loc"] for r in repos), 231127)
        self.assertEqual(sum(r["prod_findings"] for r in repos), 490)
        self.assertEqual(sum(r["v60_paths"] for r in repos), 303)
        self.assertEqual(sum(r["v70_paths"] for r in repos), 193)
        self.assertEqual(sum(r["v80_paths"] for r in repos), 115)
        self.assertEqual(sum(r["v90_paths"] for r in repos), 58)
        self.assertEqual(sum(r["v100_paths"] for r in repos), 17)
        self.assertEqual(sum(r["v100_checked_u128"] for r in repos), 17)
        self.assertEqual(len(data["week2_v100_artifact"]["entries"]), 7)
        self.assertEqual(data["week2_v100_artifact"]["rule_count"], 352)

    def test_03_honest_devnet_disclosure_and_readme_anchors(self):
        data = json.loads((ROOT / "docs" / "data" / "solguard_v100_portal_data.json").read_text(encoding="utf-8"))
        d = data["honest_devnet_disclosure"]
        self.assertFalse(d["devnet_program_deployed"])
        self.assertFalse(d["live_mainnet_program_deployed"])
        self.assertEqual(d["claimed_zero_days"], 0)
        self.assertEqual(d["fabricated_tx_hashes"], 0)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("devnet_program_deployed = false", readme)
        self.assertIn(LIVE_CORE_COMMIT, readme)
        # Verify every markdown (#anchor) link in README.md resolves to an actual GitHub heading slug
        slugs = set()
        for m in re.finditer(r"^#{1,6}\s+(.+)$", readme, re.MULTILINE):
            raw_h = m.group(1).strip().lower()
            cleaned = re.sub(r"[^a-z0-9\s-]", "", raw_h)
            slugs.add(re.sub(r"\s+", "-", cleaned.strip()))
        anchors = re.findall(r"\]\(#([a-z0-9-]+)\)", readme)
        self.assertGreaterEqual(len(anchors), 4)
        for anc in anchors:
            self.assertIn(anc, slugs, f"Broken README anchor: #{anc}")

    def test_04_figures_300dpi_and_docs_media_mirror_parity(self):
        for fname in (FIG1_NAME, FIG2_NAME):
            p1 = ROOT / "media" / fname
            p2 = ROOT / "docs" / "media" / fname
            self.assertTrue(p1.is_file() and p2.is_file())
            self.assertEqual(sha256_bytes(p1.read_bytes()), sha256_bytes(p2.read_bytes()))
            w, h, dx, dy = read_png_info(p1)
            self.assertGreaterEqual(w, 3000)
            self.assertGreaterEqual(h, 1800)
            self.assertAlmostEqual(dx, 300.0, delta=2.0)
            self.assertAlmostEqual(dy, 300.0, delta=2.0)

    def test_05_pure_vector_10slide_pdf_structure_and_docs_mirror(self):
        p1 = ROOT / "deck" / DECK_NAME
        p2 = ROOT / "docs" / "deck" / DECK_NAME
        self.assertTrue(p1.is_file() and p2.is_file())
        raw = p1.read_bytes()
        self.assertEqual(sha256_bytes(raw), sha256_bytes(p2.read_bytes()))
        self.assertTrue(raw.startswith(b"%PDF-"))
        self.assertEqual(len(re.findall(rb"/Type\s*/Page\b", raw)), 10)
        self.assertNotIn(b"/Subtype /Image", raw)

    def test_06_canonical_sha256sums_and_allowed_overlay_paths(self):
        sums_path = ROOT / "SHA256SUMS_V100_PAGES.txt"
        lines = [ln for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        seen = []
        for ln in lines:
            h, rel = ln.split("  ", 1)
            seen.append(rel)
            fp = ROOT / rel
            self.assertTrue(fp.is_file(), f"Missing file: {rel}")
            self.assertEqual(sha256_bytes(fp.read_bytes()), h, f"SHA mismatch: {rel}")
        self.assertEqual(seen, EXPECTED_TRACKED)
        self.assertEqual(seen, sorted(seen))

    def test_07_mobile_css_zero_overflow_and_zero_ast_asserts(self):
        css = (ROOT / "docs" / "styles.css").read_text(encoding="utf-8")
        self.assertIn("overflow-x: hidden", css)
        self.assertIn("@media (max-width: 600px)", css)
        self.assertIn("overflow-wrap: anywhere", css)
        self.assertIn("word-break: break-word", css)
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        self.assertEqual(sum(1 for n in ast.walk(tree) if isinstance(n, ast.Assert)), 0)

    def test_08_zero_internal_jargon_in_public_assets(self):
        banned = [
            "t1-apex", "t2-live-breakthrough", "t3-judge-v2", "t4-sec-open",
            "t1-prize-critic", "t4-design-ops", "PRIZE_READY", "Live-Bound",
            "#548", "#1231", "RO-Nobody", "bwrap", "VPS_PRE", "VPS_POST",
        ]
        targets = [
            (ROOT / "README.md").read_text(encoding="utf-8"),
            (ROOT / "docs" / "index.html").read_text(encoding="utf-8"),
            (ROOT / "docs" / "app.js").read_text(encoding="utf-8"),
            (ROOT / "docs" / "data" / "solguard_v100_portal_data.json").read_text(encoding="utf-8"),
            extract_pdf_stream_text((ROOT / "deck" / DECK_NAME).read_bytes()),
        ]
        for txt in targets:
            for tok in banned:
                self.assertNotIn(tok, txt, f"Forbidden internal token found: {tok}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
