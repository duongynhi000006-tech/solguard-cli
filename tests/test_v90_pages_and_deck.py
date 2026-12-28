#!/usr/bin/env python3
"""Offline stdlib test suite for SolGuard CLI v9.0.0 Pages Workbench, 300-DPI Figures & 10-Slide Pure-Vector Deck."""
import hashlib
import json
import re
import struct
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIVE_CORE_COMMIT = "7b7e1b1323aec4b57e09a31b8e51e6108dadba60"
FIG1_NAME = "fig1_solguard_v90_327rule_sbf_18hazards_300dpi.png"
FIG2_NAME = "fig2_solguard_v90_6repo_oss_week2_222vec_300dpi.png"

EXPECTED_7_BITS = [
    "V90_PROV_AUTHORITY_PIN",
    "V90_PROV_PROTOCOL_INVARIANT",
    "V90_PROV_CHECKED_U128_MATH",
    "V90_PROV_SIGNER_REPLAY_LOCK",
    "V90_PROV_AST_HAZARD_FREE",
    "V90_PROV_CFG_ORDER_VERIFIED",
    "V90_PROV_CEI_AND_LIFECYCLE_VERIFIED",
]

EXPECTED_18_HAZARDS = [
    "FloatMathInFinancialPath",
    "SilentUnwrapOrFallback",
    "UnzeroedReallocFalse",
    "DeprecatedUncheckedSysvarLoad",
    "UncheckedNarrowingCast",
    "UncheckedZeroCopyRawAccess",
    "ZeroSlippageFloorLiteral",
    "DisableCpiGuardCall",
    "UnsafeMemoryMutation",
    "NonCanonicalCreatePdaFallback",
    "PostCpiStaleStateRead",
    "ClockUnixTimestampUncheckedCast",
    "EmptyOrUncheckedSignerSeeds",
    "UncheckedRawBalanceArithmetic",
    "StateMutationAfterExternalCpi",
    "CloseAccountWithoutDiscriminatorZero",
    "UncheckedOraclePriceResult",
    "UnboundedReallocSizeHazard",
]

FORBIDDEN_INTERNAL_TOKENS = [
    "t1-apex",
    "t3-judge-v2",
    "t4-sec-open",
    "t1-prize-critic",
    "PRIZE_READY",
    "Live-Bound",
    "LIVE-BOUND",
    "#543",
    "#1225",
    "bwrap",
    "BWRAP",
    "RO-Nobody",
    "RO-NOBODY",
    "VPS_PRE",
    "VPS_POST",
]


def png_dimensions_and_dpi(path: Path):
    raw = path.read_bytes()
    if raw[:8] != b"\x89PNG\r\n\x1a\n":
        raise AssertionError(f"Not a valid PNG: {path}")
    w, h = struct.unpack(">II", raw[16:24])
    dpi_x = dpi_y = None
    pos = 8
    while pos < len(raw):
        length = struct.unpack(">I", raw[pos:pos+4])[0]
        ctype = raw[pos+4:pos+8]
        chunk = raw[pos+8:pos+8+length]
        if ctype == b"pHYs" and length == 9:
            px_m, py_m, unit = struct.unpack(">IIB", chunk)
            if unit == 1:
                dpi_x = round(px_m / 39.37007874)
                dpi_y = round(py_m / 39.37007874)
        pos += 12 + length
    return w, h, dpi_x, dpi_y


def extract_pdf_stream_text(pdf_path: Path) -> str:
    raw = pdf_path.read_bytes()
    chunks = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.S):
        try:
            dec = zlib.decompress(m.group(1))
        except Exception:
            continue
        if b"BT\n" in dec or b"\nET\n" in dec or b" Tj" in dec or b" TJ" in dec:
            chunks.append(dec.decode("latin1", errors="ignore"))
    return "\n".join(chunks)


class TestSolGuardV90PagesAndDeck(unittest.TestCase):
    def test_01_strict_csp_and_zero_inline_or_external_assets(self):
        html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        headers = (ROOT / "docs" / "_headers").read_text(encoding="utf-8")
        self.assertIn("Content-Security-Policy", html)
        self.assertIn("script-src 'self'", html)
        self.assertIn("style-src 'self'", html)
        self.assertIn("Content-Security-Policy: default-src 'self'", headers)
        self.assertIsNone(re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html, re.I))
        self.assertIsNone(re.search(r"\sstyle\s*=", html, re.I))
        self.assertIsNone(re.search(r"\son[a-z]+\s*=", html, re.I))
        for bad in ("googleapis.com", "cdnjs.cloudflare.com", "unpkg.com", "jsdelivr.net"):
            self.assertNotIn(bad, html)

    def test_02_portal_json_exact_v90_core_parity_and_4layer_sums(self):
        data = json.loads((ROOT / "docs" / "data" / "solguard_v90_portal_data.json").read_text(encoding="utf-8"))
        self.assertEqual(data["version"], "9.0.0")
        self.assertEqual(data["live_core_commit"], LIVE_CORE_COMMIT)
        k = data["kpis"]
        self.assertEqual(k["rules_total"], 327)
        self.assertEqual(k["suites_total"], 67)
        self.assertEqual(k["rules_v90_new"], 25)
        self.assertEqual(k["cargo_tests_passed"], 926)
        self.assertEqual(k["self_test_fixtures"], 626)
        self.assertEqual(k["self_test_fp"], 0)
        self.assertEqual(k["self_test_fn"], 0)
        self.assertEqual(k["self_test_sarif_sha256"], "34d433f45d33653c44797ab9f42bbd6549bdb68e31310be869b41e4e463fb7fe")
        self.assertEqual(k["hazard_detectors_total"], 18)
        self.assertEqual(k["hazard_v70_ast"], 10)
        self.assertEqual(k["hazard_v80_cfg"], 4)
        self.assertEqual(k["hazard_v90_cei"], 4)
        self.assertEqual(k["oss_prod_loc"], 231127)
        self.assertEqual(k["oss_prod_findings"], 490)
        self.assertEqual(k["oss_v60_paths"], 303)
        self.assertEqual(k["oss_v70_paths"], 193)
        self.assertEqual(k["oss_v80_paths"], 115)
        self.assertEqual(k["oss_v90_paths"], 58)
        self.assertEqual(k["oss_v90_checked_u128"], 58)
        self.assertEqual(k["attestation_vectors_total"], 222)
        self.assertEqual(k["week2_entries_count"], 7)
        self.assertEqual(k["week2_bundle_sha256"], "81f16e277ffb21560ae84f4ce0f5c958c74e7bc8b67932444962c5dde943220c")
        self.assertEqual([b["name"] for b in data["seven_bit_provenance"]], EXPECTED_7_BITS)
        self.assertEqual([h["variant"] for h in data["hazards_18"]], EXPECTED_18_HAZARDS)
        self.assertEqual(len(data["suites_63_67_rules"]), 25)
        self.assertEqual(len(data["repositories"]), 6)
        self.assertEqual(sum(r["v60_paths"] for r in data["repositories"]), 303)
        self.assertEqual(sum(r["v70_paths"] for r in data["repositories"]), 193)
        self.assertEqual(sum(r["v80_paths"] for r in data["repositories"]), 115)
        self.assertEqual(sum(r["v90_paths"] for r in data["repositories"]), 58)
        self.assertEqual(sum(r["v90_checked_u128"] for r in data["repositories"]), 58)

    def test_03_honest_devnet_disclosure_preserved(self):
        data = json.loads((ROOT / "docs" / "data" / "solguard_v90_portal_data.json").read_text(encoding="utf-8"))
        d = data["honest_devnet_disclosure"]
        self.assertFalse(d["devnet_program_deployed"])
        self.assertFalse(d["live_mainnet_program_deployed"])
        self.assertEqual(d["claimed_zero_days"], 0)
        self.assertEqual(d["fabricated_tx_hashes"], 0)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("devnet_program_deployed = false", readme)
        self.assertIn(LIVE_CORE_COMMIT, readme)
        self.assertIn("81f16e277ffb21560ae84f4ce0f5c958c74e7bc8b67932444962c5dde943220c", readme)

    def test_04_figures_300dpi_and_docs_media_mirror_parity(self):
        for fn in (FIG1_NAME, FIG2_NAME):
            p_m = ROOT / "media" / fn
            p_d = ROOT / "docs" / "media" / fn
            self.assertTrue(p_m.exists() and p_d.exists())
            self.assertEqual(p_m.read_bytes(), p_d.read_bytes())
            w, h, dx, dy = png_dimensions_and_dpi(p_m)
            self.assertEqual((w, h), (3600, 2100))
            self.assertEqual((dx, dy), (300, 300))

    def test_05_pure_vector_10slide_pdf_structure_and_docs_mirror(self):
        pdf_path = ROOT / "deck" / "solguard_v90_colosseum_accelerator_deck.pdf"
        docs_pdf = ROOT / "docs" / "deck" / "solguard_v90_colosseum_accelerator_deck.pdf"
        self.assertTrue(pdf_path.exists() and docs_pdf.exists())
        raw = pdf_path.read_bytes()
        self.assertEqual(raw, docs_pdf.read_bytes())
        self.assertTrue(raw.startswith(b"%PDF-"))
        self.assertIn(b"%%EOF", raw[-1024:])
        pages = re.findall(rb"/Type\s*/Page\b(?!s)", raw)
        self.assertEqual(len(pages), 10)
        self.assertNotIn(b"/Subtype /Image", raw)

    def test_06_canonical_sha256sums_and_allowed_overlay_paths(self):
        sums_path = ROOT / "SHA256SUMS_V90_PAGES.txt"
        lines = [ln for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 16)
        rels = []
        allowed_prefixes = ("docs/", "deck/", "media/")
        allowed_exact = {"README.md", "tests/test_v90_pages_and_deck.py"}
        for ln in lines:
            digest, rel = ln.split("  ", 1)
            rels.append(rel)
            self.assertTrue(rel in allowed_exact or rel.startswith(allowed_prefixes), f"Disallowed path: {rel}")
            fp = ROOT / rel
            self.assertEqual(hashlib.sha256(fp.read_bytes()).hexdigest(), digest, f"SHA mismatch: {rel}")
        self.assertEqual(rels, sorted(rels))

    def test_07_mobile_css_zero_overflow_guardrails(self):
        css = (ROOT / "docs" / "styles.css").read_text(encoding="utf-8")
        self.assertIn("@media (max-width: 760px)", css)
        self.assertIn("minmax(0, 1fr)", css)
        self.assertGreater(css.rfind("@media (max-width: 760px)"), css.rfind(".footer-inner"))

    def test_08_zero_internal_jargon_in_public_assets(self):
        text_files = [
            ROOT / "README.md",
            ROOT / "docs" / "index.html",
            ROOT / "docs" / "app.js",
            ROOT / "docs" / "styles.css",
            ROOT / "docs" / "data" / "solguard_v90_portal_data.json",
        ]
        for tf in text_files:
            content = tf.read_text(encoding="utf-8")
            for tok in FORBIDDEN_INTERNAL_TOKENS:
                self.assertNotIn(tok, content, f"Internal token {tok!r} leaked into {tf.name}")
        pdf_txt = extract_pdf_stream_text(ROOT / "deck" / "solguard_v90_colosseum_accelerator_deck.pdf")
        for tok in FORBIDDEN_INTERNAL_TOKENS:
            self.assertNotIn(tok, pdf_txt, f"Internal token {tok!r} leaked into PDF deck")


if __name__ == "__main__":
    unittest.main()
