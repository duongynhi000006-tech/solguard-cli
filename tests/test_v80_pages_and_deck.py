#!/usr/bin/env python3
"""Offline stdlib test suite for SolGuard CLI v8.0.0 Pages Workbench, 300-DPI Figures & 10-Slide Pure-Vector Deck."""
import hashlib
import json
import re
import struct
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIVE_CORE_COMMIT = "9150770f51570afad70e453f1973f23666bd1199"
FIG1_NAME = "fig1_solguard_v80_302rule_cfg_14hazards_300dpi.png"
FIG2_NAME = "fig2_solguard_v80_6repo_oss_week2_215vec_300dpi.png"

EXPECTED_6_BITS = [
    "V80_PROV_AUTHORITY_PIN",
    "V80_PROV_PROTOCOL_INVARIANT",
    "V80_PROV_CHECKED_U128_MATH",
    "V80_PROV_SIGNER_REPLAY_LOCK",
    "V80_PROV_AST_HAZARD_FREE",
    "V80_PROV_CFG_ORDER_VERIFIED",
]

EXPECTED_14_HAZARDS = [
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
]

FORBIDDEN_INTERNAL_TOKENS = [
    "t1-apex",
    "t3-judge-v2",
    "t4-sec-open",
    "t1-prize-critic",
    "PRIZE_READY",
    "Live-Bound",
    "LIVE-BOUND",
    "#533",
    "#535",
    "#540",
    "#1215",
    "#1216",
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
        # Inspect ONLY PDF content streams (containing BT/ET text operators), skipping binary TrueType font tables
        if b"BT\n" in dec or b"\nET\n" in dec or b" Tj" in dec or b" TJ" in dec:
            chunks.append(dec.decode("latin1", errors="ignore"))
    return "\n".join(chunks)


class TestSolGuardV80PagesAndDeck(unittest.TestCase):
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

    def test_02_portal_json_exact_v80_core_parity(self):
        data = json.loads((ROOT / "docs" / "data" / "solguard_v80_portal_data.json").read_text(encoding="utf-8"))
        self.assertEqual(data["version"], "8.0.0")
        self.assertEqual(data["live_core_commit"], LIVE_CORE_COMMIT)
        k = data["kpis"]
        self.assertEqual(k["rules_total"], 302)
        self.assertEqual(k["suites_total"], 62)
        self.assertEqual(k["rules_v80_new"], 25)
        self.assertEqual(k["cargo_tests_passed"], 890)
        self.assertEqual(k["self_test_fixtures"], 576)
        self.assertEqual(k["self_test_fp"], 0)
        self.assertEqual(k["self_test_fn"], 0)
        self.assertEqual(k["self_test_sarif_sha256"], "244296da2d96539622905d4ae7c0245336eb9422e164a2e2da3299ea017d2515")
        self.assertEqual(k["hazard_detectors_total"], 14)
        self.assertEqual(k["hazard_v70_ast"], 10)
        self.assertEqual(k["hazard_v80_cfg"], 4)
        self.assertEqual(k["oss_prod_loc"], 231127)
        self.assertEqual(k["oss_prod_findings"], 490)
        self.assertEqual(k["oss_v80_paths"], 115)
        self.assertEqual(k["oss_v80_checked_u128"], 113)
        self.assertEqual(k["attestation_vectors_total"], 215)
        self.assertEqual(k["week2_entries_count"], 7)
        self.assertEqual(k["week2_bundle_sha256"], "1966da4393cdaae20fa2140027b2cf163f613e7c8b4e8a4ddc33fedcb88a527c")
        self.assertEqual([b["name"] for b in data["six_bit_provenance"]], EXPECTED_6_BITS)
        self.assertEqual([h["variant"] for h in data["hazards_14"]], EXPECTED_14_HAZARDS)
        self.assertEqual(len(data["suites_58_62_rules"]), 25)
        self.assertEqual(len(data["repositories"]), 6)
        self.assertEqual(sum(r["v60_paths"] for r in data["repositories"]), 303)
        self.assertEqual(sum(r["v70_paths"] for r in data["repositories"]), 193)
        self.assertEqual(sum(r["v80_multi_hop"] for r in data["repositories"]), 115)
        self.assertEqual(sum(r["v80_checked_u128"] for r in data["repositories"]), 113)

    def test_03_honest_devnet_disclosure_preserved(self):
        data = json.loads((ROOT / "docs" / "data" / "solguard_v80_portal_data.json").read_text(encoding="utf-8"))
        d = data["honest_devnet_disclosure"]
        self.assertFalse(d["devnet_program_deployed"])
        self.assertFalse(d["live_mainnet_program_deployed"])
        self.assertEqual(d["claimed_zero_days"], 0)
        self.assertEqual(d["fabricated_tx_hashes"], 0)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("devnet_program_deployed = false", readme)
        self.assertIn(LIVE_CORE_COMMIT, readme)
        self.assertIn("1966da4393cdaae20fa2140027b2cf163f613e7c8b4e8a4ddc33fedcb88a527c", readme)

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
        pdf_path = ROOT / "deck" / "solguard_v80_colosseum_accelerator_deck.pdf"
        docs_pdf = ROOT / "docs" / "deck" / "solguard_v80_colosseum_accelerator_deck.pdf"
        self.assertTrue(pdf_path.exists() and docs_pdf.exists())
        raw = pdf_path.read_bytes()
        self.assertEqual(raw, docs_pdf.read_bytes())
        self.assertTrue(raw.startswith(b"%PDF-"))
        self.assertIn(b"%%EOF", raw[-1024:])
        pages = re.findall(rb"/Type\s*/Page\b(?!s)", raw)
        self.assertEqual(len(pages), 10)
        self.assertNotIn(b"/Subtype /Image", raw)

    def test_06_canonical_sha256sums_and_allowed_overlay_paths(self):
        sums_path = ROOT / "SHA256SUMS_V80_PAGES.txt"
        lines = [ln for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 16)
        rels = []
        allowed_prefixes = ("docs/", "deck/", "media/")
        allowed_exact = {"README.md", "tests/test_v80_pages_and_deck.py"}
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
            ROOT / "docs" / "data" / "solguard_v80_portal_data.json",
        ]
        for tf in text_files:
            content = tf.read_text(encoding="utf-8")
            for tok in FORBIDDEN_INTERNAL_TOKENS:
                self.assertNotIn(tok, content, f"Internal token {tok!r} leaked into {tf.name}")
        pdf_txt = extract_pdf_stream_text(ROOT / "deck" / "solguard_v80_colosseum_accelerator_deck.pdf")
        for tok in FORBIDDEN_INTERNAL_TOKENS:
            self.assertNotIn(tok, pdf_txt, f"Internal token {tok!r} leaked into PDF deck")


if __name__ == "__main__":
    unittest.main()
