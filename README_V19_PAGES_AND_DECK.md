# SolGuard CLI v1.9.0 -- Strict-CSP Live Workbench, 10-Slide Pure-Vector $250k Accelerator Deck PDF & 300-DPI Publication Figures

- **Hackathon**: Colosseum Eternal Project `#18310` (`$25,000+` Prize / `$250,000` Pre-Seed Accelerator)
- **Live Shipped Core Commit**: `cc7e3002ecc83f2c69046f3f7095cc3d7e991143` (`v1.9.0`)
- **Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Live Strict-CSP Workbench**: `https://duongynhi000006-tech.github.io/solguard-cli/`
- **Product Demo Video (`150s`, Unlisted)**: `https://youtu.be/Y7F8NCtf-t8`
- **Founder Pitch Video (`115s`, Unlisted)**: `https://youtu.be/-sfSrBUHJcA`
- **License**: [Apache-2.0](LICENSE) | **Author**: Nguyen Quang Huy

---

## 1. Zero-Collision Overlay Deliverables & Verification Pins

This overlay stage ships strictly non-overlapping presentation and GitHub Pages artifacts (`docs/`, `deck/`, `media/`, `README_V19_PAGES_AND_DECK.md`, `scripts/*_v19_*pages*`/`*_v19_deck*`, `tests/test_v19_pages_and_deck.py`, verbatim Apache-2.0 `LICENSE`, and `SHA256SUMS.txt`), with **zero collisions** against shipped live `v1.9.0` core repository files (`README.md`, `crates/`, `packages/`, `benchmarks/`, `action.yml`, `Cargo.toml`, `Cargo.lock`, `ci/`, `fixtures/`, `BENCHMARK_V19_REPORT.md`, `scripts/verify_v19_release.py`, and `.github/`).

| Deliverable | Path | Specification / Pin |
| :--- | :--- | :--- |
| **10-Slide Pure-Vector `$250k` Accelerator Deck PDF** | [`deck/solguard_v19_colosseum_accelerator_deck.pdf`](deck/solguard_v19_colosseum_accelerator_deck.pdf) | `10` slides, `16:9` (`1440 x 810 pt`), **100% pure-vector (`0` embedded rasters)**, inline pure-vector SVG shield & Figures 1-2, `5` clickable `/URI` links (`Y7F8NCtf-t8` Product Demo 150s, `-sfSrBUHJcA` Founder Pitch 115s, Live Pages, GitHub, Colosseum), Slide-10 `8/8` exact `cc7e3002` SHA-256 anchors (SHA-256 `1a6d7f4b...`) |
| **Figure 1 (`300 DPI` PNG)** | [`media/fig1_solguard_v19_6repo_suite19_and_fixes_300dpi.png`](media/fig1_solguard_v19_6repo_suite19_and_fixes_300dpi.png) | `3600x2100`, exact `pHYs` `11811x11811` px/m (`300 DPI`): `6`-repo real Solana OSS plate (`1,049` files, `402,710` LOC, exact `425 + 11 = 436` prod in `3.39s`, `-68.75%`, `212` SARIF `fixes[]` / `188` hunks across `76` files, `153` `AccountLoader` / `466` `InterfaceAccount`, `0` Marinade/Whirlpools/Token-2022 Suite 19 FP, `11/11` Sealevel `0/11` rec FP; SHA-256 `3b311d0a...`) |
| **Figure 2 (`300 DPI` PNG)** | [`media/fig2_solguard_v19_patch_5to0_and_54vectors_300dpi.png`](media/fig2_solguard_v19_patch_5to0_and_54vectors_300dpi.png) | `3600x2100`, exact `pHYs` `11811x11811` px/m (`300 DPI`): `6/6` GNU `patch --dry-run -p1` PASS + Suite 19 real GNU `patch -p1` `5 -> 0` finding elimination (`348a1837...`), Suite 19 `SG-V19-001..005`, Native `--sarif-diff` PR Gate (`rc=0/1/0`, `4` CRIT / `1` HIGH), `140`-byte `SGATTEST` (`rule_count=87`), `54/54` parity (`v1.2..v1.9`), `action.yml` `15/15` neg `rc=2` (SHA-256 `ed090848...`) |
| **Strict-CSP GitHub Pages Workbench** | [`docs/index.html`](docs/index.html), [`docs/app.js`](docs/app.js), [`docs/data/v19_benchmark_and_vectors.json`](docs/data/v19_benchmark_and_vectors.json) | `default-src 'self'`, `0` CDN, `0` inline scripts, verbatim `docs/styles.css` (`18d97539...`) & `docs/lib/solguard-verify.mjs` (`0527eba4...`), `87` rules / `19` suites, interactive SARIF `fixes[]` & `--emit-patch` (`5 -> 0`) inspector, Native `--sarif-diff` PR Gate Inspector, SARIF 2.1.0 & LSP 3.17 inspector (`4` presets), `40`-class Diff Lab, `54/54` WebCrypto `SGATTEST` Lab |

---

## 2. Candid Audit Triage & Explicit Honest Solana Devnet Scope Disclosure

- **Candid Audit Triage Note**: All `436` production findings reported across the `6` mature, third-party audited Solana OSS repositories (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) -- including the `+6` Drift v2 (`1` 3-hop cross-file CPI taint path in `controller/token.rs` + `5` `AccountLoader` handlers) and `+5` Kamino klend (`5` `AccountLoader` handlers) Suite 19 candidates -- are **heuristic static audit candidates** requiring developer triage -- **not claimed zero-day vulnerabilities**.
- **Explicit Honest Solana Devnet Scope Disclosure**:
  - `devnet_program_deployed = false` | `live_mainnet_program_deployed = false`
  - Ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (pending free Devnet SOL faucet funding; cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; `0` fabricated TX hashes).
  - All `342/342` Rust Cargo tests (`337` core + `5` attest, `0` crates, `0` unsafe), `5/5` `@solguard/verify` tests (`54/54` `140`-byte `SGATTEST` vectors), `146/146` self-test corpus (`100.00%` P/R), `6`-repo `1,049`-file benchmarks (`425 + 11 = 436` in `3.39s`, `212` SARIF `fixes[]` / `188` hunks across `76` files `6/6` `patch --dry-run -p1` PASS + Suite 19 real `patch -p1` `5 -> 0`, `153` `AccountLoader`, `466` `InterfaceAccount`, `12,305` CPI edges, `8` Drift IDLs), native `--sarif-diff` PR gate scenarios (`rc=0/1/0`), and `0`-finding dogfood scan (`flags=0x01`, `rule_count=87`, `c92b0c39...`) are verified offline.

---

## 3. Clean-Room Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/build_v19_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v19_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v19_pages_and_deck.py" -v
```
