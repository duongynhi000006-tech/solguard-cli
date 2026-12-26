# SolGuard CLI v2.0.0 -- Strict-CSP Live Workbench, 10-Slide Pure-Vector $250k Accelerator Deck PDF & 300-DPI Publication Figures

- **Hackathon**: Colosseum Eternal Project `#18310` (`$25,000+` Prize / `$250,000` Pre-Seed Accelerator)
- **Pinned Core Release Telemetry**: `v2.0.0` (`benchmarks/real_oss_6repo_benchmark_v20.json` SHA-256 `4a7ccf072cce319a...`)
- **Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Live Strict-CSP Workbench**: `https://duongynhi000006-tech.github.io/solguard-cli/`
- **Product Demo Video (`150s`, Unlisted)**: `https://youtu.be/Y7F8NCtf-t8`
- **Founder Pitch Video (`115s`, Unlisted)**: `https://youtu.be/-sfSrBUHJcA`
- **License**: [Apache-2.0](LICENSE) | **Author**: Nguyen Quang Huy

---

## 1. Zero-Collision Overlay Deliverables & Verification Pins

This overlay stage ships strictly non-overlapping presentation and GitHub Pages artifacts (`docs/`, `deck/`, `media/`, `README_V20_PAGES_AND_DECK.md`, `scripts/*_v20_*pages*`/`*_v20_deck*`, `tests/test_v20_pages_and_deck.py`, verbatim Apache-2.0 `LICENSE`, and `SHA256SUMS.txt`), with **zero collisions** against `v2.0.0` core repository files (`README.md`, `.gitignore`, `.solguardignore.example`, `crates/`, `packages/`, `benchmarks/`, `action.yml`, `Cargo.toml`, `Cargo.lock`, `ci/`, `fixtures/`, `BENCHMARK_V20_REPORT.md`, `scripts/verify_v20_release.py`, and `.github/`).

| Deliverable | Path | Specification / Pin |
| :--- | :--- | :--- |
| **10-Slide Pure-Vector `$250k` Accelerator Deck PDF** | [`deck/solguard_v20_colosseum_accelerator_deck.pdf`](deck/solguard_v20_colosseum_accelerator_deck.pdf) | `10` slides, `16:9` (`1440 x 810 pt`), **100% pure-vector (`0` embedded rasters)**, inline pure-vector SVG shield & Figures 1-2, `5` clickable `/URI` links (`Y7F8NCtf-t8` Product Demo 150s, `-sfSrBUHJcA` Founder Pitch 115s, Live Pages, GitHub, Colosseum), Slide-10 `8/8` exact `v2.0.0` core SHA-256 anchors (SHA-256 `b497999a...`) |
| **Figure 1 (`300 DPI` PNG)** | [`media/fig1_solguard_v20_6repo_suite20_and_fixes_300dpi.png`](media/fig1_solguard_v20_6repo_suite20_and_fixes_300dpi.png) | `3600x2100`, exact `pHYs` `11811x11811` px/m (`300 DPI`): `6`-repo real Solana OSS plate (`1,049` files, `402,710` LOC, exact `436 + 27 = 463` prod in `2.74s`, `-68.05%`, `239` SARIF `fixes[]` / `211` hunks across `80` files, `53` production PDA sites `0` cross-ix FP, `0` Kamino Suite 20 FP, `0` Marinade Suite 14..20 FP, `11/11` Sealevel `0/11` rec FP; SHA-256 `d5ff3c42...`) |
| **Figure 2 (`300 DPI` PNG)** | [`media/fig2_solguard_v20_patch_5to0_and_61vectors_300dpi.png`](media/fig2_solguard_v20_patch_5to0_and_61vectors_300dpi.png) | `3600x2100`, exact `pHYs` `11811x11811` px/m (`300 DPI`): `6/6` GNU `patch --dry-run -p1` PASS + Suite 20 real GNU `patch -p1` `5 -> 0` finding elimination (`8c6d279c...`), Suite 20 `SG-V20-001..005`, Native `--sarif-diff` PR Gate (`rc=0/1/0`, `3` CRIT / `2` HIGH), `140`-byte `SGATTEST` (`rule_count=92`), `61/61` parity (`v1.2..v2.0`), `action.yml` `15/15` neg `rc=2` (SHA-256 `eeb675eb...`) |
| **Strict-CSP GitHub Pages Workbench** | [`docs/index.html`](docs/index.html), [`docs/app.js`](docs/app.js), [`docs/data/v20_benchmark_and_vectors.json`](docs/data/v20_benchmark_and_vectors.json) | `default-src 'self'`, `0` CDN, `0` inline scripts, verbatim `docs/styles.css` (`18d97539...`) & `docs/lib/solguard-verify.mjs` (`0527eba4...`), `92` rules / `20` suites, interactive SARIF `fixes[]` & `--emit-patch` (`5 -> 0`) inspector, Native `--sarif-diff` PR Gate Inspector, SARIF 2.1.0 & LSP 3.17 inspector (`4` presets), `45`-class Diff Lab, `61/61` WebCrypto `SGATTEST` Lab |

---

## 2. Candid Audit Triage & Explicit Honest Solana Devnet Scope Disclosure

- **Candid Audit Triage Note**: All `463` production findings reported across the `6` mature, third-party audited Solana OSS repositories (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) -- including the `+23` Token-2022 (`1` transfer-hook execute, `21` confidential-transfer instruction handlers, `1` `get_instruction_relative` sysvar helper), `+2` Whirlpools, and `+2` Drift v2 Suite 20 candidates -- are **heuristic static audit candidates** requiring developer triage -- **not claimed zero-day vulnerabilities**.
- **Explicit Honest Solana Devnet Scope Disclosure**:
  - `devnet_program_deployed = false` | `live_mainnet_program_deployed = false`
  - Ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (pending free Devnet SOL faucet funding; cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; `0` fabricated TX hashes).
  - All `352/352` Rust Cargo tests (`347` core + `5` attest, `0` crates, `0` unsafe), `5/5` `@solguard/verify` tests (`61/61` `140`-byte `SGATTEST` vectors), `156/156` self-test corpus (`100.00%` P/R), `6`-repo `1,049`-file benchmarks (`436 + 27 = 463` in `2.74s`, `239` SARIF `fixes[]` / `211` hunks across `80` files `6/6` `patch --dry-run -p1` PASS + Suites 19 & 20 real `patch -p1` `5 -> 0`, `53` production PDA sites `0` cross-ix FP, `0` Kamino Suite 20 FP, `0` Marinade Suite 14..20 FP, `12,305` CPI edges, `8` Drift IDLs), native `--sarif-diff` PR gate scenarios (`rc=0/1/0`), and `0`-finding dogfood scan (`flags=0x01`, `rule_count=92`, `8fd9d18e...`) are verified offline.

---

## 3. Clean-Room Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/build_v20_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v20_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v20_pages_and_deck.py" -v
```
