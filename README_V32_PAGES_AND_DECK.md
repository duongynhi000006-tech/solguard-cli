# SolGuard CLI v3.2.0 -- Strict-CSP Pages Workbench, 10-Slide Pure-Vector Deck & 2x 300-DPI Figures (150+ Rules Milestone)

**Competition**: Colosseum Eternal Hackathon (Project `#18310`, `https://colosseum.com/arena/projects/solguard-cli`)
**Author**: Nguyen Quang Huy
**License**: Apache-2.0 (`LICENSE` SHA-256 `df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df`)
**Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
**Live Workbench URL**: `https://duongynhi000006-tech.github.io/solguard-cli/`
**Demo Videos**: Product Demo (150s): `https://youtu.be/Y7F8NCtf-t8` | Founder Pitch (115s): `https://youtu.be/-sfSrBUHJcA`

## 1. Honest Git Release State & Solana Devnet Scope Disclosure

- **LIVE GitHub `main` HEAD**: `00cc7a03962f730b71ecc0250ade8e4c05beeaa4` (`00cc7a03`), serving **LIVE `SolGuard CLI v3.2.0` Core** (**150+ Rules Milestone**: `152` rules / `32` suites / `551/551` Rust tests / `145/145` `SGATTEST`, `SHA256SUMS.txt` `8a641d06fe1a3da5...`, `real_oss_6repo_benchmark_v32.json` `835151fbd1114fb9...`) + **LIVE `v3.0.0` Pages/Deck** (`214c0d5fc73cfdefbaebb3e48630c1cc71b78c9a`, `HTTP 200`).
- **Staged Overlay**: This `SolGuard CLI v3.2.0` Pages/Deck overlay is offline-verified and staged pending dual-gate promotion for 1:1 parity with LIVE `v3.2.0` Core (`00cc7a03`).
- **Explicit Solana Devnet / Mainnet Flags**: `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`.
- **Prepared Ephemeral Devnet Deployer Pubkey**: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (cluster `requestAirdrop` returned HTTP `410 Gone`; awaiting free Devnet SOL faucet funding).
- **Zero Paid GPU Policy**: `$0.00` paid GPU / Vast.ai spend (all 13 paid-GPU environment keys hard-locked `rc=2`).

## 2. Verified SolGuard CLI v3.2.0 Metrics & Suite 32 Highlights (150+ Rules Milestone)

- **Rule Engine**: `152` Pure-Rust rules across `32` analyzer suites (`0` external Rust crates, `#![forbid(unsafe_code)]`), crossing the **150+ Rules Milestone** with **Suite 32 (`SG-V32-001..005`, `SANCTUM_MPLCORE_PERP_GROUP_LOADERV4`)**:
  - `SG-V32-001` (`CRITICAL`, `CWE-284`): `SanctumLstSolValueCalculatorAndDepegPricingSpoof`
  - `SG-V32-002` (`CRITICAL`, `CWE-285`): `MetaplexCorePluginAuthorityAndPermanentFreezeBypass`
  - `SG-V32-003` (`CRITICAL`, `CWE-362`): `PerpInsuranceFundDrawdownCapAndAdlSocializedLossBypass`
  - `SG-V32-004` (`HIGH`, `CWE-284`): `Token2022GroupMemberCapAndMetadataPointerAuthorityBypass`
  - `SG-V32-005` (`CRITICAL`, `CWE-269`): `LoaderV4ProgramAuthorityUpgradeTimelockAndBufferCloseBypass`
- **Offline Tests & Self-Test**: `551/551` Cargo tests (`546` core + `5` attest), `5/5` `@solguard/verify` TS/ESM tests (`0` npm runtime deps), `276/276` self-test corpus (`100.00%` P/R, `TP=144, TN=132, FP=0, FN=0`, `0` cross-contamination across `266/266` inherited v3.1 fixtures), `24/24` `action.yml` adversarial bash negatives blocked `rc=2`.
- **6-Repo Real Solana OSS Benchmark (`1,049` files -> `708` prod `.rs`, `402,710` raw LOC / `231,127` prod LOC, `0` crashes)**: `1,505` raw -> `490` prod (`490 + 0 = 490`, `-67.44%`, `5.65s` prod wall, `0` Suite 32 FP across all 6 flagship repos, `0` Token-2022 `S24..32` SPL-internal FP, `0` Marinade `S14..32` FP, `11/11` Sealevel `0/11` `recommended/` FP, candid triage of `drift oracle.rs:425` & `token_2022 rust-legacy/src/token.rs:639`, `claimed_zero_days = 0`).
- **Remediation & Cryptographic Attestation**: `266` OASIS SARIF 2.1.0 `fixes[]` / `235` unified-diff hunks across `88` prod files (`6/6` GNU `patch --dry-run -p1` PASS), **`14/14` real GNU `patch -p1` `5 -> 0`** across Suites `19..32` (`v3.2` `3` hunks / `3` files, `patch_sha256` `a6be56f6...`), native `--sarif-diff` PR gate `[0, 1, 0]` (`4` CRIT gate-breaching), **`145/145` `140`-byte `SGATTEST` vectors** (`v1.2..v3.2`, dogfood `crates/solguard-attest` `0` findings / `772` LOC / `flags=0x01` / `rule_count=152` / `e6b7064c...`), and **`105`-class interactive Diff Lab** (`#1..#105`).

## 3. Generated Pinned Assets & Strict-CSP Architecture

- `docs/index.html`, `docs/app.js`, `docs/styles.css`, `docs/_headers`: Strict-CSP `default-src 'self'` (`0` CDN, `0` inline scripts/styles, `0` `on*=`/`style=`/`innerHTML`/`eval`, `0` third-party network calls).
- `docs/data/v32_benchmark_and_vectors.json`: SHA-256 `1a376a67...`
- `media/fig1_solguard_v32_6repo_suite32_and_fixes_300dpi.png` (bit-exact mirror in `docs/media/`): `3600x2100`, `300 DPI` (`pHYs 11811x11811 px/m`), SHA-256 `ff954e3c...`
- `media/fig2_solguard_v32_triage_14suite_5to0_and_145vectors_300dpi.png` (bit-exact mirror in `docs/media/`): `3600x2100`, `300 DPI` (`pHYs 11811x11811 px/m`), SHA-256 `636975ec...`
- `deck/solguard_v32_colosseum_accelerator_deck.pdf`: `10` slides, `1440x810 pt`, **`0` embedded rasters**, `5/5` clickable `/URI` links, SHA-256 `24b10514...`

## 4. Offline Verification & Safe Repository Promotion

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Verify pinned workbench data & full stage invariants offline
python3 -B scripts/build_v32_pages_data.py --verify-only
python3 -B scripts/verify_v32_pages_and_deck.py
python3 -B -m unittest discover -s tests -p "test_*.py" -v

# 3. Verify Strict-CSP headless Chromium E2E
python3 -B scripts/playwright_e2e_v32_pages.py

# 4. Safe overlay promotion (zero Core/Video/Prior-Pages collisions; rename manifest via --rename-sums)
# Deploy overlay with: --rename-sums SHA256SUMS_V32_PAGES.txt
```
