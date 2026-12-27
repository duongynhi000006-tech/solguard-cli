# SolGuard CLI v3.4.0 -- Strict-CSP Pages Workbench, 10-Slide Pure-Vector Deck & 2x 300-DPI Figures (162 Rules / 34 Suites -- 160+ Rules Milestone! | 587 Rust Tests | 159 SGATTEST | 16x 5->0)

**Competition**: Colosseum Eternal Hackathon (Project `#18310`, `https://colosseum.com/arena/projects/solguard-cli`)
**Author**: Nguyen Quang Huy
**License**: Apache-2.0 (`LICENSE` SHA-256 `df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df`)
**Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
**Live Workbench URL**: `https://duongynhi000006-tech.github.io/solguard-cli/`
**Demo Videos**: Product Demo (150s): `https://youtu.be/Y7F8NCtf-t8` | Founder Pitch (115s): `https://youtu.be/-sfSrBUHJcA`

## 1. Honest Git Release State & Solana Devnet Scope Disclosure

- **LIVE GitHub `main` HEAD**: `f2c9e3c6975af954fba65e2286d776d1187ba3d6` (`f2c9e3c6`), serving **LIVE `SolGuard CLI v3.4.0` Core** (`162` rules / `34` suites -- Landmark `160+` Rules Milestone! / `587/587` Rust tests / `296/296` self-test / `159/159` `SGATTEST` / `16/16` `5 -> 0` real patch / Day-1 `TMPDIR` guard, `SHA256SUMS.txt` `bccffe9b32ecd967...`, `real_oss_6repo_benchmark_v34.json` `4cd70ee3c3c87885...`) + **LIVE `v3.3.0` Pages/Deck** (`3ccfc291045267ffc01024b550701a22811c6c62`, `3ccfc291`, `HTTP 200`) + **LIVE `v3.3.0` `60s` Week-1 Video** (`7a1f5685`).
- **Staged Overlay (`v3.4.0` Pages/Deck)**: This `SolGuard CLI v3.4.0` Strict-CSP Pages/Deck/Figures overlay is offline-verified and staged pending dual-gate promotion for 1:1 parity with LIVE `v3.4.0` Core (`f2c9e3c6`).
- **Explicit Solana Devnet / Mainnet Flags**: `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`.
- **Prepared Ephemeral Devnet Deployer Pubkey**: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (cluster `requestAirdrop` returned HTTP `410 Gone`; awaiting free Devnet SOL faucet funding).
- **Zero Paid GPU Policy**: `$0.00` paid GPU / Vast.ai spend (all 13 paid-GPU environment keys + Day-1 `TMPDIR`/`TEMP`/`TMP` validation hard-locked `rc=2`).

## 2. Verified SolGuard CLI v3.4.0 Metrics & Suite 34 Highlights (162 Rules / 34 Suites -- 160+ Rules Milestone!)

- **Rule Engine**: `162` Pure-Rust rules across `34` analyzer suites (`0` external Rust crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`), advancing `157 -> 162` with **Suite 34 (`SG-V34-001..005`, `RAYDIUM_CPMM_METEORA_DBC_MARGINFI_PHOENIX_FRAGMETRIC`)**:
  - `SG-V34-001` (`CRITICAL`, `CWE-682`): `RaydiumCpmmSwapConstantProductFeeAndObservationGuardBypass`
  - `SG-V34-002` (`CRITICAL`, `CWE-682`): `MeteoraDbcDynamicBondingCurveSqrtPriceAndMigrationGuardBypass`
  - `SG-V34-003` (`CRITICAL`, `CWE-682`): `MarginfiBankWeightHealthFactorAndBankruptcyGuardBypass`
  - `SG-V34-004` (`HIGH`, `CWE-682`): `PhoenixClobSeatAuthorityTickLotAndSelfTradeGuardBypass`
  - `SG-V34-005` (`CRITICAL`, `CWE-682`): `FragmetricRestakeReceiptPricingWithdrawalQueueAndSlashGuardBypass`
- **Offline Tests, Self-Test & Day-1 `TMPDIR` Hardening**: `587/587` Cargo tests (`582` core + `5` attest), `5/5` `@solguard/verify v3.4.0` TS/ESM tests (`0` npm runtime deps), `296/296` self-test corpus (`100.00%` P/R, `TP=154, TN=142, FP=0, FN=0`, `0` cross-contamination across `286/286` inherited v3.3 fixtures), `28/28` `action.yml` adversarial bash negatives blocked `rc=2`, and Day-1 `TMPDIR`/`TEMP`/`TMP` fail-closed validation across CLI, `action.yml`, and verifier scripts.
- **6-Repo Real Solana OSS Benchmark (`1,049` files -> `708` prod `.rs`, `402,710` raw LOC / `231,127` prod LOC, `0` crashes)**: `1,505` raw -> `490` prod (`490 + 0 = 490`, `-67.44%`, `3.91s` prod wall, `0` Suite 34 FP across all 6 flagship repos, `0` Token-2022 `S24..34` SPL-internal FP, `0` Marinade `S14..34` FP, `11/11` Sealevel `0/11` `recommended/` FP, candid triage of `drift oracle.rs:425` & `token_2022 rust-legacy/src/token.rs:639`, `claimed_zero_days = 0`).
- **Remediation & Cryptographic Attestation**: `266` OASIS SARIF 2.1.0 `fixes[]` / `235` unified-diff hunks across `88` prod files (`6/6` GNU `patch --dry-run -p1` PASS), **`16/16` real GNU `patch -p1` `5 -> 0`** across Suites `19..34` (`v3.4` `3` hunks / `3` files, `patch_sha256` `b64b90c7...`), native `--sarif-diff` PR gate `[0, 1, 0]` (`4` CRIT gate-breaching), **`159/159` `140`-byte `SGATTEST` vectors** (`v1.2..v3.4`, `24` zero-overflow filter pills, dogfood `crates/solguard-attest` `0` findings / `772` LOC / `flags=0x01` / `rule_count=162` / `bce22013...`), and **`115`-class interactive Diff Lab** (`#1..#115`).

## 3. Generated Pinned Assets & Strict-CSP Architecture

- `docs/index.html`, `docs/app.js`, `docs/styles.css`, `docs/_headers`: Strict-CSP `default-src 'self'` (`0` CDN, `0` inline scripts/styles, `0` `on*=`/`style=`/`innerHTML`/`eval`, `0` third-party network calls).
- `docs/data/v34_benchmark_and_vectors.json`: SHA-256 `272c20bf59cb6698720a24955552122306a87b717d8685c718aab3a3d1a57d1a`
- `media/fig1_solguard_v34_6repo_suite34_and_fixes_300dpi.png` (bit-exact mirror in `docs/media/`): `3600x2100`, `300 DPI` (`pHYs 11811x11811 px/m`), SHA-256 `820de44856c29e95b30909f4c5a7f195713a506e8e3c9cc0226856f0340a3fcb`
- `media/fig2_solguard_v34_triage_16suite_5to0_and_159vectors_300dpi.png` (bit-exact mirror in `docs/media/`): `3600x2100`, `300 DPI` (`pHYs 11811x11811 px/m`), SHA-256 `8419f8c21fba87eaad4d736dc07cac0beedb5fc007797dc8a97bfa634414b159`
- `deck/solguard_v34_colosseum_accelerator_deck.pdf`: `10` slides, `1440x810 pt`, **`0` embedded rasters**, `5/5` clickable `/URI` links, SHA-256 `d527500a1a8dd37bc136f3e73a8bc84392b26766029adb18e9b7a80791f9dd8d`

## 4. Offline Verification & Safe Repository Promotion

```bash
# 1. Verify cryptographic manifest (24/24 tracked files)
sha256sum -c SHA256SUMS.txt

# 2. Verify pinned workbench data & full stage invariants offline
python3 -O -B -W error scripts/build_v34_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v34_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v34_*.py" -v

# 3. Verify Strict-CSP headless Chromium E2E (incl. 24-pill filter_wrap_audit)
python3 -O -B -W error scripts/playwright_e2e_v34_pages.py

# 4. Safe overlay promotion (zero Core/Video/Prior-Pages collisions; rename manifest via --rename-sums)
# Deploy overlay with: --rename-sums SHA256SUMS_V34_PAGES.txt
```
