# SolGuard CLI v3.3.0 -- Strict-CSP Pages Workbench, 10-Slide Pure-Vector Deck & 2x 300-DPI Figures (157 Rules / 33 Suites / 569 Rust Tests / 152 SGATTEST / 15x 5->0)

**Competition**: Colosseum Eternal Hackathon (Project `#18310`, `https://colosseum.com/arena/projects/solguard-cli`)
**Author**: Nguyen Quang Huy
**License**: Apache-2.0 (`LICENSE` SHA-256 `df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df`)
**Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
**Live Workbench URL**: `https://duongynhi000006-tech.github.io/solguard-cli/`
**Demo Videos**: Product Demo (150s): `https://youtu.be/Y7F8NCtf-t8` | Founder Pitch (115s): `https://youtu.be/-sfSrBUHJcA`

## 1. Honest Git Release State & Solana Devnet Scope Disclosure

- **LIVE GitHub `main` HEAD**: `ab3d712c717a597db1ebcd339bbabb420315bf4b` (`ab3d712c`), serving **LIVE `SolGuard CLI v3.3.0` Core** (`157` rules / `33` suites / `569/569` Rust tests / `152/152` `SGATTEST` / `15/15` `5 -> 0` real patch / Day-1 `TMPDIR` guard, `SHA256SUMS.txt` `c5575136a0f5fae7...`, `real_oss_6repo_benchmark_v33.json` `e1deb58618b4d239...`) + **LIVE `v3.2.0` Pages/Deck** (`816f9d3ec2e40dde4d28884a3d62e74690ff014b`, `816f9d3e`, `HTTP 200`).
- **Staged Overlay (`v3.3.0` Pages/Deck)**: This `SolGuard CLI v3.3.0` Strict-CSP Pages/Deck/Figures overlay is offline-verified and staged pending dual-gate promotion for 1:1 parity with LIVE `v3.3.0` Core (`ab3d712c`).
- **Explicit Solana Devnet / Mainnet Flags**: `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`.
- **Prepared Ephemeral Devnet Deployer Pubkey**: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (cluster `requestAirdrop` returned HTTP `410 Gone`; awaiting free Devnet SOL faucet funding).
- **Zero Paid GPU Policy**: `$0.00` paid GPU / Vast.ai spend (all 13 paid-GPU environment keys + Day-1 `TMPDIR`/`TEMP`/`TMP` validation hard-locked `rc=2`).

## 2. Verified SolGuard CLI v3.3.0 Metrics & Suite 33 Highlights (157 Rules / 33 Suites)

- **Rule Engine**: `157` Pure-Rust rules across `33` analyzer suites (`0` external Rust crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`), advancing `152 -> 157` with **Suite 33 (`SG-V33-001..005`, `SURGE_KVAULT_DCA_DLN_EMODE`)**:
  - `SG-V33-001` (`CRITICAL`, `CWE-347`): `SwitchboardSurgeTeeQuoteSignatureAndStalenessBypass`
  - `SG-V33-002` (`CRITICAL`, `CWE-682`): `KaminoKVaultAllocationCapAndIdleLiquidityDrainBypass`
  - `SG-V33-003` (`HIGH`, `CWE-682`): `JupiterDcaKeeperCycleCadenceAndSlippageBandBypass`
  - `SG-V33-004` (`CRITICAL`, `CWE-345`): `DebridgeDlnOrderHashDomainAndCrossChainReplayBypass`
  - `SG-V33-005` (`CRITICAL`, `CWE-284`): `EModeCategoryLtvMismatchAndCollateralElevationBypass`
- **Offline Tests, Self-Test & Day-1 `TMPDIR` Hardening**: `569/569` Cargo tests (`564` core + `5` attest), `5/5` `@solguard/verify v3.3.0` TS/ESM tests (`0` npm runtime deps), `286/286` self-test corpus (`100.00%` P/R, `TP=149, TN=137, FP=0, FN=0`, `0` cross-contamination across `276/276` inherited v3.2 fixtures), `28/28` `action.yml` adversarial bash negatives blocked `rc=2`, and Day-1 `TMPDIR`/`TEMP`/`TMP` fail-closed validation across CLI, `action.yml`, and verifier scripts.
- **6-Repo Real Solana OSS Benchmark (`1,049` files -> `708` prod `.rs`, `402,710` raw LOC / `231,127` prod LOC, `0` crashes)**: `1,505` raw -> `490` prod (`490 + 0 = 490`, `-67.44%`, `4.59s` prod wall, `0` Suite 33 FP across all 6 flagship repos, `0` Token-2022 `S24..33` SPL-internal FP, `0` Marinade `S14..33` FP, `11/11` Sealevel `0/11` `recommended/` FP, candid triage of `drift oracle.rs:425` & `token_2022 rust-legacy/src/token.rs:639`, `claimed_zero_days = 0`).
- **Remediation & Cryptographic Attestation**: `266` OASIS SARIF 2.1.0 `fixes[]` / `235` unified-diff hunks across `88` prod files (`6/6` GNU `patch --dry-run -p1` PASS), **`15/15` real GNU `patch -p1` `5 -> 0`** across Suites `19..33` (`v3.3` `3` hunks / `3` files, `patch_sha256` `514a23c2...`), native `--sarif-diff` PR gate `[0, 1, 0]` (`4` CRIT gate-breaching), **`152/152` `140`-byte `SGATTEST` vectors** (`v1.2..v3.3`, dogfood `crates/solguard-attest` `0` findings / `772` LOC / `flags=0x01` / `rule_count=157` / `f848b47f...`), and **`110`-class interactive Diff Lab** (`#1..#110`).

## 3. Generated Pinned Assets & Strict-CSP Architecture

- `docs/index.html`, `docs/app.js`, `docs/styles.css`, `docs/_headers`: Strict-CSP `default-src 'self'` (`0` CDN, `0` inline scripts/styles, `0` `on*=`/`style=`/`innerHTML`/`eval`, `0` third-party network calls).
- `docs/data/v33_benchmark_and_vectors.json`: SHA-256 `0928848df947d265b736bb23ffafe9866d72798749069fdcce3924ae2eb56d32`
- `media/fig1_solguard_v33_6repo_suite33_and_fixes_300dpi.png` (bit-exact mirror in `docs/media/`): `3600x2100`, `300 DPI` (`pHYs 11811x11811 px/m`), SHA-256 `6586bf24b845de7c46e8b09918b94aceea07420c980cde450ed95cc899ab6ad9`
- `media/fig2_solguard_v33_triage_15suite_5to0_and_152vectors_300dpi.png` (bit-exact mirror in `docs/media/`): `3600x2100`, `300 DPI` (`pHYs 11811x11811 px/m`), SHA-256 `129810b4f3b7a41d37319d4450c0a87dff4b45d7a07c4d07f4094e8c9b01d77c`
- `deck/solguard_v33_colosseum_accelerator_deck.pdf`: `10` slides, `1440x810 pt`, **`0` embedded rasters**, `5/5` clickable `/URI` links, SHA-256 `9d0893a40d0703ca1863a027bc2dd364de0a2f6a4a23dbabebc1a8e29aa2a50c`

## 4. Offline Verification & Safe Repository Promotion

```bash
# 1. Verify cryptographic manifest (24/24 tracked files)
sha256sum -c SHA256SUMS.txt

# 2. Verify pinned workbench data & full stage invariants offline
python3 -O -B -W error scripts/build_v33_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v33_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v33_*.py" -v

# 3. Verify Strict-CSP headless Chromium E2E (incl. 23-pill filter_wrap_audit)
python3 -O -B -W error scripts/playwright_e2e_v33_pages.py

# 4. Safe overlay promotion (zero Core/Video/Prior-Pages collisions; rename manifest via --rename-sums)
# Deploy overlay with: --rename-sums SHA256SUMS_V33_PAGES.txt
```
