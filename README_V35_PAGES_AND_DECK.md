# SolGuard CLI v3.5.0 -- Strict-CSP Pages Workbench, 10-Slide Pure-Vector Deck & 2x 300-DPI Figures (167 Rules / 35 Suites | LANDMARK 605 Rust Tests & 306 Self-Test | 166 SGATTEST | 17x 5->0)

**Competition**: Colosseum Eternal Hackathon (Project `#18310`, `https://colosseum.com/arena/projects/solguard-cli`)
**Author**: Nguyen Quang Huy
**License**: Apache-2.0 (`LICENSE` SHA-256 `df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df`)
**Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
**Live Workbench URL**: `https://duongynhi000006-tech.github.io/solguard-cli/`
**Demo Videos**: Week-1 Sprint (60s): `https://youtu.be/jffP7NqfvQo` | Product Demo (150s): `https://youtu.be/Y7F8NCtf-t8` | Founder Pitch (115s): `https://youtu.be/-sfSrBUHJcA`

## 1. Honest Git Release State & Solana Devnet Scope Disclosure

- **LIVE GitHub `main` HEAD**: `c5195c83b6a9051cb02093cd65071616a0994969` (`c5195c83`), serving **LIVE `SolGuard CLI v3.5.0` Core** (`167` rules / `35` suites / LANDMARK `605/605` Rust tests / LANDMARK `306/306` self-test / `166/166` `SGATTEST` / `17/17` `5 -> 0` real patch / Day-1 `TMPDIR` guard, `SHA256SUMS.txt` `df63631af5096515...`, `real_oss_6repo_benchmark_v35.json` `ef0d38f7cae46504...`) + **LIVE `v3.4.0` Pages/Deck** (`7d139d86289d9df984a46dc8bbbd9911d1d23419`, `7d139d86`, `HTTP 200`) + **LIVE `v3.3.0` `60s` Week-1 Video** (`7a1f5685ada019a451dab80bd9870c4341b10ecb`, `7a1f5685`).
- **Staged Overlay (`v3.5.0` Pages/Deck)**: This `SolGuard CLI v3.5.0` Strict-CSP Pages/Deck/Figures overlay is offline-verified and staged pending dual-gate promotion for 1:1 parity with LIVE `v3.5.0` Core (`c5195c83`).
- **Explicit Solana Devnet / Mainnet Flags**: `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`.
- **Prepared Ephemeral Devnet Deployer Pubkey**: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (cluster `requestAirdrop` returned HTTP `410 Gone`; awaiting free Devnet SOL faucet funding).
- **Zero Paid GPU Policy**: `$0.00` paid GPU / Vast.ai spend (all 13 paid-GPU environment keys + Day-1 `TMPDIR`/`TEMP`/`TMP` validation hard-locked `rc=2`).

## 2. Verified SolGuard CLI v3.5.0 Metrics & Suite 35 Highlights (167 Rules / 35 Suites | LANDMARK 605 Rust Tests & 306 Self-Test!)

- **Rule Engine**: `167` Pure-Rust rules across `35` analyzer suites (`0` external Rust crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`), advancing `162 -> 167` with **Suite 35 (`SG-V35-001..005`, `JITO_TIP_JUP_PERPS_WORMHOLE_NTT_PUMP_AMM_DRIFT_VAULT`)**:
  - `SG-V35-001` (`CRITICAL`, `CWE-345`): `JitoTipRouterNcnBallotQuorumMerkleProofAndFeeSplitBypass`
  - `SG-V35-002` (`CRITICAL`, `CWE-682`): `JupiterPerpsJlpCustodyOracleSpreadAumAndLeverageCapBypass`
  - `SG-V35-003` (`CRITICAL`, `CWE-284`): `WormholeNttTransceiverQuorumInboundRateLimitAndReplayBypass`
  - `SG-V35-004` (`CRITICAL`, `CWE-682`): `PumpAmmPoolMigrationConstantProductLpBurnAndCreatorFeeBypass`
  - `SG-V35-005` (`HIGH`, `CWE-362`): `DriftVaultAndInsuranceFundCooldownEquityShareAndDeficitBypass`
- **Offline Tests, Self-Test & Day-1 `TMPDIR` Hardening**: **LANDMARK `605/605` Cargo tests (`600` core + `5` attest)**, `5/5` `@solguard/verify v3.5.0` TS/ESM tests (`0` npm runtime deps), **LANDMARK `306/306` self-test corpus (`100.00%` P/R, `TP=159, TN=147, FP=0, FN=0`, `0` cross-contamination across `296/296` inherited v3.4 fixtures)**, `28/28` `action.yml` adversarial bash negatives blocked `rc=2`, and Day-1 `TMPDIR`/`TEMP`/`TMP` fail-closed validation across CLI, `action.yml`, and verifier scripts.
- **6-Repo Real Solana OSS Benchmark (`1,049` files -> `708` prod `.rs`, `402,710` raw LOC / `231,127` prod LOC, `0` crashes)**: `1,505` raw -> `490` prod (`490 + 0 = 490`, `-67.44%`, `5.30s` prod wall, `0` Suite 35 FP across all 6 flagship repos incl. `0` Drift Vault/IF FP on real `drift-labs/protocol-v2`, `0` Token-2022 `S24..35` SPL-internal FP, `0` Marinade `S14..35` FP, `11/11` Sealevel `0/11` `recommended/` FP, candid triage of `drift oracle.rs:425` & `token_2022 rust-legacy/src/token.rs:639`, `claimed_zero_days = 0`).
- **Remediation & Cryptographic Attestation**: `266` OASIS SARIF 2.1.0 `fixes[]` / `235` unified-diff hunks across `88` prod files (`6/6` GNU `patch --dry-run -p1` PASS), **`17/17` real GNU `patch -p1` `5 -> 0`** across Suites `19..35` (`v3.5` `3` hunks / `3` files, `patch_sha256` `9dcad2f3...`), native `--sarif-diff` PR gate `[0, 1, 0]` (`4` CRIT gate-breaching), **`166/166` `140`-byte `SGATTEST` vectors** (`v1.2..v3.5`, `25` zero-overflow filter pills, dogfood `crates/solguard-attest` `0` findings / `772` LOC / `flags=0x01` / `rule_count=167` / `5de2335b...`), and **`120`-class interactive Diff Lab** (`#1..#120`).

## 3. Generated Pinned Assets & Strict-CSP Architecture

- `docs/index.html`, `docs/app.js`, `docs/styles.css`, `docs/_headers`: Strict-CSP `default-src 'self'` (`0` CDN, `0` inline scripts/styles, `0` `on*=`/`style=`/`innerHTML`/`eval`, `0` third-party network calls).
- `docs/data/v35_benchmark_and_vectors.json`: SHA-256 `9587b58653283b648696aeb8c56c179318516e4c0cd3a381b6fe5e894e1d783b`
- `media/fig1_solguard_v35_6repo_suite35_and_fixes_300dpi.png` (bit-exact mirror in `docs/media/`): `3600x2100`, `300 DPI` (`pHYs 11811x11811 px/m`), SHA-256 `deef7bf83240a42263488e82bdc4f9d03e68762dcc39cbf9f6c49c228e16565e`
- `media/fig2_solguard_v35_triage_17suite_5to0_and_166vectors_300dpi.png` (bit-exact mirror in `docs/media/`): `3600x2100`, `300 DPI` (`pHYs 11811x11811 px/m`), SHA-256 `b70c8a8ff9c7748e490cc1ab0f51ee24b2f5d19b79c316d4c5dc62055a86647b`
- `deck/solguard_v35_colosseum_accelerator_deck.pdf`: `10` slides, `1440x810 pt`, **`0` embedded rasters**, `6/6` clickable `/URI` links, SHA-256 `fe82db3ca2670aed8908d8a052875f992610e49cf51824280bd849daab919f39`

## 4. Offline Verification & Safe Repository Promotion

```bash
# 1. Verify cryptographic manifest (24/24 tracked files)
sha256sum -c SHA256SUMS.txt

# 2. Verify pinned workbench data & full stage invariants offline
python3 -O -B -W error scripts/build_v35_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v35_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v35_*.py" -v

# 3. Verify Strict-CSP headless Chromium E2E (incl. 25-pill filter_wrap_audit)
python3 -O -B -W error scripts/playwright_e2e_v35_pages.py

# 4. Safe overlay promotion (zero Core/Video/Prior-Pages collisions; rename manifest via --rename-sums)
# Deploy overlay with: --rename-sums SHA256SUMS_V35_PAGES.txt
```
