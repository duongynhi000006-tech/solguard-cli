# SolGuard CLI v3.6.0 -- Strict-CSP Pages Workbench, 10-Slide Pure-Vector Deck & 2x 300-DPI Figures (Landmark 170+ Rules: 172R / 36S | 623 Rust Tests | 316 Self-Test | 173 SGATTEST | 18x 5->0)

**Competition**: Colosseum Eternal Hackathon (Project `#18310`, `https://colosseum.com/arena/projects/solguard-cli`)
**Author**: Nguyen Quang Huy
**License**: Apache-2.0 (`LICENSE` SHA-256 `df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df`)
**Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
**Live Workbench URL**: `https://duongynhi000006-tech.github.io/solguard-cli/`
**Demo Videos**: Week-1 Sprint (60s): `https://youtu.be/jffP7NqfvQo` | Product Demo (150s): `https://youtu.be/Y7F8NCtf-t8` | Founder Pitch (115s): `https://youtu.be/-sfSrBUHJcA`

## 1. Honest Git Release State & Solana Devnet Scope Disclosure

- **LIVE GitHub `main` HEAD**: `102abe2950b0e08e898d034caedd865c970bff36` (`102abe29`), serving **LIVE `v3.5.0` Pages/Deck (`HTTP 200`)** atop **LIVE `SolGuard CLI v3.6.0` Core** (`883c3eb63f0f0878a8dbac53bb19a154b456f372`, `883c3eb6` -- LANDMARK `170+` RULES MILESTONE: `172` rules / `36` suites / `623/623` Rust tests / `316/316` self-test / `173/173` `SGATTEST` / `18/18` `5 -> 0` real patch / Day-1 `TMPDIR` guard, `SHA256SUMS.txt` `9c0bd060e76d128c...`, `real_oss_6repo_benchmark_v36.json` `4a11acac098d0473...`) + **LIVE `v3.3.0` `60s` Week-1 Video** (`7a1f5685ada019a451dab80bd9870c4341b10ecb`, `7a1f5685`).
- **Staged Overlay (`v3.6.0` Pages/Deck)**: This `SolGuard CLI v3.6.0` Strict-CSP Pages/Deck/Figures overlay is offline-verified and staged pending dual-gate promotion for 1:1 parity with LIVE `v3.6.0` Core (`883c3eb6`).
- **Explicit Solana Devnet / Mainnet Flags**: `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`.
- **Prepared Ephemeral Devnet Deployer Pubkey**: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (cluster `requestAirdrop` returned HTTP `410 Gone`; awaiting free Devnet SOL faucet funding).
- **Zero Paid GPU Policy**: `$0.00` paid GPU / Vast.ai spend (all 13 paid-GPU environment keys + Day-1 `TMPDIR`/`TEMP`/`TMP` validation hard-locked `rc=2`).

## 2. Verified SolGuard CLI v3.6.0 Metrics & Suite 36 Highlights (Landmark 170+ Rules: 172R / 36S!)

- **Rule Engine**: `172` Pure-Rust rules across `36` analyzer suites (`0` external Rust crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`), advancing `167 -> 172` with **Suite 36 (`SG-V36-001..005`, `KAMINO_MULT_METEORA_DAMM_SOLAYER_SUSD_EXPONENT_PT_YT_SQUADS_SMART`)**:
  - `SG-V36-001` (`CRITICAL`, `CWE-682`): `KaminoMultiplyFlashLoopLtvSlippageAndRebalanceGuardBypass`
  - `SG-V36-002` (`CRITICAL`, `CWE-682`): `MeteoraDammV2FeeSchedulerSqrtPriceAndPositionSplitBypass`
  - `SG-V36-003` (`CRITICAL`, `CWE-682`): `SolayerSusdTbillYieldRebaseMintRedeemAndEpochCapBypass`
  - `SG-V36-004` (`CRITICAL`, `CWE-682`): `ExponentPtYtFixedYieldMaturityStripAndImpliedRateBypass`
  - `SG-V36-005` (`HIGH`, `CWE-285`): `SquadsSmartAccountPolicySpendingLimitAndSessionScopeBypass`
- **Offline Tests, Self-Test & Day-1 `TMPDIR` Hardening**: `623/623` Cargo tests (`618` core + `5` attest), `5/5` `@solguard/verify v3.6.0` TS/ESM tests (`0` npm runtime deps), `316/316` self-test corpus (`100.00%` P/R, `TP=164, TN=152, FP=0, FN=0`, `0` cross-contamination across `306/306` inherited v3.5 fixtures), `28/28` `action.yml` adversarial bash negatives blocked `rc=2`, and Day-1 `TMPDIR`/`TEMP`/`TMP` fail-closed validation across CLI, `action.yml`, and verifier scripts.
- **6-Repo Real Solana OSS Benchmark (`1,049` files -> `708` prod `.rs`, `402,710` raw LOC / `231,127` prod LOC, `0` crashes)**: `1,505` raw -> `490` prod (`490 + 0 = 490`, `-67.44%`, `4.03s` prod wall, `0` Suite 36 FP across all 6 flagship repos incl. `0` Kamino Multiply FP on real `kamino-finance/klend`, `0` Token-2022 `S24..36` SPL-internal FP, `0` Marinade `S14..36` FP, `11/11` Sealevel `0/11` `recommended/` FP, candid triage of `drift oracle.rs:425` & `token_2022 rust-legacy/src/token.rs:639`, `claimed_zero_days = 0`).
- **Remediation & Cryptographic Attestation**: `266` OASIS SARIF 2.1.0 `fixes[]` / `235` unified-diff hunks across `88` prod files (`6/6` GNU `patch --dry-run -p1` PASS), **`18/18` real GNU `patch -p1` `5 -> 0`** across Suites `19..36` (`v3.6` `3` hunks / `3` files, `patch_sha256` `bd4fe465...`), native `--sarif-diff` PR gate `[0, 1, 0]` (`4` CRIT gate-breaching), **`173/173` `140`-byte `SGATTEST` vectors** (`v1.2..v3.6`, `26` zero-overflow filter pills, dogfood `crates/solguard-attest` `0` findings / `772` LOC / `flags=0x01` / `rule_count=172` / `ffbe41cc...`), and **`125`-class interactive Diff Lab** (`#1..#125`).

## 3. Generated Pinned Assets & Strict-CSP Architecture

- `docs/index.html`, `docs/app.js`, `docs/styles.css`, `docs/_headers`: Strict-CSP `default-src 'self'` (`0` CDN, `0` inline scripts/styles, `0` `on*=`/`style=`/`innerHTML`/`eval`, `0` third-party network calls).
- `docs/data/v36_benchmark_and_vectors.json`: SHA-256 `02e496013ab18a91984c374ae43ca022957073b31196affdb09f06a014810e22`
- `media/fig1_solguard_v36_6repo_suite36_and_fixes_300dpi.png` (bit-exact mirror in `docs/media/`): `3600x2100`, `300 DPI` (`pHYs 11811x11811 px/m`), SHA-256 `d5b0218c010ca7d31654f8e56de8f381d6e8f873b1cd46af1db34904b61ee856`
- `media/fig2_solguard_v36_triage_18suite_5to0_and_173vectors_300dpi.png` (bit-exact mirror in `docs/media/`): `3600x2100`, `300 DPI` (`pHYs 11811x11811 px/m`), SHA-256 `dfabe65c9fea66d612db9404a06b7f34c6106f32c4cfae5bff33b3a7308dcb0c`
- `deck/solguard_v36_colosseum_accelerator_deck.pdf`: `10` slides, `1440x810 pt`, **`0` embedded rasters**, `6/6` clickable `/URI` links, SHA-256 `ac3a53ea3a4d027d9935c831a473a1f0cfcfdf5dfcbd676b6c2a926123a8253f`

## 4. Offline Verification & Safe Repository Promotion

```bash
# 1. Verify cryptographic manifest (24/24 tracked files)
sha256sum -c SHA256SUMS.txt

# 2. Verify pinned workbench data & full stage invariants offline
python3 -O -B -W error scripts/build_v36_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v36_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v36_*.py" -v

# 3. Verify Strict-CSP headless Chromium E2E (incl. 26-pill filter_wrap_audit)
python3 -O -B -W error scripts/playwright_e2e_v36_pages.py

# 4. Safe overlay promotion (zero Core/Video/Prior-Pages collisions; rename manifest via --rename-sums)
# Deploy overlay with: --rename-sums SHA256SUMS_V36_PAGES.txt
```
