# SolGuard CLI v2.7.0 -- Strict-CSP GitHub Pages Workbench, 10-Slide Pure-Vector Deck & 300-DPI Figures

- **Project**: Colosseum Eternal Hackathon (`Project #18310`, `https://colosseum.com/arena/projects/solguard-cli`)
- **Author**: Nguyen Quang Huy (`Apache-2.0`, `LICENSE` SHA-256 `df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df`)
- **Exact Git Release State**: GitHub `main` HEAD is **LIVE** at `6da3a6defd99042234dc2da63957f89223569594` (`6da3a6de` -- `SolGuard CLI v2.7.0` Core `127` Rules / `27` Suites / `466` Rust Tests LIVE); `v2.6.0` Pages is LIVE at `25fb7357846bc62c19ceeed4a18fff6adf3c33a0` (`25fb7357`), while this **`v2.7.0` Pages/Deck overlay** is staged offline pending dual-gate promotion (`https://github.com/duongynhi000006-tech/solguard-cli`).
- **Live Pages URL**: `https://duongynhi000006-tech.github.io/solguard-cli/`
- **Live Unlisted Judge Videos**:
  - Product Demo (150s): `https://youtu.be/Y7F8NCtf-t8`
  - Founder Pitch (115s): `https://youtu.be/-sfSrBUHJcA`
- **Upstream v2.7.0 Core Telemetry Anchor**: `benchmarks/real_oss_6repo_benchmark_v27.json` (`7db94dde26554276e19c792bd2f46ff09d2e0b5b6d30fe52cf5e1859634c59c8`, `SHA256SUMS.txt` `423dc13e3e257df6b5a2ca9eca587ee0c4a86951950e5faa1a85e18a83452edf`)

---

## 1. Verified SolGuard CLI v2.7.0 Engineering Metrics (100% Data-Driven)

- **Compiled Pure-Rust Security Engine**: `127` rules across `27` analyzer suites (`0` external crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`), advancing `122 -> 127` with **Suite 27 (`SG-V27-001..005`, `T22_GUARDS_LENDING_GOV_CLMM_PNFT`)**:
  1. `SG-V27-001` (`CRITICAL`, `CWE-863`): `Token2022CpiGuardAndMemoTransferEnforcementBypass`
  2. `SG-V27-002` (`CRITICAL`, `CWE-682`): `LendingLiquidationBonusCloseFactorAndBadDebtRoundingDrain`
  3. `SG-V27-003` (`CRITICAL`, `CWE-362`): `SplGovernanceFlashVoteSnapshotAndQuorumBypass`
  4. `SG-V27-004` (`HIGH`, `CWE-191`): `ClmmTickArrayCrossingOrderAndFeeGrowthUnderflow`
  5. `SG-V27-005` (`CRITICAL`, `CWE-285`): `MetaplexPnftRuleSetAndCorePluginRoyaltyBypass`
- **Offline Tests & Curated Self-Test**: `466/466` Cargo workspace tests PASS (`461` `solguard-core` + `5` `solguard-attest`), `226/226` curated self-test (`TP=119, TN=107, FP=0, FN=0`, `100.00%` precision/recall), `5/5` `@solguard/verify` TS/ESM tests (`0` npm runtime dependencies) across **`110/110` `140`-byte `SGATTEST` vectors** (`v1.2..v2.7`), `22/22` `action.yml` adversarial bash negatives blocked `rc=2`, and clean dogfood scan on `crates/solguard-attest` (`0` findings, `772` LOC, `flags=0x01`, `rule_count=127`, `2998dda0a7f2d80b7029529428e4e697812ff5cac1a53821021a22e649b417e1`).
- **Real 6-Repo Solana OSS Benchmark (`1,049 -> 708` prod `.rs`, `402,710` raw / `231,127` prod LOC, `0` crashes, `3.86s` prod wall)**:
  - Raw `1,505 -> 490` prod (`-67.44%` noise reduction; exact **`490 + 0 = 490`**, **`0` new Suite 27 FP** across all `6/6` flagship repos).
  - Machine-applicable OASIS SARIF 2.1.0 `results[].fixes[]`: **`266` fixes / `235` unified-diff hunks across `88` prod files** (`6/6` real GNU `patch --dry-run -p1 PASS`).
  - **9/9 Multi-File Suites (`Suites 19..27`) Real GNU `patch -p1` `5 -> 0` Finding Elimination**: `fixtures/v27_t22_guards_lending_gov_clmm_pnft/vulnerable_v27_vault` (`5 -> 0`, `5` fixes[] / `5` hunks / `3` files, `6d1182c3dc670f101396354de0375f6d3df26c8d50bfe89b320d229ead5456f4`), `safe_v27_vault` `0` findings (`0` FP); native `--sarif-diff` PR gate `[0, 1, 0]`.
  - **Zero-Regression Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` caught (`0/11` `recommended/` FP); `solana-program/token-2022` `0` Suite `24..27` SPL-internal FP; `marinade-finance/liquid-staking-program` `0` Suite `14..27` FP.

---

## 2. Candid Real-OSS Triage & Explicit Honest Solana Devnet Disclosure

- **Suite 27 Real-OSS Zero-FP & Preserved Suite 25 Drift Triage (`drift-labs/protocol-v2 @13e8e9b8`, `0` Suite 27 FP, `claimed_zero_days = 0`)**:
  - Suite 27 introduces **`0` new false positives** across all 6 flagship Solana repositories (`490 + 0 = 490`, incl. `0` Kamino lending / Whirlpools CLMM / Token-2022 SPL-internal FP).
  - Preserved `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) remains transparently classified as `INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER` (`claimed_zero_day = false`): the inline scaling helper performs unchecked exponent scaling while Drift enforces staleness/confidence guardrails in its upstream `OracleGuardRails` caller layer.
- **Preserved Token-2022 Triage (`solana-program/token-2022 @23050008` & `orca-so/whirlpools @044d0828`)**:
  - `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) remains transparently classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day = false`).
  - All `490` real-OSS findings across mature audited Solana repositories are documented transparently as **heuristic static audit candidates** for protocol-context developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`).
- **Honest Solana Devnet Disclosure**:
  - `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`.
  - Prepared ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (public Devnet RPC `requestAirdrop` returned HTTP 410 Gone; awaiting free Devnet SOL faucet funding prior to live program deployment).

---

## 3. Pinned Publication Artifacts & Strict-CSP Security Guarantees

- **Strict-CSP GitHub Pages Workbench (`docs/`)**: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none';` -- `0` CDNs, `0` inline `<script>`/`<style>`/`style=`/`on*=`, `0` `innerHTML`, `0` console/page/request/external errors under Playwright E2E, `80`-class Diff Lab, `127`-rule catalog, `110/110` browser WebCrypto `@solguard/verify` tamper lab.
- **Pinned Generated Assets (Bit-Exact `media/` == `docs/media/`)**:
  - `docs/data/v27_benchmark_and_vectors.json` -- `399,432 B`, SHA-256 `7d031c9460e245b4ac42469a8506b60e79b26529f21e2ab6ea43b3adf44d99c5`
  - `media/fig1_solguard_v27_6repo_suite27_and_fixes_300dpi.png` -- `3600x2100 @ 300 DPI` (`pHYs 11811x11811 px/m`), `933,883 B`, SHA-256 `b6b4b9d500b78e7243f15fd47c6cfd0c080bd2f203d0e521d28c2af6a5737bfe` (`b6b4b9d5...`)
  - `media/fig2_solguard_v27_triage_9suite_5to0_and_110vectors_300dpi.png` -- `3600x2100 @ 300 DPI` (`pHYs 11811x11811 px/m`), `974,114 B`, SHA-256 `7bfb8637fa11358f86b55180b8caa74710ede3b595b4d1f68e16f0428b2b54db` (`7bfb8637...`)
  - `deck/solguard_v27_colosseum_accelerator_deck.pdf` -- `10` slides (`1440x810 pt`, `0` embedded rasters across raw + Flate streams + `pdfimages -list`, `5/5` clickable `/URI` links), `303,545 B`, SHA-256 `bf99919786963dc02f5a5ad550b8fee3a3f3f04043c2d8257fb8973cccbb8213` (`bf999197...`)

---

## 4. Offline Clean-Room Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/build_v27_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v27_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p 'test_*.py' -v
python3 -O -B -W error scripts/playwright_e2e_v27_pages.py
```

*Zero overlay collisions with SolGuard Core (`v2.4`/`v2.5`/`v2.6`/`v2.7`), Video overlays (`v2.3`/`v2.4`/`v2.5`/`v2.6`), or prior non-`docs/` Pages overlays (`v2.3`/`v2.4`/`v2.5`/`v2.6`). When deploying onto the live GitHub repository alongside LIVE Core `v2.7` (`6da3a6de`), copy `SHA256SUMS.txt` as `SHA256SUMS_V27_PAGES.txt` so Core's root `SHA256SUMS.txt` remains untouched.*
