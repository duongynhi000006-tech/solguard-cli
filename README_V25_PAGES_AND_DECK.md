# SolGuard CLI v2.5.0 -- Strict-CSP GitHub Pages Workbench, 10-Slide Pure-Vector Deck & 300-DPI Figures

- **Project**: Colosseum Eternal Hackathon (`Project #18310`, `https://colosseum.com/arena/projects/solguard-cli`)
- **Author**: Nguyen Quang Huy (`Apache-2.0`, `LICENSE` SHA-256 `df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df`)
- **Live Repository Baselines**: Live Core commit `78c81ae238578ded47dc0c04b0803d80064e1ad8` (`78c81ae2`), Live Pages commit `94d1a3c390f657e3a80ee132bb163bba667cd6cc` (`94d1a3c3`), `https://github.com/duongynhi000006-tech/solguard-cli`
- **Live Pages URL**: `https://duongynhi000006-tech.github.io/solguard-cli/`
- **Live Unlisted Judge Videos**:
  - Product Demo (150s): `https://youtu.be/Y7F8NCtf-t8`
  - Founder Pitch (115s): `https://youtu.be/-sfSrBUHJcA`
- **Upstream v2.5.0 Core Telemetry Anchor**: `benchmarks/real_oss_6repo_benchmark_v25.json` (`957d4da2c7d1c92ee445556291df44be8d22fbecc49caeeb01d3646c8b91ee01`, `SHA256SUMS.txt` `10fa093d3913f65fb2251c8e4c4fe2c4d81e79cf9cb75e45a72cdbfb923a6624`)

---

## 1. Verified SolGuard CLI v2.5.0 Engineering Metrics (100% Data-Driven)

- **Compiled Pure-Rust Security Engine**: `117` rules across `25` analyzer suites (`0` external crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`), advancing `112 -> 117` with **Suite 25 (`SG-V25-001..005`, `BPF_ALT_ORACLE_AND_MEV`)**:
  1. `SG-V25-001` (`CRITICAL`, `CWE-284`): `BpfLoaderV3ProgramDataAuthorityRetentionAndCpiTargetSubstitution`
  2. `SG-V25-002` (`CRITICAL`, `CWE-345`): `AltUntrustedAuthorityAndStaleIndexCpiAccountSwapBypass`
  3. `SG-V25-003` (`CRITICAL`, `CWE-682`): `OracleStalenessNegativeExponentOverflowAndConfidenceRatioCheck`
  4. `SG-V25-004` (`HIGH`, `CWE-362`): `DexSwapZeroMinOutMissingDeadlineAndJitoBundleTipSandwich`
  5. `SG-V25-005` (`HIGH`, `CWE-787`): `BytemuckZeroCopyPdaReallocTruncationAndMissingRentTopup`
- **Offline Tests & Curated Self-Test**: `432/432` Cargo workspace tests PASS (`427` `solguard-core` + `5` `solguard-attest`), `206/206` curated self-test (`TP=109, TN=97, FP=0, FN=0`, `100.00%` precision/recall), `5/5` `@solguard/verify` TS/ESM tests (`0` npm runtime dependencies) across **`96/96` `140`-byte `SGATTEST` vectors** (`v1.2..v2.5`), `22/22` `action.yml` adversarial bash negatives blocked `rc=2`, and clean dogfood scan on `crates/solguard-attest` (`0` findings, `772` LOC, `flags=0x01`, `rule_count=117`, `44fe47d4bd568f2aa62abc21d8f61c4faf9bcc7774403737879295dc40190d5e`).
- **Real 6-Repo Solana OSS Benchmark (`1,049 -> 708` prod `.rs`, `402,710` raw / `231,127` prod LOC, `0` crashes, `4.35s` prod wall)**:
  - Raw `1,505 -> 490` prod (`-67.44%` noise reduction; exact additive **`489 + 1 = 490`**).
  - Machine-applicable OASIS SARIF 2.1.0 `results[].fixes[]`: **`266` fixes / `235` unified-diff hunks across `88` prod files** (`6/6` real GNU `patch --dry-run -p1 PASS`).
  - **7/7 Multi-File Suites (`Suites 19..25`) Real GNU `patch -p1` `5 -> 0` Finding Elimination**: `fixtures/v25_bpf_alt_oracle_and_mev/vulnerable_v25_vault` (`5 -> 0`, `5` fixes[] / `5` hunks / `3` files, `f01482e18fd2c8621e0bf5fdcb228a689b77a1819169aff6071615191e9bfb60`), `safe_v25_vault` `0` findings (`0` FP); native `--sarif-diff` PR gate `[0, 1, 0]`.
  - **Zero-Regression Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` caught (`0/11` `recommended/` FP); `solana-program/token-2022` `0` Suite 24/25 SPL-internal FP; `marinade-finance/liquid-staking-program` `0` Suite 14..25 FP.

---

## 2. Candid Real-OSS Triage & Explicit Honest Solana Devnet Disclosure

- **Suite 25 Real-OSS Triage (`drift-labs/protocol-v2 @13e8e9b8`, `+1` Exact Hit, `claimed_zero_days = 0`)**:
  - `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) is transparently classified as `INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER` (`claimed_zero_day = false`): the inline scaling helper performs unchecked exponent scaling while Drift enforces staleness/confidence guardrails in its upstream `OracleGuardRails` caller layer.
- **Preserved Token-2022 Triage (`solana-program/token-2022 @23050008` & `orca-so/whirlpools @044d0828`)**:
  - `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) remains transparently classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day = false`).
  - All `490` real-OSS findings across mature audited Solana repositories are documented transparently as **heuristic static audit candidates** for protocol-context developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`).
- **Honest Solana Devnet Disclosure**:
  - `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`.
  - Prepared ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (public Devnet RPC `requestAirdrop` returned HTTP 410 Gone; awaiting free Devnet SOL faucet funding prior to live program deployment).

---

## 3. Pinned Publication Artifacts & Strict-CSP Security Guarantees

- **Strict-CSP GitHub Pages Workbench (`docs/`)**: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none';` -- `0` CDNs, `0` inline `<script>`/`<style>`/`style=`/`on*=`, `0` `innerHTML`, `0` console/page/request/external errors under Playwright E2E, `70`-class Diff Lab, `117`-rule catalog, `96/96` browser WebCrypto `@solguard/verify` tamper lab.
- **Pinned Generated Assets (Bit-Exact `media/` == `docs/media/`)**:
  - `docs/data/v25_benchmark_and_vectors.json` -- `355,476 B`, SHA-256 `6a3bead8657f78a872d53414c4b50610b1fb5464ba27f69f72dc94d64bb1c8f8`
  - `media/fig1_solguard_v25_6repo_suite25_and_fixes_300dpi.png` -- `3600x2100 @ 300 DPI` (`pHYs 11811x11811 px/m`), `919,867 B`, SHA-256 `3dca934d2302a5872b772fc24cbd74eacd245c37c8d448f8d8185a3de6214be3` (`3dca934d...`)
  - `media/fig2_solguard_v25_triage_7suite_5to0_and_96vectors_300dpi.png` -- `3600x2100 @ 300 DPI` (`pHYs 11811x11811 px/m`), `960,463 B`, SHA-256 `3595a41f567678dffff32903c5294e2a274b278c0cde1341f1418c4f711219f7` (`3595a41f...`)
  - `deck/solguard_v25_colosseum_accelerator_deck.pdf` -- `10` slides (`1440x810 pt`, `0` embedded rasters across raw + Flate streams + `pdfimages -list`, `5/5` clickable `/URI` links), `297,485 B`, SHA-256 `350920526d745cf7201510fe540973dbbb4bc36ecf8036edc81f6524be565e00` (`35092052...`)

---

## 4. Offline Clean-Room Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/build_v25_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v25_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p 'test_*.py' -v
python3 -O -B -W error scripts/playwright_e2e_v25_pages.py
```

*Zero overlay collisions with SolGuard Core (`v2.4`/`v2.5`), Video overlays (`v2.3`/`v2.4`), or prior non-`docs/` Pages overlays (`v2.3`/`v2.4`). When deploying onto the live GitHub repository alongside Core `v2.5`, copy `SHA256SUMS.txt` as `SHA256SUMS_V25_PAGES.txt` so Core's root `SHA256SUMS.txt` remains untouched.*
