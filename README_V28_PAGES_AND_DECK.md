# SolGuard CLI v2.8.0 -- Strict-CSP GitHub Pages Workbench, 10-Slide Pure-Vector Deck & 300-DPI Figures

- **Project**: Colosseum Eternal Hackathon (`Project #18310`, `https://colosseum.com/arena/projects/solguard-cli`)
- **Author**: Nguyen Quang Huy (`Apache-2.0`, `LICENSE` SHA-256 `df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df`)
- **Exact Git Release State**: GitHub `main` HEAD is **LIVE** at `3bb826169637595bbe764ee86a925dfc37678fa8` (`3bb82616` -- `SolGuard CLI v2.7.0` Core `127` Rules / `27` Suites / `466` Rust Tests + `v2.7.0` Pages/Deck LIVE `HTTP 200`); **`SolGuard CLI v2.8.0` Core (`132` Rules / `28` Suites / `483` Rust Tests)** and this **`v2.8.0` Pages/Deck overlay** are staged offline pending dual-gate promotion (`https://github.com/duongynhi000006-tech/solguard-cli`).
- **Live Pages URL**: `https://duongynhi000006-tech.github.io/solguard-cli/`
- **Live Unlisted Judge Videos**:
  - Product Demo (150s): `https://youtu.be/Y7F8NCtf-t8`
  - Founder Pitch (115s): `https://youtu.be/-sfSrBUHJcA`
- **Upstream v2.8.0 Core Telemetry Anchor**: `benchmarks/real_oss_6repo_benchmark_v28.json` (`cb6c760308b66f7e54562dd44df69903716849e8d54002d8dcf9384d0c73ae4d`, `SHA256SUMS.txt` `de4a3ff8cfc774481bfdfa1e891619fa3dd9f6a47bdcea8d6809909544219edc`)

---

## 1. Verified SolGuard CLI v2.8.0 Engineering Metrics (100% Data-Driven)

- **Compiled Pure-Rust Security Engine**: `132` rules across `28` analyzer suites (`0` external crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`), advancing `127 -> 132` with **Suite 28 (`SG-V28-001..005`, `PASSKEY_MULTISIG_AIRDROP_CURVE_ZK`)**:
  1. `SG-V28-001` (`CRITICAL`, `CWE-347`): `Secp256r1PasskeyPrecompileIntrospectionAndMalleabilityBypass`
  2. `SG-V28-002` (`CRITICAL`, `CWE-284`): `SquadsMultisigThresholdDuplicateSignerAndStaleBatchBypass`
  3. `SG-V28-003` (`CRITICAL`, `CWE-345`): `MerkleDistributorClaimBitmapAndLeafDomainSeparationBypass`
  4. `SG-V28-004` (`HIGH`, `CWE-682`): `BondingCurveGraduationInvariantAndLpMigrationAuthorityBypass`
  5. `SG-V28-005` (`CRITICAL`, `CWE-345`): `ZkCompressionNullifierDoubleSpendAndValidityProofBypass`
- **Offline Tests & Curated Self-Test**: `483/483` Cargo workspace tests PASS (`478` `solguard-core` + `5` `solguard-attest`), `236/236` curated self-test (`TP=124, TN=112, FP=0, FN=0`, `100.00%` precision/recall), `5/5` `@solguard/verify` TS/ESM tests (`0` npm runtime dependencies) across **`117/117` `140`-byte `SGATTEST` vectors** (`v1.2..v2.8`), `22/22` `action.yml` adversarial bash negatives blocked `rc=2`, and clean dogfood scan on `crates/solguard-attest` (`0` findings, `772` LOC, `flags=0x01`, `rule_count=132`, `3f2a25c0de923a20f944212b522bb423a75c99d6db76461a695051633954e013`).
- **Real 6-Repo Solana OSS Benchmark (`1,049 -> 708` prod `.rs`, `402,710` raw / `231,127` prod LOC, `0` crashes, `4.38s` prod wall)**:
  - Raw `1,505 -> 490` prod (`-67.44%` noise reduction; exact **`490 + 0 = 490`**, **`0` new Suite 28 FP** across all `6/6` flagship repos).
  - Machine-applicable OASIS SARIF 2.1.0 `results[].fixes[]`: **`266` fixes / `235` unified-diff hunks across `88` prod files** (`6/6` real GNU `patch --dry-run -p1 PASS`).
  - **10/10 Multi-File Suites (`Suites 19..28`) Real GNU `patch -p1` `5 -> 0` Finding Elimination**: `fixtures/v28_passkey_multisig_airdrop_curve_zk/vulnerable_v28_vault` (`5 -> 0`, `5` fixes[] / `5` hunks / `3` files, `1a2df000494bda80d15b16e5cae816234398fc354c61628416a4ccc1e7a69428`), `safe_v28_vault` `0` findings (`0` FP); native `--sarif-diff` PR gate `[0, 1, 0]`.
  - **Zero-Regression Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` caught (`0/11` `recommended/` FP); `solana-program/token-2022` `0` Suite `24..28` SPL-internal FP; `marinade-finance/liquid-staking-program` `0` Suite `14..28` FP.

---

## 2. Candid Real-OSS Triage & Explicit Honest Solana Devnet Disclosure

- **Suite 28 Real-OSS Zero-FP & Preserved Suite 25 Drift Triage (`drift-labs/protocol-v2 @13e8e9b8`, `0` Suite 28 FP, `claimed_zero_days = 0`)**:
  - Suite 28 introduces **`0` new false positives** across all 6 flagship Solana repositories (`490 + 0 = 490`, incl. `0` Kamino / Whirlpools / Token-2022 SPL-internal FP).
  - Preserved `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) remains transparently classified as `INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER` (`claimed_zero_day = false`): the inline scaling helper performs unchecked exponent scaling while Drift enforces staleness/confidence guardrails in its upstream `OracleGuardRails` caller layer.
- **Preserved Token-2022 Triage (`solana-program/token-2022 @23050008` & `orca-so/whirlpools @044d0828`)**:
  - `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) remains transparently classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day = false`).
  - All `490` real-OSS findings across mature audited Solana repositories are documented transparently as **heuristic static audit candidates** for protocol-context developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`).
- **Honest Solana Devnet Disclosure**:
  - `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`.
  - Prepared ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (public Devnet RPC `requestAirdrop` returned HTTP 410 Gone; awaiting free Devnet SOL faucet funding prior to live program deployment).

---

## 3. Pinned Publication Artifacts & Strict-CSP Security Guarantees

- **Strict-CSP GitHub Pages Workbench (`docs/`)**: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none';` -- `0` CDNs, `0` inline `<script>`/`<style>`/`style=`/`on*=`, `0` `innerHTML`, `0` console/page/request/external errors under Playwright E2E, `85`-class Diff Lab, `132`-rule catalog, `117/117` browser WebCrypto `@solguard/verify` tamper lab.
- **Pinned Generated Assets (Bit-Exact `media/` == `docs/media/`)**:
  - `docs/data/v28_benchmark_and_vectors.json` -- `421,278 B`, SHA-256 `8be9cf837f565ba6d0e0d8089fab790f6b85a1e14e8540e53da0d666f8829308`
  - `media/fig1_solguard_v28_6repo_suite28_and_fixes_300dpi.png` -- `3600x2100 @ 300 DPI` (`pHYs 11811x11811 px/m`), `929,105 B`, SHA-256 `8529fa34ae06bac2c05383a0614afcb0e3162e6e5621f3bbc7b1012e145209e3` (`8529fa34...`)
  - `media/fig2_solguard_v28_triage_10suite_5to0_and_117vectors_300dpi.png` -- `3600x2100 @ 300 DPI` (`pHYs 11811x11811 px/m`), `973,523 B`, SHA-256 `d19c959005f0f08f7144691afea93cb332c081e0e6939b53833a2ef5b8c66849` (`d19c9590...`)
  - `deck/solguard_v28_colosseum_accelerator_deck.pdf` -- `10` slides (`1440x810 pt`, `0` embedded rasters across raw + Flate streams + `pdfimages -list`, `5/5` clickable `/URI` links), `306,569 B`, SHA-256 `8f7a71783ad3e8100c36070490d3971e54c0b612e86a4e531ed9591938b85571` (`8f7a7178...`)

---

## 4. Offline Clean-Room Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/build_v28_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v28_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p 'test_*.py' -v
python3 -O -B -W error scripts/playwright_e2e_v28_pages.py
```

*Zero overlay collisions with SolGuard Core (`v2.4`..`v2.8`), Video overlays (`v2.3`..`v2.7`), or prior non-`docs/` Pages overlays (`v2.3`..`v2.7`). When deploying onto the live GitHub repository alongside `v2.8.0` Core, copy `SHA256SUMS.txt` as `SHA256SUMS_V28_PAGES.txt` so Core's root `SHA256SUMS.txt` remains untouched.*
