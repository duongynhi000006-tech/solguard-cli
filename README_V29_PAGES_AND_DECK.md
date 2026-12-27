# SolGuard CLI v2.9.0 -- Strict-CSP GitHub Pages Workbench, 10-Slide Pure-Vector Deck & 300-DPI Figures

- **Project**: Colosseum Eternal Hackathon (`Project #18310`, `https://colosseum.com/arena/projects/solguard-cli`)
- **Author**: Nguyen Quang Huy (`Apache-2.0`, `LICENSE` SHA-256 `df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df`)
- **Exact Git Release State**: GitHub `main` serves **LIVE** `SolGuard CLI v2.9.0` Core at `18fc9ff942a83758141fa898d0389d510347fcab` (`18fc9ff9` -- `137` Rules / `29` Suites / `500/500` Rust Tests Milestone!) + **LIVE** `v2.8.0` Pages/Deck at `8a5328ec60cab0bac8d9f548cab3bb1626eab665` (`8a5328ec`, `HTTP 200`); this **`v2.9.0` Pages/Deck overlay** is offline-verified and staged pending dual-gate promotion (`https://github.com/duongynhi000006-tech/solguard-cli`).
- **Live Pages URL**: `https://duongynhi000006-tech.github.io/solguard-cli/`
- **Live Unlisted Judge Videos**:
  - Product Demo (150s): `https://youtu.be/Y7F8NCtf-t8`
  - Founder Pitch (115s): `https://youtu.be/-sfSrBUHJcA`
- **Upstream v2.9.0 Core Telemetry Anchor**: `benchmarks/real_oss_6repo_benchmark_v29.json` (`52702b76d4f8647ce789c94829ed015095cb9c26a4f52a3383c8f66f044620dc`, `SHA256SUMS.txt` `d7322daeccbc19cc3c6ff4d4bd60d6913fdcf61a0c6c9c4529679e706ebfc879`)

---

## 1. Verified SolGuard CLI v2.9.0 Engineering Metrics (100% Data-Driven)

- **Compiled Pure-Rust Security Engine**: `137` rules across `29` analyzer suites (`0` external crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`), advancing `132 -> 137` with **Suite 29 (`SG-V29-001..005`, `VRF_SESSION_DLMM_STAKE_CRANK`)**:
  1. `SG-V29-001` (`CRITICAL`, `CWE-330`): `VrfRandomnessCallbackAndCommitRevealBypass`
  2. `SG-V29-002` (`CRITICAL`, `CWE-284`): `SessionKeyDelegationScopeExpiryAndSpendCapBypass`
  3. `SG-V29-003` (`HIGH`, `CWE-682`): `DlmmBinArrayActiveBinAlignmentAndDuplicateArrayBypass`
  4. `SG-V29-004` (`CRITICAL`, `CWE-284`): `NativeStakeAccountAuthorityAndLockupCustodianBypass`
  5. `SG-V29-005` (`HIGH`, `CWE-362`): `PermissionlessKeeperCrankBountyGriefingAndDoublePayoutBypass`
- **Offline Tests & Curated Self-Test**: **`500/500` Cargo workspace tests PASS** (`495` `solguard-core` + `5` `solguard-attest`), `246/246` curated self-test (`TP=129, TN=117, FP=0, FN=0`, `100.00%` precision/recall), `5/5` `@solguard/verify` TS/ESM tests (`0` npm runtime dependencies) across **`124/124` `140`-byte `SGATTEST` vectors** (`v1.2..v2.9`), `22/22` `action.yml` adversarial bash negatives blocked `rc=2`, and clean dogfood scan on `crates/solguard-attest` (`0` findings, `772` LOC, `flags=0x01`, `rule_count=137`, `fb665d32bda0bcec9c300290e64b09e5599498582b3c368fa7f667adc3596fe3`).
- **Real 6-Repo Solana OSS Benchmark (`1,049 -> 708` prod `.rs`, `402,710` raw / `231,127` prod LOC, `0` crashes, `4.14s` prod wall)**:
  - Raw `1,505 -> 490` prod (`-67.44%` noise reduction; exact **`490 + 0 = 490`**, **`0` new Suite 29 FP** across all `6/6` flagship repos).
  - Machine-applicable OASIS SARIF 2.1.0 `results[].fixes[]`: **`266` fixes / `235` unified-diff hunks across `88` prod files** (`6/6` real GNU `patch --dry-run -p1 PASS`).
  - **11/11 Multi-File Suites (`Suites 19..29`) Real GNU `patch -p1` `5 -> 0` Finding Elimination**: `fixtures/v29_vrf_session_dlmm_stake_crank/vulnerable_v29_vault` (`5 -> 0`, `5` fixes[] / `5` hunks / `3` files, `315faad7924455fdea20450f8d32655097ef52f0f98b51fcd503c8153d98afbd`), `safe_v29_vault` `0` findings (`0` FP); native `--sarif-diff` PR gate `[0, 1, 0]`.
  - **Zero-Regression Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` caught (`0/11` `recommended/` FP); `solana-program/token-2022` `0` Suite `24..29` SPL-internal FP; `marinade-finance/liquid-staking-program` `0` Suite `14..29` FP.

---

## 2. Candid Real-OSS Triage & Explicit Honest Solana Devnet Disclosure

- **Suite 29 Real-OSS Zero-FP & Preserved Suite 25 Drift Triage (`drift-labs/protocol-v2 @13e8e9b8`, `0` Suite 29 FP, `claimed_zero_days = 0`)**:
  - Suite 29 introduces **`0` new false positives** across all 6 flagship Solana repositories (`490 + 0 = 490`, incl. `0` Kamino / Whirlpools / Token-2022 SPL-internal FP).
  - Preserved `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) remains transparently classified as `INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER` (`claimed_zero_day = false`): the inline scaling helper performs unchecked exponent scaling while Drift enforces staleness/confidence guardrails in its upstream `OracleGuardRails` caller layer.
- **Preserved Token-2022 Triage (`solana-program/token-2022 @23050008` & `orca-so/whirlpools @044d0828`)**:
  - `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) remains transparently classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day = false`).
  - All `490` real-OSS findings across mature audited Solana repositories are documented transparently as **heuristic static audit candidates** for protocol-context developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`).
- **Honest Solana Devnet Disclosure**:
  - `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`.
  - Prepared ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (public Devnet RPC `requestAirdrop` returned HTTP 410 Gone; awaiting free Devnet SOL faucet funding prior to live program deployment).

---

## 3. Pinned Publication Artifacts & Strict-CSP Security Guarantees

- **Strict-CSP GitHub Pages Workbench (`docs/`)**: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none';` -- `0` CDNs, `0` inline `<script>`/`<style>`/`style=`/`on*=`, `0` `innerHTML`, `0` console/page/request/external errors under Playwright E2E, `90`-class Diff Lab, `137`-rule catalog, `124/124` browser WebCrypto `@solguard/verify` tamper lab.
- **Pinned Generated Assets (Bit-Exact `media/` == `docs/media/`)**:
  - `docs/data/v29_benchmark_and_vectors.json` -- `442,119 B`, SHA-256 `1505ab6e8e0211737b2905fb564b2ce157eb94537c20821110aca602cd33da75`
  - `media/fig1_solguard_v29_6repo_suite29_and_fixes_300dpi.png` -- `3600x2100 @ 300 DPI` (`pHYs 11811x11811 px/m`), `930,267 B`, SHA-256 `190b1422c4e56dadf5da594ee47574fd285d205bb303af2b66b2cc1310be32bb` (`190b1422...`)
  - `media/fig2_solguard_v29_triage_11suite_5to0_and_124vectors_300dpi.png` -- `3600x2100 @ 300 DPI` (`pHYs 11811x11811 px/m`), `969,993 B`, SHA-256 `f8d3f09f154d8cbd1136686d42ffdcedc34d7fd0eed1dbd9f5b957a0a19fcf69` (`f8d3f09f...`)
  - `deck/solguard_v29_colosseum_accelerator_deck.pdf` -- `10` slides (`1440x810 pt`, `0` embedded rasters across raw + Flate streams + `pdfimages -list`, `5/5` clickable `/URI` links), `299,111 B`, SHA-256 `a1d61626208d32f20449af51f3a4a110c0c3dd59c7e6d09eebe856ea7d17e387` (`a1d61626...`)

---

## 4. Offline Clean-Room Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/build_v29_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v29_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p 'test_*.py' -v
python3 -O -B -W error scripts/playwright_e2e_v29_pages.py
```

*Zero overlay collisions with SolGuard Core (`v2.4`..`v2.9`), Video overlays (`v2.3`..`v2.8`), or prior non-`docs/` Pages overlays (`v2.3`..`v2.8`). When deploying onto the live GitHub repository alongside `v2.9.0` Core, copy `SHA256SUMS.txt` as `SHA256SUMS_V29_PAGES.txt` so Core's root `SHA256SUMS.txt` remains untouched.*
