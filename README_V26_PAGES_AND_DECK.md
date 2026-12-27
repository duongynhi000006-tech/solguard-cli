# SolGuard CLI v2.6.0 -- Strict-CSP GitHub Pages Workbench, 10-Slide Pure-Vector Deck & 300-DPI Figures

- **Project**: Colosseum Eternal Hackathon (`Project #18310`, `https://colosseum.com/arena/projects/solguard-cli`)
- **Author**: Nguyen Quang Huy (`Apache-2.0`, `LICENSE` SHA-256 `df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df`)
- **Live Repository Baselines**: Live Core commit `582a70354927fd29d7911b5bf680a25c79a0fe4f` (`582a7035`), Live Pages HEAD commit `eff727832b71fafad064674aa1bbf963dc65cf05` (`eff72783`), `https://github.com/duongynhi000006-tech/solguard-cli`
- **Live Pages URL**: `https://duongynhi000006-tech.github.io/solguard-cli/`
- **Live Unlisted Judge Videos**:
  - Product Demo (150s): `https://youtu.be/Y7F8NCtf-t8`
  - Founder Pitch (115s): `https://youtu.be/-sfSrBUHJcA`
- **Upstream v2.6.0 Core Telemetry Anchor**: `benchmarks/real_oss_6repo_benchmark_v26.json` (`4bb5b10712fc65b0724ea16630e0db55242b4b9c0be269864e5e77e50a36a2cb`, `SHA256SUMS.txt` `91fca93e1c396fa944245258b904231fed68b2ea487187c5cd24ed02d2452ebe`)

---

## 1. Verified SolGuard CLI v2.6.0 Engineering Metrics (100% Data-Driven)

- **Compiled Pure-Rust Security Engine**: `122` rules across `26` analyzer suites (`0` external crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`), advancing `117 -> 122` with **Suite 26 (`SG-V26-001..005`, `HOOKS_CNFT_NONCE_AND_POOL`)**:
  1. `SG-V26-001` (`CRITICAL`, `CWE-841`): `Token2022TransferHookConfidentialCpiReentrancyAndMetaAuthoritySpoof`
  2. `SG-V26-002` (`CRITICAL`, `CWE-345`): `BubblegumCnftMerkleProofMissingRootDepthAndTreeDelegateValidation`
  3. `SG-V26-003` (`HIGH`, `CWE-362`): `DurableNonceAuthorityRetentionAndFirstInstructionOrderingHijack`
  4. `SG-V26-004` (`CRITICAL`, `CWE-284`): `RemainingAccountsSliceSubstitutionMissingDeduplicationAndOwnerCheck`
  5. `SG-V26-005` (`HIGH`, `CWE-682`): `StakePoolVaultShareInflationFirstDepositorDustZeroShareRounding`
- **Offline Tests & Curated Self-Test**: `449/449` Cargo workspace tests PASS (`444` `solguard-core` + `5` `solguard-attest`), `216/216` curated self-test (`TP=114, TN=102, FP=0, FN=0`, `100.00%` precision/recall), `5/5` `@solguard/verify` TS/ESM tests (`0` npm runtime dependencies) across **`103/103` `140`-byte `SGATTEST` vectors** (`v1.2..v2.6`), `22/22` `action.yml` adversarial bash negatives blocked `rc=2`, and clean dogfood scan on `crates/solguard-attest` (`0` findings, `772` LOC, `flags=0x01`, `rule_count=122`, `98ab4599a653388e8a08aa0aa57aa90eed2a6b2d08c2225e2e1091d170dac15b`).
- **Real 6-Repo Solana OSS Benchmark (`1,049 -> 708` prod `.rs`, `402,710` raw / `231,127` prod LOC, `0` crashes, `3.22s` prod wall)**:
  - Raw `1,505 -> 490` prod (`-67.44%` noise reduction; exact **`490 + 0 = 490`**, **`0` new Suite 26 FP** across all `6/6` flagship repos).
  - Machine-applicable OASIS SARIF 2.1.0 `results[].fixes[]`: **`266` fixes / `235` unified-diff hunks across `88` prod files** (`6/6` real GNU `patch --dry-run -p1 PASS`).
  - **8/8 Multi-File Suites (`Suites 19..26`) Real GNU `patch -p1` `5 -> 0` Finding Elimination**: `fixtures/v26_hooks_cnft_nonce_and_pool/vulnerable_v26_vault` (`5 -> 0`, `5` fixes[] / `5` hunks / `3` files, `c5281fac06f7376f899a1f87c7655a54355fa9a5c0c8a6650f2559c16f974b3f`), `safe_v26_vault` `0` findings (`0` FP); native `--sarif-diff` PR gate `[0, 1, 0]`.
  - **Zero-Regression Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` caught (`0/11` `recommended/` FP); `solana-program/token-2022` `0` Suite 24/25/26 SPL-internal FP; `marinade-finance/liquid-staking-program` `0` Suite 14..26 FP.

---

## 2. Candid Real-OSS Triage & Explicit Honest Solana Devnet Disclosure

- **Suite 26 Real-OSS Zero-FP & Preserved Suite 25 Drift Triage (`drift-labs/protocol-v2 @13e8e9b8`, `0` Suite 26 FP, `claimed_zero_days = 0`)**:
  - Suite 26 introduces **`0` new false positives** across all 6 flagship Solana repositories (`490 + 0 = 490`).
  - Preserved `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) remains transparently classified as `INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER` (`claimed_zero_day = false`): the inline scaling helper performs unchecked exponent scaling while Drift enforces staleness/confidence guardrails in its upstream `OracleGuardRails` caller layer.
- **Preserved Token-2022 Triage (`solana-program/token-2022 @23050008` & `orca-so/whirlpools @044d0828`)**:
  - `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) remains transparently classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day = false`).
  - All `490` real-OSS findings across mature audited Solana repositories are documented transparently as **heuristic static audit candidates** for protocol-context developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`).
- **Honest Solana Devnet Disclosure**:
  - `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`.
  - Prepared ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (public Devnet RPC `requestAirdrop` returned HTTP 410 Gone; awaiting free Devnet SOL faucet funding prior to live program deployment).

---

## 3. Pinned Publication Artifacts & Strict-CSP Security Guarantees

- **Strict-CSP GitHub Pages Workbench (`docs/`)**: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none';` -- `0` CDNs, `0` inline `<script>`/`<style>`/`style=`/`on*=`, `0` `innerHTML`, `0` console/page/request/external errors under Playwright E2E, `75`-class Diff Lab, `122`-rule catalog, `103/103` browser WebCrypto `@solguard/verify` tamper lab.
- **Pinned Generated Assets (Bit-Exact `media/` == `docs/media/`)**:
  - `docs/data/v26_benchmark_and_vectors.json` -- `377,264 B`, SHA-256 `8c0564067effed5942b569352bc65eae98e705774edfc5a8b8cc138640671fa0`
  - `media/fig1_solguard_v26_6repo_suite26_and_fixes_300dpi.png` -- `3600x2100 @ 300 DPI` (`pHYs 11811x11811 px/m`), `925,896 B`, SHA-256 `6b06ce0f4d6ec47f0e323c01e75207b6da60984c0f04fc2750a9296ba331f65b` (`6b06ce0f...`)
  - `media/fig2_solguard_v26_triage_8suite_5to0_and_103vectors_300dpi.png` -- `3600x2100 @ 300 DPI` (`pHYs 11811x11811 px/m`), `965,337 B`, SHA-256 `30c508a6a59669638485ca709d5f8b44f8d2a4d038c3da35ed3bd88696d16cf3` (`30c508a6...`)
  - `deck/solguard_v26_colosseum_accelerator_deck.pdf` -- `10` slides (`1440x810 pt`, `0` embedded rasters across raw + Flate streams + `pdfimages -list`, `5/5` clickable `/URI` links), `294,300 B`, SHA-256 `e9ca7d7d71354f3d79df370be68373ad39a9a635e6d48b2705ec712097ea8581` (`e9ca7d7d...`)

---

## 4. Offline Clean-Room Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/build_v26_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v26_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p 'test_*.py' -v
python3 -O -B -W error scripts/playwright_e2e_v26_pages.py
```

*Zero overlay collisions with SolGuard Core (`v2.4`/`v2.5`/`v2.6`), Video overlays (`v2.3`/`v2.4`/`v2.5`), or prior non-`docs/` Pages overlays (`v2.3`/`v2.4`/`v2.5`). When deploying onto the live GitHub repository alongside Core `v2.6`, copy `SHA256SUMS.txt` as `SHA256SUMS_V26_PAGES.txt` so Core's root `SHA256SUMS.txt` remains untouched.*
