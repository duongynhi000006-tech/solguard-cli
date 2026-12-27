# SolGuard CLI v3.0.0 -- Strict-CSP GitHub Pages Workbench, 10-Slide Pure-Vector Deck & 300-DPI Figures

- **Project**: Colosseum Eternal Hackathon (`Project #18310`, `https://colosseum.com/arena/projects/solguard-cli`)
- **Author**: Nguyen Quang Huy (`Apache-2.0`, `LICENSE` SHA-256 `df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df`)
- **Exact Git Release State**: GitHub `main` HEAD is **LIVE** at `5033c885cdb7b27ca97ac81c04a571ec1b0319b2` (`5033c885` -- `SolGuard CLI v3.0.0` Core `142` Rules / `30` Suites -- `140+` Rules Milestone! / `517/517` Rust Tests) + **LIVE** `v2.8.0` Pages/Deck at `8a5328ec60cab0bac8d9f548cab3bb1626eab665` (`8a5328ec`, `HTTP 200`); this **`v3.0.0` Pages/Deck overlay** is offline-verified and staged pending dual-gate promotion to bring GitHub Pages into **`1:1` parity** with LIVE `v3.0.0` Core (`https://github.com/duongynhi000006-tech/solguard-cli`).
- **Live Pages URL**: `https://duongynhi000006-tech.github.io/solguard-cli/`
- **Live Unlisted Judge Videos**:
  - Product Demo (150s): `https://youtu.be/Y7F8NCtf-t8`
  - Founder Pitch (115s): `https://youtu.be/-sfSrBUHJcA`
- **Upstream v3.0.0 Core Telemetry Anchor**: `benchmarks/real_oss_6repo_benchmark_v30.json` (`982a24916e2ad43c19721236743eecf4f3ad8b2aeee4185f98902f2f018db4e3`, `SHA256SUMS.txt` `bd184b01748edf91a66c666b1e00c29ebcbbeb43ef778dc5a1f9777eb1a7e11b`)

---

## 1. Verified SolGuard CLI v3.0.0 Engineering Metrics (100% Data-Driven)

- **Compiled Pure-Rust Security Engine (`140+` Rules Milestone!)**: `142` rules across `30` analyzer suites (`0` external crates, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"`), advancing `137 -> 142` with **Suite 30 (`SG-V30-001..005`, `RESTAKING_CCTP_WSOL_ACL_FUTARCHY`)**:
  1. `SG-V30-001` (`CRITICAL`, `CWE-284`): `JitoRestakingNcnSlashingAndVaultUnbondingBypass`
  2. `SG-V30-002` (`CRITICAL`, `CWE-345`): `CctpHyperlaneDomainReplayAndNonceBitmapBypass`
  3. `SG-V30-003` (`HIGH`, `CWE-682`): `WsolSyncNativeUnwrapLamportSweepAndPhantomBalanceDrain`
  4. `SG-V30-004` (`CRITICAL`, `CWE-285`): `Srfc37TokenAclFreezeListAndSanctionsRedemptionBypass`
  5. `SG-V30-005` (`HIGH`, `CWE-345`): `MetaDaoFutarchyConditionalMarketTwapAndProposalBypass`
- **Offline Tests & Curated Self-Test**: **`517/517` Cargo workspace tests PASS** (`512` `solguard-core` + `5` `solguard-attest`), `256/256` curated self-test (`TP=134, TN=122, FP=0, FN=0`, `100.00%` precision/recall), `5/5` `@solguard/verify` TS/ESM tests (`0` npm runtime dependencies) across **`131/131` `140`-byte `SGATTEST` vectors** (`v1.2..v3.0`), `22/22` `action.yml` adversarial bash negatives blocked `rc=2`, and clean dogfood scan on `crates/solguard-attest` (`0` findings, `772` LOC, `flags=0x01`, `rule_count=142`, `c875827f94bbf84dd4e32858229ae41a808639750d615ce909c68e849ac6752f`).
- **Real 6-Repo Solana OSS Benchmark (`1,049 -> 708` prod `.rs`, `402,710` raw / `231,127` prod LOC, `0` crashes, `3.93s` prod wall)**:
  - Raw `1,505 -> 490` prod (`-67.44%` noise reduction; exact **`490 + 0 = 490`**, **`0` new Suite 30 FP** across all `6/6` flagship repos).
  - Machine-applicable OASIS SARIF 2.1.0 `results[].fixes[]`: **`266` fixes / `235` unified-diff hunks across `88` prod files** (`6/6` real GNU `patch --dry-run -p1 PASS`).
  - **12/12 Multi-File Suites (`Suites 19..30`) Real GNU `patch -p1` `5 -> 0` Finding Elimination**: `fixtures/v30_restaking_cctp_wsol_acl_futarchy/vulnerable_v30_vault` (`5 -> 0`, `5` fixes[] / `5` hunks / `3` files, `cb1d7fe2498569875653aef561f14208aa0be17d669f771af0f82686d874fc3c`), `safe_v30_vault` `0` findings (`0` FP); native `--sarif-diff` PR gate `[0, 1, 0]`.
  - **Zero-Regression Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` caught (`0/11` `recommended/` FP); `solana-program/token-2022` `0` Suite `24..30` SPL-internal FP; `marinade-finance/liquid-staking-program` `0` Suite `14..30` FP.

---

## 2. Candid Real-OSS Triage & Explicit Honest Solana Devnet Disclosure

- **Suite 30 Real-OSS Zero-FP & Preserved Suite 25 Drift Triage (`drift-labs/protocol-v2 @13e8e9b8`, `0` Suite 30 FP, `claimed_zero_days = 0`)**:
  - Suite 30 introduces **`0` new false positives** across all 6 flagship Solana repositories (`490 + 0 = 490`, incl. `0` Kamino / Whirlpools / Token-2022 SPL-internal FP).
  - Preserved `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) remains transparently classified as `INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER` (`claimed_zero_day = false`): the inline scaling helper performs unchecked exponent scaling while Drift enforces staleness/confidence guardrails in its upstream `OracleGuardRails` caller layer.
- **Preserved Token-2022 Triage (`solana-program/token-2022 @23050008` & `orca-so/whirlpools @044d0828`)**:
  - `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) remains transparently classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day = false`).
  - All `490` real-OSS findings across mature audited Solana repositories are documented transparently as **heuristic static audit candidates** for protocol-context developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`).
- **Honest Solana Devnet Disclosure**:
  - `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, `claimed_zero_days = 0`, `fabricated_tx_hashes = 0`.
  - Prepared ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (public Devnet RPC `requestAirdrop` returned HTTP 410 Gone; awaiting free Devnet SOL faucet funding prior to live program deployment).

---

## 3. Pinned Publication Artifacts & Strict-CSP Security Guarantees

- **Strict-CSP GitHub Pages Workbench (`docs/`)**: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none';` -- `0` CDNs, `0` inline `<script>`/`<style>`/`style=`/`on*=`, `0` `innerHTML`, `0` console/page/request/external errors under Playwright E2E, `95`-class Diff Lab, `142`-rule catalog, `131/131` browser WebCrypto `@solguard/verify` tamper lab.
- **Pinned Generated Assets (Bit-Exact `media/` == `docs/media/`)**:
  - `docs/data/v30_benchmark_and_vectors.json` -- `463,646 B`, SHA-256 `d729c073685c911d8b2e4a156221e06aae780c113c4ebb431819c9232c573820`
  - `media/fig1_solguard_v30_6repo_suite30_and_fixes_300dpi.png` -- `3600x2100 @ 300 DPI` (`pHYs 11811x11811 px/m`), `930,187 B`, SHA-256 `d7fb9ac07721e98205fba1ba92c6ed3a71932afc3cccd5d968dd9cae77d0533a` (`d7fb9ac0...`)
  - `media/fig2_solguard_v30_triage_12suite_5to0_and_131vectors_300dpi.png` -- `3600x2100 @ 300 DPI` (`pHYs 11811x11811 px/m`), `979,203 B`, SHA-256 `6594ba0d6cfabb83a580b4eee200060602048d632bc41896a4e1c7b9b36e8943` (`6594ba0d...`)
  - `deck/solguard_v30_colosseum_accelerator_deck.pdf` -- `10` slides (`1440x810 pt`, `0` embedded rasters across raw + Flate streams + `pdfimages -list`, `5/5` clickable `/URI` links), `309,722 B`, SHA-256 `1d8290fd2730861b30f6aa3cfab9cea6f9e707b0b48cd4db1831948b62c45047` (`1d8290fd...`)

---

## 4. Offline Clean-Room Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/build_v30_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v30_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p 'test_*.py' -v
python3 -O -B -W error scripts/playwright_e2e_v30_pages.py
```

*Zero overlay collisions with SolGuard Core (`v2.4`..`v3.0`), Video overlays (`v2.3`..`v2.9`), or prior non-`docs/` Pages overlays (`v2.3`..`v2.9`). When deploying onto the live GitHub repository alongside `v3.0.0` Core, copy `SHA256SUMS.txt` as `SHA256SUMS_V30_PAGES.txt` so Core's root `SHA256SUMS.txt` remains untouched.*
