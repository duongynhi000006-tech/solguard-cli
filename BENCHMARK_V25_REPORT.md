# SolGuard CLI v2.5.0 -- Real 6-Repo Solana OSS Benchmark & Suite 25 BPF/ALT/Oracle/Jito-MEV/Bytemuck Report

- **Release**: `SolGuard-CLI v2.5.0` (`117` Rules / `25` Suites -- advancing `112 -> 117` atop live `v2.4.0` commit `78c81ae238578ded47dc0c04b0803d80064e1ad8`)
- **Zero-Dependency Guarantees**: `0` external Rust crates (`Cargo.lock` contains only `solguard-attest` and `solguard-core`), `#![forbid(unsafe_code)]`, `0` warnings under `RUSTFLAGS="-D warnings"`, `0` npm runtime dependencies in `@solguard/verify v2.5.0`.
- **Offline Unit Tests & Curated Self-Test**: `432 / 432` Cargo unit tests PASS (`427` `solguard-core` + `5` `solguard-attest`), `206 / 206` self-test corpus (`TP=109, TN=97, FP=0, FN=0`, `precision_bps=10000`, `recall_bps=10000`, `0` cross-contamination across all `196/196` inherited v2.4 fixtures; `sarif_sha256=5165ffd113287f812330181053604c2aaff9b549dd483ed031560c5a5761e978`, `corpus_benchmark_sha256=57eb16f3f94d077d46b6706960c420f147386dfb68b58ab1a624a5f634361675`).
- **Machine-Readable Data**: [`benchmarks/real_oss_6repo_benchmark_v25.json`](benchmarks/real_oss_6repo_benchmark_v25.json)
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed=false`, `live_mainnet_program_deployed=false`, `claimed_zero_days=0`, prepared ephemeral deployer `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, `fabricated_tx_hashes=0`, demo video `https://youtu.be/Y7F8NCtf-t8`.

---

## 1. Suite 25 Canonical Rules (`SG-V25-001..005`: BPF Loader v3, ALT Stale-Index Swap, Oracle Neg-Expo/Conf, DEX/Jito MEV & Bytemuck Zero-Copy Realloc)

| Rule ID | Canonical Name | Severity | CWE | Auto-Fix (`results[].fixes[]` & `--emit-patch`) |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V25-001` | `BpfLoaderV3ProgramDataAuthorityRetentionAndCpiTargetSubstitution` | `CRITICAL` | `CWE-284` | Inserts `target_program.executable && *loader_v3_data.owner == LOADER_V3_ID` and `loader_v3_authority.is_none()` before BPF Loader v3 upgradeable CPI dispatch |
| `SG-V25-002` | `AltUntrustedAuthorityAndStaleIndexCpiAccountSwapBypass` | `CRITICAL` | `CWE-345` | Inserts `alt_meta.authority.is_none() && clock.slot > alt_meta.last_extended_slot && alt_meta.deactivation_slot == u64::MAX` and `require_keys_eq!(resolved_key, expected_cpi_account)` around ALT index resolution |
| `SG-V25-003` | `OracleStalenessNegativeExponentOverflowAndConfidenceRatioCheck` | `CRITICAL` | `CWE-682` | Inserts `MIN_ORACLE_EXPO`, proportional `conf / price <= MAX_CONF_BPS`, `MAX_ORACLE_AGE` staleness checks, and rewrites unchecked `10u64.pow(` to `10u64.checked_pow(...).ok_or(ProgramError::ArithmeticOverflow)?` |
| `SG-V25-004` | `DexSwapZeroMinOutMissingDeadlineAndJitoBundleTipSandwich` | `HIGH` | `CWE-362` | Inserts `min_amount_out > 0 && clock.unix_timestamp <= deadline_ts && jito_tip_lamports <= MAX_JITO_TIP_LAMPORTS` before swap/liquidation and `amount_out >= min_amount_out` after |
| `SG-V25-005` | `BytemuckZeroCopyPdaReallocTruncationAndMissingRentTopup` | `HIGH` | `CWE-787` | Inserts `new_len <= MAX_ZERO_COPY_BYTES && new_len % core::mem::size_of::<u64>() == 0` and `Rent::get()?.minimum_balance(new_len)` rent-deficit top-up check before zero-copy resize |

---

## 2. Real `6`-Repo Solana OSS Benchmark Results (`0` Crashes, `4.35 s` Total Prod Wall)

All `6` pinned repositories (`1,049` discovered `.rs` files -> `708` production `.rs` files / `231,127` prod LOC after `--exclude-tests`) were scanned in an unprivileged read-only network-isolated Linux sandbox (UID 65534), with clones deleted immediately after scan:

| Repository | Pinned Commit | Files (Disc -> Prod) | Prod LOC | Raw Findings | Prod Findings | Noise Reduction | Suite 25 Delta | SARIF `fixes[]` / Hunks / Files | `patch --dry-run -p1` | Prod Wall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `coral-xyz/sealevel-attacks` | `24555d04` | `35 -> 35` | `1,134` | `16` | `16` (`11/11`, `0/11` rec FP) | `0.00%` | `+0` | `7` / `7` / `7` | `PASS` | `40.35 ms` |
| `orca-so/whirlpools` | `044d0828` | `383 -> 165` | `52,132` | `976` | `82` | `-91.60%` | `+0` | `42` / `35` / `15` | `PASS` | `903.61 ms` |
| `solana-program/token-2022` | `23050008` | `215 -> 165` | `55,566` | `153` | `67` | `-56.21%` | `+0` | `37` / `36` / `11` | `PASS` | `731.50 ms` |
| `drift-labs/protocol-v2` | `13e8e9b8` | `187 -> 137` | `77,140` | `200` | `167` | `-16.50%` | `+1` | `92` / `86` / `14` | `PASS` | `1,651.36 ms` |
| `kamino-finance/klend` | `412225a7` | `177 -> 154` | `37,259` | `132` | `130` | `-1.52%` | `+0` | `67` / `50` / `26` | `PASS` | `829.57 ms` |
| `marinade-finance/liquid-staking-program` | `ee498aa5` | `52 -> 52` | `7,896` | `28` | `28` | `0.00%` | `+0` | `21` / `21` / `15` | `PASS` | `195.56 ms` |
| **Total (`6` Repos)** | **Pinned** | **`1,049 -> 708`** | **`231,127`** | **`1,505`** | **`490` (`489 + 1 = 490`)** | **`-67.44%`** | **`+1`** | **`266` / `235` / `88`** | **`6 / 6 PASS`** | **`4,351.95 ms`** |

- **Exact Additive Delta vs v2.4.0**: `489` (`v2.4.0` prod) + `1` (`Suite 25` prod on `drift-labs/protocol-v2`) = **`490`** exact (`0` regressions on Suites `1..24`).
- **Zero False-Positive Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` recall with **`0/11` `recommended/` FP**; `solana-program/token-2022` **`0` Suite 24/25 SPL-internal FP**; `marinade-finance/liquid-staking-program` **`0` Suite 14..25 FP**.
- **Dogfood Self-Scan (`crates/solguard-attest`)**: `1` file, `772` LOC, **`0` findings**, `rule_count=117`, `flags=0x01` (`clean_critical_gate_passed=true`), `state_sha256=44fe47d4bd568f2aa62abc21d8f61c4faf9bcc7774403737879295dc40190d5e`.

---

## 3. Suite 25 Real-OSS Triage (`drift-labs/protocol-v2` & Preserved Token-2022 Triage)

### A. `drift-labs/protocol-v2 @13e8e9b8` Suite 25 Candidate (`1` Exact Hit, `claimed_zero_days = 0`)
1. `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) -- Pyth negative-exponent scaling helper invoking unchecked exponent scaling inside `get_pyth_price` while Drift enforces staleness/confidence guardrails in its upstream `OracleGuardRails` caller layer. Classification: `INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER` (`claimed_zero_day=false`).

### B. Preserved Token-2022 Deep Real-OSS Triage (`solana-program/token-2022 @23050008` & `orca-so/whirlpools @044d0828`)
- `solana-program/token-2022`: `67` prod candidates (`0` Suite 24/25 SPL-internal FP); `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) remains transparently classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day=false`).
- `orca-so/whirlpools`: `82` prod candidates (`7` preserved Suite 24 custom Pinocchio/v2 TLV & position mint close authority candidates, `0` Suite 25 hits).

> **Candid Audit Triage Note**: All Suite 1..25 hits on mature, third-party audited Solana repositories (`Drift v2`, `Whirlpools`, `Token-2022`, `Kamino klend`, `Marinade`) -- including `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` (`SG-V25-003`) and `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003`) -- are **heuristic static audit candidates** highlighting high-risk on-chain surfaces for protocol-context developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`).

---

## 4. End-to-End Real GNU `patch -p1` (`5 -> 0` Across `7/7` Suites), `--sarif-diff` PR Gate & `96/96` `SGATTEST` Vectors

- **Suites 19, 20, 21, 22, 23, 24 & 25 Multi-File Fixture Patch Elimination (`7 / 7` Suites Verified `5 -> 0`)**:
  - `fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v24_token2022_deep_triage/vulnerable_v24_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v25_bpf_alt_oracle_and_mev/vulnerable_v25_vault`: **`5 -> 0`** (`5` SARIF `fixes[]`, `5` hunks across `3` files, `patch_sha256=f01482e18fd2c8621e0bf5fdcb228a689b77a1819169aff6071615191e9bfb60`, `patch --dry-run -p1 PASS`, real `patch -p1 PASS`), `safe_v25_vault` **`0` findings** (`5` Suite 25 sites checked, `0` FP).
- **Semantic `--sarif-diff` PR Gate on Suite 25**: Legacy identical (`rc=0`), new Suite 25 regression (`rc=1`), full remediation (`rc=0`) -> exact `[0, 1, 0]`.
- **`@solguard/verify v2.5.0` (`96 / 96` `140`-Byte `SGATTEST` Vectors)**: `5/5` Node.js ESM/WebCrypto tests PASS across `89` historical (`v1.2..v2.4`) + `7` live `v2.5` (`rule_count=117`) vectors (`0` npm runtime dependencies).
