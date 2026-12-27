# SolGuard CLI v2.9.0 -- Real 6-Repo Solana OSS Benchmark & Suite 29 On-Chain VRF Randomness, Session-Key Delegation, Meteora DLMM `BinArray`, Native `StakeAccount` & Permissionless Keeper/Crank Bounty Report

- **Release**: `SolGuard-CLI v2.9.0` (`137` Rules / `29` Suites -- advancing `132 -> 137` cumulatively atop `v2.8.0`; LIVE public GitHub `main` HEAD is `3bb82616` `3bb826169637595bbe764ee86a925dfc37678fa8` `v2.7.0` Core + Pages/Deck live; `v2.9.0` is staged pending clean-room sign-off)
- **Zero-Dependency Guarantees**: `0` external Rust crates (`Cargo.lock` contains only `solguard-attest` and `solguard-core`), `#![forbid(unsafe_code)]`, `0` warnings under `RUSTFLAGS="-D warnings"`, `0` npm runtime dependencies in `@solguard/verify v2.9.0`.
- **Offline Unit Tests & Curated Self-Test**: `500 / 500` Cargo unit tests PASS (`495` `solguard-core` + `5` `solguard-attest`), `246 / 246` self-test corpus (`TP=129, TN=117, FP=0, FN=0`, `precision_bps=10000`, `recall_bps=10000`, `0` cross-contamination across all `236/236` inherited v2.8 fixtures; `sarif_sha256=9ae4cf0e6622d974e5c1921487f6090bade26d15ea55d2b93918493b80fd6371`, `corpus_benchmark_sha256=1999fd4c22e20ab401acbd984d88e6ae01f54a7994e117bba91eb69c631c0b4d`).
- **Machine-Readable Data**: [`benchmarks/real_oss_6repo_benchmark_v29.json`](benchmarks/real_oss_6repo_benchmark_v29.json)
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed=false`, `live_mainnet_program_deployed=false`, `claimed_zero_days=0`, prepared ephemeral deployer `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, `fabricated_tx_hashes=0`, demo video `https://youtu.be/Y7F8NCtf-t8`.

---

## 1. Suite 29 Canonical Rules (`SG-V29-001..005`: On-Chain VRF Randomness Callback & Commit-Reveal, Ephemeral Session-Key Delegation Scope/Expiry/Spend-Cap, Meteora DLMM `BinArray` Active-Bin Alignment & Dedup, Native `StakeAccount` Authority/Lockup/Commission & Permissionless Keeper/Crank Bounty Griefing)

| Rule ID | Canonical Name | Severity | CWE | Auto-Fix (`results[].fixes[]` & `--emit-patch`) |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V29-001` | `VrfRandomnessCallbackAndCommitRevealBypass` | `CRITICAL` | `CWE-330` | Inserts `require_keys_eq!(*vrf_program.key, EXPECTED_VRF_PROGRAM_ID)`, `reveal_slot > commit_slot && vrf_status_settled && !vrf_request_consumed`, and `vrf_request_consumed = true` |
| `SG-V29-002` | `SessionKeyDelegationScopeExpiryAndSpendCapBypass` | `CRITICAL` | `CWE-284` | Inserts `require_keys_eq!(*session_token.key, expected_session_token_pda)`, `session_signer.is_signer && current_session_ts < session_valid_until && target_program_id == session_allowed_program`, and `session_spent.checked_add(spend_amount) <= max_session_cap` |
| `SG-V29-003` | `DlmmBinArrayActiveBinAlignmentAndDuplicateArrayBypass` | `HIGH` | `CWE-682` | Inserts `require_keys_eq!(*bin_array.key, expected_bin_array_pda)`, `BTreeSet` `seen_bin_arrays` dedup, `min_bin_id <= active_bin_id && active_bin_id <= max_bin_id`, and `u128` `checked_mul` with `bin_step_bps` |
| `SG-V29-004` | `NativeStakeAccountAuthorityAndLockupCustodianBypass` | `CRITICAL` | `CWE-284` | Inserts `require_keys_eq!(*native_stake_program.key, NATIVE_STAKE_PROGRAM_ID)` and `stake_withdrawer.is_signer && (stake_epoch >= lockup_epoch || lockup_custodian.is_signer) && validator_commission_pct <= MAX_VALIDATOR_COMMISSION_PCT` |
| `SG-V29-005` | `PermissionlessKeeperCrankBountyGriefingAndDoublePayoutBypass` | `HIGH` | `CWE-362` | Inserts `current_crank_slot >= next_crank_slot && !crank_epoch_executed && crank_bounty_lamports <= MAX_CRANK_BOUNTY_LAMPORTS && vault_reserve_after >= MIN_PROTOCOL_SOLVENCY_FLOOR` and `crank_epoch_executed = true` |

---

## 2. Real `6`-Repo Solana OSS Benchmark Results (`0` Crashes, `4.14 s` Total Prod Wall)

All `6` pinned repositories (`1,049` discovered `.rs` files -> `708` production `.rs` files / `231,127` prod LOC after `--exclude-tests`) were scanned in an unprivileged read-only network-isolated Linux sandbox (UID 65534), with clones deleted immediately after scan:

| Repository | Pinned Commit | Files (Disc -> Prod) | Prod LOC | Raw Findings | Prod Findings | Noise Reduction | Suite 29 Delta | SARIF `fixes[]` / Hunks / Files | `patch --dry-run -p1` | Prod Wall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `coral-xyz/sealevel-attacks` | `24555d04` | `35 -> 35` | `1,134` | `16` | `16` (`11/11`, `0/11` rec FP) | `0.00%` | `+0` | `7` / `7` / `7` | `PASS` | `91.75 ms` |
| `orca-so/whirlpools` | `044d0828` | `383 -> 165` | `52,132` | `976` | `82` | `-91.60%` | `+0` | `42` / `35` / `15` | `PASS` | `801.93 ms` |
| `solana-program/token-2022` | `23050008` | `215 -> 165` | `55,566` | `153` | `67` | `-56.21%` | `+0` | `37` / `36` / `11` | `PASS` | `582.31 ms` |
| `drift-labs/protocol-v2` | `13e8e9b8` | `187 -> 137` | `77,140` | `200` | `167` | `-16.50%` | `+0` | `92` / `86` / `14` | `PASS` | `2,065.25 ms` |
| `kamino-finance/klend` | `412225a7` | `177 -> 154` | `37,259` | `132` | `130` | `-1.52%` | `+0` | `67` / `50` / `26` | `PASS` | `511.43 ms` |
| `marinade-finance/liquid-staking-program` | `ee498aa5` | `52 -> 52` | `7,896` | `28` | `28` | `0.00%` | `+0` | `21` / `21` / `15` | `PASS` | `89.70 ms` |
| **Total (`6` Repos)** | **Pinned** | **`1,049 -> 708`** | **`231,127`** | **`1,505`** | **`490` (`490 + 0 = 490`)** | **`-67.44%`** | **`+0`** | **`266` / `235` / `88`** | **`6 / 6 PASS`** | **`4,142.37 ms`** |

- **Exact Zero-FP Delta vs v2.8.0**: `490` (`v2.8.0` prod) + `0` (`Suite 29` prod) = **`490`** exact (`0` regressions on Suites `1..28`, `0` Suite 29 false positives across `231,127` prod LOC of mature mainnet Solana protocols).
- **Zero False-Positive Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` recall with **`0/11` `recommended/` FP**; `solana-program/token-2022` **`0` Suite 24..29 SPL-internal FP**; `marinade-finance/liquid-staking-program` **`0` Suite 14..29 FP**.
- **Dogfood Self-Scan (`crates/solguard-attest`)**: `1` file, `772` LOC, **`0` findings**, `rule_count=137`, `flags=0x01` (`clean_critical_gate_passed=true`), `state_sha256=fb665d32bda0bcec9c300290e64b09e5599498582b3c368fa7f667adc3596fe3`.

---

## 3. Suite 29 & Preserved Real-OSS Triage (`drift-labs/protocol-v2`, `solana-program/token-2022`, `orca-so/whirlpools`, `marinade-finance/liquid-staking-program`, `kamino-finance/klend`)

- **Suite 29 Real-OSS Triage (`0` FP Across All `6/6` Repos, `claimed_zero_days = 0`)**: Across `solana-program/token-2022`, `marinade-finance/liquid-staking-program`, `kamino-finance/klend`, `drift-labs/protocol-v2`, `orca-so/whirlpools`, and `coral-xyz/sealevel-attacks`, Suite 29 emits `0` false positives on mature audited mainnet Solana code while catching `5/5` targeted modern Solana exploits (`SG-V29-001..005`) with `5 -> 0` real GNU `patch -p1` elimination.
- **Preserved Suite 25 Candidate (`drift-labs/protocol-v2 @13e8e9b8`, `claimed_zero_days = 0`)**: `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) -- Pyth negative-exponent scaling helper invoking unchecked exponent scaling inside `get_pyth_price` while Drift enforces staleness/confidence guardrails in its upstream `OracleGuardRails` caller layer (`INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER`, `claimed_zero_day=false`).
- **Preserved Token-2022 & Whirlpools Triage**: `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) remains transparently classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day=false`, `0` Suite 24..29 SPL-internal FP); `orca-so/whirlpools` preserves `7` Suite 24 custom Pinocchio/v2 TLV & position mint close authority candidates.

> **Candid Audit Triage Note**: All Suite 1..29 hits on mature, third-party audited Solana repositories (`Drift v2`, `Whirlpools`, `Token-2022`, `Kamino klend`, `Marinade`) -- including `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` (`SG-V25-003`) and `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003`) -- are **heuristic static audit candidates** highlighting high-risk on-chain surfaces for protocol-context developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`).

---

## 4. End-to-End Real GNU `patch -p1` (`5 -> 0` Across `11/11` Suites), `--sarif-diff` PR Gate & `124/124` `SGATTEST` Vectors

- **Suites 19..29 Multi-File Fixture Patch Elimination (`11 / 11` Suites Verified `5 -> 0`)**:
  - `fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v24_token2022_deep_triage/vulnerable_v24_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v25_bpf_alt_oracle_and_mev/vulnerable_v25_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v26_hooks_cnft_nonce_and_pool/vulnerable_v26_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v27_t22_guards_lending_gov_clmm_pnft/vulnerable_v27_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v28_passkey_multisig_airdrop_curve_zk/vulnerable_v28_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v29_vrf_session_dlmm_stake_crank/vulnerable_v29_vault`: **`5 -> 0`** (`5` SARIF `fixes[]`, `5` hunks across `3` files, `patch_sha256=315faad7924455fdea20450f8d32655097ef52f0f98b51fcd503c8153d98afbd`, `patch --dry-run -p1 PASS`, real `patch -p1 PASS`), `safe_v29_vault` **`0` findings** (`5` Suite 29 sites checked, `0` FP).
- **Semantic `--sarif-diff` PR Gate on Suite 29**: Legacy identical (`rc=0`), new Suite 29 regression (`rc=1`), full remediation (`rc=0`) -> exact `[0, 1, 0]`.
- **`@solguard/verify v2.9.0` (`124 / 124` `140`-Byte `SGATTEST` Vectors)**: `5/5` Node.js ESM/WebCrypto tests PASS across `117` historical (`v1.2..v2.8`) + `7` live `v2.9` (`rule_count=137`) vectors (`0` npm runtime dependencies).
