# SolGuard CLI v2.2.0 -- Real 6-Repo Solana OSS Benchmark & Suite 22 Verification Report

- **Release**: `SolGuard-CLI v2.2.0` (`102` Rules / `22` Suites -- crossing the `100+` Rules Milestone)
- **Zero-Dependency Guarantees**: `0` external Rust crates (`Cargo.lock` contains only `solguard-attest` and `solguard-core`), `#![forbid(unsafe_code)]`, `0` warnings under `RUSTFLAGS="-D warnings"`, `0` npm runtime dependencies in `@solguard/verify v2.2.0`.
- **Offline Unit Tests & Curated Self-Test**: `380 / 380` Cargo unit tests PASS (`375` `solguard-core` + `5` `solguard-attest`), `176 / 176` self-test corpus (`TP=94, TN=82, FP=0, FN=0`, `precision_bps=10000`, `recall_bps=10000`, `0` cross-contamination across all `166/166` inherited v2.1 fixtures; `sarif_sha256=ec3c22d1d49bfdf865c70932cb7e7cf4980d03dca1652e9dac99bc1bc986e0d0`, `corpus_benchmark_sha256=854f8a9d918b9397214f0b3ff784276f2f22393e5faf84376e4c73ebc1533e00`).
- **Machine-Readable Data**: [`benchmarks/real_oss_6repo_benchmark_v22.json`](benchmarks/real_oss_6repo_benchmark_v22.json)
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed=false`, `live_mainnet_program_deployed=false`, prepared ephemeral deployer `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, `fabricated_tx_hashes=0`, demo video `https://youtu.be/Y7F8NCtf-t8`.

---

## 1. Suite 22 Canonical Rules (`SG-V22-001..005`)

| Rule ID | Canonical Name | Severity | CWE | Auto-Fix (`results[].fixes[]` & `--emit-patch`) |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V22-001` | `SysvarInstructionsCheckedLoaderSpoofingAndStackBypass` | `CRITICAL` | `CWE-345` | Inserts `get_stack_height() == TRANSACTION_LEVEL_STACK_HEIGHT` + `load_current_index_checked` (+ `require_keys_eq!(ix.program_id, ...)` when absent) |
| `SG-V22-002` | `FlashLoanVaultBalanceOrExchangeRateInvariantBypass` | `CRITICAL` | `CWE-682` | Inserts `require!(balance_after >= balance_before.checked_add(flash_fee)...)` before lock release |
| `SG-V22-003` | `UncheckedLamportSubtractionRentExemptionViolation` | `HIGH` | `CWE-682` | Replaces raw lamport `-=` with `Rent::get()?.minimum_balance(...)` + `checked_sub` + `sub_lamports` |
| `SG-V22-004` | `UnboundedAccountReallocOrDynamicVecDeserializationDos` | `HIGH` | `CWE-770` | Inserts `MAX_PERMITTED_DATA_INCREASE` (`10_240` bytes) / `MAX_ENTRIES` bound guard |
| `SG-V22-005` | `ClockTimestampOrSlotDriftArithmeticAndZeroDurationBypass` | `HIGH` | `CWE-682` | Guards `end_ts > start_ts && now >= start_ts` and replaces unchecked duration/timestamp ops with `checked_sub`/`checked_add`/`checked_div` |

---

## 2. Real `6`-Repo Solana OSS Benchmark Results (`0` Crashes, `4.83 s` Total Prod Wall)

All `6` pinned repositories (`1,049` discovered `.rs` files -> `708` production `.rs` files / `231,127` prod LOC after `--exclude-tests`) were scanned in an unprivileged read-only network-isolated Linux sandbox (UID 65534), with clones deleted immediately after scan:

| Repository | Pinned Commit | Files (Disc -> Prod) | Prod LOC | Raw Findings | Prod Findings | Noise Reduction | Suite 22 Delta | SARIF `fixes[]` / Hunks / Files | `patch --dry-run -p1` | Prod Wall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `coral-xyz/sealevel-attacks` | `24555d04` | `35 -> 35` | `1,134` | `16` | `16` (`11/11`, `0/11` rec FP) | `0.00%` | `+0` | `7` / `7` / `7` | `PASS` | `92.69 ms` |
| `orca-so/whirlpools` | `044d0828` | `383 -> 165` | `52,132` | `969` | `75` | `-92.26%` | `+2` | `35` / `30` / `13` | `PASS` | `529.26 ms` |
| `solana-program/token-2022` | `23050008` | `215 -> 165` | `55,566` | `151` | `66` | `-56.29%` | `+3` | `36` / `35` / `11` | `PASS` | `1,135.12 ms` |
| `drift-labs/protocol-v2` | `13e8e9b8` | `187 -> 137` | `77,140` | `172` | `166` | `-3.49%` | `+7` | `91` / `86` / `14` | `PASS` | `1,840.03 ms` |
| `kamino-finance/klend` | `412225a7` | `177 -> 154` | `37,259` | `132` | `130` | `-1.52%` | `+3` | `67` / `50` / `26` | `PASS` | `1,095.52 ms` |
| `marinade-finance/liquid-staking-program` | `ee498aa5` | `52 -> 52` | `7,896` | `28` | `28` | `0.00%` | `+0` | `21` / `21` / `15` | `PASS` | `137.93 ms` |
| **Total (`6` Repos)** | **Pinned** | **`1,049 -> 708`** | **`231,127`** | **`1,468`** | **`481` (`466 + 15 = 481`)** | **`-67.23%`** | **`+15`** | **`257` / `229` / `86`** | **`6 / 6 PASS`** | **`4,830.55 ms`** |

- **Exact Additive Delta vs v2.1.0**: `466` (`v2.1.0` prod) + `15` (`Suite 22` prod) = **`481`** exact (`0` regressions on Suites `1..21`).
- **Zero False-Positive Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` recall with **`0/11` `recommended/` FP**; `marinade-finance/liquid-staking-program` **`0` Suite 14..22 FP**.
- **Dogfood Self-Scan (`crates/solguard-attest`)**: `1` file, `772` LOC, **`0` findings**, `rule_count=102`, `flags=0x01` (`clean_critical_gate_passed=true`), `state_sha256=4ba37a97781b09520a598d1e1161b5503e97d3f261de78d7b302f8281f37cf7a`.

---

## 3. Suite 22 Real OSS Static Audit Candidates (`15` Exact Hits)

1. `orca-so/whirlpools` (`SG-V22-003` x2): `programs/whirlpool/src/manager/tick_array_manager.rs:178` (`transfer_rent_to_tick_array`) and `:195` (`transfer_rent_to_position`).
2. `solana-program/token-2022` (`SG-V22-004` x3): `clients/cli/src/command.rs:4308` (`command_withdraw_withheld_tokens`), `:4516` (`command_withdraw_withheld_confidential_tokens`), and `clients/rust-legacy/src/token.rs:922` (`create_auxiliary_token_account_with_extension_space`).
3. `drift-labs/protocol-v2` (`SG-V22-001` x6, `SG-V22-004` x1): `programs/drift/src/instructions/if_staker.rs:490`, `keeper.rs:724`, `keeper.rs:1701`, `lp_admin.rs:714`, `user.rs:3935`, `validation/sig_verification.rs:202`, and `state/fulfillment_params/openbook_v2.rs:295`.
4. `kamino-finance/klend` (`SG-V22-002` x2, `SG-V22-001` x1): `libs/klend-interface/src/instructions/flash.rs:80` (`flash_repay_reserve_liquidity`), `programs/klend/src/lending_market/lending_checks.rs:440` (`flash_repay_reserve_liquidity_checks`), and `programs/klend/src/lending_market/ix_utils.rs:142` (`load_instruction_at`).

> **Candid Audit Triage Note**: All `15` Suite 22 hits on mature, third-party audited Solana repositories (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`) are **heuristic static audit candidates** requiring protocol-context developer triage -- **not claimed zero-day vulnerabilities**.

---

## 4. End-to-End Real GNU `patch -p1` (`5 -> 0`), `--sarif-diff` PR Gate & `75/75` `SGATTEST` Vectors

- **Suites 19, 20, 21 & 22 Multi-File Fixture Patch Elimination**:
  - `fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault`: **`5 -> 0`** (`5` SARIF `fixes[]`, `3` hunks across `3` files, `patch --dry-run -p1 PASS`, real `patch -p1 PASS`), `safe_v22_vault` **`0` findings** (`5` Suite 22 sites checked, `0` FP).
- **Semantic `--sarif-diff` PR Gate on Suite 22**: Legacy identical (`rc=0`), new Suite 22 regression (`rc=1`), full remediation (`rc=0`) -> exact `[0, 1, 0]`.
- **`@solguard/verify v2.2.0` (`75 / 75` `140`-Byte `SGATTEST` Vectors)**: `5/5` Node.js ESM/WebCrypto tests PASS across `68` historical (`v1.2..v2.1`) + `7` live `v2.2` (`rule_count=102`) vectors (`0` npm runtime dependencies).
