# SolGuard CLI v2.3.0 -- Real 6-Repo Solana OSS Benchmark & Suite 23 Verification Report

- **Release**: `SolGuard-CLI v2.3.0` (`107` Rules / `23` Suites -- advancing `102 -> 107` atop live `v2.2.0` commit `2cc4d167dac9adf5b50ad4e03a04e6e7103b5648`)
- **Zero-Dependency Guarantees**: `0` external Rust crates (`Cargo.lock` contains only `solguard-attest` and `solguard-core`), `#![forbid(unsafe_code)]`, `0` warnings under `RUSTFLAGS="-D warnings"`, `0` npm runtime dependencies in `@solguard/verify v2.3.0`.
- **Offline Unit Tests & Curated Self-Test**: `397 / 397` Cargo unit tests PASS (`392` `solguard-core` + `5` `solguard-attest`), `186 / 186` self-test corpus (`TP=99, TN=87, FP=0, FN=0`, `precision_bps=10000`, `recall_bps=10000`, `0` cross-contamination across all `176/176` inherited v2.2 fixtures; `sarif_sha256=f4db9985a7305a69bbd1df6e2199f58f09ff9a2fd2273269276cafa4ef474d9b`, `corpus_benchmark_sha256=2daa9203214abd69660be05b4c55155cce48bf5615364d04b820a9a8da219797`).
- **Machine-Readable Data**: [`benchmarks/real_oss_6repo_benchmark_v23.json`](benchmarks/real_oss_6repo_benchmark_v23.json)
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed=false`, `live_mainnet_program_deployed=false`, prepared ephemeral deployer `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, `fabricated_tx_hashes=0`, demo video `https://youtu.be/Y7F8NCtf-t8`.

---

## 1. Suite 23 Canonical Rules (`SG-V23-001..005`)

| Rule ID | Canonical Name | Severity | CWE | Auto-Fix (`results[].fixes[]` & `--emit-patch`) |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V23-001` | `UnvalidatedCpiReturnDataProgramIdSpoofing` | `CRITICAL` | `CWE-345` | Inserts `require_keys_eq!(*ret_pid, expected_callee_id)` immediately after CPI return-data retrieval |
| `SG-V23-002` | `AddressLookupTableMutableAuthorityOrDeactivationSpoof` | `CRITICAL` | `CWE-345` | Inserts `meta.authority.is_none() && meta.deactivation_slot == u64::MAX` + `require_keys_eq!(lookup.account_key, expected_alt_key)` |
| `SG-V23-003` | `DurableNonceAdvanceOrderingOrAuthorityBypass` | `HIGH` | `CWE-362` | Inserts `system_program::ID` owner check, `nonce_authority.is_signer`, `nonce_data.authority` key pin, and `load_current_index_checked(ix_sysvar)? == 0` |
| `SG-V23-004` | `Token2022TransferHookReentrancyOrExtraAccountMetaSpoof` | `CRITICAL` | `CWE-841` | Inserts `reentrancy_guard` lock and canonical `get_extra_account_metas_address` PDA verification before Token-2022 `TransferHookInstruction::Execute` / `execute_transfer_hook_cpi` |
| `SG-V23-005` | `AnchorInitIfNeededRevivalOrDustSeedingDos` | `HIGH` | `CWE-665` | Inserts `has_one = authority` and `!is_closed` revival/dust guard on shared non-user-seeded Anchor `init_if_needed` accounts |

---

## 2. Real `6`-Repo Solana OSS Benchmark Results (`0` Crashes, `4.05 s` Total Prod Wall)

All `6` pinned repositories (`1,049` discovered `.rs` files -> `708` production `.rs` files / `231,127` prod LOC after `--exclude-tests`) were scanned in an unprivileged read-only network-isolated Linux sandbox (UID 65534), with clones deleted immediately after scan:

| Repository | Pinned Commit | Files (Disc -> Prod) | Prod LOC | Raw Findings | Prod Findings | Noise Reduction | Suite 23 Delta | SARIF `fixes[]` / Hunks / Files | `patch --dry-run -p1` | Prod Wall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `coral-xyz/sealevel-attacks` | `24555d04` | `35 -> 35` | `1,134` | `16` | `16` (`11/11`, `0/11` rec FP) | `0.00%` | `+0` | `7` / `7` / `7` | `PASS` | `71.75 ms` |
| `orca-so/whirlpools` | `044d0828` | `383 -> 165` | `52,132` | `969` | `75` | `-92.26%` | `+0` | `35` / `30` / `13` | `PASS` | `678.57 ms` |
| `solana-program/token-2022` | `23050008` | `215 -> 165` | `55,566` | `153` | `67` | `-56.21%` | `+1` | `37` / `36` / `11` | `PASS` | `959.81 ms` |
| `drift-labs/protocol-v2` | `13e8e9b8` | `187 -> 137` | `77,140` | `172` | `166` | `-3.49%` | `+0` | `91` / `86` / `14` | `PASS` | `1,629.95 ms` |
| `kamino-finance/klend` | `412225a7` | `177 -> 154` | `37,259` | `132` | `130` | `-1.52%` | `+0` | `67` / `50` / `26` | `PASS` | `528.95 ms` |
| `marinade-finance/liquid-staking-program` | `ee498aa5` | `52 -> 52` | `7,896` | `28` | `28` | `0.00%` | `+0` | `21` / `21` / `15` | `PASS` | `180.03 ms` |
| **Total (`6` Repos)** | **Pinned** | **`1,049 -> 708`** | **`231,127`** | **`1,470`** | **`482` (`481 + 1 = 482`)** | **`-67.21%`** | **`+1`** | **`258` / `230` / `86`** | **`6 / 6 PASS`** | **`4,049.06 ms`** |

- **Exact Additive Delta vs v2.2.0**: `481` (`v2.2.0` prod) + `1` (`Suite 23` prod) = **`482`** exact (`0` regressions on Suites `1..22`).
- **Zero False-Positive Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` recall with **`0/11` `recommended/` FP**; `marinade-finance/liquid-staking-program` **`0` Suite 14..23 FP**.
- **Dogfood Self-Scan (`crates/solguard-attest`)**: `1` file, `772` LOC, **`0` findings**, `rule_count=107`, `flags=0x01` (`clean_critical_gate_passed=true`), `state_sha256=e99291e0f235f0cc241144f32fc04611fc0082407247fa4a40cdfc4186da2077`.

---

## 3. Suite 23 Real OSS Static Audit Candidates (`1` Exact Hit)

1. `solana-program/token-2022` (`SG-V23-003` x1): `clients/rust-legacy/src/token.rs:639` (`add_transaction_instructions`) -- durable nonce instruction assembly invoking `advance_nonce_account` inside a legacy Rust client helper without on-chain instruction-0 / authority signer assertions.

> **Candid Audit Triage Note**: The Suite 23 hit on `solana-program/token-2022` (`clients/rust-legacy/src/token.rs:639`) and prior Suite 1..22 hits on mature, third-party audited Solana repositories (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring protocol-context developer triage (here, a client-side transaction builder rather than an on-chain SBF entrypoint) -- **not claimed zero-day vulnerabilities**.

---

## 4. End-to-End Real GNU `patch -p1` (`5 -> 0`), `--sarif-diff` PR Gate & `82/82` `SGATTEST` Vectors

- **Suites 19, 20, 21, 22 & 23 Multi-File Fixture Patch Elimination**:
  - `fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault`: **`5 -> 0`** (`5` SARIF `fixes[]`, `4` hunks across `3` files, `patch --dry-run -p1 PASS`, real `patch -p1 PASS`), `safe_v23_vault` **`0` findings** (`5` Suite 23 sites checked, `0` FP).
- **Semantic `--sarif-diff` PR Gate on Suite 23**: Legacy identical (`rc=0`), new Suite 23 regression (`rc=1`), full remediation (`rc=0`) -> exact `[0, 1, 0]`.
- **`@solguard/verify v2.3.0` (`82 / 82` `140`-Byte `SGATTEST` Vectors)**: `5/5` Node.js ESM/WebCrypto tests PASS across `75` historical (`v1.2..v2.2`) + `7` live `v2.3` (`rule_count=107`) vectors (`0` npm runtime dependencies).
