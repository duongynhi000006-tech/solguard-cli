# SolGuard CLI v2.6.0 -- Real 6-Repo Solana OSS Benchmark & Suite 26 Hooks / cNFT / Durable Nonce / `remaining_accounts` / Stake-Pool Report

- **Release**: `SolGuard-CLI v2.6.0` (`122` Rules / `26` Suites -- advancing `117 -> 122` atop sealed `v2.5.0`)
- **Zero-Dependency Guarantees**: `0` external Rust crates (`Cargo.lock` contains only `solguard-attest` and `solguard-core`), `#![forbid(unsafe_code)]`, `0` warnings under `RUSTFLAGS="-D warnings"`, `0` npm runtime dependencies in `@solguard/verify v2.6.0`.
- **Offline Unit Tests & Curated Self-Test**: `449 / 449` Cargo unit tests PASS (`444` `solguard-core` + `5` `solguard-attest`), `216 / 216` self-test corpus (`TP=114, TN=102, FP=0, FN=0`, `precision_bps=10000`, `recall_bps=10000`, `0` cross-contamination across all `206/206` inherited v2.5 fixtures; `sarif_sha256=c643d59e66df4f5eab0b66a0083c9eda4e000312273e523a045e88be73407f51`, `corpus_benchmark_sha256=0da2361c1db6e100a965aa2e447120ffaf4183719f0ce3de08b375e70798af14`).
- **Machine-Readable Data**: [`benchmarks/real_oss_6repo_benchmark_v26.json`](benchmarks/real_oss_6repo_benchmark_v26.json)
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed=false`, `live_mainnet_program_deployed=false`, `claimed_zero_days=0`, prepared ephemeral deployer `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, `fabricated_tx_hashes=0`, demo video `https://youtu.be/Y7F8NCtf-t8`.

---

## 1. Suite 26 Canonical Rules (`SG-V26-001..005`: Token-2022 Hook Confidential CPI, Bubblegum cNFT Merkle, Durable Nonce, `remaining_accounts` Slice Dedup & Stake-Pool Dust)

| Rule ID | Canonical Name | Severity | CWE | Auto-Fix (`results[].fixes[]` & `--emit-patch`) |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V26-001` | `Token2022TransferHookConfidentialCpiReentrancyAndMetaAuthoritySpoof` | `CRITICAL` | `CWE-841` | Inserts `!hook_reentrancy_locked && hook_authority.is_signer`, canonical `get_extra_account_metas_address(mint.key, hook_program.key)` PDA pin, and `require_keys_eq!(*hook_authority.key, expected_hook_authority)` |
| `SG-V26-002` | `BubblegumCnftMerkleProofMissingRootDepthAndTreeDelegateValidation` | `CRITICAL` | `CWE-345` | Inserts `merkle_root == expected_merkle_root && proof_nodes.len() == MAX_TREE_DEPTH`, `leaf_delegate.is_signer`, and `require_keys_eq!(*tree_delegate.key, expected_tree_delegate)` |
| `SG-V26-003` | `DurableNonceAuthorityRetentionAndFirstInstructionOrderingHijack` | `HIGH` | `CWE-362` | Inserts `nonce_ix_index == 0 && first_instruction_is_advance_nonce`, `nonce_blockhash != last_used_nonce_hash && retained_nonce_authority.is_none()`, and `require_keys_eq!(nonce_custodian.key(), expected_nonce_custodian)` |
| `SG-V26-004` | `RemainingAccountsSliceSubstitutionMissingDeduplicationAndOwnerCheck` | `CRITICAL` | `CWE-284` | Inserts `BTreeSet` `seen_remaining_keys.insert(acc.key()) && acc.is_writable`, `require_keys_eq!(*acc.owner, EXPECTED_OWNER)`, and `require_keys_eq!(acc.key(), expected_slice_pda)` across `remaining_slice.iter()` |
| `SG-V26-005` | `StakePoolVaultShareInflationFirstDepositorDustZeroShareRounding` | `HIGH` | `CWE-682` | Inserts `lamports_in >= MIN_FIRST_STAKE_LAMPORTS`, `u128` checked virtual-share math (`VIRTUAL_POOL_SHARES`), and `require!(minted_shares > 0, ProgramError::InvalidArgument)` |

---

## 2. Real `6`-Repo Solana OSS Benchmark Results (`0` Crashes, `3.22 s` Total Prod Wall)

All `6` pinned repositories (`1,049` discovered `.rs` files -> `708` production `.rs` files / `231,127` prod LOC after `--exclude-tests`) were scanned in an unprivileged read-only network-isolated Linux sandbox (UID 65534), with clones deleted immediately after scan:

| Repository | Pinned Commit | Files (Disc -> Prod) | Prod LOC | Raw Findings | Prod Findings | Noise Reduction | Suite 26 Delta | SARIF `fixes[]` / Hunks / Files | `patch --dry-run -p1` | Prod Wall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `coral-xyz/sealevel-attacks` | `24555d04` | `35 -> 35` | `1,134` | `16` | `16` (`11/11`, `0/11` rec FP) | `0.00%` | `+0` | `7` / `7` / `7` | `PASS` | `68.27 ms` |
| `orca-so/whirlpools` | `044d0828` | `383 -> 165` | `52,132` | `976` | `82` | `-91.60%` | `+0` | `42` / `35` / `15` | `PASS` | `392.62 ms` |
| `solana-program/token-2022` | `23050008` | `215 -> 165` | `55,566` | `153` | `67` | `-56.21%` | `+0` | `37` / `36` / `11` | `PASS` | `611.45 ms` |
| `drift-labs/protocol-v2` | `13e8e9b8` | `187 -> 137` | `77,140` | `200` | `167` | `-16.50%` | `+0` | `92` / `86` / `14` | `PASS` | `1,483.69 ms` |
| `kamino-finance/klend` | `412225a7` | `177 -> 154` | `37,259` | `132` | `130` | `-1.52%` | `+0` | `67` / `50` / `26` | `PASS` | `495.18 ms` |
| `marinade-finance/liquid-staking-program` | `ee498aa5` | `52 -> 52` | `7,896` | `28` | `28` | `0.00%` | `+0` | `21` / `21` / `15` | `PASS` | `165.69 ms` |
| **Total (`6` Repos)** | **Pinned** | **`1,049 -> 708`** | **`231,127`** | **`1,505`** | **`490` (`490 + 0 = 490`)** | **`-67.44%`** | **`+0`** | **`266` / `235` / `88`** | **`6 / 6 PASS`** | **`3,216.90 ms`** |

- **Exact Zero-FP Delta vs v2.5.0**: `490` (`v2.5.0` prod) + `0` (`Suite 26` prod) = **`490`** exact (`0` regressions on Suites `1..25`, `0` Suite 26 false positives across `231,127` prod LOC of mature mainnet Solana protocols).
- **Zero False-Positive Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` recall with **`0/11` `recommended/` FP**; `solana-program/token-2022` **`0` Suite 24/25/26 SPL-internal FP**; `marinade-finance/liquid-staking-program` **`0` Suite 14..26 FP**.
- **Dogfood Self-Scan (`crates/solguard-attest`)**: `1` file, `772` LOC, **`0` findings**, `rule_count=122`, `flags=0x01` (`clean_critical_gate_passed=true`), `state_sha256=98ab4599a653388e8a08aa0aa57aa90eed2a6b2d08c2225e2e1091d170dac15b`.

---

## 3. Suite 26 & Preserved Real-OSS Triage (`drift-labs/protocol-v2`, `solana-program/token-2022`, `orca-so/whirlpools`, `marinade-finance/liquid-staking-program`, `kamino-finance/klend`)

- **Suite 26 Real-OSS Triage (`0` FP Across All `6/6` Repos, `claimed_zero_days = 0`)**: Across `solana-program/token-2022`, `marinade-finance/liquid-staking-program`, `kamino-finance/klend`, `drift-labs/protocol-v2`, `orca-so/whirlpools`, and `coral-xyz/sealevel-attacks`, Suite 26 emits `0` false positives on SPL-internal extensions and audited liquid-staking/vault math while catching `5/5` targeted synthetic/real-pattern exploits (`SG-V26-001..005`) with `5 -> 0` real GNU `patch -p1` elimination.
- **Preserved Suite 25 Candidate (`drift-labs/protocol-v2 @13e8e9b8`, `claimed_zero_days = 0`)**: `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) -- Pyth negative-exponent scaling helper invoking unchecked exponent scaling inside `get_pyth_price` while Drift enforces staleness/confidence guardrails in its upstream `OracleGuardRails` caller layer (`INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER`, `claimed_zero_day=false`).
- **Preserved Token-2022 & Whirlpools Triage**: `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) remains transparently classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day=false`, `0` Suite 24/25/26 SPL-internal FP); `orca-so/whirlpools` preserves `7` Suite 24 custom Pinocchio/v2 TLV & position mint close authority candidates.

> **Candid Audit Triage Note**: All Suite 1..26 hits on mature, third-party audited Solana repositories (`Drift v2`, `Whirlpools`, `Token-2022`, `Kamino klend`, `Marinade`) -- including `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` (`SG-V25-003`) and `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003`) -- are **heuristic static audit candidates** highlighting high-risk on-chain surfaces for protocol-context developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`).

---

## 4. End-to-End Real GNU `patch -p1` (`5 -> 0` Across `8/8` Suites), `--sarif-diff` PR Gate & `103/103` `SGATTEST` Vectors

- **Suites 19, 20, 21, 22, 23, 24, 25 & 26 Multi-File Fixture Patch Elimination (`8 / 8` Suites Verified `5 -> 0`)**:
  - `fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v24_token2022_deep_triage/vulnerable_v24_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v25_bpf_alt_oracle_and_mev/vulnerable_v25_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v26_hooks_cnft_nonce_and_pool/vulnerable_v26_vault`: **`5 -> 0`** (`5` SARIF `fixes[]`, `5` hunks across `3` files, `patch_sha256=c5281fac06f7376f899a1f87c7655a54355fa9a5c0c8a6650f2559c16f974b3f`, `patch --dry-run -p1 PASS`, real `patch -p1 PASS`), `safe_v26_vault` **`0` findings** (`5` Suite 26 sites checked, `0` FP).
- **Semantic `--sarif-diff` PR Gate on Suite 26**: Legacy identical (`rc=0`), new Suite 26 regression (`rc=1`), full remediation (`rc=0`) -> exact `[0, 1, 0]`.
- **`@solguard/verify v2.6.0` (`103 / 103` `140`-Byte `SGATTEST` Vectors)**: `5/5` Node.js ESM/WebCrypto tests PASS across `96` historical (`v1.2..v2.5`) + `7` live `v2.6` (`rule_count=122`) vectors (`0` npm runtime dependencies).
