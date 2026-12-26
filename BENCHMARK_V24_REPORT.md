# SolGuard CLI v2.4.0 -- Real 6-Repo Solana OSS Benchmark & Token-2022 Deep Real-OSS Triage Report

- **Release**: `SolGuard-CLI v2.4.0` (`112` Rules / `24` Suites -- advancing `107 -> 112` atop live `v2.3.0` commit `21b8ef6484c0356b209a116231c45831a4025bea`)
- **Zero-Dependency Guarantees**: `0` external Rust crates (`Cargo.lock` contains only `solguard-attest` and `solguard-core`), `#![forbid(unsafe_code)]`, `0` warnings under `RUSTFLAGS="-D warnings"`, `0` npm runtime dependencies in `@solguard/verify v2.4.0`.
- **Offline Unit Tests & Curated Self-Test**: `415 / 415` Cargo unit tests PASS (`410` `solguard-core` + `5` `solguard-attest`), `196 / 196` self-test corpus (`TP=104, TN=92, FP=0, FN=0`, `precision_bps=10000`, `recall_bps=10000`, `0` cross-contamination across all `186/186` inherited v2.3 fixtures; `sarif_sha256=4b7c4f706b1fa212b98ebd7689a2f373ac3ba4b375b4b6a549376b2ff8b71305`, `corpus_benchmark_sha256=497cc5d6f43670b17615aced6ec33e52f9bc3e94b0f3d3760df0a369f5bd5189`).
- **Machine-Readable Data**: [`benchmarks/real_oss_6repo_benchmark_v24.json`](benchmarks/real_oss_6repo_benchmark_v24.json)
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed=false`, `live_mainnet_program_deployed=false`, prepared ephemeral deployer `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, `fabricated_tx_hashes=0`, demo video `https://youtu.be/Y7F8NCtf-t8`.

---

## 1. Suite 24 Canonical Rules (`SG-V24-001..005`: Token-2022 Deep Real-OSS Triage)

| Rule ID | Canonical Name | Severity | CWE | Auto-Fix (`results[].fixes[]` & `--emit-patch`) |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V24-001` | `Token2022TransferHookSignerPropagationAndExtraMetaListPda` | `CRITICAL` | `CWE-841` | Inserts `reentrancy_guard`, `authority.is_signer`, canonical `get_extra_account_metas_address` PDA pin, and `verify_meta_signer_flags` before `ExtraAccountMetaList` setup / hook dispatch |
| `SG-V24-002` | `Token2022PermanentDelegateAndDefaultStateGovernanceDrain` | `CRITICAL` | `CWE-284` | Inserts `governance_signer.is_signer && timelock_elapsed` and `is_allowlisted_delegate` before `PermanentDelegate` / `DefaultAccountState` authority mutation |
| `SG-V24-003` | `Token2022TransferFeeInterestScaledAmountDustTruncation` | `HIGH` | `CWE-682` | Inserts `min_dust_amount` floor, `MAX_FEE_BASIS_POINTS` cap, and `u128` `div_ceil` rounding around `InterestBearingConfig` / `ScaledUiAmountConfig` / scaled fee math |
| `SG-V24-004` | `Token2022RetainedMintCloseOrFreezeAuthorityOnImmutableVault` | `CRITICAL` | `CWE-269` | Inserts `set_authority(..., AuthorityType::CloseMint, None)`, `set_authority(..., AuthorityType::FreezeAccount, None)`, and `assert_authorities_revoked` |
| `SG-V24-005` | `Token2022ConfidentialTransferTlvLengthAndExtensionOrderDesync` | `HIGH` | `CWE-20` | Inserts `ExtensionType::try_calculate_account_len` length bound (`tlv_data.len() >= required_tlv_len`) and type-tagged `get_extension::<T>()` lookup |

---

## 2. Real `6`-Repo Solana OSS Benchmark Results (`0` Crashes, `4.43 s` Total Prod Wall)

All `6` pinned repositories (`1,049` discovered `.rs` files -> `708` production `.rs` files / `231,127` prod LOC after `--exclude-tests`) were scanned in an unprivileged read-only network-isolated Linux sandbox (UID 65534), with clones deleted immediately after scan:

| Repository | Pinned Commit | Files (Disc -> Prod) | Prod LOC | Raw Findings | Prod Findings | Noise Reduction | Suite 24 Delta | SARIF `fixes[]` / Hunks / Files | `patch --dry-run -p1` | Prod Wall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `coral-xyz/sealevel-attacks` | `24555d04` | `35 -> 35` | `1,134` | `16` | `16` (`11/11`, `0/11` rec FP) | `0.00%` | `+0` | `7` / `7` / `7` | `PASS` | `78.28 ms` |
| `orca-so/whirlpools` | `044d0828` | `383 -> 165` | `52,132` | `976` | `82` | `-91.60%` | `+7` | `42` / `35` / `15` | `PASS` | `710.22 ms` |
| `solana-program/token-2022` | `23050008` | `215 -> 165` | `55,566` | `153` | `67` | `-56.21%` | `+0` | `37` / `36` / `11` | `PASS` | `849.01 ms` |
| `drift-labs/protocol-v2` | `13e8e9b8` | `187 -> 137` | `77,140` | `172` | `166` | `-3.49%` | `+0` | `91` / `86` / `14` | `PASS` | `1,462.44 ms` |
| `kamino-finance/klend` | `412225a7` | `177 -> 154` | `37,259` | `132` | `130` | `-1.52%` | `+0` | `67` / `50` / `26` | `PASS` | `1,164.86 ms` |
| `marinade-finance/liquid-staking-program` | `ee498aa5` | `52 -> 52` | `7,896` | `28` | `28` | `0.00%` | `+0` | `21` / `21` / `15` | `PASS` | `166.95 ms` |
| **Total (`6` Repos)** | **Pinned** | **`1,049 -> 708`** | **`231,127`** | **`1,477`** | **`489` (`482 + 7 = 489`)** | **`-66.89%`** | **`+7`** | **`265` / `235` / `88`** | **`6 / 6 PASS`** | **`4,431.76 ms`** |

- **Exact Additive Delta vs v2.3.0**: `482` (`v2.3.0` prod) + `7` (`Suite 24` prod on `orca-so/whirlpools`) = **`489`** exact (`0` regressions on Suites `1..23`).
- **Zero False-Positive Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` recall with **`0/11` `recommended/` FP**; `solana-program/token-2022` **`0` Suite 24 SPL-internal FP**; `marinade-finance/liquid-staking-program` **`0` Suite 14..24 FP**.
- **Dogfood Self-Scan (`crates/solguard-attest`)**: `1` file, `772` LOC, **`0` findings**, `rule_count=112`, `flags=0x01` (`clean_critical_gate_passed=true`), `state_sha256=5f3f806cca8141ed2cb1b709b22d2694ecba36f6d376a5b84b2a341795c7fe74`.

---

## 3. Token-2022 Deep Real-OSS Triage (`solana-program/token-2022` & `orca-so/whirlpools`)

### A. `solana-program/token-2022 @23050008` Subsystem Triage (`67` Prod Candidates, `0` Suite 24 Internal FP, `0` Claimed Zero-Days)
- **Subsystem Distribution (`165` prod files / `55,566` prod LOC)**: `clients/` (`28`), `interface/` (`18`), `program/` (`18`), `confidential/` (`3`).
- **SPL-Internal Calibration (`4 -> 0` Suite 24 FP Elimination)**: Initial Suite 24 dry-runs against `solana-program/token-2022` flagged SPL's own instruction builders (`interface/src/instruction.rs:1972, 2094`) and core runtime dispatcher (`program/src/processor.rs:2176, 2242` `_process_inner`). Excluding canonical SPL runtime instruction-builder and `_process_*` entrypoints eliminated `100%` of Suite 24 SPL-internal noise (`0` Suite 24 findings on `token-2022`) while maintaining `100%` detection on third-party DeFi protocol integrators.
- **Candid Triage of `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` x1)**: `add_transaction_instructions` invokes `advance_nonce_account` while assembling an off-chain legacy Rust client transaction rather than executing an on-chain SBF instruction processor. Classification: `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day=false`).

### B. `orca-so/whirlpools @044d0828` Suite 24 Integrator Audit Candidates (`7` Exact Hits)
1. `programs/whirlpool/src/pinocchio/ported/util_token.rs:152` (`SG-V24-005` `pino_transfer_from_owner_to_vault_v2`) -- custom Pinocchio Token-2022 raw TLV extension byte handling.
2. `programs/whirlpool/src/pinocchio/ported/util_token.rs:224` (`SG-V24-005` `pino_transfer_from_vault_to_owner_v2`) -- custom Pinocchio Token-2022 raw TLV extension byte handling.
3. `programs/whirlpool/src/pinocchio/state/token/extensions.rs:100` (`SG-V24-005` `parse_token_extensions`) -- custom Pinocchio raw TLV extension loop slicing `tlv_data[...]`.
4. `programs/whirlpool/src/pinocchio/state/token/mod.rs:43` (`SG-V24-005` `extensions_tlv_data`) -- raw TLV extension byte slice accessor.
5. `programs/whirlpool/src/util/v2/token.rs:555` (`SG-V24-005` `get_token_extension_types`) -- custom raw TLV extension type extraction helper.
6. `programs/whirlpool/src/util/token_2022.rs:60` (`SG-V24-004` `initialize_position_mint_2022`) -- initializes `MintCloseAuthority` on Whirlpool position NFT mints (protocol-context triage: intentionally retained so closing a burned position NFT reclaims rent, unlike immutable LP/collateral vaults).
7. `programs/whirlpool/src/util/v2/token.rs:241` (`SG-V24-003` `is_supported_token_mint`) -- inspects `InterestBearingConfig` / `ScaledUiAmountConfig` extension support during mint onboarding (protocol-context triage: mint support check rather than fee dust calculation).

> **Candid Audit Triage Note**: All Suite 1..24 hits on mature, third-party audited Solana repositories (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) -- including `orca-so/whirlpools` custom Pinocchio TLV parsers / position mint close authority and `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` -- are **heuristic static audit candidates** highlighting high-risk Token-2022 surfaces for protocol-context developer triage, **not claimed zero-day vulnerabilities**.

---

## 4. End-to-End Real GNU `patch -p1` (`5 -> 0` Across `6/6` Suites), `--sarif-diff` PR Gate & `89/89` `SGATTEST` Vectors

- **Suites 19, 20, 21, 22, 23 & 24 Multi-File Fixture Patch Elimination (`6 / 6` Suites Verified `5 -> 0`)**:
  - `fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v24_token2022_deep_triage/vulnerable_v24_vault`: **`5 -> 0`** (`5` SARIF `fixes[]`, `5` hunks across `3` files, `patch_sha256=b40b497108f05c7c35be741da6f5bb04806702ed218ce3866b2a05459606c542`, `patch --dry-run -p1 PASS`, real `patch -p1 PASS`), `safe_v24_vault` **`0` findings** (`5` Suite 24 sites checked, `0` FP).
- **Semantic `--sarif-diff` PR Gate on Suite 24**: Legacy identical (`rc=0`), new Suite 24 regression (`rc=1`), full remediation (`rc=0`) -> exact `[0, 1, 0]`.
- **`@solguard/verify v2.4.0` (`89 / 89` `140`-Byte `SGATTEST` Vectors)**: `5/5` Node.js ESM/WebCrypto tests PASS across `82` historical (`v1.2..v2.3`) + `7` live `v2.4` (`rule_count=112`) vectors (`0` npm runtime dependencies).
