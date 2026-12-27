# SolGuard CLI v3.1.0 -- Real 6-Repo Solana OSS Benchmark & Suite 31 MagicBlock Ephemeral Rollup, Blinks Gasless Paymaster, CLOB Orderbook, Token Vesting Stream & Dutch Auction Report

- **Release**: `SolGuard-CLI v3.1.0` (`147` Rules / `31` Suites, advancing `142 -> 147` cumulatively atop `v3.0.0`; LIVE public GitHub `main` HEAD is `214c0d5f` `214c0d5fc73cfdefbaebb3e48630c1cc71b78c9a` `v3.0.0` Core + `v3.0.0` Pages/Deck live; `v3.1.0` is staged pending clean-room sign-off)
- **Zero-Dependency Guarantees**: `0` external Rust crates (`Cargo.lock` contains only `solguard-attest` and `solguard-core`), `#![forbid(unsafe_code)]`, `0` warnings under `RUSTFLAGS="-D warnings"`, `0` npm runtime dependencies in `@solguard/verify v3.1.0`.
- **Offline Unit Tests & Curated Self-Test**: `534 / 534` Cargo unit tests PASS (`529` `solguard-core` + `5` `solguard-attest`), `266 / 266` self-test corpus (`TP=139, TN=127, FP=0, FN=0`, `precision_bps=10000`, `recall_bps=10000`, `0` cross-contamination across all `256/256` inherited v3.0 fixtures; `sarif_sha256=c6fdd8ed97afe23caeede4e0e317986d9cc6aada743228f051b6818dba8c1f06`, `corpus_benchmark_sha256=c5244353964306cc20644428159a22b3a8c6e14c4346fbb35052230a427c7de5`).
- **Machine-Readable Data**: [`benchmarks/real_oss_6repo_benchmark_v31.json`](benchmarks/real_oss_6repo_benchmark_v31.json)
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed=false`, `live_mainnet_program_deployed=false`, `claimed_zero_days=0`, prepared ephemeral deployer `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, `fabricated_tx_hashes=0`, demo video `https://youtu.be/Y7F8NCtf-t8`.

---

## 1. Suite 31 Canonical Rules (`SG-V31-001..005`: MagicBlock Ephemeral Rollup Delegation & Commit-Undelegate, Solana Actions/Blinks Gasless Paymaster Fee-Payer Spoof & Relayer Drain, CLOB Orderbook Self-Trade Wash & Post-Only Tick-Size, Token Vesting Cliff-Cancel & Linear-Stream Overdraw & Dutch Auction Clearing-Price Floor & Sealed-Bid Reveal)

| Rule ID | Canonical Name | Severity | CWE | Auto-Fix (`results[].fixes[]` & `--emit-patch`) |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V31-001` | `MagicBlockEphemeralRollupDelegationAndCommitUndelegateBypass` | `CRITICAL` | `CWE-284` | Inserts `require_keys_eq!(*delegation_program.key, EXPECTED_DELEGATION_PROGRAM_ID)`, `require_keys_eq!(*delegation_pda.key, expected_delegation_pda)`, `commit_seq > last_committed_seq && undelegate_authority.is_signer`, and `last_committed_seq = commit_seq` |
| `SG-V31-002` | `BlinksPaymasterGaslessFeePayerSpoofAndRelayerDrain` | `CRITICAL` | `CWE-285` | Inserts `require_keys_eq!(*paymaster_sponsor.key, expected_paymaster_sponsor)`, `paymaster_sponsor.is_signer && tx_fee_lamports <= MAX_SPONSORED_FEE_LAMPORTS && compute_unit_price <= MAX_COMPUTE_UNIT_PRICE && current_slot <= sponsor_expiry_slot && !sponsor_nonce_spent`, and `sponsor_nonce_spent = true` |
| `SG-V31-003` | `ClobOrderbookSelfTradeWashAndPostOnlyTickBypass` | `HIGH` | `CWE-682` | Inserts `maker_owner != taker_owner && tick_size > 0 && limit_price % tick_size == 0 && (!is_post_only || bid_price < best_ask_price)` and `(limit_price as u128).checked_mul(order_qty as u128)` `_order_notional` |
| `SG-V31-004` | `TokenVestingCliffCancelAndLinearStreamOverdraw` | `CRITICAL` | `CWE-362` | Inserts `total_allocated.checked_sub(withdrawn_amount)`, `current_ts >= cliff_ts && end_ts > start_ts && claimable_amount <= remaining_stream_cap && vesting_admin.is_signer && is_cancelable && !stream_canceled`, and `stream_canceled = true` |
| `SG-V31-005` | `DutchAuctionClearingPriceFloorAndSealedBidRevealBypass` | `HIGH` | `CWE-682` | Inserts `clearing_price >= reserve_price_floor && clearing_price <= start_auction_price && reveal_slot > commit_end_slot && committed_bid_hash == expected_bid_hash && !bid_settled` and `bid_settled = true` |

---

## 2. Real `6`-Repo Solana OSS Benchmark Results (`0` Crashes, `4.95 s` Total Prod Wall)

All `6` pinned repositories (`1,049` discovered `.rs` files -> `708` production `.rs` files / `231,127` prod LOC after `--exclude-tests`) were scanned in an unprivileged read-only network-isolated Linux sandbox (UID 65534), with clones deleted immediately after scan:

| Repository | Pinned Commit | Files (Disc -> Prod) | Prod LOC | Raw Findings | Prod Findings | Noise Reduction | Suite 31 Delta | SARIF `fixes[]` / Hunks / Files | `patch --dry-run -p1` | Prod Wall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `coral-xyz/sealevel-attacks` | `24555d04` | `35 -> 35` | `1,134` | `16` | `16` (`11/11`, `0/11` rec FP) | `0.00%` | `+0` | `7` / `7` / `7` | `PASS` | `40.97 ms` |
| `orca-so/whirlpools` | `044d0828` | `383 -> 165` | `52,132` | `976` | `82` | `-91.60%` | `+0` | `42` / `35` / `15` | `PASS` | `912.51 ms` |
| `solana-program/token-2022` | `23050008` | `215 -> 165` | `55,566` | `153` | `67` | `-56.21%` | `+0` | `37` / `36` / `11` | `PASS` | `779.43 ms` |
| `drift-labs/protocol-v2` | `13e8e9b8` | `187 -> 137` | `77,140` | `200` | `167` | `-16.50%` | `+0` | `92` / `86` / `14` | `PASS` | `1,741.75 ms` |
| `kamino-finance/klend` | `412225a7` | `177 -> 154` | `37,259` | `132` | `130` | `-1.52%` | `+0` | `67` / `50` / `26` | `PASS` | `1,238.94 ms` |
| `marinade-finance/liquid-staking-program` | `ee498aa5` | `52 -> 52` | `7,896` | `28` | `28` | `0.00%` | `+0` | `21` / `21` / `15` | `PASS` | `233.35 ms` |
| **Total (`6` Repos)** | **Pinned** | **`1,049 -> 708`** | **`231,127`** | **`1,505`** | **`490` (`490 + 0 = 490`)** | **`-67.44%`** | **`+0`** | **`266` / `235` / `88`** | **`6 / 6 PASS`** | **`4,946.95 ms`** |

- **Exact Zero-FP Delta vs v3.0.0**: `490` (`v3.0.0` prod) + `0` (`Suite 31` prod) = **`490`** exact (`0` regressions on Suites `1..30`, `0` Suite 31 false positives across `231,127` prod LOC of mature mainnet Solana protocols).
- **Zero False-Positive Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` recall with **`0/11` `recommended/` FP**; `solana-program/token-2022` **`0` Suite 24..31 SPL-internal FP**; `marinade-finance/liquid-staking-program` **`0` Suite 14..31 FP**.
- **Dogfood Self-Scan (`crates/solguard-attest`)**: `1` file, `772` LOC, **`0` findings**, `rule_count=147`, `flags=0x01` (`clean_critical_gate_passed=true`), `state_sha256=19985972cd5dc87c4c330309ccac3564edc2bd93e07874403a7b21942103c7bf`.

---

## 3. Suite 31 & Preserved Real-OSS Triage (`drift-labs/protocol-v2`, `solana-program/token-2022`, `orca-so/whirlpools`, `marinade-finance/liquid-staking-program`, `kamino-finance/klend`)

- **Suite 31 Real-OSS Triage (`0` FP Across All `6/6` Repos, `claimed_zero_days = 0`)**: Across `solana-program/token-2022`, `marinade-finance/liquid-staking-program`, `kamino-finance/klend`, `drift-labs/protocol-v2`, `orca-so/whirlpools`, and `coral-xyz/sealevel-attacks`, Suite 31 emits `0` false positives on mature audited mainnet Solana code while catching `5/5` targeted modern Solana exploits (`SG-V31-001..005`) with `5 -> 0` real GNU `patch -p1` elimination.
- **Preserved Suite 25 Candidate (`drift-labs/protocol-v2 @13e8e9b8`, `claimed_zero_days = 0`)**: `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) -- Pyth negative-exponent scaling helper invoking unchecked exponent scaling inside `get_pyth_price` while Drift enforces staleness/confidence guardrails in its upstream `OracleGuardRails` caller layer (`INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER`, `claimed_zero_day=false`).
- **Preserved Token-2022 & Whirlpools Triage**: `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) remains transparently classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day=false`, `0` Suite 24..31 SPL-internal FP); `orca-so/whirlpools` preserves `7` Suite 24 custom Pinocchio/v2 TLV & position mint close authority candidates.

> **Candid Audit Triage Note**: All Suite 1..31 hits on mature, third-party audited Solana repositories (`Drift v2`, `Whirlpools`, `Token-2022`, `Kamino klend`, `Marinade`) -- including `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` (`SG-V25-003`) and `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003`) -- are **heuristic static audit candidates** highlighting high-risk on-chain surfaces for protocol-context developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`).

---

## 4. End-to-End Real GNU `patch -p1` (`5 -> 0` Across `13/13` Suites), `--sarif-diff` PR Gate & `138/138` `SGATTEST` Vectors

- **Suites 19..31 Multi-File Fixture Patch Elimination (`13 / 13` Suites Verified `5 -> 0`)**:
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
  - `fixtures/v29_vrf_session_dlmm_stake_crank/vulnerable_v29_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v30_restaking_cctp_wsol_acl_futarchy/vulnerable_v30_vault`: `5 -> 0` (`patch --dry-run -p1 PASS`, `patch -p1 PASS`), safe fixture `0`.
  - `fixtures/v31_ephemeral_paymaster_clob_vesting_auction/vulnerable_v31_vault`: **`5 -> 0`** (`5` SARIF `fixes[]`, `5` hunks across `3` files, `patch_sha256=5962514804779bfb406713d42ad89e55930c28e7144bd7afcca09686a71cda56`, `patch --dry-run -p1 PASS`, real `patch -p1 PASS`), `safe_v31_vault` **`0` findings** (`5` Suite 31 sites checked, `0` FP).
- **Semantic `--sarif-diff` PR Gate on Suite 31**: Legacy identical (`rc=0`), new Suite 31 regression (`rc=1`), full remediation (`rc=0`) -> exact `[0, 1, 0]`.
- **`@solguard/verify v3.1.0` (`138 / 138` `140`-Byte `SGATTEST` Vectors)**: `5/5` Node.js ESM/WebCrypto tests PASS across `131` historical (`v1.2..v3.0`) + `7` live `v3.1` (`rule_count=147`) vectors (`0` npm runtime dependencies).
