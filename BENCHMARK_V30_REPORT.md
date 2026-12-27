# SolGuard CLI v3.0.0 -- Real 6-Repo Solana OSS Benchmark & Suite 30 Jito Restaking / NCN Slashing, Cross-Chain CCTP / Hyperlane ISM, `WSOL` `SyncNative` / Unwrap, RWA `sRFC-37` Token-ACL & MetaDAO Futarchy TWAP Report

- **Release**: `SolGuard-CLI v3.0.0` (`142` Rules / `30` Suites -- `140+` Rules Milestone!, advancing `137 -> 142` cumulatively atop `v2.9.0`; LIVE public GitHub `main` HEAD is `18fc9ff9` `18fc9ff942a83758141fa898d0389d510347fcab` `v2.9.0` Core + `v2.7.0` Pages/Deck live; `v3.0.0` is staged pending clean-room sign-off)
- **Zero-Dependency Guarantees**: `0` external Rust crates (`Cargo.lock` contains only `solguard-attest` and `solguard-core`), `#![forbid(unsafe_code)]`, `0` warnings under `RUSTFLAGS="-D warnings"`, `0` npm runtime dependencies in `@solguard/verify v3.0.0`.
- **Offline Unit Tests & Curated Self-Test**: `517 / 517` Cargo unit tests PASS (`512` `solguard-core` + `5` `solguard-attest`), `256 / 256` self-test corpus (`TP=134, TN=122, FP=0, FN=0`, `precision_bps=10000`, `recall_bps=10000`, `0` cross-contamination across all `246/246` inherited v2.9 fixtures; `sarif_sha256=ee656d3be845119cd3aa78a95b238733de781256b393cfbfb0535a82ec3db4b4`, `corpus_benchmark_sha256=07f9813d36b4de6d1b5f73811f372bcb22723d576818b937c6d94ec752369e81`).
- **Machine-Readable Data**: [`benchmarks/real_oss_6repo_benchmark_v30.json`](benchmarks/real_oss_6repo_benchmark_v30.json)
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed=false`, `live_mainnet_program_deployed=false`, `claimed_zero_days=0`, prepared ephemeral deployer `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, `fabricated_tx_hashes=0`, demo video `https://youtu.be/Y7F8NCtf-t8`.

---

## 1. Suite 30 Canonical Rules (`SG-V30-001..005`: Jito Restaking / NCN Slashing & Vault-Receipt Unbonding, Cross-Chain CCTP / Hyperlane ISM Domain-Replay & Nonce-Bitmap, `WSOL` `SyncNative` / Unwrap Lamport-Sweep, RWA `sRFC-37` Token-ACL Freeze-List & Sanctions-Gated Redemption & MetaDAO Futarchy Conditional-Market TWAP Settlement)

| Rule ID | Canonical Name | Severity | CWE | Auto-Fix (`results[].fixes[]` & `--emit-patch`) |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V30-001` | `JitoRestakingNcnSlashingAndVaultUnbondingBypass` | `CRITICAL` | `CWE-284` | Inserts `require_keys_eq!(*jito_restaking_program.key, EXPECTED_JITO_RESTAKING_PROGRAM)`, `ncn_slash_quorum_bps >= MIN_NCN_SLASH_QUORUM_BPS && !slash_epoch_settled && current_restake_epoch >= unbond_cooldown_epoch && slash_amount <= max_vault_slashable`, and `slash_epoch_settled = true` |
| `SG-V30-002` | `CctpHyperlaneDomainReplayAndNonceBitmapBypass` | `CRITICAL` | `CWE-345` | Inserts `require_keys_eq!(*messenger_program.key, EXPECTED_CCTP_MESSENGER_ID)`, `source_domain_id == expected_remote_domain && remote_sender_bytes == expected_remote_sender && ism_attestation_verified && !used_crosschain_nonce_bit`, and `used_crosschain_nonce_bit = true` |
| `SG-V30-003` | `WsolSyncNativeUnwrapLamportSweepAndPhantomBalanceDrain` | `HIGH` | `CWE-682` | Inserts `require_keys_eq!(*wsol_mint.key, spl_token::native_mint::ID)`, `require_keys_eq!(*close_destination.key, expected_wsol_recipient)`, and `sync_native_invoked && wsol_owner.is_signer && wsol_account_lamports >= wsol_rent_exempt_min` |
| `SG-V30-004` | `Srfc37TokenAclFreezeListAndSanctionsRedemptionBypass` | `CRITICAL` | `CWE-285` | Inserts `require_keys_eq!(*token_acl_program.key, EXPECTED_TOKEN_ACL_PROGRAM)` and `!account_on_sanctions_list && token_acl_gate_approved && rwa_issuer_authority.is_signer && acl_list_slot_fresh` |
| `SG-V30-005` | `MetaDaoFutarchyConditionalMarketTwapAndProposalBypass` | `HIGH` | `CWE-345` | Inserts `require_keys_eq!(*futarchy_autocrat_program.key, EXPECTED_FUTARCHY_AUTOCRAT_ID)`, `fail_twap_u128.checked_add(min_pass_margin_u128)`, `futarchy_twap_slots >= MIN_FUTARCHY_TWAP_SLOTS && pass_twap_u128 > fail_twap_threshold && !futarchy_proposal_finalized`, and `futarchy_proposal_finalized = true` |

---

## 2. Real `6`-Repo Solana OSS Benchmark Results (`0` Crashes, `3.93 s` Total Prod Wall)

All `6` pinned repositories (`1,049` discovered `.rs` files -> `708` production `.rs` files / `231,127` prod LOC after `--exclude-tests`) were scanned in an unprivileged read-only network-isolated Linux sandbox (UID 65534), with clones deleted immediately after scan:

| Repository | Pinned Commit | Files (Disc -> Prod) | Prod LOC | Raw Findings | Prod Findings | Noise Reduction | Suite 30 Delta | SARIF `fixes[]` / Hunks / Files | `patch --dry-run -p1` | Prod Wall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `coral-xyz/sealevel-attacks` | `24555d04` | `35 -> 35` | `1,134` | `16` | `16` (`11/11`, `0/11` rec FP) | `0.00%` | `+0` | `7` / `7` / `7` | `PASS` | `30.74 ms` |
| `orca-so/whirlpools` | `044d0828` | `383 -> 165` | `52,132` | `976` | `82` | `-91.60%` | `+0` | `42` / `35` / `15` | `PASS` | `685.93 ms` |
| `solana-program/token-2022` | `23050008` | `215 -> 165` | `55,566` | `153` | `67` | `-56.21%` | `+0` | `37` / `36` / `11` | `PASS` | `880.57 ms` |
| `drift-labs/protocol-v2` | `13e8e9b8` | `187 -> 137` | `77,140` | `200` | `167` | `-16.50%` | `+0` | `92` / `86` / `14` | `PASS` | `1,158.17 ms` |
| `kamino-finance/klend` | `412225a7` | `177 -> 154` | `37,259` | `132` | `130` | `-1.52%` | `+0` | `67` / `50` / `26` | `PASS` | `1,059.42 ms` |
| `marinade-finance/liquid-staking-program` | `ee498aa5` | `52 -> 52` | `7,896` | `28` | `28` | `0.00%` | `+0` | `21` / `21` / `15` | `PASS` | `113.21 ms` |
| **Total (`6` Repos)** | **Pinned** | **`1,049 -> 708`** | **`231,127`** | **`1,505`** | **`490` (`490 + 0 = 490`)** | **`-67.44%`** | **`+0`** | **`266` / `235` / `88`** | **`6 / 6 PASS`** | **`3,928.04 ms`** |

- **Exact Zero-FP Delta vs v2.9.0**: `490` (`v2.9.0` prod) + `0` (`Suite 30` prod) = **`490`** exact (`0` regressions on Suites `1..29`, `0` Suite 30 false positives across `231,127` prod LOC of mature mainnet Solana protocols).
- **Zero False-Positive Anchors Preserved**: `coral-xyz/sealevel-attacks` `11/11` `insecure/` recall with **`0/11` `recommended/` FP**; `solana-program/token-2022` **`0` Suite 24..30 SPL-internal FP**; `marinade-finance/liquid-staking-program` **`0` Suite 14..30 FP**.
- **Dogfood Self-Scan (`crates/solguard-attest`)**: `1` file, `772` LOC, **`0` findings**, `rule_count=142`, `flags=0x01` (`clean_critical_gate_passed=true`), `state_sha256=c875827f94bbf84dd4e32858229ae41a808639750d615ce909c68e849ac6752f`.

---

## 3. Suite 30 & Preserved Real-OSS Triage (`drift-labs/protocol-v2`, `solana-program/token-2022`, `orca-so/whirlpools`, `marinade-finance/liquid-staking-program`, `kamino-finance/klend`)

- **Suite 30 Real-OSS Triage (`0` FP Across All `6/6` Repos, `claimed_zero_days = 0`)**: Across `solana-program/token-2022`, `marinade-finance/liquid-staking-program`, `kamino-finance/klend`, `drift-labs/protocol-v2`, `orca-so/whirlpools`, and `coral-xyz/sealevel-attacks`, Suite 30 emits `0` false positives on mature audited mainnet Solana code while catching `5/5` targeted modern Solana exploits (`SG-V30-001..005`) with `5 -> 0` real GNU `patch -p1` elimination.
- **Preserved Suite 25 Candidate (`drift-labs/protocol-v2 @13e8e9b8`, `claimed_zero_days = 0`)**: `programs/drift/src/state/oracle.rs:425` (`SG-V25-003` `get_pyth_price`) -- Pyth negative-exponent scaling helper invoking unchecked exponent scaling inside `get_pyth_price` while Drift enforces staleness/confidence guardrails in its upstream `OracleGuardRails` caller layer (`INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER`, `claimed_zero_day=false`).
- **Preserved Token-2022 & Whirlpools Triage**: `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003` `add_transaction_instructions`) remains transparently classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT` (`claimed_zero_day=false`, `0` Suite 24..30 SPL-internal FP); `orca-so/whirlpools` preserves `7` Suite 24 custom Pinocchio/v2 TLV & position mint close authority candidates.

> **Candid Audit Triage Note**: All Suite 1..30 hits on mature, third-party audited Solana repositories (`Drift v2`, `Whirlpools`, `Token-2022`, `Kamino klend`, `Marinade`) -- including `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` (`SG-V25-003`) and `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` (`SG-V23-003`) -- are **heuristic static audit candidates** highlighting high-risk on-chain surfaces for protocol-context developer triage, **not claimed zero-day vulnerabilities** (`claimed_zero_days = 0`).

---

## 4. End-to-End Real GNU `patch -p1` (`5 -> 0` Across `12/12` Suites), `--sarif-diff` PR Gate & `131/131` `SGATTEST` Vectors

- **Suites 19..30 Multi-File Fixture Patch Elimination (`12 / 12` Suites Verified `5 -> 0`)**:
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
  - `fixtures/v30_restaking_cctp_wsol_acl_futarchy/vulnerable_v30_vault`: **`5 -> 0`** (`5` SARIF `fixes[]`, `5` hunks across `3` files, `patch_sha256=cb1d7fe2498569875653aef561f14208aa0be17d669f771af0f82686d874fc3c`, `patch --dry-run -p1 PASS`, real `patch -p1 PASS`), `safe_v30_vault` **`0` findings** (`5` Suite 30 sites checked, `0` FP).
- **Semantic `--sarif-diff` PR Gate on Suite 30**: Legacy identical (`rc=0`), new Suite 30 regression (`rc=1`), full remediation (`rc=0`) -> exact `[0, 1, 0]`.
- **`@solguard/verify v3.0.0` (`131 / 131` `140`-Byte `SGATTEST` Vectors)**: `5/5` Node.js ESM/WebCrypto tests PASS across `124` historical (`v1.2..v2.9`) + `7` live `v3.0` (`rule_count=142`) vectors (`0` npm runtime dependencies).
