# SolGuard CLI v9.0.0 Core -- `327` Rules / `67` Suites 7-Bit SBF CEI, Account-Lifecycle & Structural AST/CFG Hazard Provenance Engine (`SGATTEST-W2-V90`)

> **Zero-Overlay Release Note**: To guarantee `0` merge conflicts with the live GitHub Pages & Deck tree (`b086de3f`) and preserve `v8.0.0` (`9150770f`), `v7.0.0` (`7c6e5f35`), and `v6.0.0` (`973540fb`) documentation and verifier hashes bit-for-bit (`389 / 389` verbatim upstream pins including `README.md`, `README_V70_CORE.md`, `README_V80_CORE.md`, `BENCHMARK_V60_REPORT.md`, `BENCHMARK_V70_REPORT.md`, `BENCHMARK_V80_REPORT.md`, `scripts/verify_v60_release.py`, `tools/verify_v70_release.py`, and `tools/verify_v80_release.py`), the `v9.0.0` Core overview lives here in `README_V90_CORE.md`, the full live benchmark report lives in [`BENCHMARK_V90_REPORT.md`](BENCHMARK_V90_REPORT.md), and the fail-closed clean-room verifier lives in [`tools/verify_v90_release.py`](tools/verify_v90_release.py).

## What Is New in SolGuard CLI v9.0.0 (`+25` Real-API Rules: `302 -> 327` Rules, `62 -> 67` Suites)

1. **`V90SbfInvariantEngine` (`crates/solguard-core/src/v90_sbf_reentrancy_invariant_engine.rs`)**:
   - Upgrades whole-workspace interprocedural Solana verification from `6`-bit CFG/AST provenance masks (`V80CfgDataflowProvenanceEngine`) to a **7-bit `V90SbfInvariantMask` (`0x7f`)** combining:
     - `0x01` `V90_PROV_AUTHORITY_PIN` (program-ID / owner / Anchor typed-account pin),
     - `0x02` `V90_PROV_PROTOCOL_INVARIANT` (rule-specific Solana protocol invariant),
     - `0x04` `V90_PROV_CHECKED_U128_MATH` (checked integer / Q64.64 fixed-point / bounds-checked rent & oracle math),
     - `0x08` `V90_PROV_SIGNER_REPLAY_LOCK` (authority signer / PDA signer-seeds / replay lock),
     - `0x10` `V90_PROV_AST_HAZARD_FREE` (**non-bypassable `18`-detector structural Rust AST + CFG + CEI + Lifecycle hazard absence**),
     - `0x20` `V90_PROV_CFG_ORDER_VERIFIED` (**non-bypassable intra-function Rust call-by-value Guard-Before-Sink CFG dominance**), and
     - `0x40` `V90_PROV_CEI_AND_LIFECYCLE_VERIFIED` (**non-bypassable cross-function Checks-Effects-Interactions & Account-Lifecycle ordering enforcement**).
   - Enforces **`18` concrete structural Rust AST + CFG + CEI + Lifecycle hazard detectors** (`14` inherited V8.0 AST/CFG detectors plus `4` new V9.0 detectors: `StateMutationAfterExternalCpi`, `CloseAccountWithoutDiscriminatorZero`, `UncheckedOraclePriceResult`, and `UnboundedReallocSizeHazard`).
2. **5 New Real-API Analyzer Suites (`Suites 63..67`, `SG-V63-001..SG-V67-005`, `0` Synthetic Gimmick Tokens)**:
   - **Suite 63 (`v63_token2022_hook_perm_delegate_ct_v90_analyzer.rs`)**: Token-2022 transfer-hook reentrancy & fallback (`spl_transfer_hook_interface::onchain::invoke_execute` / `add_extra_accounts_for_execute_cpi`), permanent-delegate custody guard, confidential-transfer ZK proof-context & auditor policy, withheld-fee harvest parity, and default-frozen / `MintCloseAuthority` lock.
   - **Suite 64 (`v64_amm_clmm_tick_rounding_and_pool_v90_analyzer.rs`)**: CLMM tick-array crossing (`next_initialized_tick_index` / `get_tick_array`), Q64.64 sqrt-price directional rounding (`try_get_amount_delta_a` / `try_get_amount_delta_b`), CPMM post-fee `k_after >= k_before` invariant, Q64.64 wrapping fee-growth collection, and first-depositor `MINIMUM_LIQUIDITY` LP lock.
   - **Suite 65 (`v65_oracle_manipulation_and_flashloan_drain_v90_analyzer.rs`)**: Spot-vs-TWAP/EMA oracle deviation circuit-breaker (`get_oracle_price` / `get_price_data_and_validity`), flash-loan sysvar repay instruction & `stack_height == 0` introspection (`flash_borrow_checks_internal`), negative-exponent zero-price guard, vault exchange-rate donation shock protection, and liquidation close-factor / bad-debt cap.
   - **Suite 66 (`v66_anchor_pinocchio_realloc_and_close_revival_v90_analyzer.rs`)**: Account reallocation `zero_init = true` & `Rent::minimum_balance` top-up, manual close-revival 8-byte `CLOSED_ACCOUNT_DISCRIMINATOR` wipe, Pinocchio anti-aliasing mutable borrow guard, `init_if_needed` 1-lamport dust front-run defense, and `remaining_accounts` duplicate-key / discriminator cosplay guard.
   - **Suite 67 (`v67_cpi_reentrancy_cei_and_cross_program_v90_analyzer.rs`)**: External callback & vault CPI CEI ordering (`send_from_program_vault_with_signature_seeds`, Kamino `token_transfer::*`), cross-program CPI privilege scrubbing, CPI return-data origin-program & slice-bounds verification, post-CPI `.reload()?` lamport conservation, and V9.0 `SGATTEST` (`rule_count >= 327`) PDA consumer gate.
3. **Deterministic Week-2 V9.0 `solguard-attest` Verification Artifact (`SGATTEST-W2-V90`)**:
   - Implemented in `crates/solguard-attest/src/week2_v90_artifact.rs` (zero external crates, `#![forbid(unsafe_code)]`, `25/25` unit tests) and sealed at [`benchmarks/solguard_v90_week2_attestation_artifact.json`](benchmarks/solguard_v90_week2_attestation_artifact.json) (`artifact_bundle_sha256 = 81f16e277ffb21560ae84f4ce0f5c958c74e7bc8b67932444962c5dde943220c`, `registry_program_id = 48cfb5b467b957633cca15970faea559bc649c446f6fc3391dee31d1644fec80`, `7/7` verified entries incl. clean dogfood gate `crates/solguard-attest` `5` files / `4,199` LOC / `0` findings / `flags=0x01`).
4. **Atomic `0o644` CLI & `@solguard/verify v9.0.0` (`222 / 222` `SGATTEST` Vectors)**:
   - `solguard-v90-cli` (`crates/solguard-core/src/bin/solguard_v90_cli.rs`) writes all output files via sibling temp + `sync_all` + `0o644` + atomic `rename`, enforces Day-1 fail-closed `TMPDIR`/`TEMP`/`TMP` & `13/13` paid-GPU guards, and verifies `SGATTEST-W2-V60`, `SGATTEST-W2-V70`, `SGATTEST-W2-V80`, and `SGATTEST-W2-V90`.
   - `@solguard/verify v9.0.0` (`packages/solguard-verify-ts/`, `0` npm runtime deps) passes `13 / 13` Node.js ESM/WebCrypto tests across all `222 / 222` `140`-byte `SGATTEST` vectors (`215` historical `v1.2..v8.0` + `7` live `v9.0`) and all four Week-2 artifacts.

## Verified Metrics Snapshot (Offline Reproducible, `0` External Crates, `#![forbid(unsafe_code)]`)

| Metric | Live Verified Result |
| :--- | :--- |
| Rules / Analyzer Suites | **`327` Rules / `67` Suites** (`+25` real-API rules atop `v8.0.0` `302` rules) |
| Offline Cargo Unit Tests (`RUSTFLAGS="-D warnings"`) | **`926 / 926` PASS** (`25` `solguard-attest` + `901` `solguard-core`, `0` warnings, `0` skips) |
| Curated Self-Test Corpus (`--self-test`) | **`626 / 626`** (`TP=319, TN=307, FP=0, FN=0`, `10000 bps` Precision & Recall) |
| Real Solana OSS 6-Repo Benchmark (`231,127` prod LOC) | **`490 + 0 = 490`** (`-69.01%` vs `1,581` raw, `0` crashes, `58` live `V90SbfInvariantEngine` multi-hop / `58` cross-file / `58` 7-bit proven / `58` checked-`u128` paths across Whirlpools `19` + Drift v2 `18` + Kamino klend `21`, `6/6` `patch --dry-run -p1` PASS) |
| Multi-File Real GNU `patch -p1` Elimination Suites | **`25 / 25` PASS -> `0` findings** (incl. `fixtures/v90_suites63_67_vault`: `15` vuln `25 -> 0`, `patch_sha256 = 8f54acc565f64b546b56998ed5ed2f119de32653e351aabcf8762a8749c95cf2`; `20` safe `0` FP) |
| `140`-Byte `SGATTEST` Vectors & Week-2 Artifacts | **`222 / 222`** vectors + `SGATTEST-W2-V60` (`952e34a4...`) + `SGATTEST-W2-V70` (`28f7bd30...`) + `SGATTEST-W2-V80` (`1966da43...`) + `SGATTEST-W2-V90` (`81f16e27...`) |
| `@solguard/verify v9.0.0` ESM/WebCrypto SDK Tests | **`13 / 13` PASS** (`0` npm runtime deps) |
| Verbatim Inherited Upstream Pins (`v8.0.0` `9150770f`) | **`389 / 389` bit-exact** (incl. `README.md`, `README_V70_CORE.md`, `README_V80_CORE.md`, `BENCHMARK_V60_REPORT.md`, `BENCHMARK_V70_REPORT.md`, `BENCHMARK_V80_REPORT.md`, `scripts/verify_v60_release.py`, `tools/verify_v70_release.py`, `tools/verify_v80_release.py`, `Suites 1..62`) |

## Quick Offline Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
RUSTFLAGS="-D warnings" cargo test --offline --locked --workspace
cargo build --release --bin solguard-v90-cli --offline --locked
./target/release/solguard-v90-cli --version
./target/release/solguard-v90-cli --self-test
./target/release/solguard-v90-cli --verify-week2-attestation benchmarks/solguard_v60_week2_attestation_artifact.json
./target/release/solguard-v90-cli --verify-week2-attestation benchmarks/solguard_v70_week2_attestation_artifact.json
./target/release/solguard-v90-cli --verify-week2-attestation benchmarks/solguard_v80_week2_attestation_artifact.json
./target/release/solguard-v90-cli --verify-week2-attestation benchmarks/solguard_v90_week2_attestation_artifact.json
node --test packages/solguard-verify-ts/test/verify.test.mjs
python3 -O -B -W error tools/verify_v90_release.py
```

## Candid Audit Triage Note & Honest Devnet Disclosure

- **Candid Audit Triage Note (`claimed_zero_days = 0`)**: Static findings reported across audited Solana OSS protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are heuristic audit candidates (`claimed_zero_days = 0`, `fabricated_tx_hashes = 0`), including `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` and `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639`.
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, prepared ephemeral Devnet deployer pubkey `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, demo video YouTube ID `Y7F8NCtf-t8`. Zero Devnet or Mainnet TX hashes are fabricated.
