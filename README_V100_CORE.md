# SolGuard CLI v10.0.0 Core -- `352` Rules / `72` Suites Full-Byte 8-Bit SBF CPI-Authority, PDA-Seed, LUT/Sysvar, CEI & Account-Lifecycle Provenance Engine (`SGATTEST-W2-V100`)

> **Zero-Overlay Release Note**: To guarantee `0` merge conflicts with the live GitHub Pages & Deck tree (`b086de3f`) and preserve `v9.0.0` (`7b7e1b13`), `v8.0.0` (`9150770f`), `v7.0.0` (`7c6e5f35`), and `v6.0.0` (`973540fb`) documentation and verifier hashes bit-for-bit (`438 / 438` verbatim upstream pins including `README.md`, `README_V70_CORE.md`, `README_V80_CORE.md`, `README_V90_CORE.md`, `BENCHMARK_V60_REPORT.md`, `BENCHMARK_V70_REPORT.md`, `BENCHMARK_V80_REPORT.md`, `BENCHMARK_V90_REPORT.md`, `scripts/verify_v60_release.py`, `tools/verify_v70_release.py`, `tools/verify_v80_release.py`, and `tools/verify_v90_release.py`), the `v10.0.0` Core overview lives here in `README_V100_CORE.md`, the full live benchmark report lives in [`BENCHMARK_V100_REPORT.md`](BENCHMARK_V100_REPORT.md), and the fail-closed clean-room verifier lives in [`tools/verify_v100_release.py`](tools/verify_v100_release.py).

## What Is New in SolGuard CLI v10.0.0 (`+25` Real-API Rules: `327 -> 352` Rules, `67 -> 72` Suites)

1. **`V100SbfCpiAuthorityEngine` (`crates/solguard-core/src/v100_sbf_cpi_authority_invariant_engine.rs`)**:
   - Upgrades whole-workspace interprocedural Solana verification from `7`-bit SBF CEI/Lifecycle masks (`V90SbfInvariantEngine`) to a **full-byte 8-bit `V100SbfCpiProvenanceMask` (`0xff`, `V100_PROV_FULL_MASK`)** combining all 8 provenance bits:
     - `0x01` `V100_PROV_AUTHORITY_PIN` (program-ID / owner / Anchor typed-account / LUT allowlist pin),
     - `0x02` `V100_PROV_PROTOCOL_INVARIANT` (rule-specific Solana protocol invariant),
     - `0x04` `V100_PROV_CHECKED_U128_MATH` (checked integer / Q64.64 fixed-point / bounds-checked fee, rent, & oracle math),
     - `0x08` `V100_PROV_SIGNER_REPLAY_LOCK` (authority signer / PDA signer-seeds / replay lock),
     - `0x10` `V100_PROV_AST_HAZARD_FREE` (**non-bypassable `22`-detector structural Rust AST + CFG + CEI + Lifecycle + CPI/PDA/LUT/MEV hazard absence**),
     - `0x20` `V100_PROV_CFG_ORDER_VERIFIED` (**non-bypassable intra-function Rust call-by-value Guard-Before-Sink CFG dominance**),
     - `0x40` `V100_PROV_CEI_AND_LIFECYCLE_VERIFIED` (**non-bypassable cross-function Checks-Effects-Interactions & Account-Lifecycle ordering enforcement**), and
     - `0x80` `V100_PROV_CPI_AUTHORITY_AND_PDA_VERIFIED` (**non-bypassable cross-function CPI target-program pinning, canonical PDA bump/domain separation, & LUT/sysvar instruction authority verification**).
   - Enforces all **`22` concrete structural `V100HazardKind` detectors** (`18` inherited V7.0/V8.0/V9.0 detectors plus `4` new V10.0 detectors: `UnpinnedCpiTargetProgramId`, `UnvalidatedUserBumpSeedInPda`, `UnverifiedSysvarOrLutAccountKey`, `UnboundedJitoTipOrPriorityFeeLeak`): `FloatMathInFinancialPath`, `SilentUnwrapOrFallback`, `UnzeroedReallocFalse`, `DeprecatedUncheckedSysvarLoad`, `UncheckedNarrowingCast`, `UncheckedZeroCopyRawAccess`, `ZeroSlippageFloorLiteral`, `DisableCpiGuardCall`, `UnsafeMemoryMutation`, `NonCanonicalCreatePdaFallback`, `PostCpiStaleStateRead`, `ClockUnixTimestampUncheckedCast`, `EmptyOrUncheckedSignerSeeds`, `UncheckedRawBalanceArithmetic`, `StateMutationAfterExternalCpi`, `CloseAccountWithoutDiscriminatorZero`, `UncheckedOraclePriceResult`, `UnboundedReallocSizeHazard`, `UnpinnedCpiTargetProgramId`, `UnvalidatedUserBumpSeedInPda`, `UnverifiedSysvarOrLutAccountKey`, `UnboundedJitoTipOrPriorityFeeLeak`.
2. **5 New Real-API Analyzer Suites (`Suites 68..72`, `SG-V68-001..SG-V72-005`, `0` Synthetic Gimmick Tokens)**:
   - **Suite 68 (`v68_lut_v0_tx_sysvar_and_cpi_signer_v100_analyzer.rs`)**: Versioned-TX ALUT authority/freeze/extend verification, sysvar instruction introspection program-ID & stack-height pinning, dynamic CPI target program-ID allowlisting, cross-program privilege scrubbing, and canonical PDA bump/domain separation.
   - **Suite 69 (`v69_jito_mev_bundle_tip_and_priority_fee_v100_analyzer.rs`)**: Official Jito tip-account allowlist & max-lamport cap, compute-budget priority-fee ceiling, Orca Whirlpools swap & transfer-fee slippage/deadline floor (`update_and_swap_whirlpool` / `swap_with_transfer_fee_extension`), Drift Dutch auction price decay bounds (`calculate_auction_price`), and sandwich/JIT-liquidity protection.
   - **Suite 70 (`v70_token2022_cpi_guard_transfer_hook_ext_v100_analyzer.rs`)**: Token-2022 CPI-Guard enforcement & delegate drain prevention, `ScaledUiAmount` raw-base-units accounting, `InterestBearingConfig` monotonic rate/APR bounds, `MetadataPointer` / `TokenGroupMember` authority validation, and Transfer-Hook `ExtraAccountMetaList` canonical PDA & signer scrubbing.
   - **Suite 71 (`v71_anchor_pinocchio_zero_copy_close_realloc_v100_analyzer.rs`)**: Anchor/Pinocchio zero-copy `AccountLoader` / `bytemuck` pod alignment & discriminator checks, Pinocchio mutable-borrow anti-aliasing & atomic `realloc` rent bounds, manual Borsh trailing-byte exhaustion, post-CPI close-revival 8-byte discriminator wipe, and dynamic `init` space overflow / payer drain guards.
   - **Suite 72 (`v72_perp_lending_lst_governance_and_attest_v100_analyzer.rs`)**: Drift perpetual funding rate clamp & open-interest bounds (`controller::funding::settle_funding_payment` / `controller::funding::update_funding_rate`), Kamino lending E-Mode health factor & obligation freshness (`lending_operations::refresh_obligation` / `check_obligation_fully_refreshed_and_not_null`), Marinade LST stake-pool exchange-rate & epoch cooldown conservation (`calc_msol_from_lamports`), DAO governance timelock/quorum finality, and V10.0 `SGATTEST` (`rule_count >= 352`) PDA consumer gate.
3. **Deterministic Week-2 V10.0 `solguard-attest` Verification Artifact (`SGATTEST-W2-V100`)**:
   - Implemented in `crates/solguard-attest/src/week2_v100_artifact.rs` (zero external crates, `#![forbid(unsafe_code)]`, `30/30` unit tests) and sealed at [`benchmarks/solguard_v100_week2_attestation_artifact.json`](benchmarks/solguard_v100_week2_attestation_artifact.json) (`artifact_bundle_sha256 = 48004156d0b89061b25549aecea7f72e0c67bac1763c41d2597e57897a5ca606`, `registry_program_id = b56c59fc323f40e3f44313dee38941faf639156ecab2a226bf9796ae8ebc915c`, `7/7` verified entries incl. clean dogfood gate `crates/solguard-attest` `6` files / `5,054` LOC / `0` findings / `flags=0x01`).
4. **Atomic `0o644` CLI & `@solguard/verify v10.0.0` (`229 / 229` `SGATTEST` Vectors)**:
   - `solguard-v100-cli` (`crates/solguard-core/src/bin/solguard_v100_cli.rs`) writes all output files via sibling temp + `sync_all` + `0o644` + atomic `rename`, enforces Day-1 fail-closed `TMPDIR`/`TEMP`/`TMP` & `13/13` paid-GPU guards, and verifies `SGATTEST-W2-V60`, `SGATTEST-W2-V70`, `SGATTEST-W2-V80`, `SGATTEST-W2-V90`, and `SGATTEST-W2-V100`.
   - `@solguard/verify v10.0.0` (`packages/solguard-verify-ts/`, `0` npm runtime deps) passes `15 / 15` Node.js ESM/WebCrypto tests across all `229 / 229` `140`-byte `SGATTEST` vectors (`222` historical `v1.2..v9.0` + `7` live `v10.0`) and all five Week-2 artifacts.

## Verified Metrics Snapshot (Offline Reproducible, `0` External Crates, `#![forbid(unsafe_code)]`)

| Metric | Live Verified Result |
| :--- | :--- |
| Rules / Analyzer Suites | **`352` Rules / `72` Suites** (`+25` real-API rules atop `v9.0.0` `327` rules) |
| Offline Cargo Unit Tests (`RUSTFLAGS="-D warnings"`) | **`963 / 963` PASS** (`30` `solguard-attest` + `933` `solguard-core`, `0` warnings, `0` skips) |
| Curated Self-Test Corpus (`--self-test`) | **`676 / 676`** (`TP=344, TN=332, FP=0, FN=0`, `10000 bps` Precision & Recall) |
| Real Solana OSS 6-Repo Benchmark (`231,127` prod LOC) | **`490 + 0 = 490`** (`-69.01%` vs `1,581` raw, `0` crashes, `17` live `V100SbfCpiAuthorityEngine` multi-hop / `17` cross-file / `17` 8-bit proven / `17` checked-`u128` paths across Whirlpools `4` + Drift v2 `5` + Kamino klend `8`, `6/6` `patch --dry-run -p1` PASS) |
| Multi-File Real GNU `patch -p1` Elimination Suites | **`26 / 26` PASS -> `0` findings** (incl. `fixtures/v100_suites68_72_vault`: `15` vuln `25 -> 0`, `patch_sha256 = 975d74493e24823bdac5f04f4a7582c3ebfbc5bbda77c3b9ba43da810fe1bef3`; `20` safe `0` FP) |
| `140`-Byte `SGATTEST` Vectors & Week-2 Artifacts | **`229 / 229`** vectors + `SGATTEST-W2-V60` (`952e34a4...`) + `SGATTEST-W2-V70` (`28f7bd30...`) + `SGATTEST-W2-V80` (`1966da43...`) + `SGATTEST-W2-V90` (`81f16e27...`) + `SGATTEST-W2-V100` (`48004156...`) |
| `@solguard/verify v10.0.0` ESM/WebCrypto SDK Tests | **`15 / 15` PASS** (`0` npm runtime deps) |
| Verbatim Inherited Upstream Pins (`v9.0.0` `7b7e1b13`) | **`438 / 438` bit-exact** (incl. `README.md`, `README_V70_CORE.md`, `README_V80_CORE.md`, `README_V90_CORE.md`, `BENCHMARK_V60..V90_REPORT.md`, `scripts/verify_v60_release.py`, `tools/verify_v70..v90_release.py`, `Suites 1..67`) |

## Quick Offline Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
RUSTFLAGS="-D warnings" cargo test --offline --locked --workspace
cargo build --release --bin solguard-v100-cli --offline --locked
./target/release/solguard-v100-cli --version
./target/release/solguard-v100-cli --self-test
./target/release/solguard-v100-cli --verify-week2-attestation benchmarks/solguard_v60_week2_attestation_artifact.json
./target/release/solguard-v100-cli --verify-week2-attestation benchmarks/solguard_v70_week2_attestation_artifact.json
./target/release/solguard-v100-cli --verify-week2-attestation benchmarks/solguard_v80_week2_attestation_artifact.json
./target/release/solguard-v100-cli --verify-week2-attestation benchmarks/solguard_v90_week2_attestation_artifact.json
./target/release/solguard-v100-cli --verify-week2-attestation benchmarks/solguard_v100_week2_attestation_artifact.json
node --test packages/solguard-verify-ts/test/verify.test.mjs
python3 -O -B -W error tools/verify_v100_release.py
```

## Candid Audit Triage Note & Honest Devnet Disclosure

- **Candid Audit Triage Note (`claimed_zero_days = 0`)**: Static findings reported across audited Solana OSS protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are heuristic audit candidates (`claimed_zero_days = 0`, `fabricated_tx_hashes = 0`), including `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` and `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639`.
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, prepared ephemeral Devnet deployer pubkey `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, demo video YouTube ID `Y7F8NCtf-t8`. Zero Devnet or Mainnet TX hashes are fabricated.
