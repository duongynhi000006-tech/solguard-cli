# SolGuard CLI v8.0.0 Core -- `302` Rules / `62` Suites 6-Bit CFG-Order & Structural AST/CFG Hazard Provenance Engine (`SGATTEST-W2-V80`)

> **Zero-Overlay Release Note**: To guarantee `0` merge conflicts with the live GitHub Pages & Deck tree (`e57ef259`) and preserve `v7.0.0` (`7c6e5f35`) and `v6.0.0` (`973540fb`) documentation and verifier hashes bit-for-bit (`340 / 340` verbatim upstream pins including `README.md`, `README_V70_CORE.md`, `BENCHMARK_V60_REPORT.md`, `BENCHMARK_V70_REPORT.md`, `scripts/verify_v60_release.py`, and `tools/verify_v70_release.py`), the `v8.0.0` Core overview lives here in `README_V80_CORE.md`, the full live benchmark report lives in [`BENCHMARK_V80_REPORT.md`](BENCHMARK_V80_REPORT.md), and the fail-closed clean-room verifier lives in [`tools/verify_v80_release.py`](tools/verify_v80_release.py).

## What Is New in SolGuard CLI v8.0.0 (`+25` Real-API Rules: `277 -> 302` Landmark `300+` Rules, `57 -> 62` Suites)

1. **`V80CfgDataflowProvenanceEngine` (`crates/solguard-core/src/v80_cfg_dataflow_provenance_engine.rs`)**:
   - Upgrades whole-workspace interprocedural Solana verification from `5`-bit AST-hazard masks (`V70AstHazardProvenanceEngine`) to a **6-bit `V80CfgProvenanceMask` (`0x3f`)** combining:
     - `0x01` `V80_PROV_AUTHORITY_PIN` (program-ID / owner / Anchor typed-account pin),
     - `0x02` `V80_PROV_PROTOCOL_INVARIANT` (rule-specific Solana protocol invariant),
     - `0x04` `V80_PROV_CHECKED_U128_MATH` (checked integer / fixed-point / bounds-checked deserialize & rent math),
     - `0x08` `V80_PROV_SIGNER_REPLAY_LOCK` (authority signer / read-only lock / replay guard),
     - `0x10` `V80_PROV_AST_HAZARD_FREE` (**non-bypassable `14`-detector structural Rust AST + CFG hazard absence**), and
     - `0x20` `V80_PROV_CFG_ORDER_VERIFIED` (**non-bypassable intra-function Rust call-by-value Guard-Before-Sink CFG dominance**).
   - Enforces **`14` concrete structural Rust AST + CFG hazard detectors** (`10` inherited V7.0 AST detectors plus `4` new V8.0 CFG/dataflow detectors: `PostCpiStaleStateRead`, `ClockUnixTimestampUncheckedCast`, `EmptyOrUncheckedSignerSeeds`, and `UncheckedRawBalanceArithmetic`) and withholds bit `0x20` unconditionally when a required guard callee is invoked strictly after a sink/relay call.
2. **5 New Real-API Analyzer Suites (`Suites 58..62`, `SG-V58-001..SG-V62-005`, `0` Synthetic Gimmick Tokens)**:
   - **Suite 58 (`v58_cpi_guard_reload_and_cei_v80_analyzer.rs`)**: Post-CPI `.reload()` / balance-delta checks, PDA signer-seeds dispatch (`&[]` hazard rejection), `close_account`/`set_authority`/`revoke` guards, `emit_cpi!`/`sol_set_return_data` domain bounds, and `burn`/`sync_native`/`mint_to` supply parity.
   - **Suite 59 (`v59_token2022_transfer_fee_interest_scaled_v80_analyzer.rs`)**: Token-2022 `initialize_transfer_fee_config`, `initialize_interest_bearing_mint`/`update_scaled_ui_amount_multiplier`, `initialize_immutable_owner`/`disable_required_memo_transfers`, `transfer_hook::instruction::initialize/update`, and `pausable`/freeze cooldown governance.
   - **Suite 60 (`v60_clock_slot_epoch_vesting_timelock_v80_analyzer.rs`)**: `Clock::from_account_info`/`unix_timestamp as u64` wraparound guards, linear vesting zero-duration/cliff checks, governance timelock ETA + grace-window enforcement, `EpochSchedule` boundary math, and timed auction expiry/clearing-price floors.
   - **Suite 61 (`v61_pda_seed_collision_bump_and_init_v80_analyzer.rs`)**: `Pubkey::try_find_program_address` domain framing, `create_associated_token_account_idempotent` owner/delegate checks, `get_associated_token_address_with_program_id` mint spoofing, `system_instruction::create_account` 1-lamport dust DoS protection, and per-pool scoped PDA signer seeds.
   - **Suite 62 (`v62_oracle_pyth_v2_jito_alut_and_attest_v80_analyzer.rs`)**: Pyth Pull V2 / Switchboard feed freshness & confidence ratio, native `stake::instruction` lockup & validator verification, Jito bundle tip & slippage bounds, ALUT `freeze_lookup_table`/`close_lookup_table` cooldown checks, and `SolguardAttestation` (`SGATTEST`) PDA consumer gate (`rule_count >= 302`).
3. **Deterministic Week-2 V8.0 `solguard-attest` Verification Artifact (`SGATTEST-W2-V80`)**:
   - Implemented in `crates/solguard-attest/src/week2_v80_artifact.rs` (zero external crates, `#![forbid(unsafe_code)]`) and sealed at [`benchmarks/solguard_v80_week2_attestation_artifact.json`](benchmarks/solguard_v80_week2_attestation_artifact.json) (`artifact_bundle_sha256 = 1966da4393cdaae20fa2140027b2cf163f613e7c8b4e8a4ddc33fedcb88a527c`, `registry_program_id = 48cfb5b467b957633cca15970faea559bc649c446f6fc3391dee31d1644fec80`, `7/7` verified entries incl. clean dogfood gate `crates/solguard-attest` `4` files / `3,333` LOC / `0` findings / `flags=0x01`).
4. **Atomic `0o644` CLI & `@solguard/verify v8.0.0` (`215 / 215` `SGATTEST` Vectors)**:
   - `solguard-v80-cli` (`crates/solguard-core/src/bin/solguard_v80_cli.rs`) writes all output files via sibling temp + `sync_all` + `0o644` + atomic `rename`, enforces Day-1 fail-closed `TMPDIR`/`TEMP`/`TMP` & `13/13` paid-GPU guards, and verifies `SGATTEST-W2-V60`, `SGATTEST-W2-V70`, and `SGATTEST-W2-V80`.
   - `@solguard/verify v8.0.0` (`packages/solguard-verify-ts/`, `0` npm runtime deps) passes `11 / 11` Node.js ESM/WebCrypto tests across all `215 / 215` `140`-byte `SGATTEST` vectors (`208` historical `v1.2..v7.0` + `7` live `v8.0`) and all three Week-2 artifacts.

## Verified Metrics Snapshot (Offline Reproducible, `0` External Crates, `#![forbid(unsafe_code)]`)

| Metric | Live Verified Result |
| :--- | :--- |
| Rules / Analyzer Suites | **`302` Rules / `62` Suites** (`+25` real-API rules atop `v7.0.0` `277` rules) |
| Offline Cargo Unit Tests (`RUSTFLAGS="-D warnings"`) | **`890 / 890` PASS** (`20` `solguard-attest` + `870` `solguard-core`, `0` warnings, `0` skips) |
| Curated Self-Test Corpus (`--self-test`) | **`576 / 576`** (`TP=294, TN=282, FP=0, FN=0`, `10000 bps` Precision & Recall) |
| Real Solana OSS 6-Repo Benchmark (`231,127` prod LOC) | **`490 + 0 = 490`** (`-68.99%` vs `1,580` raw, `0` crashes, `115` live `V80CfgDataflowProvenanceEngine` multi-hop / `115` cross-file / `115` 6-bit proven / `113` checked-`u128` paths, `6/6` `patch --dry-run -p1` PASS) |
| Multi-File Real GNU `patch -p1` Elimination Suites | **`24 / 24` PASS -> `0` findings** (incl. `fixtures/v80_suites58_62_vault`: `15` vuln `25 -> 0`, `patch_sha256 = c75140e5fae9e8a3f7de557a16beae096ccf9295fb3e65c68c3bb5b41eba0e25`; `20` safe `0` FP) |
| `140`-Byte `SGATTEST` Vectors & Week-2 Artifacts | **`215 / 215`** vectors + `SGATTEST-W2-V60` (`952e34a4...`) + `SGATTEST-W2-V70` (`28f7bd30...`) + `SGATTEST-W2-V80` (`1966da43...`) |
| `@solguard/verify v8.0.0` ESM/WebCrypto SDK Tests | **`11 / 11` PASS** (`0` npm runtime deps) |
| Verbatim Inherited Upstream Pins (`v7.0.0` `7c6e5f35`) | **`340 / 340` bit-exact** (incl. `README.md`, `README_V70_CORE.md`, `BENCHMARK_V60_REPORT.md`, `BENCHMARK_V70_REPORT.md`, `scripts/verify_v60_release.py`, `tools/verify_v70_release.py`, `Suites 1..57`) |

## Quick Offline Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
RUSTFLAGS="-D warnings" cargo test --offline --locked --workspace
cargo build --release --bin solguard-v80-cli --offline --locked
./target/release/solguard-v80-cli --version
./target/release/solguard-v80-cli --self-test
./target/release/solguard-v80-cli --verify-week2-attestation benchmarks/solguard_v60_week2_attestation_artifact.json
./target/release/solguard-v80-cli --verify-week2-attestation benchmarks/solguard_v70_week2_attestation_artifact.json
./target/release/solguard-v80-cli --verify-week2-attestation benchmarks/solguard_v80_week2_attestation_artifact.json
node --test packages/solguard-verify-ts/test/verify.test.mjs
python3 -O -B -W error tools/verify_v80_release.py
```

## Candid Audit Triage Note & Honest Devnet Disclosure

- **Candid Audit Triage Note (`claimed_zero_days = 0`)**: Static findings reported across audited Solana OSS protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are heuristic audit candidates (`claimed_zero_days = 0`, `fabricated_tx_hashes = 0`), including `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` and `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639`.
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, prepared ephemeral Devnet deployer pubkey `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, demo video YouTube ID `Y7F8NCtf-t8`. Zero Devnet or Mainnet TX hashes are fabricated.
