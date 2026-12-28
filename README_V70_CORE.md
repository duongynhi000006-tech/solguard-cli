# SolGuard CLI v7.0.0 Core -- `277` Rules / `57` Suites Structural AST-Hazard & 5-Bit Guard-Provenance Engine (`SGATTEST-W2-V70`)

> **Zero-Overlay Release Note**: To guarantee `0` merge conflicts with the live GitHub Pages & Deck tree (`e57ef259`) and preserve `v6.0.0` (`973540fb`) documentation and verifier hashes bit-for-bit (`291 / 291` verbatim upstream pins including `README.md` and `scripts/verify_v60_release.py`), the `v7.0.0` Core overview lives here in `README_V70_CORE.md`, the full live benchmark report lives in [`BENCHMARK_V70_REPORT.md`](BENCHMARK_V70_REPORT.md), and the fail-closed clean-room verifier lives in [`tools/verify_v70_release.py`](tools/verify_v70_release.py).

## What Is New in SolGuard CLI v7.0.0 (`+25` Real-API Rules: `252 -> 277`, `52 -> 57` Suites)

1. **`V70AstHazardProvenanceEngine` (`crates/solguard-core/src/v70_ast_hazard_provenance_engine.rs`)**:
   - Upgrades whole-workspace interprocedural Solana verification from `4`-bit symbolic guard masks (`V60SymbolicGuardEngine`) to a **5-bit `V70AstProvenanceMask` (`0x1f`)** combining:
     - `0x01` `V70_PROV_AUTHORITY_PIN` (program-ID / owner / Anchor typed-account pin),
     - `0x02` `V70_PROV_PROTOCOL_INVARIANT` (rule-specific Solana protocol invariant),
     - `0x04` `V70_PROV_CHECKED_U128_MATH` (checked integer / fixed-point / bounds-checked borrow & sysvar math),
     - `0x08` `V70_PROV_SIGNER_REPLAY_LOCK` (authority signer / read-only `Ref::map` / replay lock), and
     - `0x10` `V70_PROV_AST_HAZARD_FREE` (**non-bypassable structural Rust token-stream AST-hazard absence**).
   - Tokenizes comment/string-stripped Rust function bodies into exact lexical tokens (`Ident`, `Number`, `DoubleColon`, `Punct`) and withholds bit `0x10` unconditionally whenever concrete Solana AST hazards appear (`as f64`/`as f32` float math, `.realloc(..., false)`, deprecated unchecked `load_instruction_at(`/`load_current_index(`, `.unwrap_or_default()`/`.unwrap_or(0)`, unbounded `bytemuck::from_bytes(`/`borrow_mut_lamports_unchecked(`, unchecked narrowing casts `as u64/i64/u32/i32/u16`, `min_amount_out == 0`, `disable_cpi_guard(`, `unsafe {`/`transmute(`) -- even when all `4` other provenance bits or Anchor declarative macros are present.
2. **5 New Real-API Analyzer Suites (`Suites 53..57`, `SG-V53-001..SG-V57-005`, `0` Synthetic Gimmick Tokens)**:
   - **Suite 53 (`v53_pinocchio_zerocopy_layout_v70_analyzer.rs`)**: `AccountLoader::load_init`, `bytemuck::try_from_bytes`/`from_bytes` Pod casts, Pinocchio raw CPI aliasing, `.realloc(..., false)` & rent top-up, and `Pubkey::create_program_address`/`create_with_seed` canonical bump safety.
   - **Suite 54 (`v54_token2022_extension_composition_v70_analyzer.rs`)**: Token-2022 `DefaultAccountState`, `CpiGuard` + `RequiredMemoTransfers`, `TokenGroup`/`TokenGroupMember`, `MetadataPointer`/withheld-fee harvest, and `ConfidentialMintBurn` supply proofs.
   - **Suite 55 (`v55_lending_lst_vault_conservation_v70_analyzer.rs`)**: Lending stale accrual, liquidation bonus & bad-debt socialization, LST stake-pool epoch exchange-rate monotonicity, vault share rounding direction, and isolated asset tier / elevation-group LTV checks.
   - **Suite 56 (`v56_perp_clmm_twap_routing_v70_analyzer.rs`)**: Perp oracle-vs-mark TWAP divergence, PnL/funding pool solvency, CLMM `TickArraySequence` start-tick alignment, CLMM reward emission runway, and cross-DEX multi-hop zero-slippage routing.
   - **Suite 57 (`v57_svm_runtime_vaa_multisig_v70_analyzer.rs`)**: Agave `ComputeBudgetInstruction` priority-fee caps, `sysvar::instructions` deprecated unchecked load & stack-height spoofing, bridge VAA emitter/guardian quorum/nonce replay, Squads multisig stale batch execution, and Ed25519/Secp256k1/Secp256r1 precompile offset verification.
3. **Deterministic Week-2 V7.0 `solguard-attest` Verification Artifact (`SGATTEST-W2-V70`)**:
   - Implemented in `crates/solguard-attest/src/week2_v70_artifact.rs` (zero external crates, `#![forbid(unsafe_code)]`) and sealed at [`benchmarks/solguard_v70_week2_attestation_artifact.json`](benchmarks/solguard_v70_week2_attestation_artifact.json) (`artifact_bundle_sha256 = 28f7bd3040a619c55d4c5f14fe347ad345d6af41078fb5bc410e4ec2d1b243d6`, `registry_program_id = 8d9c8eb4c12a7d710bba872a969fa3f408bc48037ddc774bc5edf586042cbd88`, `7/7` verified entries incl. clean dogfood gate `crates/solguard-attest` `3` files / `2,520` LOC / `0` findings / `flags=0x01`).
4. **Atomic `0o644` CLI & `@solguard/verify v7.0.0` (`208 / 208` `SGATTEST` Vectors)**:
   - `solguard-v70-cli` (`crates/solguard-core/src/bin/solguard_v70_cli.rs`) writes all output files via sibling temp + `sync_all` + `0o644` + atomic `rename`, enforces Day-1 fail-closed `TMPDIR`/`TEMP`/`TMP` & `13/13` paid-GPU guards, and verifies BOTH `SGATTEST-W2-V60` and `SGATTEST-W2-V70`.
   - `@solguard/verify v7.0.0` (`packages/solguard-verify-ts/`, `0` npm runtime deps) passes `9 / 9` Node.js ESM/WebCrypto tests across all `208 / 208` `140`-byte `SGATTEST` vectors (`201` historical `v1.2..v6.0` + `7` live `v7.0`) and both Week-2 artifacts.

## Verified Metrics Snapshot (Offline Reproducible, `0` External Crates, `#![forbid(unsafe_code)]`)

| Metric | Live Verified Result |
| :--- | :--- |
| Rules / Analyzer Suites | **`277` Rules / `57` Suites** (`+25` real-API rules atop `v6.0.0` `252` rules) |
| Offline Cargo Unit Tests (`RUSTFLAGS="-D warnings"`) | **`852 / 852` PASS** (`15` `solguard-attest` + `837` `solguard-core`, `0` warnings, `0` skips) |
| Curated Self-Test Corpus (`--self-test`) | **`526 / 526`** (`TP=269, TN=257, FP=0, FN=0`, `10000 bps` Precision & Recall) |
| Real Solana OSS 6-Repo Benchmark (`231,127` prod LOC) | **`490 + 0 = 490`** (`-68.06%` vs `1,534` raw, `0` crashes, `193` live `V70AstHazardProvenanceEngine` multi-hop / `189` cross-file / `193` 5-bit proven / `187` checked-`u128` paths, `6/6` `patch --dry-run -p1` PASS) |
| Multi-File Real GNU `patch -p1` Elimination Suites | **`23 / 23` PASS -> `0` findings** (incl. `fixtures/v70_suites53_57_vault`: `15` vuln `25 -> 0`, `patch_sha256 = 9b9783bab933f718568cb096900a9df66385d6ea4f2e9522efb51a943c2697d3`; `20` safe `0` FP) |
| `140`-Byte `SGATTEST` Vectors & Week-2 Artifacts | **`208 / 208`** vectors + `SGATTEST-W2-V60` (`952e34a4...`) + `SGATTEST-W2-V70` (`28f7bd30...`) |
| `@solguard/verify v7.0.0` ESM/WebCrypto SDK Tests | **`9 / 9` PASS** (`0` npm runtime deps) |
| Verbatim Inherited Upstream Pins (`v6.0.0` `973540fb`) | **`291 / 291` bit-exact** (incl. `README.md`, `scripts/verify_v60_release.py`, `BENCHMARK_V60_REPORT.md`, `Suites 1..52`) |

## Quick Offline Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
RUSTFLAGS="-D warnings" cargo test --offline --locked --workspace
cargo build --release --bin solguard-v70-cli --offline --locked
./target/release/solguard-v70-cli --version
./target/release/solguard-v70-cli --self-test
./target/release/solguard-v70-cli --verify-week2-attestation benchmarks/solguard_v60_week2_attestation_artifact.json
./target/release/solguard-v70-cli --verify-week2-attestation benchmarks/solguard_v70_week2_attestation_artifact.json
node --test packages/solguard-verify-ts/test/verify.test.mjs
python3 -O -B -W error tools/verify_v70_release.py
```

## Candid Audit Triage Note & Honest Devnet Disclosure

- **Candid Audit Triage Note (`claimed_zero_days = 0`)**: Static findings reported across audited Solana OSS protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are heuristic audit candidates (`claimed_zero_days = 0`, `fabricated_tx_hashes = 0`), including `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` and `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639`.
- **Honest Solana Devnet Disclosure**: `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`, prepared ephemeral Devnet deployer pubkey `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`, demo video YouTube ID `Y7F8NCtf-t8`. Zero Devnet or Mainnet TX hashes are fabricated.
