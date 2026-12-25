# SolGuard CLI (`v1.2.0`) -- Zero-Dependency Pure-Rust Solana Static Security Analyzer & 140-Byte SBF Attestation Registry

[![Live Interactive Workbench](https://img.shields.io/badge/Live_Workbench-GitHub_Pages-10b981)](https://duongynhi000006-tech.github.io/solguard-cli/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **Live `$0` Interactive GitHub Pages Workbench**: **[https://duongynhi000006-tech.github.io/solguard-cli/](https://duongynhi000006-tech.github.io/solguard-cli/)** (Strict-CSP, `0` CDN, `48`-Rule Searchable Catalog, `11`-Class Sealevel Diff Lab, Live Pure-JS `140`-Byte Borsh & FIPS 180-4 SHA-256 Attestation Decoder)
- **Public GitHub Monorepo**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Colosseum Eternal Hackathon Project**: `https://colosseum.com/arena/projects/solguard-cli`
- **Author**: Nguyen Quang Huy | **License**: Apache-2.0 (`LICENSE`)
- **Hard Engineering Guarantees**: `#![forbid(unsafe_code)]`, **`0` external crate dependencies**, `0` floating-point math in security/attestation logic, **`0` warnings under `RUSTFLAGS="-D warnings"`**, **`199/199` offline Cargo unit tests PASS** (`194` core + `5` attest).

---


![SolGuard CLI v1.2.0 -- Zero-Dependency Pure-Rust Solana Static Security Analyzer](docs/media/cover_solguard_v12_1920x1080.png)

![Figure 1: SolGuard CLI v1.2.0 Real OSS Benchmark (633 Solana Rust Files / 201,987 LOC)](docs/media/fig1_solguard_v12_oss_benchmark_300dpi.png)

![Figure 2: 140-Byte solguard-attest Borsh Layout & 48-Rule Suite Coverage](docs/media/fig2_solguard_v12_140b_attestation_and_rules_300dpi.png)
## 1. Honest Solana Devnet Scope Disclosure

- **`host_unit_tests_passed`**: `199/199` (`194` `solguard-core` + `5` `solguard-attest`, `0` warnings under `RUSTFLAGS="-D warnings"`)
- **`self_scan_findings`** (`crates/solguard-attest/src/lib.rs`): **`0`** (`41.82 ms`)
- **`devnet_program_deployed`**: **`false`**
- **`live_mainnet_program_deployed`**: **`false`**
- **Prepared Ephemeral Devnet Deployer Pubkey**: **`DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`**
  - `crates/solguard-attest` implements the complete deterministic `140`-byte Borsh PDA state layout (`"SGATTEST"`), `RecordAttestation` / `RevokeAttestation` instruction codec, and all 4 security invariants (`sbf-entrypoint` feature gate ready for `cargo build-sbf` + `solana program deploy`).
  - Live Solana Devnet deployment is pending free Devnet SOL faucet funding (cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; web faucet is CAPTCHA-gated). Zero Mainnet or live Devnet TX receipts are claimed prior to live deployment.

---

## 2. Monorepo Layout (Pure-Rust, Zero External Crates)

```text
.
|-- Cargo.toml                                # Workspace root (version 1.2.0, edition 2021, Apache-2.0)
|-- Cargo.lock                                # Deterministic lockfile (0 external crates)
|-- LICENSE                                   # Apache-2.0
|-- .gitignore                                # Standard Rust & SARIF/attestation output ignores
|-- .solguardignore.example                   # Production exclusion template for Solana/Anchor workspaces
|-- README_MONOREPO.md                        # Unified public monorepo guide (this file)
|-- BENCHMARK_V12_REPORT.md                   # Complete Week 1 -> Week 2 OSS benchmark report
|-- real_oss_benchmark_v12.json               # Verbatim machine-readable benchmark telemetry
|-- .github/
|   `-- workflows/
|       `-- solguard-sarif.yml                # Offline CI build, 199/199 tests, self-test & OASIS SARIF v2.1.0 upload
|-- scripts/
|   `-- verify_monorepo_release.py            # Zero-dep offline release & Cargo verification harness
`-- crates/
    |-- solguard-core/                        # Static security engine (48 rules, 12 suites) + solguard-v12-cli binary
    |   |-- Cargo.toml
    |   `-- src/
    |       |-- lib.rs
    |       |-- bin/solguard_v12_cli.rs       # Production CLI binary (`solguard-v12-cli`)
    |       |-- solana_ir.rs                  # Zero-dep Solana/Anchor lexical & semantic IR
    |       |-- workspace_scanner.rs          # Single-process recursive scanner, --exclude-tests, .solguardignore
    |       |-- sarif_benchmark.rs            # Unified OASIS SARIF v2.1.0 emitter + 68-fixture self-test + SHA-256
    |       |-- sealevel_analyzer.rs          # Suite 12: SG-SLV-001..008 (11/11 coral-xyz/sealevel-attacks)
    |       |-- cpi_privilege_analyzer.rs     # CPI privilege escalation & Anchor CpiContext callee resolution
    |       |-- pda_oracle_analyzer.rs        # Canonical bump, PDA validation & oracle freshness/staleness
    |       |-- account_lifecycle_analyzer.rs # Account closing, revival, reallocation & rent safety
    |       |-- token2022_analyzer.rs         # Token-2022 transfer fee/hook/permanent-delegate extensions
    |       |-- anchor_alt_analyzer.rs        # Anchor constraints & Address Lookup Table validation
    |       |-- vault_rounding_analyzer.rs    # Vault share inflation & directional rounding checks
    |       |-- flash_loan_analyzer.rs        # Instruction introspection & flash-loan invariant guards
    |       |-- perp_clmm_gov_analyzer.rs     # Perp/CLMM tick bounds & governance timelock checks
    |       |-- reward_callback_bridge_analyzer.rs # Reward accounting, callback & bridge verification
    |       `-- modern_solana_exploit_analyzer.rs  # Modern Solana program security patterns
    `-- solguard-attest/                      # Deterministic 140-byte Solana SBF PDA attestation registry
        |-- Cargo.toml
        `-- src/lib.rs                        # Exact 140-byte SGATTEST Borsh codec, PDA seeds & 4 security invariants
```

> **Note on CLI Packaging**: The standalone production binary **`solguard-v12-cli`** is compiled directly from `crates/solguard-core/src/bin/solguard_v12_cli.rs` inside the 2-crate zero-dependency Cargo workspace (`crates/solguard-core` + `crates/solguard-attest`), preserving 100% bit-exact parity with the sealed v1.2.0 benchmark release (`199/199` tests: `194` core + `5` attest).

---

## 3. Verified Real Solana Open-Source Benchmarks (`633` Files / `201,987` LOC, `0` Crashes)

All numbers below match `real_oss_benchmark_v12.json` (`SHA-256: 91bbe06e...`) and the interactive GitHub Pages Workbench verbatim:

| Benchmark Metric | Week 1 (`v1.1.0`, `40` rules) | **Week 2 (`v1.2.0`, `48` rules)** | Delta |
| :--- | :---: | :---: | :---: |
| **Total Scan Time (`633` Real Solana `.rs` Files)** | `8.59 s` | **`1.63 s`** | **`5.3x` faster (`0` crashes)** |
| **`coral-xyz/sealevel-attacks @24555d04` `insecure/` Recall** | `3 / 11` (`27.3%`) | **`11 / 11` (`100.0%`)** (+ `2/2` `insecure-still*`) | **`+8` classes (`+72.7 pp`)** |
| **`sealevel-attacks` `recommended/` False Positives** | `0 / 11` (`0.0%`) | **`0 / 11` (`0.0%`)** | **Zero regression** |
| **`sealevel-attacks` `secure/` Flagged** | `2 / 11` | **`1 / 11`** *(true missing SPL Token owner check in `1-data/secure`)* | **Both conservative FPs fixed** |
| **`orca-so/whirlpools @044d0828` Raw -> `--exclude-tests`** | `775` raw / `82` prod (`4,827 ms`) | **`747` raw -> `54` prod (`122.74 ms`)** | **`-92.77%` vs raw (`-93.03%` vs W1)** |
| **`solana-program/token-2022 @23050008` Raw -> `--exclude-tests`** | `29` raw (`3,366 ms`) | **`29` raw -> `21` prod (`410.31 ms`)** | **`-27.6%` noise, `8.2x` faster** |
| **Built-In `68`-Fixture Corpus Self-Test** | -- | **`40` TP, `0` FP, `0` FN, `28` TN (`100.00%` P/R)** | **Deterministic SHA-256** |
| **Offline Unit Tests (`RUSTFLAGS="-D warnings"`)** | `184` tests | **`199 / 199` PASS (`194` core + `5` attest)** | **`+15` tests, `0` warnings** |
| **`solguard-attest` Dogfooding Self-Scan** | Blueprint | **`0` findings (`41.82 ms`)** | **Clean 140-byte SBF crate** |

### Pinned `140`-Byte `SGATTEST` Receipt Vectors (Verifiable Live in the GitHub Pages Decoder)
- **`sealevel-attacks @24555d04`**: `15` SARIF results, `sarif_sha256 = 42a310f1079382574435d9df5e8c62e7f7b278ee9c64116339644a54357e8550`, `state_sha256 = 88088764000aa302a1d5e1f0ae99fd339bc6b6cbc1838d43a32211813e8ddb0c`.
- **`orca-so/whirlpools @044d0828` (`--exclude-tests`)**: `54` SARIF results (`27` CRITICAL, `27` HIGH), `sarif_sha256 = 33c48b96ef34bc219cb4c4f90332e4102178f636dbf0a12ba0c6207a2ce5fff8`, `state_sha256 = 568f3563c93155b88391f2deb50c0000e51a072a2c928fbea2dba7dc601b371a`.

---

## 4. Quick Start (100% Offline, Zero Network Required)

```bash
# 1. Run all 199/199 unit tests with zero warnings (0 external crates)
RUSTFLAGS="-D warnings" cargo test --workspace --offline

# 2. Build optimized release binary (#![forbid(unsafe_code)])
RUSTFLAGS="-D warnings" cargo build --release --bin solguard-v12-cli --offline

# 3. Verify CLI version, 48-rule catalog & 68-fixture 100% P/R self-test
./target/release/solguard-v12-cli --version
./target/release/solguard-v12-cli --rules
./target/release/solguard-v12-cli --self-test

# 4. Scan your Solana / Anchor workspace -> unified OASIS SARIF v2.1.0 + 140-byte attestation
./target/release/solguard-v12-cli \
  --scan-dir ./programs \
  --exclude-tests \
  --sarif-out solguard.sarif.json \
  --attest-out solguard.attest.json \
  --program-id 1111111111111111111111111111111111111111111111111111111111111111 \
  --commit-sha "$(git rev-parse HEAD)" \
  --fail-on critical

# 5. Run full read-only release verification harness (pins + hygiene + cargo test + SARIF self-scan)
python3 -O -B -W error scripts/verify_monorepo_release.py --run-cargo
```

---

## 5. GitHub Actions OASIS SARIF v2.1.0 Integration

This repository ships `.github/workflows/solguard-sarif.yml`, which compiles `solguard-v12-cli` completely offline with `RUSTFLAGS="-D warnings"`, runs all `199/199` tests and the `68`-fixture `--self-test`, dogfood-scans `crates/solguard-attest` (`0` findings), emits both `solguard.sarif.json` (OASIS SARIF v2.1.0) and `solguard.attest.json` (`140`-byte `SGATTEST` receipt), and uploads the SARIF report to GitHub Code Scanning via `github/codeql-action/upload-sarif@v3`.

---

## 6. Interactive Workbench & Visual Media

- **Interactive Portal**: Open **[https://duongynhi000006-tech.github.io/solguard-cli/](https://duongynhi000006-tech.github.io/solguard-cli/)** to search all `48` compiled rules, inspect side-by-side vulnerable vs recommended `sealevel-attacks` diffs, and decode or tamper-test `140`-byte `SolguardAttestation` payloads directly in the browser with zero network calls.
- **Complete Benchmark Details**: See [`BENCHMARK_V12_REPORT.md`](BENCHMARK_V12_REPORT.md) and [`real_oss_benchmark_v12.json`](real_oss_benchmark_v12.json).
