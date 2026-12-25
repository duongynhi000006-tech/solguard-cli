# SolGuard CLI (`v1.4.0`) -- Zero-Dependency Pure-Rust Solana Static & Interprocedural CPI Taint Analyzer (`62` Rules), Composite GitHub Action & `@solguard/verify` TypeScript/ESM SDK

[![Live Interactive Workbench](https://img.shields.io/badge/Live_Workbench-GitHub_Pages-10b981)](https://duongynhi000006-tech.github.io/solguard-cli/)
[![10-Slide Pitch Deck PDF](https://img.shields.io/badge/Pitch_Deck-10_Slides_PDF-a855f7)](deck/solguard_v13_colosseum_accelerator_deck.pdf)
[![Product Demo 150s](https://img.shields.io/badge/Product_Demo-150s_YouTube-14f195)](https://youtu.be/RmHduZjUdmw)
[![Founder Pitch 115s](https://img.shields.io/badge/Founder_Pitch-115s_YouTube-38bdf8)](https://youtu.be/-sfSrBUHJcA)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **Live `$0` Interactive GitHub Pages Workbench (`v1.4.0`)**: **[https://duongynhi000006-tech.github.io/solguard-cli/](https://duongynhi000006-tech.github.io/solguard-cli/)** (Strict-CSP `default-src 'self'`, `0` CDN, `62`-Rule / `14`-Suite Searchable Catalog, **`15`-Class** Sealevel + Suite 13 Diff Lab, Multi-File Interprocedural Call-Graph Comparison, Live Browser `@solguard/verify` `19/19` `140`-Byte Borsh & WebCrypto/FIPS 180-4 SHA-256 Attestation Decoder)
- **10-Slide `$250k` Accelerator Pitch Deck (PDF)**: **[`deck/solguard_v13_colosseum_accelerator_deck.pdf`](deck/solguard_v13_colosseum_accelerator_deck.pdf)** (`SHA-256: fc762c02...`, media provenance & slide index in [`README_MEDIA_AND_DECK.md`](README_MEDIA_AND_DECK.md))
- **Live Product Demo Video (`150s`, Unlisted)**: **[https://youtu.be/RmHduZjUdmw](https://youtu.be/RmHduZjUdmw)**
- **Live Founder Pitch Video (`115s`, Unlisted)**: **[https://youtu.be/-sfSrBUHJcA](https://youtu.be/-sfSrBUHJcA)**
- **Public GitHub Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Colosseum Eternal Hackathon Project (`#18310`)**: `https://colosseum.com/arena/projects/solguard-cli`
- **Author**: Nguyen Quang Huy | **License**: [Apache-2.0](LICENSE)
- **Hard Engineering Guarantees**: `#![forbid(unsafe_code)]`, **`0` external Rust crate dependencies**, **`0` npm runtime dependencies** in `@solguard/verify`, `0` floating-point math in security/attestation logic, **`0` compiler warnings under `RUSTFLAGS="-D warnings"`**, **`223/223` offline Cargo unit tests PASS** (`218` `solguard-core` + `5` `solguard-attest`), **`96/96` curated self-test corpus (`100.00%` P/R; preserves all `84/84` v1.3 fixtures with `0` cross-contamination)**, and **`5/5` `@solguard/verify` WebCrypto tests PASS** across all **`19/19`** `140`-byte `SGATTEST` vectors.

---

## 1. Honest Solana Devnet Scope Disclosure

- **`host_unit_tests_passed`**: `223 / 223` (`218` `solguard-core` + `5` `solguard-attest`, `0` warnings under `RUSTFLAGS="-D warnings"`)
- **`ts_sdk_tests_passed`**: `5 / 5` (`node --test packages/solguard-verify-ts/test/verify.test.mjs`, WebCrypto + pure-JS FIPS 180-4 SHA-256 bit-exact across `19/19` `140`-byte `SGATTEST` vectors: `5/5` v1.2 + `7/7` v1.3 + `7/7` v1.4 incl. clean dogfood gate)
- **`self_scan_findings`** (`crates/solguard-attest/src/lib.rs`): **`0`** (`1` file, `772` LOC, `15` functions, `11` call edges, `flags = 0x01`, `clean_critical_gate_passed = true`, `rule_count = 62`)
- **`devnet_program_deployed`**: **`false`**
- **`live_mainnet_program_deployed`**: **`false`**
- **Prepared Ephemeral Devnet Deployer Pubkey**: **`DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`**
  - `crates/solguard-attest` implements the exact deterministic `140`-byte Borsh PDA state layout (`"SGATTEST"`), `RecordAttestation` / `RevokeAttestation` instruction codec, and all 4 SBF security invariants. Live Solana Devnet deployment remains pending free Devnet SOL faucet funding (cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; web faucet is CAPTCHA-gated). Zero Mainnet or live Devnet TX receipts are claimed prior to live deployment.

---

## 2. What Is New in SolGuard v1.4.0 (`56 -> 62` Rules: Interprocedural Call-Graph & Cross-Function CPI Taint Engine)

### A. Suite 14: Deterministic Zero-Dependency Interprocedural Call-Graph & Cross-Function Taint Propagation (`SG-V14-001..006`)
Implemented in [`crates/solguard-core/src/interprocedural_cpi_taint_analyzer.rs`](crates/solguard-core/src/interprocedural_cpi_taint_analyzer.rs) with `0` external crates, `#![forbid(unsafe_code)]`, deterministic `BTreeMap`/`BTreeSet` call-graph construction, bounded cycle-safe multi-hop taint propagation (`MAX_TAINT_DEPTH = 6`), and order-sensitive caller/wrapper sanitizer summaries (`0` false positives on validated wrappers; **`0` cross-contamination across all `84/84` inherited v1.3 fixtures**, `0` Marinade Suite 14 FP, and `0/11` `sealevel-attacks/recommended/` FP):

| Rule ID | Name | Severity | CWE | Interprocedural Attack Surface |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V14-001` | `InterproceduralUncheckedCpiProgramTaint` | `CRITICAL` | `CWE-20` | Untrusted `UncheckedAccount`/`AccountInfo` program flows across helper/module calls into `CpiContext::new*` / `invoke*` target |
| `SG-V14-002` | `InterproceduralMissingSignerTaintToPrivilegedSink` | `CRITICAL` | `CWE-862` | Unauthenticated authority account propagates across function/module boundaries into PDA-signed CPI, lamport drain, or admin config write |
| `SG-V14-003` | `InterproceduralRemainingAccountsTaintToCpi` | `CRITICAL` | `CWE-284` | Unvalidated `ctx.remaining_accounts` forwarded across helper calls into `.with_remaining_accounts(...)` or `invoke`/`invoke_signed` |
| `SG-V14-004` | `InterproceduralPostCpiStaleAccountRead` | `HIGH` | `CWE-362` | Caller reads Anchor `Account`/`InterfaceAccount` balance, calls mutating CPI helper lacking `.reload()`, and re-reads stale field |
| `SG-V14-005` | `InterproceduralPinocchioUncheckedAccountToMutBorrow` | `CRITICAL` | `CWE-362` | Pinocchio raw `AccountInfo` crosses call boundary into split/multi mutable borrows or lamport drain without key-inequality or owner guard |
| `SG-V14-006` | `InterproceduralToken2022UncheckedMintTaintToTransfer` | `HIGH` | `CWE-285` | Uninspected Token-2022 `Mint` flows across helper/module calls into `token_interface` / `spl_token_2022` transfer/fee/close CPI |

### B. Real Multi-File Vulnerable vs Safe Validated-Wrapper Fixtures (`fixtures/interprocedural/`)
- **`fixtures/interprocedural/vulnerable_cross_file_vault/`** (`3` files across `instructions/entry.rs`, `helpers/cpi_dispatch.rs`, `helpers/pinocchio_ledger.rs`; `13` functions, `7` call edges, `5` cross-file edges): deterministically catches **`6/6` (`SG-V14-001..006`)**, including 2-hop cross-file taint (`execute_route_swap -> cpi_dispatch::forward_dex_swap -> invoke_dex_sink`).
- **`fixtures/interprocedural/safe_validated_wrapper_vault/`** (`4` files adding `guards/validators.rs`; `18` functions, `12` call edges, `9` cross-file edges): invokes cross-file validator helpers (`assert_trusted_router`, `assert_admin_signer`, `assert_allowed_remaining`, `assert_clean_t22_mint`, `assert_distinct_accounts`, plus `.reload()?`) -> **`0` findings (`0` false positives)**.

### C. Zero-Dependency TypeScript/ESM On-Chain Attestation Verifier (`@solguard/verify`)
Located at [`packages/solguard-verify-ts/`](packages/solguard-verify-ts/package.json) (`0` npm runtime dependencies, Node.js v22+ & browser WebCrypto compatible):
- Verifies all **`19/19`** cryptographic `140`-byte `SGATTEST` vectors across `v1.2` (`48` rules), `v1.3` (`56` rules), and `v1.4` (`62` rules) plus `91`-byte `RecordAttestation` SBF instruction encoding and 11 negative tamper/corruption rejections.

```js
import { verifyAttestationReceiptJson } from "@solguard/verify";

const receipt = JSON.parse(fs.readFileSync("solguard.attest.json", "utf8"));
const { ok, webCryptoVerified, record } = await verifyAttestationReceiptJson(receipt, {
  minRuleCount: 62,
  requireCleanGate: true,
});
```

### D. Zero-Injection GitHub Composite Action (`action.yml`)
Root [`action.yml`](action.yml) builds `solguard-v14-cli` offline under `RUSTFLAGS="-D warnings"`, enforces strict `env:`-only input binding (`0` `${{` interpolation inside any `run:` block, `0` `eval`, strict bash arrays, path traversal & sensitive-token guards), scans any Solana/Anchor/Pinocchio workspace with whole-workspace interprocedural taint analysis, and emits both `solguard.sarif.json` (OASIS SARIF v2.1.0, `62` rules) and `solguard.attest.json` (`140`-byte `SGATTEST`).

---

## 3. Verified `6`-Repository Real Solana OSS Benchmarks (`1,049` `.rs` Files, `402,710` LOC, `< 4.0 s`, `0` Crashes)

All `6` real Solana open-source repositories were statically scanned strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, `0` untrusted code executed, temporary clones purged immediately; full breakdown in [`BENCHMARK_V14_REPORT.md`](BENCHMARK_V14_REPORT.md) and [`benchmarks/real_oss_6repo_benchmark_v14.json`](benchmarks/real_oss_6repo_benchmark_v14.json)):

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | v1.3 (`56` Rules) Prod | **v1.4 (`62` Rules) Prod** | v1.4 Prod Wall | New v1.4 Suite 14 Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `15` (`11/11`, `0/11` rec FP) | **`15` (`11/11`, `0/11` rec FP)** | `43.38 ms` | `0` (zero regression) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `58` (`-92.29%`) | **`63` (`-91.68%`)** | `382.04 ms` | `+5` (`SG-V14-001:2`, `002:1`, `005:2`) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `39` (`-41.79%`) | **`40` (`-41.18%`)** | `497.44 ms` | `+1` (`SG-V14-002:1`) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `134` (`-4.29%`) | **`137` (`-4.20%`)** | `735.85 ms` | `+3` (`SG-V14-002:1`, `006:2`) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `96` (`-2.04%`) | **`112` (`-1.75%`)** | `435.36 ms` | `+16` (`SG-V14-001:4`, `002:2`, `006:10`) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28` (`0.00%`) | **`28` (`0.00%`)** | `103.38 ms` | `0` (`0` Marinade FP) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`370` (`1.54 s` prod / `2.84 s` raw)** | **`395` (`2.20 s` prod / `3.48 s` raw)** | **`2,197.45 ms`** | **`0` crashes, `+25` exact (`370 + 25 = 395`)** |

> **Candid Audit Triage Note**: Static and interprocedural analysis hits reported on mature, third-party audited Solana protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (e.g., outer macro guards, PDA signer derivations, or reference-program internals) -- **not claimed zero-day vulnerabilities**.

---

## 4. Repository Layout & Offline Clean-Room Verification

```text
.
|-- Cargo.toml / Cargo.lock / LICENSE / .gitignore / .solguardignore.example
|-- README.md                                  # Unified v1.4.0 documentation & Judge Kit (this file)
|-- BENCHMARK_V14_REPORT.md                    # Complete 6-repo v1.3 -> v1.4 interprocedural benchmark report
|-- README_MEDIA_AND_DECK.md                   # 10-slide PDF deck & 300-DPI media provenance specification
|-- action.yml                                 # Zero-injection GitHub Composite Action (solguard-v14-cli)
|-- ci/solguard-ci.yml                         # Reference CI workflow (kept in ci/ for fine-grained PAT safety)
|-- benchmarks/
|   `-- real_oss_6repo_benchmark_v14.json      # Live v1.4 6-repo telemetry & 19x 140B SGATTEST vectors
|-- crates/
|   |-- solguard-attest/                       # Verbatim 140-byte SBF PDA attestation registry (0 external crates)
|   `-- solguard-core/                         # 62 rules across 14 suites + interprocedural engine + solguard-v14-cli
|-- deck/
|   `-- solguard_v13_colosseum_accelerator_deck.pdf  # 10-slide pure-vector $250k Accelerator Pitch Deck PDF
|-- docs/
|   |-- index.html / app.js / styles.css / _headers  # True Zero-Inline Strict-CSP v1.4.0 Interactive Workbench
|   |-- data/v14_benchmark_and_vectors.json    # Pinned v1.4.0 62-rule, 6-repo & 19-vector telemetry manifest
|   |-- lib/solguard-verify.mjs                # Verbatim browser-ready @solguard/verify WebCrypto module
|   `-- media/                                 # 4 pinned visual PNGs (1024x1024 logo, 1920x1080 cover, 2x 300-DPI figs)
|-- fixtures/
|   `-- interprocedural/                       # Multi-file vulnerable (6/6) vs safe validated-wrapper (0 FP) fixtures
|-- packages/
|   `-- solguard-verify-ts/                    # @solguard/verify zero-dep ESM/TS WebCrypto verifier SDK
|-- scripts/
|   |-- verify_v14_release.py                  # Fail-closed zero-dep v1.4.0 CLI/CI/SDK/vector release auditor
|   |-- build_v14_pages_data.py                # Deterministic v1.4.0 GitHub Pages manifest builder & verifier
|   |-- verify_v14_pages_release.py            # Fail-closed Strict-CSP v1.4.0 Pages & doc sync auditor
|   `-- playwright_e2e_v14_pages.py            # Airgapped Strict-CSP headless Chromium Playwright E2E harness
|-- tests/
|   `-- test_v14_pages_and_deck_upgrade.py     # Offline cross-runtime Pages + @solguard/verify 19-vector test suite
`-- SHA256SUMS.txt                             # Cryptographic SHA-256 manifest over all release files
```

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Run all 223/223 Rust unit tests + release build offline (0 external crates, 0 warnings)
RUSTFLAGS="-D warnings" cargo test --workspace --offline
RUSTFLAGS="-D warnings" cargo build --release --bin solguard-v14-cli --offline

# 3. Verify 62-rule catalog, 96-fixture 100% P/R self-test & multi-file interprocedural fixtures
./target/release/solguard-v14-cli --version
./target/release/solguard-v14-cli --self-test
./target/release/solguard-v14-cli --scan-dir fixtures/interprocedural/vulnerable_cross_file_vault
./target/release/solguard-v14-cli --scan-dir fixtures/interprocedural/safe_validated_wrapper_vault --fail-on high

# 4. Run zero-dependency @solguard/verify ESM/WebCrypto test suite (Node.js v22+, 5/5 PASS)
node --check packages/solguard-verify-ts/src/index.mjs
node --test packages/solguard-verify-ts/test/verify.test.mjs

# 5. Run fail-closed v1.4.0 release & Strict-CSP Pages verification harnesses (0 writes)
python3 -O -B -W error scripts/verify_v14_release.py
python3 -O -B -W error scripts/verify_v14_pages_release.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v14_*.py" -v
```

*(Reference CI workflow is placed strictly at [ci/solguard-ci.yml](ci/solguard-ci.yml) with zero `.github/workflows/*` files for fine-grained PAT scope compatibility.)*
