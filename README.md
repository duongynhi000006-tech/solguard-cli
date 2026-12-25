# SolGuard CLI (`v1.5.0`) -- Zero-Dependency Pure-Rust Solana Security Analyzer (`67` Rules / `15` Suites), Anchor IDL Cross-Verifier, Native SARIF 2.1.0 + LSP 3.17 Exporter & `@solguard/verify` SDK

[![Live Interactive Workbench](https://img.shields.io/badge/Live_Workbench-GitHub_Pages_v1.5-10b981)](https://duongynhi000006-tech.github.io/solguard-cli/)
[![10-Slide Pitch Deck PDF](https://img.shields.io/badge/Pitch_Deck-10_Slides_v1.5_PDF-a855f7)](deck/solguard_v15_colosseum_accelerator_deck.pdf)
[![Product Demo 150s](https://img.shields.io/badge/Product_Demo-150s_YouTube-14f195)](https://youtu.be/RmHduZjUdmw)
[![Founder Pitch 115s](https://img.shields.io/badge/Founder_Pitch-115s_YouTube-38bdf8)](https://youtu.be/-sfSrBUHJcA)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

- **Live `$0` Interactive GitHub Pages Workbench (`v1.5.0`)**: **[https://duongynhi000006-tech.github.io/solguard-cli/](https://duongynhi000006-tech.github.io/solguard-cli/)** (Strict-CSP `default-src 'self'`, `0` CDN, `67`-Rule / `15`-Suite Catalog, Suite 15 Anchor IDL + Token-2022 Interactive Demo, Native **SARIF 2.1.0 & LSP 3.17 Inspector**, `20`-Class Vulnerable vs Hardened Diff Lab, and Live Browser `@solguard/verify` **`26/26`** `140`-Byte `SGATTEST` WebCrypto Decoder)
- **10-Slide `$250k` Accelerator Pitch Deck (`v1.5.0` PDF)**: **[`deck/solguard_v15_colosseum_accelerator_deck.pdf`](deck/solguard_v15_colosseum_accelerator_deck.pdf)** (`1440x810pt` pure-vector PDF with clean vector `v1.5` emblem & clickable `/URI` links; full Pages & Deck spec in [`README_V15_PAGES_AND_DECK.md`](README_V15_PAGES_AND_DECK.md))
- **Live Product Demo Video (`150s`, Unlisted)**: **[https://youtu.be/RmHduZjUdmw](https://youtu.be/RmHduZjUdmw)**
- **Live Founder Pitch Video (`115s`, Unlisted)**: **[https://youtu.be/-sfSrBUHJcA](https://youtu.be/-sfSrBUHJcA)**
- **Public GitHub Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Colosseum Eternal Hackathon Project (`#18310`)**: `https://colosseum.com/arena/projects/solguard-cli`
- **Author**: Nguyen Quang Huy | **License**: [Apache-2.0](LICENSE)
- **Hard Engineering Guarantees**: `#![forbid(unsafe_code)]`, **`0` external Rust crate dependencies**, **`0` npm runtime dependencies** in `@solguard/verify`, `0` floating-point math in security/attestation logic, **`0` compiler warnings under `RUSTFLAGS="-D warnings"`**, **`245 / 245` offline Cargo unit tests PASS** (`240` `solguard-core` + `5` `solguard-attest`), **`106 / 106` curated self-test corpus (`100.00%` P/R; preserves all `96/96` v1.4 fixtures with `0` cross-contamination)**, strict structural Rust schema validation for BOTH **GitHub Code Scanning SARIF 2.1.0** and **LSP 3.17 JSON**, and **`5 / 5` `@solguard/verify` WebCrypto tests PASS** across all **`26 / 26`** `140`-byte `SGATTEST` vectors.

![SolGuard CLI v1.5.0 6-Repository Real Solana OSS & Drift Anchor IDL Benchmark (300 DPI)](media/fig1_solguard_v15_6repo_and_drift_idl_300dpi.png)

---

## 1. Honest Solana Devnet Scope Disclosure

- **`host_unit_tests_passed`**: `245 / 245` (`240` `solguard-core` + `5` `solguard-attest`, `0` warnings under `RUSTFLAGS="-D warnings"`)
- **`ts_sdk_tests_passed`**: `5 / 5` (`node --test packages/solguard-verify-ts/test/verify.test.mjs`, WebCrypto + pure-JS FIPS 180-4 SHA-256 bit-exact across **`26 / 26`** `140`-byte `SGATTEST` vectors: `5/5` v1.2 + `7/7` v1.3 + `7/7` v1.4 + `7/7` v1.5 incl. clean dogfood gate)
- **`self_scan_findings`** (`crates/solguard-attest/src/lib.rs`): **`0`** (`1` file, `772` LOC, `15` functions, `11` call edges, `flags = 0x01`, `clean_critical_gate_passed = true`, `rule_count = 67`)
- **`devnet_program_deployed`**: **`false`**
- **`live_mainnet_program_deployed`**: **`false`**
- **Prepared Ephemeral Devnet Deployer Pubkey**: **`DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`**
  - `crates/solguard-attest` implements the exact deterministic `140`-byte Borsh PDA state layout (`"SGATTEST"`), `RecordAttestation` / `RevokeAttestation` instruction codec, and all 4 SBF security invariants. Live Solana Devnet deployment remains pending free Devnet SOL faucet funding (cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; web faucet is CAPTCHA-gated). Zero Mainnet or live Devnet TX receipts are claimed prior to live deployment.

---

## 2. What Is New in SolGuard v1.5.0 (`62 -> 67` Rules: Anchor IDL Cross-Verification, Token-2022 Extension Security & Native SARIF 2.1.0 + LSP 3.17 Exporter)

### A. Suite 15: Anchor IDL Cross-Verification & Token-2022 Extension Hardening (`SG-V15-001..005`)
Implemented in [`crates/solguard-core/src/v15_idl_token2022_analyzer.rs`](crates/solguard-core/src/v15_idl_token2022_analyzer.rs) with `0` external crates, `#![forbid(unsafe_code)]`, a pure-stdlib O(N) RFC-8259 recursive-descent JSON parser (`MAX_JSON_DEPTH = 64`), and full support for BOTH Anchor `<= 0.29` (`isSigner`/`isMut`) and Anchor `0.30+` (`signer`/`writable`, nested composite account groups) IDL specifications (`0` cross-contamination across all `96/96` inherited v1.4 fixtures, **`0` Marinade Suite 14/15 FP**, and `0/11` `sealevel-attacks/recommended/` FP):

| Rule ID | Name | Severity | CWE | Attack Surface & Guardrail |
| :--- | :--- | :---: | :---: | :--- |
| `SG-V15-001` | `AnchorIdlPrivilegeDrift` | `CRITICAL` | `CWE-863` | Rust `#[derive(Accounts)]` diverges from Anchor `idl.json` (`isSigner`/`signer` or `isMut`/`writable`) privilege metadata across single-file `--idl` or workspace discovery |
| `SG-V15-002` | `RemainingAccountsWritableCpiEscalation` | `CRITICAL` | `CWE-269` | Unchecked `remaining_accounts` entry promoted to writable `AccountMeta::new(...)` CPI target or directly mutably borrowed without owner/allowlist/writability guard |
| `SG-V15-003` | `Token2022ExtensionUnguardedMintAcceptance` | `CRITICAL` | `CWE-284` | Token-2022 mint extension inspection (`get_extension_types` / `PodStateWithExtensions`) or onboarding handler omits explicit guards for `PermanentDelegate`, `TransferHook`, or `TransferFeeConfig` |
| `SG-V15-004` | `CloseAccountRevivalWithoutDiscriminatorWipe` | `CRITICAL` | `CWE-416` | Zero-lamport account close/settlement path omits 8-byte `CLOSED_ACCOUNT_DISCRIMINATOR` (`[255u8; 8]`) wipe, risking same-tx refund revival or reinitialization |
| `SG-V15-005` | `SysvarInstructionsIntrospectionSpoofing` | `CRITICAL` | `CWE-345` | Deprecated unchecked `load_instruction_at`/`load_current_index` call OR checked instruction `.data`/`.accounts` introspection without asserting loaded `ix.program_id` |

![SolGuard CLI v1.5.0 Suite 15 Anchor IDL Token-2022 SARIF LSP & 26-Vector Architecture (300 DPI)](media/fig2_solguard_v15_suite15_sarif_lsp_26vectors_300dpi.png)

### B. Native GitHub Code Scanning SARIF 2.1.0 (`--format sarif`) & LSP 3.17 IDE Diagnostic Exporter (`--format lsp-json`)
Implemented in [`crates/solguard-core/src/v15_sarif_lsp_exporter.rs`](crates/solguard-core/src/v15_sarif_lsp_exporter.rs) with built-in strict pure-Rust structural JSON schema validators (`validate_sarif_v2_1_0_json` & `validate_lsp_diagnostics_json`):
- **GitHub Code Scanning SARIF 2.1.0**: Emits all `67` rule descriptors with `helpUri`, `properties.suite`, `properties.cwe`, `properties.security-severity` (`9.8`/`8.5`/`6.5`/`3.5`), and `properties.tags` (`["security", "solana", "external/cwe/cwe-..."]`), plus exact `ruleIndex` bindings, 1-based `startLine`/`startColumn`/`endLine`/`endColumn` spans, and 64-hex `partialFingerprints.primaryLocationLineHash`.
- **LSP 3.17 IDE Diagnostics (`--format lsp-json` / `--lsp-out <path>`)**: Emits deterministic document-grouped diagnostics with 0-based `range.start`/`range.end`, LSP `severity` (`1..3`), `code`, `codeDescription.href`, `source: "solguard"`, CWE, suite, symbol, remediation, and 64-hex fingerprint ready for VS Code / Neovim / rust-analyzer companions.

### C. Real Multi-File Vulnerable vs Safe Fixtures (`fixtures/interprocedural/` & `fixtures/v15_idl_token2022/`)
- **`fixtures/interprocedural/` (Suite 14 preserved bit-exact)**: `vulnerable_cross_file_vault/` catches **`6/6` (`SG-V14-001..006`)** vs `safe_validated_wrapper_vault/` **`0` findings (`0` FP)**.
- **`fixtures/v15_idl_token2022/` (Suite 15 Anchor IDL + Token-2022)**: `vulnerable_idl_t22_vault/` (`idl/treasury_v15.json` + `2` Rust files) catches **`5/5` (`SG-V15-001..005`)** vs `safe_idl_t22_vault/` **`0` findings (`0` FP)**.

### D. Zero-Dependency TypeScript/ESM On-Chain Attestation Verifier (`@solguard/verify`)
Located at [`packages/solguard-verify-ts/`](packages/solguard-verify-ts/package.json) (`0` npm runtime dependencies, Node.js v22+ & browser WebCrypto compatible):
- Verifies all **`26 / 26`** cryptographic `140`-byte `SGATTEST` vectors across `v1.2` (`48` rules), `v1.3` (`56` rules), `v1.4` (`62` rules), and `v1.5` (`67` rules) plus `91`-byte `RecordAttestation` SBF instruction encoding and 11 negative tamper/corruption rejections.

```js
import { verifyAttestationReceiptJson } from "@solguard/verify";

const receipt = JSON.parse(fs.readFileSync("solguard.attest.json", "utf8"));
const { ok, webCryptoVerified, record } = await verifyAttestationReceiptJson(receipt, {
  minRuleCount: 67,
  requireCleanGate: true,
});
```

### E. Zero-Injection GitHub Composite Action (`action.yml`)
Root [`action.yml`](action.yml) builds `solguard-v15-cli` offline under `RUSTFLAGS="-D warnings"`, enforces strict `env:`-only input binding (`0` `${{` interpolation inside any `run:` block, `0` `eval`, strict bash arrays, path traversal & sensitive-token guards across `sarif-output`, optional `lsp-output`, and `attestation-output`), scans any Solana/Anchor/Pinocchio workspace with Anchor IDL + interprocedural analysis, and emits `solguard.sarif.json` (OASIS SARIF v2.1.0, `67` rules), optional LSP 3.17 JSON, and `solguard.attest.json` (`140`-byte `SGATTEST`).

---

## 3. Verified `6`-Repository Real Solana OSS Benchmarks (`1,049` `.rs` Files, `402,710` LOC, `< 4.0 s`, `0` Crashes)

All `6` real Solana open-source repositories were statically scanned strictly inside an unprivileged network-isolated read-only Linux sandbox (UID 65534, `0` untrusted code executed, temporary clones purged immediately; full breakdown in [`BENCHMARK_V15_REPORT.md`](BENCHMARK_V15_REPORT.md) and [`benchmarks/real_oss_6repo_benchmark_v15.json`](benchmarks/real_oss_6repo_benchmark_v15.json)):

| Repository (Pinned Commit) | Files (Raw -> Prod) | LOC | v1.4 (`62` Rules) Prod | **v1.5 (`67` Rules) Prod** | v1.5 Prod Wall | New v1.5 Suite 15 Candidates |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `coral-xyz/sealevel-attacks @24555d04` | `35` | `1,134` | `15` (`11/11`, `0/11` rec FP) | **`15` (`11/11`, `0/11` rec FP)** | `65.15 ms` | `0` (zero regression) |
| `orca-so/whirlpools @044d0828` | `383 -> 165` | `111,072` | `63` (`-91.68%`) | **`65` (`-92.70%`)** | `310.90 ms` | `+2` (`SG-V15-003:2`) |
| `solana-program/token-2022 @23050008` | `215 -> 165` | `89,148` | `40` (`-41.18%`) | **`40` (`-59.60%`)** | `400.35 ms` | `0` (clean reference crate) |
| `drift-labs/protocol-v2 @13e8e9b8` | `187 -> 137` | `152,968` | `137` (`-4.20%`) | **`141` (`-4.08%`)** | `729.84 ms` | `+4` (`SG-V15-001:2` from `8` IDLs/`124` ix/`610` accs, `002:1`, `003:1`) |
| `kamino-finance/klend @412225a7` | `177 -> 154` | `40,492` | `112` (`-1.75%`) | **`121` (`-1.63%`)** | `544.29 ms` | `+9` (`SG-V15-003:2`, `SG-V15-005:7`) |
| `marinade-finance/liquid-staking-program @ee498aa5` | `52 -> 52` | `7,896` | `28` (`0.00%`) | **`28` (`0.00%`)** | `153.01 ms` | `0` (`0` Marinade Suite 14/15 FP) |
| **Total (`6` Real Solana OSS Repos)** | **`1,049 -> 708`** | **`402,710`** | **`395` (`2.20 s` prod / `3.48 s` raw)** | **`410` (`2.20 s` prod / `3.36 s` raw)** | **`2,203.54 ms`** | **`0` crashes, `+15` exact (`395 + 15 = 410`)** |

> **Candid Audit Triage Note**: Static, interprocedural, and Anchor IDL cross-verification hits reported on mature, third-party audited Solana protocols (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (e.g., outer macro guards, auxiliary SDK IDL targets, PDA signer derivations, or reference-program internals) -- **not claimed zero-day vulnerabilities**.

---

## 4. Offline Clean-Room Verification Commands

```bash
# 1. Verify cryptographic manifest
sha256sum -c SHA256SUMS.txt

# 2. Run all 245/245 Rust unit tests + release build offline (0 external crates, 0 warnings)
RUSTFLAGS="-D warnings" cargo test --workspace --offline
RUSTFLAGS="-D warnings" cargo build --release --bin solguard-v15-cli --offline

# 3. Verify 67-rule catalog, 106-fixture 100% P/R self-test, SARIF/LSP export & multi-file fixtures
./target/release/solguard-v15-cli --version
./target/release/solguard-v15-cli --self-test
./target/release/solguard-v15-cli --scan-dir fixtures/interprocedural/vulnerable_cross_file_vault --format sarif
./target/release/solguard-v15-cli --scan-dir fixtures/v15_idl_token2022/vulnerable_idl_t22_vault --format lsp-json
./target/release/solguard-v15-cli --scan-dir fixtures/v15_idl_token2022/safe_idl_t22_vault --fail-on high

# 4. Run zero-dependency @solguard/verify ESM/WebCrypto test suite (Node.js v22+, 5/5 PASS across 26/26 vectors)
node --check packages/solguard-verify-ts/src/index.mjs
node --test packages/solguard-verify-ts/test/verify.test.mjs

# 5. Verify v1.5.0 Pages Workbench, 10-Slide Deck PDF & 300-DPI Figures offline
python3 -O -B -W error scripts/verify_v15_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v15_pages_and_deck.py" -v
```

*(Reference CI workflow is placed strictly at [ci/solguard-ci.yml](ci/solguard-ci.yml) with zero `.github/workflows/*` files for fine-grained PAT scope compatibility.)*
