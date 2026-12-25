# SolGuard CLI v1.2.0 -- Interactive $0 GitHub Pages Security Portal & 140-Byte Attestation Workbench

**Colosseum Eternal Hackathon** | **Project**: `https://colosseum.com/arena/projects/solguard-cli`
**License**: Apache-2.0 (`LICENSE`) | **Author**: Nguyen Quang Huy

![SolGuard CLI v1.2.0 -- Zero-Dependency Solana Anchor & Token-2022 Security Auditor](docs/media/cover_solguard_v12_1920x1080.png)

This public release portal mirrors the verified benchmarks, `48`-rule Rust/Anchor security catalog, `11/11` `coral-xyz/sealevel-attacks` diff lab, and live `140`-byte `solguard-attest` binary/SHA-256 decoder of **SolGuard CLI v1.2.0** (`#![forbid(unsafe_code)]`, `0` external crates, `199/199` Cargo tests, `0` warnings under `RUSTFLAGS="-D warnings"`).

## What Is Included (`$0` GitHub Pages Ready)

1. **Strict-CSP Zero-CDN Interactive Workbench (`docs/index.html`, `docs/_headers`, `docs/.nojekyll`)**:
   - **Strict CSP**: `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'none';` (`0` external scripts, `0` CDN URLs, `0` runtime `fetch()`).
   - **Tab 1 -- Executive Benchmark (Week 1 -> Week 2 Real Solana OSS Delta)**:
     * `633` real open-source Solana Rust files / `201,987` LOC (`sealevel-attacks @24555d04`, `orca-so/whirlpools @044d0828`, `solana-program/token-2022 @23050008`) scanned with `0` crashes in **`1.63s`** (`5.3x` faster than Week 1's `8.59s`; Whirlpools prod `--exclude-tests` in `122.74 ms`).
     * **`11/11` (`100.0%`) `sealevel-attacks` `insecure/` classes detected**, **`0/11` `recommended/` false positives**, **`-92.77%` Whirlpools noise cut** (`747 -> 54` prod findings; `-93.03%` vs Week 1 `775`), **`48` rules across `12` suites**, **`199/199` Cargo unit tests**, **`0` self-scan findings** on `solguard-attest`.
   - **Tab 2 -- Interactive `48`-Rule Catalog & `11`-Class Sealevel Diff Lab**:
     * Search and filter all `48` exact compiled Rust rules (`id`, `severity`, `category`, `cwe`, `short_description`, `remediation`) plus side-by-side vulnerable vs recommended Rust/Anchor diffs for all `11` `sealevel-attacks` classes.
   - **Tab 3 -- Interactive `140`-Byte `solguard-attest` Borsh & SHA-256 Decoder**:
     * Live pure-JS FIPS 180-4 SHA-256 + `SolguardAttestation::from_bytes` decoder verifying exact pinned `140`-byte payloads (`sealevel-attacks` `state_sha256=88088764...`, `orca-whirlpools` `state_sha256=568f3563...`, plus clean `critical=0` passing gate) with interactive 1-bit tamper rejection (`InvalidDiscriminator`, `InvalidFlags`, `StateSHA256Mismatch`).
   - **Tab 4 -- Offline CLI Quickstart & GitHub Actions SARIF v2.1.0 CI/CD Workflow**:
     * Ready-to-copy offline `cargo test`, `--scan-dir --exclude-tests --sarif-out --attest-out`, `.solguardignore`, and GitHub Code Scanning SARIF workflow YAML.

![Figure 1: Week 1 -> Week 2 Real Solana OSS Benchmark (633 Files, 201,987 LOC, 5.3x Speedup, 11/11 Sealevel)](docs/media/fig1_solguard_v12_oss_benchmark_300dpi.png)

## Honest Solana Devnet Scope Disclosure
- `host_unit_tests_passed: "199/199"`, `self_scan_findings: 0`, `live_mainnet_program_deployed: false`, `devnet_program_deployed: false`.
- Ephemeral Devnet deployer pubkey **`DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`** is staged for `cargo build-sbf` + `solana program deploy` pending free Devnet SOL faucet funding (cluster `requestAirdrop` returned `HTTP 410 Gone`; web faucet is CAPTCHA-gated).

![Figure 2: 140-Byte On-Chain SARIF Attestation Layout, 48-Rule Exploit Map & Honest Devnet Disclosure](docs/media/fig2_solguard_v12_140b_attestation_and_rules_300dpi.png)

## Airgapped Reproduction & Verification

```bash
# 1. Verify pinned manifest & deterministic HTML parity (read-only)
python3 -O -B -W error solguard_v12_portal_builder.py --verify-pinned

# 2. Run clean-room test suite (includes Node.js V8 140-byte Borsh & SHA-256 parity + 3 tamper tests!)
python3 -O -B -W error -m unittest discover -s tests -v
```
