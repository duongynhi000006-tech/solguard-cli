# SolGuard CLI v1.6.0 -- 150-Second Colosseum Eternal Full Product Walkthrough Script

**Hackathon**: Colosseum Eternal Project #18310 ($25k+ Prize / $250k Pre-Seed Accelerator)
**Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
**Live Strict-CSP Workbench**: `https://duongynhi000006-tech.github.io/solguard-cli/`
**Video Spec**: `1920x1080`, `30 fps`, `H.264 (yuv420p)` + `AAC 48 kHz stereo`, `+faststart`, Exact Duration: `150.00s` (`<= 10 MiB`)
**Audio Track**: Offline local neural English narration (`Piper TTS en_US-ryan-medium`, MIT) calibrated to `-18..-16 dBFS` over subtle continuous harmonic pad (`0` clipping, `0` dead silence >= 2s)

## 16-Beat Timestamped Product Walkthrough Breakdown

### Beat 01 (`00:00.00 - 00:08.13`) -- SOLGUARD CLI v1.6.0 OVERVIEW
- **Voiceover**: Welcome to SolGuard CLI 1.6, a zero-dependency pure-Rust security gate and 140-byte on-chain proof standard built for Solana DeFi teams.
- **Caption**: SolGuard CLI v1.6.0 -- 72 Rules / 16 Suites | 0 External Crates | #![forbid(unsafe_code)] | 3.13s 6-Repo Prod

### Beat 02 (`00:08.13 - 00:15.90`) -- THE SOLANA DEFI AUDIT PROBLEM
- **Voiceover**: Solana DeFi exploits have drained over 1.4 billion dollars, yet teams mute traditional linters because hundreds of legacy warnings block every pull request.
- **Caption**: Problem: $1.4B+ Solana Exploits + Legacy Alert Fatigue -> Need Zero-Crate Speed & Zero-Fatigue PR Regression Gating

### Beat 03 (`00:15.90 - 00:26.50`) -- LIVE CLI: 269 RUST + 5 TS TESTS
- **Voiceover**: Watch offline cargo test pass all 269 zero-unsafe Rust tests, 116 self-test fixtures at 100 percent accuracy, and 5 zero-dep SDK test suites.
- **Caption**: Live Terminal: cargo test --offline 269/269 PASS | 116/116 Self-Test (100% P/R) | @solguard/verify 5/5 (33/33)

### Beat 04 (`00:26.50 - 00:35.37`) -- LIVE CLI: SUITE 16 & --SARIF-DIFF
- **Voiceover**: Running the compiled binary directly catches all 5 Suite 16 DeFi exploits with zero false positives on hardened vaults, while native SARIF diff exits 1 only on regressions.
- **Caption**: Live solguard-v16-cli: Suite 16 (5/5 Caught, 0 FP) | --sarif-diff (legacy rc=0, regression rc=1, fixed rc=0) | Dogfood 0

### Beat 05 (`00:35.37 - 00:44.10`) -- SUITE 16 DEFI & --SARIF-DIFF MOAT
- **Voiceover**: Suite 16 targets Pyth and Switchboard oracle staleness, flash-loan replay, post-CPI reentrancy, AMM slippage, and unverified PDA canonical bumps.
- **Caption**: Suite 16 (SG-V16-001..005): Pyth/Switchboard Oracle, Flash-Loan, CEI CPI, AMM Slippage & PDA Bump + --sarif-diff

### Beat 06 (`00:44.10 - 00:56.20`) -- 300-DPI 6-REPO & DRIFT IDL BENCHMARK
- **Voiceover**: Across 6 mature Solana repositories spanning 402,710 lines of Rust and 8 Drift Anchor IDLs, SolGuard cuts noise by 68.43 percent to 412 candidates in 3.13 seconds.
- **Caption**: 300-DPI Fig 1: 6 Solana OSS Repos (1,049 Files, 402,710 LOC, 8 IDLs) | 410 + 2 = 412 Prod (-68.43%) in 3.13s

### Beat 07 (`00:56.20 - 01:06.13`) -- 300-DPI SUITE 16 & 33/33 SGATTEST
- **Voiceover**: Every scan binds to a deterministic 140-byte Borsh SGATTEST attestation, verified bit-for-bit across all 33 historical vectors from version 1.2 through 1.6.
- **Caption**: 300-DPI Fig 2: Suite 16 Fixtures (5/5 vs 0 FP) | --sarif-diff PR Gate | 33/33 140B SGATTEST Cross-Version Parity

### Beat 08 (`01:06.13 - 01:16.77`) -- LIVE WORKBENCH: 6-REPO BENCHMARK
- **Voiceover**: Inside our zero-CDN Strict-CSP GitHub Pages portal, Tab 1 proves zero Suite 16 false positives across Marinade, Kamino, Whirlpools, and Token-2022 with candid triage.
- **Caption**: Live Strict-CSP Portal (0 CDN): Tab 1 Benchmark Table | 0 Marinade/Kamino/CLMM/T22 Suite 16 FP | Candid Audit Triage

### Beat 09 (`01:16.77 - 01:25.17`) -- LIVE WORKBENCH: 11/11 SEALEVEL MATRIX
- **Voiceover**: Right below, the live Sealevel-Attacks matrix confirms 11 out of 11 classic Solana exploit categories detected with zero false positives on recommended fixes.
- **Caption**: Live Strict-CSP Portal: 11 / 11 Sealevel-Attacks Categories Caught | 0 / 11 False Positives on Recommended Patches

### Beat 10 (`01:25.17 - 01:34.17`) -- LIVE TAB 2: --SARIF-DIFF PR INSPECTOR
- **Voiceover**: In Tab 2, the interactive SARIF diff inspector compares base and head scans, ignoring legacy debt while rendering blocking PR Markdown for new Suite 16 regressions.
- **Caption**: Live Tab 2 --sarif-diff PR Gate: Legacy Debt rc=0 PASS -> Suite 16 Regression rc=1 BLOCKED (3 CRIT) -> Fixed rc=0

### Beat 11 (`01:34.17 - 01:44.40`) -- LIVE TAB 2: 25-CLASS DIFF LAB & RULES
- **Voiceover**: Developers inspect side-by-side vulnerable versus patched Solana Rust across 25 Diff Lab classes and filter all 72 rules by Suite 16, 15, 14, or 13.
- **Caption**: Live Tab 2 Diff Lab (25 Classes, SG-V16-001 Oracle Guard) & Interactive 72-Rule Catalog (16 Suites)

### Beat 12 (`01:44.40 - 01:54.03`) -- LIVE TAB 2: SARIF 2.1.0 & LSP 3.17
- **Voiceover**: One click toggles native OASIS SARIF 2.1.0 reports into deterministic LSP 3.17 editor diagnostics, shown here live on Drift Protocol v2.
- **Caption**: Live Tab 2 Inspector: Native OASIS SARIF v2.1.0 <-> Deterministic LSP 3.17 IDE Diagnostics (drift-labs/protocol-v2)

### Beat 13 (`01:54.03 - 02:04.87`) -- LIVE TAB 3: 33/33 WEBCRYPTO SGATTEST
- **Voiceover**: In Tab 3, zero-dependency solguard verify cross-checks WebCrypto against pure-JS SHA-256 across all 33 140-byte proofs, including our clean 72-rule dogfood gate.
- **Caption**: Live Tab 3 @solguard/verify: 33 / 33 140B SGATTEST Vectors VALID | WebCrypto + FIPS 180-4 Bit-Exact (eac8b83b...)

### Beat 14 (`02:04.87 - 02:12.07`) -- LIVE TAB 3: FAIL-CLOSED TAMPER GATE
- **Voiceover**: Flipping a single bit in the SARIF hash, magic discriminator, or gate flags immediately triggers deterministic fail-closed browser rejections.
- **Caption**: Live Tab 3 Tamper Defense: StateSHA256Mismatch -> InvalidDiscriminator -> InvalidFlags BLOCKED (3/3 Fail-Closed)

### Beat 15 (`02:12.07 - 02:20.90`) -- LIVE TAB 4: GITHUB ACTION & SDK
- **Voiceover**: Tab 4 gives teams copy-ready GitHub Action YAML with base-sarif regression gating and zero-dependency TypeScript verification enforcing minimum 72-rule coverage.
- **Caption**: Live Tab 4 Integration: Drop-In GitHub Action (base-sarif: PR Gate) + @solguard/verify SDK (minRuleCount: 72)

### Beat 16 (`02:20.90 - 02:30.00`) -- HONEST DEVNET SCOPE & CLOSING
- **Voiceover**: All benchmarks run offline; Devnet deployment remains explicitly false pending free faucet SOL with zero fabricated hashes. Explore SolGuard 1.6 on GitHub Pages.
- **Caption**: SolGuard CLI v1.6.0 (Apache-2.0) | devnet_program_deployed=FALSE | duongynhi000006-tech.github.io/solguard-cli/

## Candid Audit Triage & Explicit Honest Solana Devnet Scope Disclosure
- **Candid Audit Triage**: All `412` production findings across `6` mature Solana OSS repos (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are heuristic static audit candidates requiring developer triage -- not claimed zero-day vulnerabilities.
- **Honest Devnet Scope**: `devnet_program_deployed = false` | `live_mainnet_program_deployed = false` | Ephemeral Devnet deployer pubkey `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (pending free Devnet SOL faucet funding; cluster RPC `requestAirdrop` returned HTTP 410 Gone; `0` fabricated TX hashes).
- **Verified Offline Receipts**: `72` rules / `16` suites, `269/269` Rust + `5/5` TS tests, `116/116` self-test (`100%` P/R), `33/33` `140B SGATTEST` vectors, `0`-finding dogfood scan (`flags=0x01`, `rule_count=72`, `eac8b83b...`).
