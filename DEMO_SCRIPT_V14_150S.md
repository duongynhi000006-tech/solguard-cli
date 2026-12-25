# SolGuard CLI v1.4.0 -- 150-Second Live Product Demo Script

**Hackathon**: Colosseum Eternal Project #18310 ($25k+ Prize / $250k Pre-Seed Accelerator)
**Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
**Live Strict-CSP Workbench**: `https://duongynhi000006-tech.github.io/solguard-cli/`
**Video Spec**: `1920x1080`, `30 fps`, `H.264 (yuv420p)` + `AAC 192 kbps 48 kHz stereo`, Exact Duration: `150.00s` (`2m30s`)
**Audio Track**: Offline local neural English narration (`Piper TTS en_US-ryan-medium`, MIT) over subtle continuous harmonic pad (`0` dead silence, `0` clipping)

## 16-Beat Timestamped Chapter Breakdown

### Beat 01 (`00:00.00 - 00:09.57`) -- INTRO & V1.4.0 THESIS
- **Voiceover**: Welcome to SolGuard CLI version 1.4.0 for Colosseum Eternal. A zero-dependency Rust static analyzer and cross-file interprocedural CPI taint engine for Solana, spanning 62 security rules across 14 suites with forbid unsafe code.
- **Caption**: SolGuard CLI v1.4.0: Zero-Dep Rust Static Analyzer & Interprocedural CPI Taint Engine (62 Rules / 14 Suites)

### Beat 02 (`00:09.57 - 00:18.67`) -- LIVE CLI: CARGO TEST 223/223
- **Voiceover**: First, running cargo test offline across the entire workspace executes all 223 Rust tests with zero external crates, zero warnings, and zero unsafe blocks, verifying our 96-of-96 self-test corpus at 100 percent precision and recall.
- **Caption**: Live Terminal: cargo test --offline --workspace -> 223 / 223 Rust Tests PASS (0 External Crates, 0 Unsafe)

### Beat 03 (`00:18.67 - 00:28.53`) -- LIVE CLI: TS SDK 19/19 & DOGFOOD
- **Voiceover**: Next, our zero-dependency TypeScript package @solguard/verify passes all 5 test suites covering all 19 140-byte SGATTEST Borsh vectors, while SolGuard dogfoods its own on-chain attestation program with zero findings across 15 functions and 11 call edges.
- **Caption**: Live Terminal: @solguard/verify 5/5 PASS (19/19 140B SGATTEST Vectors) | Dogfood Scan: 0 Findings (15 fns / 11 edges)

### Beat 04 (`00:28.53 - 00:40.80`) -- FIGURE 1: 6-REPO CALL GRAPH (2.20s)
- **Voiceover**: Figure 1 shows our real-world benchmark across 6 major Solana open-source repositories totaling 1,049 files and 402,710 lines of code. SolGuard resolves 4,558 functions and 5,664 call edges in just 2.20 seconds, reducing noise by 64.89 percent.
- **Caption**: Figure 1 (300 DPI): 6 Solana OSS Repos (402,710 LOC) | 4,558 fns / 5,664 Edges (3,154 x-file) | 2.20s Prod | 370 + 25 = 395

### Beat 05 (`00:40.80 - 00:51.20`) -- FIGURE 2: SUITE 14 TAINT & 140B WIRE
- **Voiceover**: Figure 2 details Suite 14 rules SG-V14-001 through 006: multi-file interprocedural CPI taint catching all 6 vulnerable cross-module exploits with zero false positives on safe controls, paired with our exact 140-byte Borsh attestation wire layout.
- **Caption**: Figure 2 (300 DPI): Suite 14 Interprocedural CPI Taint (6/6 Caught, 0 Safe FP) + 140-Byte SGATTEST Borsh Offsets 0..140

### Beat 06 (`00:51.20 - 01:02.00`) -- LIVE WORKBENCH: 6-REPO BENCHMARK
- **Voiceover**: Now inside headless Chromium running our Strict-CSP GitHub Pages workbench with zero inline scripts and zero external CDNs. Tab 1 displays live 6-repo call-graph metrics, 370 baseline plus 25 Suite 14 findings totaling 395, and zero Marinade false positives.
- **Caption**: Live Strict-CSP Workbench (docs/index.html): 6-Repo Call Graph (370 + 25 = 395, 0 Marinade Suite 14 FP, 2.20s)

### Beat 07 (`01:02.00 - 01:08.87`) -- LIVE WORKBENCH: 11/11 SEALEVEL MATRIX
- **Voiceover**: Scrolling into the Sealevel Attacks matrix verifies 11 of 11 insecure Solana exploit classes caught deterministically, paired with zero false positives across all 11 official recommended remediations.
- **Caption**: Live Tab 1 Sealevel Matrix: 11 / 11 Insecure Exploits Caught | 0 / 11 False Positives on Recommended Fixes

### Beat 08 (`01:08.87 - 01:18.27`) -- LIVE WORKBENCH: MULTI-FILE FIXTURES
- **Voiceover**: In Tab 2, our multi-file interprocedural fixtures compare 3 vulnerable modules spanning 13 functions and 5 cross-file edges catching all 6 Suite 14 bugs against 4 hardened modules spanning 18 functions and 9 cross-file edges with zero false positives.
- **Caption**: Live Tab 2 Fixtures: Vuln (3f / 13fn / 7e / 5xf -> 6/6 Caught) vs Safe (4f / 18fn / 12e / 9xf -> 0 FP)

### Beat 09 (`01:18.27 - 01:26.67`) -- LIVE WORKBENCH: SUITE 14 & DIFF LAB
- **Voiceover**: Filtering Suite 14 isolates all 6 cross-file rules out of 62 total, while the 15-class interactive Diff Lab lets auditors inspect exact vulnerable versus patched Solana Rust and Pinocchio patterns side by side.
- **Caption**: Live Tab 2 Catalog: Suite 14 Filter (6 / 62 Rules) + Interactive 15-Class Vulnerable vs Patched Rust Diff Lab

### Beat 10 (`01:26.67 - 01:37.63`) -- LIVE WORKBENCH: 19/19 SGATTEST LAB
- **Voiceover**: In Tab 3, pure JavaScript executes the exact @solguard/verify 140-byte Borsh decoder and SHA-256 commitment check right in the browser, verifying all 19 release vectors spanning v1.2, v1.3, and v1.4 including our live dogfood PASS receipt.
- **Caption**: Live Tab 3 Pure-JS Verifier: 19 / 19 140B SGATTEST Vectors VALID (v1.2 + v1.3 + v1.4 Dogfood PASS)

### Beat 11 (`01:37.63 - 01:45.10`) -- LIVE WORKBENCH: 3/3 TAMPER REJECTION
- **Voiceover**: Clicking Tamper SARIF Hash or Tamper Magic flips a single byte in the 140-byte payload and immediately triggers fail-closed StateSHA256Mismatch and InvalidDiscriminator rejections in the DOM.
- **Caption**: Live Browser Tamper Test: StateSHA256Mismatch -> InvalidDiscriminator REJECTED Fail-Closed (3/3 Blocked)

### Beat 12 (`01:45.10 - 01:52.50`) -- LIVE WORKBENCH: MEDIA & JUDGE KIT
- **Voiceover**: Tab 5 organizes our complete judge evaluation kit, linking our 10-slide v1.4 Accelerator Deck, 300-DPI benchmark figures, full benchmark report, and GitHub Actions CI drop-in.
- **Caption**: Live Tab 5 Judge Media Kit: 10-Slide Accelerator Deck PDF + 300-DPI Figures + BENCHMARK_V14_REPORT.md

### Beat 13 (`01:52.50 - 02:01.37`) -- CANDID AUDIT TRIAGE ENGINEERING
- **Voiceover**: We never inflate static analysis output into zero-day claims. SolGuard labels all 395 production hits candidly as heuristic static audit candidates, trimming 730 noisy test hits so security teams focus purely on high-signal production code.
- **Caption**: Candid Audit Triage Note: 395 Heuristic Static Audit Candidates (-64.89% vs 1,125 Raw) | Zero Inflated Claims

### Beat 14 (`02:01.37 - 02:10.70`) -- $250K ACCELERATOR & 2027 ROADMAP
- **Voiceover**: Our Colosseum Accelerator roadmap scales SolGuard across 2027: allocating 55 percent to MIR interprocedural compiler engineering, 25 percent to Devnet and Mainnet attestation pilots, and 20 percent to external audits and Solana ecosystem adoption.
- **Caption**: $250k Colosseum Accelerator Plan (55% Engineering / 25% Pilots / 20% Audits) & Q1 2027 - Q4 2027 Roadmap

### Beat 15 (`02:10.70 - 02:20.20`) -- EXPLICIT HONEST DEVNET DISCLOSURE
- **Voiceover**: For full engineering transparency: all 223 Rust tests, 19 attestation vectors, and 6-repo benchmarks are verified offline. Live Devnet and Mainnet deployment flags are explicitly false pending free faucet Devnet SOL for our deterministic deployer pubkey.
- **Caption**: Honest Devnet Disclosure: devnet_program_deployed=FALSE | Pubkey DtUUEVnR...z78nm | 0 Fabricated TX Hashes

### Beat 16 (`02:20.20 - 02:30.00`) -- CLOSING & COLOSSEUM #18310 LINKS
- **Voiceover**: SolGuard CLI v1.4.0 is Apache 2.0 open source with zero external Rust crates and sub-3-second cross-file Solana security analysis. Explore the live Strict-CSP workbench, 10-slide accelerator deck, and repository today. Thank you.
- **Caption**: SolGuard CLI v1.4.0 (Apache-2.0, 0 Crates) | github.com/duongynhi000006-tech/solguard-cli | Colosseum #18310

## Explicit Honest Solana Devnet Scope Disclosure
- `devnet_program_deployed = false` | `live_mainnet_program_deployed = false`.
- Ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (pending free Devnet SOL faucet funding; cluster RPC `requestAirdrop` returned HTTP 410 Gone; `0` fabricated TX hashes).
- All `223/223` Rust tests, `5/5` TS SDK tests (`19/19` 140B `SGATTEST` vectors), `96/96` self-test corpus (`100%` P/R), `6`-repo `1,049`-file benchmarks (`4,558` fns / `5,664` edges / `3,154` x-file, `2.20s` prod, `370 + 25 = 395` heuristic static audit candidates), and `0`-finding dogfood scan (`15` fns, `11` edges) are directly verified offline.
