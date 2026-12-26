# SolGuard CLI v2.4.0 -- Strict-CSP GitHub Pages Workbench, 10-Slide Pure-Vector Deck & 300-DPI Figures

- **Release Overlay**: SolGuard CLI `v2.4.0` (112 Pure-Rust Rules across 24 Analyzer Suites, Token-2022 Deep Real-OSS Triage, 6-Suite Real GNU `patch -p1` `5 -> 0`, and 89/89 WebCrypto 140-Byte `SGATTEST` Vectors)
- **Hackathon Track**: Colosseum Eternal (`#18310`, Solana Security & Static Analysis Infrastructure)
- **Author**: Nguyen Quang Huy (`Apache-2.0`, `LICENSE` `df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df`)
- **Live Pages Baseline**: Commit `94d1a3c390f657e3a80ee132bb163bba667cd6cc` (`94d1a3c3`)
- **Pinned v2.4.0 Core Benchmark Telemetry**: `benchmarks/real_oss_6repo_benchmark_v24.json` (`8b3ebe257ca3f3c6f2fd3c11df5a4c4b273fb56576c60192e81f2f3cb1ccc908`)
- **Overlay Hygiene**: Zero `.github/` workflows, zero external CDN subresources, zero raster images in the 10-slide PDF deck, and zero non-`LICENSE` path collisions against the SolGuard v2.4.0 Rust Core, 60s Week-1 Sprint Video, or 150s Flagship Demo Video stages.

## Verified Public Links

- **Live Strict-CSP GitHub Pages Workbench**: `https://duongynhi000006-tech.github.io/solguard-cli/`
- **GitHub Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Colosseum Project**: `https://colosseum.com/arena/projects/solguard-cli`
- **Product Demo Video (150s, Unlisted)**: `https://youtu.be/Y7F8NCtf-t8`
- **Founder Pitch Video (115s, Unlisted)**: `https://youtu.be/-sfSrBUHJcA`

## Pinned v2.4.0 Quantitative Evidence & Candid Real-OSS Triage

- **Analyzer Depth & Quality Gates**:
  * `112` pure-Rust rules across `24` suites (`+5` new Suite 24 Token-2022 Deep Real-OSS Triage rules: `SG-V24-001..005`), `0` external Rust crates, `#![forbid(unsafe_code)]`, compiled under `RUSTFLAGS="-D warnings"`.
  * `415/415` Rust workspace Cargo tests PASS (`410` `solguard-core` + `5` `solguard-attest`, `0` compiler warnings).
  * `196/196` curated self-test corpus (`100.00%` precision and recall: `TP=104`, `TN=92`, `FP=0`, `FN=0`).
  * `89/89` cross-version 140-byte `SGATTEST` attestation vectors (`v1.2` through `v2.4`, `rule_count = 112`) verified bit-exact by `@solguard/verify` (`5/5` Node.js & browser WebCrypto tests PASS, `0` npm runtime dependencies).
- **6-Repository Flagship Solana OSS Benchmark (`1,049` files, `402,710` LOC, `0` crashes)**:
  * Raw scan: `1,477` findings in `7.12s`; production `--exclude-tests` scan: **`482 + 7 = 489`** findings across `708` production files (`231,033` LOC) in `4.43s` (`-66.89%` test-noise cut, `52,152` prod LOC/s).
  * Exact Suite 24 additive delta: `orca-so/whirlpools @044d0828` (`+7` Pinocchio/Token-2022 integrator triage candidates: `5x SG-V24-005`, `1x SG-V24-004`, `1x SG-V24-003`), `solana-program/token-2022 @23050008` (`v24=0` after calibrating `4 -> 0` SPL-internal `instruction.rs`/`processor.rs` false positives), `coral-xyz/sealevel-attacks @24555d04` (`11/11` `insecure/`, `0/11` `recommended/` FP, `+0`), `drift-labs/protocol-v2 @13e8e9b8` (`+0`), `kamino-finance/klend @412225a7` (`+0`), `marinade-finance/liquid-staking-program @ee498aa5` (`+0`).
  * **Candid Real-OSS Triage Disclosure**: All `489` OSS findings (including `orca +7` and the explicitly triaged `solana-program/token-2022` `clients/rust-legacy/src/token.rs:639` site classified as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT`) are documented transparently as **heuristic static audit candidates** (`claimed_zero_days = 0`, `fabricated_tx_hashes = 0`).
- **Automated Remediation (`SARIF 2.1.0 results[].fixes[]` & `--emit-patch`)**:
  * `265` machine-applicable SARIF `fixes[]` producing `235` RFC unified-diff hunks across `88` production files, `6/6` real GNU `patch --dry-run -p1` PASS.
  * End-to-end real GNU `patch -p1` finding elimination **`5 -> 0`** verified across all `6/6` multi-file suites (`Suites 19..24`), including Suite 24 `vulnerable_v24_vault` (`5` hunks across `3` files, `b40b4971...`).
  * Native `--sarif-diff` PR regression gate verified on Suite 24 (`Legacy Debt rc=0`, `Suite 24 Regression rc=1`, `Full Remediation rc=0`).

## Pinned Deliverable Artifacts & SHA-256 Registry

| Artifact Path | Spec | Size (Bytes) | Pinned SHA-256 |
| --- | --- | ---: | --- |
| `docs/data/v24_benchmark_and_vectors.json` | 112-Rule Telemetry, Triage & 89x SGATTEST JSON | `333,235` | `1d35e703a2140f59c2840e830d2ad82d54d966ea95c906aec037e60a3e6267d7` |
| `media/fig1_solguard_v24_6repo_suite24_and_fixes_300dpi.png` | 3600x2100 px, 300 DPI (`pHYs=11811`) | `920,566` | `a61036ddcee26a9de358da0a8179cb37787539376adc9c5ad2a8a4a9bbcec0af` |
| `docs/media/fig1_solguard_v24_6repo_suite24_and_fixes_300dpi.png` | Bit-exact Strict-CSP Pages mirror | `920,566` | `a61036ddcee26a9de358da0a8179cb37787539376adc9c5ad2a8a4a9bbcec0af` |
| `media/fig2_solguard_v24_triage_6suite_5to0_and_89vectors_300dpi.png` | 3600x2100 px, 300 DPI (`pHYs=11811`) | `969,504` | `a3eec102521174f90656b48495a2afad361b70f95266579204b9b5a148b27ea7` |
| `docs/media/fig2_solguard_v24_triage_6suite_5to0_and_89vectors_300dpi.png` | Bit-exact Strict-CSP Pages mirror | `969,504` | `a3eec102521174f90656b48495a2afad361b70f95266579204b9b5a148b27ea7` |
| `deck/solguard_v24_colosseum_accelerator_deck.pdf` | 10-Slide Pure-Vector 0-Raster 1440x810pt PDF | `293,228` | `2817ce6e04290a78a58d2d2e47e67fbdfc608b7995cfd360a4ba8837baf0c956` |

### Upstream v2.4.0 Core SHA-256 Anchors (Mirrored on Slide 10)

- Core `SHA256SUMS.txt`: `01709de01b2ffcd7163233e65ae928b03d180135ab25ae1cbeab4165f52cbd53`
- `benchmarks/real_oss_6repo_benchmark_v24.json`: `8b3ebe257ca3f3c6f2fd3c11df5a4c4b273fb56576c60192e81f2f3cb1ccc908`
- `crates/solguard-core/src/v24_token2022_deep_triage_analyzer.rs`: `d63c34ae58e34a440ab4b9b8f195ca0ac34a7878d40e46e04a4a9312947d1734`
- `crates/solguard-core/src/v18_sarif_fixes_and_patch.rs`: `4e7027d216d974f87ff1f2f245c25b7d0cb387f18cc4ab0c88df029abb96f28c`
- `crates/solguard-core/src/bin/solguard_v24_cli.rs`: `7f7f2f2f04b9e577a595d45de2c512096f4f6a520c316ac1051a6f3fa03beb52`
- `packages/solguard-verify-ts/src/index.mjs` (`docs/lib/solguard-verify.mjs`): `0527eba43d91c7770162d4d7daed627926d998a0f01ea9ccb9a84f0bd1e7eb82`
- `crates/solguard-attest/src/lib.rs`: `42627d3a88efeda11bde1b3b0e66f6e7b51c874f2bd62a503f33ed7d15a857a7`
- `action.yml`: `7827852068a5aaacee667c2ed4065ed814ec0526d29cf550114de1898222d276`
- `scripts/verify_v24_release.py`: `9109719fc34a3f84db68fe007d0240508aae28d3c70511515e39d0654f5a2132`

## Explicit Honest Solana Devnet Scope Disclosure

- `devnet_program_deployed = false`
- `live_mainnet_program_deployed = false`
- `claimed_zero_days = 0`
- `fabricated_tx_hashes = 0`
- Prepared ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (public Solana Devnet RPC `requestAirdrop` returned HTTP 410 Gone and web faucets are CAPTCHA-gated; awaiting free Devnet SOL funding before broadcasting a live deployment transaction).

## Offline Verification Commands

```bash
# 1. Verify full manifest integrity
sha256sum -c SHA256SUMS.txt

# 2. Verify pure-stdlib release auditor (Strict-CSP, 300-DPI pHYs, 0-raster PDF, 5/5 URIs, 8/8 Slide-10 pins)
python3 -O -B -W error scripts/verify_v24_pages_and_deck.py --out-json /tmp/solguard_v24_pages_audit.json

# 3. Verify 8/8 unit tests offline
python3 -O -B -W error -m unittest discover -s tests -p "test_*.py" -v

# 4. Run Strict-CSP Playwright E2E against docs/ (0 console/page/failed/external requests, 89/89 WebCrypto)
python3 -O -B -W error scripts/playwright_e2e_v24_pages.py
```
