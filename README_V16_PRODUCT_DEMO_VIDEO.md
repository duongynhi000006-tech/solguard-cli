# SolGuard CLI v1.6.0 -- Colosseum Eternal Full Product Walkthrough Video (150s)

- **Hackathon**: Colosseum Eternal Project `#18310` (`$25,000+` Prize / `$250,000` Pre-Seed Accelerator)
- **Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Live Strict-CSP Workbench**: `https://duongynhi000006-tech.github.io/solguard-cli/`
- **Accelerator Deck PDF (`v1.6.0`)**: `https://github.com/duongynhi000006-tech/solguard-cli/blob/main/deck/solguard_v16_colosseum_accelerator_deck.pdf`
- **License**: [Apache-2.0](LICENSE) | **Author**: Nguyen Quang Huy

---

## 1. Master 150-Second Product Demo Deliverable & Verification Pins

| Artifact | Path | Specification / Verification Pin |
| :--- | :--- | :--- |
| **Master 150s Product Demo Video** | [`media/colosseum_solguard_v16_product_demo_150s.mp4`](media/colosseum_solguard_v16_product_demo_150s.mp4) | `1920x1080`, `30 fps`, `H.264 (yuv420p)` + `AAC 48 kHz stereo`, `+faststart`, `150.00s`, `6,657,461 B` (`6.35 MiB <= 10 MiB`, SHA-256 `116b3ee448eaea94903e4d5d513468e8c0a7fdabef92b179c4d9ff3410f683f7`) |
| **16-Beat Visual QA Contact Sheet** | [`media/contact_sheet_v16_demo_16beats_1920x1080.png`](media/contact_sheet_v16_demo_16beats_1920x1080.png) | `1920x1080` `4x4` grid sampled directly from final encoded MP4 (SHA-256 `6ad964cf493b9e98c8da47e52435bf5020e21874f4d4a8dd27af40708d94b8ef`) |
| **Synchronized SubRip Captions** | [`demo_captions_v16_150s.srt`](demo_captions_v16_150s.srt) | `16` monotonic cues (`00:00 -> 02:30`) matched 1:1 with offline neural voiceover |
| **Timestamped 150s Walkthrough Script** | [`DEMO_SCRIPT_V16_150S.md`](DEMO_SCRIPT_V16_150S.md) | Complete 16-beat narration script, live evidence inventory, and scope disclosures |
| **6 Full-Res Keyframes (`1920x1080`)** | `media/keyframe_v16_01..06_*.png` | Extracted directly from final MP4 (v1.6 Cover, Live CLI 269+5 & `--sarif-diff`, 300-DPI Fig 1, Live `--sarif-diff` PR Gate Inspector, Live 33/33 WebCrypto `SGATTEST`, Honest Devnet Scope & Closing) |

![SolGuard CLI v1.6.0 150-Second Product Walkthrough 16-Beat Contact Sheet](media/contact_sheet_v16_demo_16beats_1920x1080.png)

---

## 2. Live Shipped `v1.6.0` Capabilities Demonstrated End-to-End

1. **Zero-Dependency Pure-Rust Core (`72` Rules / `16` Suites, `#![forbid(unsafe_code)]`)**: Live `RUSTFLAGS="-D warnings" cargo test --offline --locked --workspace` (**`269/269` Rust tests PASS**, `0` external crates, `116/116` self-test corpus at **`100.00%` precision & recall**) + `node --test` (**`5/5` TS SDK suites**, **`33/33` bit-exact `140B SGATTEST` vectors**).
2. **Suite 16 DeFi Oracle/Flash-Loan/CEI/AMM/PDA (`SG-V16-001..005`) & Live Native `--sarif-diff` PR Gate**: Live `solguard-v16-cli` execution catching `5/5` vulnerable DeFi vault patterns vs `0` false positives on hardened controls, plus native semantic `--sarif-diff` PR regression gating (`rc=0` on legacy debt, `rc=1 BLOCKED` on newly introduced regressions, `rc=0` on remediation).
3. **6-Repository Real Solana OSS + 8 Drift IDLs Benchmark (`3.13s`)**: Live benchmark figures and interactive Strict-CSP portal (`1,049` `.rs` files, `402,710` LOC, `1,305 -> 410 + 2 = 412` prod `-68.43%` in `3.13s`, `0` crashes, `0` Marinade / Kamino / Whirlpools / Token-2022 Suite 16 FP, `11/11` Sealevel-Attacks caught with `0/11` recommended FP).
4. **Live Strict-CSP Browser Workbench (`0` CDN, `0` External Requests)**: Interactive walkthrough of Tab 1 (Benchmark & `11/11` Sealevel Matrix), Tab 2 (`--sarif-diff` PR Gate Inspector, `25`-Class Diff Lab, `72`-Rule Catalog, SARIF 2.1.0 / LSP 3.17 Inspector), Tab 3 (Browser WebCrypto + FIPS 180-4 SHA-256 verification of all `33/33` `140B SGATTEST` vectors incl. clean dogfood `flags=0x01`, `eac8b83b...` + `3/3` fail-closed tamper rejections), and Tab 4 (Drop-in GitHub Action `base-sarif:` PR gate & `@solguard/verify` SDK).

---

## 3. Candid Audit Triage & Explicit Honest Solana Devnet Scope Disclosure

- **Candid Audit Triage Note**: All `412` production findings reported across mature, third-party audited Solana repositories (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage -- not claimed zero-day vulnerabilities.
- **Explicit Honest Devnet Scope Disclosure**:
  - `devnet_program_deployed = false` | `live_mainnet_program_deployed = false`
  - Ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (pending free Devnet SOL faucet funding; cluster RPC `requestAirdrop` returned HTTP 410 Gone; `0` fabricated TX hashes).

---

## 4. Clean-Room Verification

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/verify_solguard_v16_product_demo_video.py
python3 -O -B -W error -m unittest discover -s tests -p "test_solguard_v16_product_demo_video.py" -v
```
