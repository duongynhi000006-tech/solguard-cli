# SolGuard CLI v1.4.0 -- 150-Second Live Product Demo Video Pack

- **Hackathon**: Colosseum Eternal Project `#18310` (`$25,000+` Prize / `$250,000` Pre-Seed Accelerator)
- **Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Live Strict-CSP Workbench**: `https://duongynhi000006-tech.github.io/solguard-cli/`
- **Accelerator Deck PDF**: `https://github.com/duongynhi000006-tech/solguard-cli/blob/main/deck/solguard_v14_colosseum_accelerator_deck.pdf`
- **License**: [Apache-2.0](LICENSE) | **Author**: Nguyen Quang Huy

---

## 1. Master Deliverable & Technical Specifications

| Artifact | Path | Specification / Verification Pin |
| :--- | :--- | :--- |
| **Master 150s Product Demo Video** | [`media/colosseum_solguard_v14_product_demo_150s.mp4`](media/colosseum_solguard_v14_product_demo_150s.mp4) | `1920x1080`, `30 fps`, `H.264 (yuv420p)` + `AAC 192 kbps 48 kHz stereo`, `+faststart`, `150.00s`, `9,095,849 B` (`8.67 MiB`, SHA-256 `1e7972dc...`) |
| **16-Beat Visual QA Contact Sheet** | [`media/contact_sheet_v14_demo_16beats_1920x1080.png`](media/contact_sheet_v14_demo_16beats_1920x1080.png) | `1920x1080` `4x4` grid sampled directly from final encoded MP4 (SHA-256 `2bc81c58...`) |
| **Synchronized SubRip Captions** | [`demo_captions_v14_150s.srt`](demo_captions_v14_150s.srt) | `16` monotonic cues (`00:00 -> 02:30`) matched 1:1 with neural voiceover |
| **Timestamped Demo Script** | [`DEMO_SCRIPT_V14_150S.md`](DEMO_SCRIPT_V14_150S.md) | Complete 16-beat chapter script and spoken narration transcript |
| **6 Full-Res Keyframes (`1920x1080`)** | `media/keyframe_01..06_*.png` | Extracted directly from final encoded MP4 covering Intro, Live Cargo/SDK, Call Graph, Workbench, SGATTEST & Devnet Disclosure |

![SolGuard CLI v1.4.0 150s Demo Video 16-Beat Contact Sheet](media/contact_sheet_v14_demo_16beats_1920x1080.png)

---

## 2. What the 150-Second Walkthrough Proves Live

1. **Live Rust Workspace & `@solguard/verify` Execution**: Real terminal execution of `cargo test --offline --workspace` (**`223/223` tests passing**, `0` external Rust crates, `#![forbid(unsafe_code)]`, `96/96` self-test corpus `100%` P/R) + `node --test packages/solguard-verify-ts/test/verify.test.mjs` (**`5/5` tests**, **`19/19` `140`-byte `SGATTEST` Borsh vectors**) + live dogfood scan (`0` findings across `15` fns / `11` edges).
2. **Real 6-Repo Solana OSS Call Graph & Suite 14 Interprocedural CPI Taint (`300 DPI` Plates + Live Workbench)**: `1,049` files, `402,710` LOC, **`4,558` functions, `5,664` call edges (`3,154` cross-file)**, **`2.20s` prod / `3.48s` raw**, **`370 + 25 = 395` heuristic static audit candidates** (`-64.89%` vs `1,125` raw, `0` Marinade Suite 14 FP), **`11/11` Sealevel Attacks (`0/11` rec FP)**, multi-file interprocedural fixtures (`vuln` `6/6` caught vs `safe` `0` FP).
3. **Live Strict-CSP GitHub Pages Workbench (`docs/index.html`)**: Zero inline scripts, zero external CDNs, interactive `62`-rule catalog (`Suite 14` `6/62` filter + `15`-class Diff Lab), pure-JS browser verifier across all `19/19` `140B SGATTEST` presets, and live fail-closed tamper rejections (`StateSHA256Mismatch`, `InvalidDiscriminator`).
4. **Candid Audit Triage Note & `$250k` Colosseum Accelerator Plan**: Candid distinction between heuristic static audit candidates and confirmed zero-days, paired with `$250k` allocation (`55% / 25% / 20%`) and `Q1 2027 - Q4 2027` roadmap.

---

## 3. Explicit Honest Solana Devnet Scope Disclosure

- `devnet_program_deployed = false` | `live_mainnet_program_deployed = false`
- Ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (pending free Devnet SOL faucet funding; cluster RPC `requestAirdrop` returned HTTP 410 Gone; `0` fabricated TX hashes).
- All `223/223` Rust tests, `5/5` TS SDK tests (`19/19` vectors), `96/96` self-test corpus, `6`-repo benchmarks (`370 + 25 = 395` heuristic static audit candidates), and `0`-finding dogfood self-audit are directly verified offline.

---

## 4. Clean-Room Verification

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/verify_solguard_v14_demo_video.py
python3 -O -B -W error -m unittest discover -s tests -p "test_solguard_v14_demo_video.py" -v
```
