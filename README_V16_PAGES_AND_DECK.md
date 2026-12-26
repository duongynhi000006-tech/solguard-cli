# SolGuard CLI v1.6.0 -- Strict-CSP Live Workbench, 10-Slide $250k Accelerator Deck PDF & 300-DPI Publication Figures

- **Hackathon**: Colosseum Eternal Project `#18310` (`$25,000+` Prize / `$250,000` Pre-Seed Accelerator)
- **Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Live Strict-CSP Workbench**: `https://duongynhi000006-tech.github.io/solguard-cli/`
- **Product Demo Video (`150s`)**: `https://youtu.be/RmHduZjUdmw`
- **Founder Pitch Video (`115s`)**: `https://youtu.be/-sfSrBUHJcA`
- **License**: [Apache-2.0](LICENSE) | **Author**: Nguyen Quang Huy

---

## 1. Flagship Deliverables & Verification Pins

| Deliverable | Path | Specification / Pin |
| :--- | :--- | :--- |
| **10-Slide `$250k` Accelerator Deck PDF** | [`deck/solguard_v16_colosseum_accelerator_deck.pdf`](deck/solguard_v16_colosseum_accelerator_deck.pdf) | `10` slides, `16:9` (`1440 x 810 pt`), pure-vector SVG `v1.6.0` Slide 01 shield badge, `5` clickable `/URI` links (`1,975,737 B`, SHA-256 `55da8109...`) |
| **Figure 1 (`300 DPI` PNG)** | [`media/fig1_solguard_v16_6repo_and_suite16_defi_300dpi.png`](media/fig1_solguard_v16_6repo_and_suite16_defi_300dpi.png) | `3600x2100`, exact `pHYs` `11811x11811` px/m (`300 DPI`): `6`-repo OSS + `8` Drift IDLs (`124` ix / `610` accs), `410 + 2 = 412` (`-68.43%`), `3.13s` prod, `0` Marinade/Kamino/Whirlpools/Token-2022 Suite 16 FP (`1,068,367 B`, SHA-256 `4ef67d0a...`) |
| **Figure 2 (`300 DPI` PNG)** | [`media/fig2_solguard_v16_suite16_sarif_diff_33vectors_300dpi.png`](media/fig2_solguard_v16_suite16_sarif_diff_33vectors_300dpi.png) | `3600x2100`, exact `pHYs` `11811x11811` px/m (`300 DPI`): Suite 16 `SG-V16-001..005`, Native `--sarif-diff` PR Regression Gate (`rc=0/1/0`), `140`-byte `SGATTEST` (`rule_count=72`), `33/33` cross-version parity (`v1.2..v1.6`), `action.yml` `13/13` neg `rc=2` (`1,224,732 B`, SHA-256 `6774eada...`) |
| **Strict-CSP GitHub Pages Workbench** | [`docs/index.html`](docs/index.html), [`docs/app.js`](docs/app.js), [`docs/data/v16_benchmark_and_vectors.json`](docs/data/v16_benchmark_and_vectors.json) | `default-src 'self'`, `0` CDN, `0` inline scripts, verbatim `docs/styles.css` (`18d97539...`) & canonical `docs/media/*`, `72` rules / `16` suites, interactive Native `--sarif-diff` PR Gate Inspector, SARIF 2.1.0 & LSP 3.17 inspector, `25`-class Diff Lab, `33/33` WebCrypto `SGATTEST` Lab (`137,355 B`, SHA-256 `dde1ebc0...`) |
| **Synced Root README** | [`README.md`](README.md) | Updated to `v1.6.0` (`72` rules, `269` Rust + `5` TS tests, `116/116` self-test, `8` Drift IDLs, `412` prod findings in `3.13s`, Native `--sarif-diff` PR gate, v1.6 Deck PDF, both 300-DPI figures, YouTube Demo/Pitch) |

---

## 2. Candid Audit Triage & Explicit Honest Solana Devnet Scope Disclosure

- **Candid Audit Triage Note**: All `412` production findings reported across the `6` mature, third-party audited Solana OSS repositories (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage -- **not claimed zero-day vulnerabilities**.
- **Explicit Honest Solana Devnet Scope Disclosure**:
  - `devnet_program_deployed = false` | `live_mainnet_program_deployed = false`
  - Ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (pending free Devnet SOL faucet funding; cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; `0` fabricated TX hashes).
  - All `269/269` Rust Cargo tests (`264` core + `5` attest, `0` crates, `0` unsafe), `5/5` `@solguard/verify` tests (`33/33` `140`-byte `SGATTEST` vectors), `116/116` self-test corpus (`100.00%` P/R), `6`-repo `1,049`-file benchmarks (`8` real Drift IDLs / `124` ix / `610` accs, `410 + 2 = 412` in `3.13s`), native `--sarif-diff` PR gate scenarios (`rc=0/1/0`), and `0`-finding dogfood scan (`flags=0x01`, `rule_count=72`, `eac8b83b...`) are verified offline.

---

## 3. Clean-Room Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/build_v16_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v16_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v16_pages_and_deck.py" -v
```
