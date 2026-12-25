# SolGuard CLI v1.5.0 -- Strict-CSP Live Workbench, 10-Slide $250k Accelerator Deck PDF & 300-DPI Publication Figures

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
| **10-Slide `$250k` Accelerator Deck PDF** | [`deck/solguard_v15_colosseum_accelerator_deck.pdf`](deck/solguard_v15_colosseum_accelerator_deck.pdf) | `10` slides, `16:9` (`1440 x 810 pt`), pure-vector SVG `v1.5.0` Slide 01 shield badge, `5` clickable `/URI` links (`1,985,869 B`, SHA-256 `7dcef13b...`) |
| **Figure 1 (`300 DPI` PNG)** | [`media/fig1_solguard_v15_6repo_and_drift_idl_300dpi.png`](media/fig1_solguard_v15_6repo_and_drift_idl_300dpi.png) | `3600x2100`, exact `pHYs` `11811x11811` px/m (`300 DPI`): `6`-repo OSS + `8` real Drift IDLs (`124` ix / `610` accs), `395 + 15 = 410` (`-68.53%`), `2.20s` prod (`1,071,461 B`, SHA-256 `c3f062bf...`) |
| **Figure 2 (`300 DPI` PNG)** | [`media/fig2_solguard_v15_suite15_sarif_lsp_26vectors_300dpi.png`](media/fig2_solguard_v15_suite15_sarif_lsp_26vectors_300dpi.png) | `3600x2100`, exact `pHYs` `11811x11811` px/m (`300 DPI`): Suite 15 `SG-V15-001..005`, SARIF 2.1.0 + LSP 3.17, `140`-byte `SGATTEST` (`rule_count=67`), `26/26` cross-version parity (`1,233,818 B`, SHA-256 `fe1b7388...`) |
| **Strict-CSP GitHub Pages Workbench** | [`docs/index.html`](docs/index.html), [`docs/app.js`](docs/app.js), [`docs/data/v15_benchmark_and_vectors.json`](docs/data/v15_benchmark_and_vectors.json) | `default-src 'self'`, `0` CDN, `0` inline scripts, verbatim `docs/styles.css` (`18d97539...`) & canonical `docs/media/*`, `67` rules / `15` suites, interactive SARIF 2.1.0 & LSP 3.17 inspector, `20`-class Diff Lab, `26/26` WebCrypto `SGATTEST` Lab (`112,147 B`, SHA-256 `57a48ed6...`) |
| **Synced Root README** | [`README.md`](README.md) | Updated to `v1.5.0` (`67` rules, `245` Rust + `5` TS tests, `8` Drift IDLs, `410` prod findings, v1.5 Deck PDF, both 300-DPI figures, YouTube Demo/Pitch) |

---

## 2. Candid Audit Triage & Explicit Honest Solana Devnet Scope Disclosure

- **Candid Audit Triage Note**: All `410` production findings reported across the `6` mature, third-party audited Solana OSS repositories (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage -- **not claimed zero-day vulnerabilities**.
- **Explicit Honest Solana Devnet Scope Disclosure**:
  - `devnet_program_deployed = false` | `live_mainnet_program_deployed = false`
  - Ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (pending free Devnet SOL faucet funding; cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; `0` fabricated TX hashes).
  - All `245/245` Rust Cargo tests (`240` core + `5` attest, `0` crates, `0` unsafe), `5/5` `@solguard/verify` tests (`26/26` `140`-byte `SGATTEST` vectors), `106/106` self-test corpus (`100.00%` P/R), `6`-repo `1,049`-file benchmarks (`8` real Drift IDLs / `124` ix / `610` accs, `395 + 15 = 410` in `2.20s`), and `0`-finding dogfood scan (`flags=0x01`, `rule_count=67`, `d47f2d0c...`) are verified offline.

---

## 3. Clean-Room Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/build_v15_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v15_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v15_pages_and_deck.py" -v
```
