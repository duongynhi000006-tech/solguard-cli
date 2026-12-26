# SolGuard CLI v1.7.0 -- Strict-CSP Live Workbench, 10-Slide $250k Accelerator Deck PDF & 300-DPI Publication Figures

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
| **10-Slide `$250k` Accelerator Deck PDF** | [`deck/solguard_v17_colosseum_accelerator_deck.pdf`](deck/solguard_v17_colosseum_accelerator_deck.pdf) | `10` slides, `16:9` (`1440 x 810 pt`), pure-vector SVG `v1.7.0` Slide 01 shield badge, `5` clickable `/URI` links (`1,989,183 B`, SHA-256 `d7f4e6b5...`) |
| **Figure 1 (`300 DPI` PNG)** | [`media/fig1_solguard_v17_6repo_and_suite17_cpi_graph_300dpi.png`](media/fig1_solguard_v17_6repo_and_suite17_cpi_graph_300dpi.png) | `3600x2100`, exact `pHYs` `11811x11811` px/m (`300 DPI`): `6`-repo OSS + Suite 17 CPI call-graph (`12,305` edges / `9,228` x-file / max depth `5` / `163` handlers) + `8` Drift IDLs, `412 + 3 = 415` (`-69.80%`), `2.95s` prod, `0` Marinade/Kamino/Token-2022 Suite 17 FP (`1,095,932 B`, SHA-256 `12612bf7...`) |
| **Figure 2 (`300 DPI` PNG)** | [`media/fig2_solguard_v17_suite17_sarif_diff_40vectors_300dpi.png`](media/fig2_solguard_v17_suite17_sarif_diff_40vectors_300dpi.png) | `3600x2100`, exact `pHYs` `11811x11811` px/m (`300 DPI`): Suite 17 `SG-V17-001..005`, Native `--sarif-diff` PR Regression Gate (`rc=0/1/0`, `4` CRIT / `1` HIGH), `140`-byte `SGATTEST` (`rule_count=77`), `40/40` cross-version parity (`v1.2..v1.7`), `action.yml` `13/13` neg `rc=2` (`1,212,623 B`, SHA-256 `01339b9f...`) |
| **Strict-CSP GitHub Pages Workbench** | [`docs/index.html`](docs/index.html), [`docs/app.js`](docs/app.js), [`docs/data/v17_benchmark_and_vectors.json`](docs/data/v17_benchmark_and_vectors.json) | `default-src 'self'`, `0` CDN, `0` inline scripts, verbatim `docs/styles.css` (`18d97539...`) & canonical `docs/media/*`, `77` rules / `17` suites, Suite 17 CPI Graph table, interactive Native `--sarif-diff` PR Gate Inspector, SARIF 2.1.0 & LSP 3.17 inspector (`4` presets), `30`-class Diff Lab, `40/40` WebCrypto `SGATTEST` Lab (`163,099 B`, SHA-256 `14fb7727...`) |
| **Synced Root README** | [`README.md`](README.md) | Updated to `v1.7.0` (`77` rules, `287` Rust + `5` TS tests, `126/126` self-test, `12,305` CPI edges, `8` Drift IDLs, `415` prod findings in `2.95s`, Native `--sarif-diff` PR gate, v1.7 Deck PDF, both 300-DPI figures, YouTube Demo/Pitch) |

---

## 2. Candid Audit Triage & Explicit Honest Solana Devnet Scope Disclosure

- **Candid Audit Triage Note**: All `415` production findings reported across the `6` mature, third-party audited Solana OSS repositories (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage -- **not claimed zero-day vulnerabilities**.
- **Explicit Honest Solana Devnet Scope Disclosure**:
  - `devnet_program_deployed = false` | `live_mainnet_program_deployed = false`
  - Ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (pending free Devnet SOL faucet funding; cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; `0` fabricated TX hashes).
  - All `287/287` Rust Cargo tests (`282` core + `5` attest, `0` crates, `0` unsafe), `5/5` `@solguard/verify` tests (`40/40` `140`-byte `SGATTEST` vectors), `126/126` self-test corpus (`100.00%` P/R), `6`-repo `1,049`-file benchmarks (`12,305` Suite 17 CPI edges / `9,228` x-file / max depth `5`, `8` real Drift IDLs, `412 + 3 = 415` in `2.95s`), native `--sarif-diff` PR gate scenarios (`rc=0/1/0`), and `0`-finding dogfood scan (`flags=0x01`, `rule_count=77`, `0137e75b...`) are verified offline.

---

## 3. Clean-Room Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/build_v17_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v17_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v17_pages_and_deck.py" -v
```
