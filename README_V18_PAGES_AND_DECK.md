# SolGuard CLI v1.8.0 -- Strict-CSP Live Workbench, 10-Slide Pure-Vector $250k Accelerator Deck PDF & 300-DPI Publication Figures

- **Hackathon**: Colosseum Eternal Project `#18310` (`$25,000+` Prize / `$250,000` Pre-Seed Accelerator)
- **Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Live Strict-CSP Workbench**: `https://duongynhi000006-tech.github.io/solguard-cli/`
- **v1.8 Release Walkthrough Demo**: `https://youtu.be/Y7F8NCtf-t8`
- **Product Demo Video (`150s`)**: `https://youtu.be/RmHduZjUdmw`
- **Founder Pitch Video (`115s`)**: `https://youtu.be/-sfSrBUHJcA`
- **License**: [Apache-2.0](LICENSE) | **Author**: Nguyen Quang Huy

---

## 1. Flagship Deliverables & Verification Pins

| Deliverable | Path | Specification / Pin |
| :--- | :--- | :--- |
| **10-Slide Pure-Vector `$250k` Accelerator Deck PDF** | [`deck/solguard_v18_colosseum_accelerator_deck.pdf`](deck/solguard_v18_colosseum_accelerator_deck.pdf) | `10` slides, `16:9` (`1440 x 810 pt`), **100% pure-vector (`0` embedded rasters)**, inline pure-vector SVG shield & Figures 1-2, `6` clickable `/URI` links incl. `https://youtu.be/Y7F8NCtf-t8`, Slide-10 `8/8` exact v1.8 SHA-256 anchors (SHA-256 `ec41c0e5...`) |
| **Figure 1 (`300 DPI` PNG)** | [`media/fig1_solguard_v18_6repo_suite18_and_fixes_300dpi.png`](media/fig1_solguard_v18_6repo_suite18_and_fixes_300dpi.png) | `3600x2100`, exact `pHYs` `11811x11811` px/m (`300 DPI`): `6`-repo real Solana OSS plate (`1,049` files, `402,710` LOC, exact `415 + 10 = 425` prod in `3.10s`, `-69.29%`, `201` SARIF `fixes[]` / `177` hunks across `73` files, `0` Marinade/Kamino/Token-2022 Suite 18 FP, `11/11` Sealevel `0/11` rec FP; SHA-256 `72640b6e...`) |
| **Figure 2 (`300 DPI` PNG)** | [`media/fig2_solguard_v18_remediation_patch_and_47vectors_300dpi.png`](media/fig2_solguard_v18_remediation_patch_and_47vectors_300dpi.png) | `3600x2100`, exact `pHYs` `11811x11811` px/m (`300 DPI`): `6/6` GNU `patch --dry-run -p1` PASS breakdown, Suite 18 `SG-V18-001..005`, Native `--sarif-diff` PR Gate (`rc=0/1/0`, `4` CRIT / `1` HIGH), `140`-byte `SGATTEST` (`rule_count=82`), `47/47` parity (`v1.2..v1.8`), `action.yml` `15/15` neg `rc=2` (SHA-256 `0179de66...`) |
| **Strict-CSP GitHub Pages Workbench** | [`docs/index.html`](docs/index.html), [`docs/app.js`](docs/app.js), [`docs/data/v18_benchmark_and_vectors.json`](docs/data/v18_benchmark_and_vectors.json) | `default-src 'self'`, `0` CDN, `0` inline scripts, verbatim `docs/styles.css` (`18d97539...`) & `docs/lib/solguard-verify.mjs` (`0527eba4...`), `82` rules / `18` suites, interactive SARIF `fixes[]` & `--emit-patch` inspector, Native `--sarif-diff` PR Gate Inspector, SARIF 2.1.0 & LSP 3.17 inspector (`4` presets), `35`-class Diff Lab, `47/47` WebCrypto `SGATTEST` Lab |
| **Synced Root README** | [`README.md`](README.md) | Updated to `v1.8.0` (`82` rules, `314` Rust + `5` TS tests, `136/136` self-test, `425` prod findings in `3.10s`, `201` SARIF fixes / `177` hunks / `73` files `6/6` `patch -p1` PASS, v1.8 Pure-Vector Deck PDF, both 300-DPI figures, all 3 YouTube URLs) |

---

## 2. Candid Audit Triage & Explicit Honest Solana Devnet Scope Disclosure

- **Candid Audit Triage Note**: All `425` production findings reported across the `6` mature, third-party audited Solana OSS repositories (`Whirlpools`, `Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage -- **not claimed zero-day vulnerabilities**.
- **Explicit Honest Solana Devnet Scope Disclosure**:
  - `devnet_program_deployed = false` | `live_mainnet_program_deployed = false`
  - Ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (pending free Devnet SOL faucet funding; cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; `0` fabricated TX hashes).
  - All `314/314` Rust Cargo tests (`309` core + `5` attest, `0` crates, `0` unsafe), `5/5` `@solguard/verify` tests (`47/47` `140`-byte `SGATTEST` vectors), `136/136` self-test corpus (`100.00%` P/R), `6`-repo `1,049`-file benchmarks (`415 + 10 = 425` in `3.10s`, `201` SARIF fixes / `177` hunks `6/6` `patch -p1` PASS, `12,305` CPI edges, `8` Drift IDLs), native `--sarif-diff` PR gate scenarios (`rc=0/1/0`), and `0`-finding dogfood scan (`flags=0x01`, `rule_count=82`, `3fe9ebb3...`) are verified offline.

---

## 3. Clean-Room Verification Commands

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/build_v18_pages_data.py --verify-only
python3 -O -B -W error scripts/verify_v18_pages_and_deck.py
python3 -O -B -W error -m unittest discover -s tests -p "test_v18_pages_and_deck.py" -v
```
