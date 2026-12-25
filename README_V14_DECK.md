# SolGuard CLI v1.4.0 -- 10-Slide Colosseum $250k Accelerator Pitch Deck & 300-DPI Interprocedural Call-Graph Figures

- **Project**: SolGuard CLI (`v1.4.0`) -- Zero-Dependency Pure-Rust Solana Static & Interprocedural CPI Taint Analyzer (`62` Rules / `14` Suites), Zero-Injection Composite GitHub Action (`action.yml`) & `@solguard/verify` TypeScript/ESM SDK (`19/19` `SGATTEST` Vectors)
- **Colosseum Eternal Hackathon Project (`#18310`)**: `https://colosseum.com/arena/projects/solguard-cli`
- **Public GitHub Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`
- **Live `$0` Interactive GitHub Pages Workbench (`v1.4.0`)**: `https://duongynhi000006-tech.github.io/solguard-cli/`
- **Live Product Demo Video (`150s`, Unlisted)**: `https://youtu.be/RmHduZjUdmw`
- **Live Founder Pitch Video (`115s`, Unlisted)**: `https://youtu.be/-sfSrBUHJcA`
- **Author**: Nguyen Quang Huy | **License**: Apache-2.0 (`LICENSE`, verbatim `df9859f7...`)

---

## 1. Deliverable Inventory (Zero-Collision Overlay for `solguard-cli`)

1. **`deck/solguard_v14_colosseum_accelerator_deck.pdf`** -- `10`-slide `16:9` widescreen vector PDF (`1440 x 810 pts`, selectable text across all `10/10` pages, clickable hyperlinks to YouTube demos, Live GitHub Pages, GitHub Repo & Colosseum `#18310`, embedded `300-DPI` v1.4.0 figures, SHA-256 `ab9833904e2a7c2c...`):
   - **Slide 01**: Cover -- `SolGuard CLI v1.4.0` (`62` Rules / `14` Suites, `2.20s` prod / `3.48s` raw, `223` Rust + `5` TS tests, `19/19` `SGATTEST` vectors) + clickable demo/pitch/portal links.
   - **Slide 02**: The Problem -- Cross-file CPI taint blind spots, Pinocchio/Token-2022 coverage gaps, `$50k-$150k` audit lag, CI noise (`65%-92%`), and missing CI-to-chain proofs.
   - **Slide 03**: The Solution -- 4 zero-dependency pillars (`solguard-core` `62` rules / `14` suites, `solguard-attest` `140B` PDA, zero-injection `action.yml`, `@solguard/verify` zero-npm SDK).
   - **Slide 04**: Shipped Live Today -- Verifiable `v1.4.0` receipts (`223/223` Rust, `96/96` `100%` P/R self-test, `5/5` TS SDK across `19/19` vectors, `0`-finding dogfood scan on `crates/solguard-attest` with `15` functions and `11` call edges).
   - **Slide 05**: Suite 14 Technical Moat -- Complete `SG-V14-001..006` cross-file CPI taint rule table (`MAX_TAINT_DEPTH = 6`) + multi-file fixture proofs (`vulnerable_cross_file_vault` `6/6` caught vs `safe_validated_wrapper_vault` `0` FP).
   - **Slide 06**: Real-World 6-Repo Empirical Benchmark -- Embedded `media/fig1_solguard_v14_6repo_callgraph_300dpi.png` (`1,049` files, `402,710` LOC, `4,558` fns / `5,664` edges / `3,154` cross-file edges, `370 + 25 = 395` `-64.89%`, `0` Marinade Suite 14 FP, `11/11` Sealevel `0/11` rec FP).
   - **Slide 07**: Cryptographic CI-to-Chain Architecture -- Embedded `media/fig2_solguard_v14_interprocedural_taint_and_19vectors_300dpi.png` (`140B` Borsh memory layout & `19/19` `v1.2+v1.3+v1.4` WebCrypto parity).
   - **Slide 08**: Competitive Landscape & Defensible `SGATTEST` Ecosystem Network Effect.
   - **Slide 09**: Open-Core GTM, Distribution Flywheel & Monetization (`$0` OSS -> `$299/mo` Team Pro -> `$2,500+/mo` Enterprise).
   - **Slide 10**: `Q1-Q4 2027` Execution Roadmap, `$250k` Pre-Seed Allocation (`55% / 25% / 20%`) & Honest Solana Devnet Scope Disclosure.
2. **`media/fig1_solguard_v14_6repo_callgraph_300dpi.png`** -- `3600x2100` RGB PNG (`12 x 7 in` @ exact `300 DPI`, `pHYs = 11811x11811 px/m`, SHA-256 `5425ae0e92fa46ef...`) comparing v1.3 (`370`) vs v1.4 (`370 + 25 = 395`) production findings, whole-workspace call-graph scale (`4,558` functions / `5,664` edges / `3,154` cross-file edges), and sub-4-second wall times (`2.20s` prod / `3.48s` raw).
3. **`media/fig2_solguard_v14_interprocedural_taint_and_19vectors_300dpi.png`** -- `3600x2100` RGB PNG (`12 x 7 in` @ exact `300 DPI`, `pHYs = 11811x11811 px/m`, SHA-256 `fa519e776d464540...`) detailing `SG-V14-001..006`, multi-file interprocedural & dogfood proofs, exact `140`-byte `SGATTEST` Borsh offsets (`0..140`), and `19/19` cross-version parity (`7` v1.4 + `7` v1.3 + `5` v1.2).
4. **`scripts/generate_v14_deck_and_figures.py`**, **`scripts/verify_v14_deck_and_figures.py`**, **`tests/test_v14_deck_and_figures.py`** -- Deterministic offline generator, fail-closed pure-stdlib verifier (`0` writes), and automated test suite.
5. **`LICENSE`** & **`SHA256SUMS.txt`** -- Verbatim Apache-2.0 license and cryptographic manifest (`8/8` files).

---

## 2. Offline Verification

```bash
sha256sum -c SHA256SUMS.txt
python3 -O -B -W error scripts/verify_v14_deck_and_figures.py
python3 -O -B -W error -m unittest discover -s tests -p "test_*.py" -v
```

---

## 3. Candid Audit Triage Note

Static and interprocedural findings reported on mature, third-party audited Solana open-source repositories (`Orca Whirlpools`, `SPL Token-2022`, `Drift v2`, `Kamino klend`, `Marinade`) are **heuristic static audit candidates** requiring developer triage (e.g., outer instruction macros, PDA signer derivations, or reference-program internals) -- **not claimed zero-day vulnerabilities**. All scans were executed statically inside an unprivileged network-isolated read-only Linux sandbox (`0` untrusted code executed).

---

## 4. Honest Solana Devnet Scope Disclosure

- **`host_unit_tests_passed`**: `223 / 223` (`218` `solguard-core` + `5` `solguard-attest`, `0` warnings under `RUSTFLAGS="-D warnings"`)
- **`ts_sdk_tests_passed`**: `5 / 5` (`@solguard/verify`, WebCrypto + pure-JS FIPS 180-4 SHA-256 across `19/19` `140`-byte `SGATTEST` vectors)
- **`self_scan_findings`** (`crates/solguard-attest/src/lib.rs`): `0` (`1` file, `772` LOC, `15` functions, `11` call edges, `flags = 0x01`, `clean_critical_gate_passed = true`)
- **`devnet_program_deployed`**: **`false`**
- **`live_mainnet_program_deployed`**: **`false`**
- **Prepared Ephemeral Devnet Deployer Pubkey**: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (cluster RPC `requestAirdrop` returned `HTTP 410 Gone`; web faucet is CAPTCHA-gated -- zero live Devnet or Mainnet TX receipts are claimed prior to live deployment).
