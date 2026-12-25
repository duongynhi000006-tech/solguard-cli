# SolGuard CLI v1.3.0 -- GitHub Pages Media, 300-DPI Figures & Video Portal Upgrade

Non-conflicting live overlay upgrading the SolGuard CLI v1.3.0 GitHub Pages portal (`https://duongynhi000006-tech.github.io/solguard-cli/`) for the **Colosseum Eternal Hackathon (Project #18310)**.

## What Upgraded

1. **100% Interactive Workbench Preserved under True Zero-Inline Strict-CSP (`default-src 'self'`)**:
   - Preserves all live v1.3.0 interactive workbench modules: 6-repository real Solana OSS benchmark (`1,049` files, `402,710` LOC, exact `345 + 25 = 370`, `-66.36%` noise cut, `0` crashes), `11/11` `coral-xyz/sealevel-attacks` (`0/11` `recommended/` FP), `56`-rule catalog (`13` suites, `+8` Suite 13), `15`-class Vulnerable vs Hardened Rust/Anchor/Pinocchio Diff Lab, interactive `@solguard/verify` `140`-byte Borsh/SHA-256 `SGATTEST` verifier (`7/7` receipts + 3 live tamper tests), and Composite Action / SDK / CLI guides.
   - Enforces zero inline `<script>`, zero inline `<style>` / `style=`, zero `on*=` attributes, zero external CDNs/fonts/iframes, and pure safe DOM construction (`createElement` / `textContent` / `replaceChildren`).
2. **Directly Embedded `300-DPI` Benchmark Figures & Official v1.3.0 Brand Media (`docs/media/`)**:
   - `./media/logo_solguard_v13_1024x1024.png` (`1024x1024`, SHA-256 `59303385...`) embedded in the portal header & media showcase.
   - `./media/fig1_solguard_v13_6repo_benchmark_300dpi.png` (`3600x2100 @ 300 DPI`, SHA-256 `db25c093...`) and `./media/fig2_solguard_v13_suite13_and_140b_sdk_300dpi.png` (`3600x2100 @ 300 DPI`, SHA-256 `02ceb027...`) embedded directly in Tab 1.
   - `./media/cover_solguard_v13_1920x1080.png` (`1920x1080`, SHA-256 `cda290ef...`) showcased in Tab 5 (`Demo Videos, Pitch Deck & Media Kit`).
3. **Judge-Ready Live Links to Pitch Deck PDF & Both Unlisted YouTube Videos**:
   - **10-Slide `$250k` Accelerator Pitch Deck PDF**: [`deck/solguard_v13_colosseum_accelerator_deck.pdf`](https://github.com/duongynhi000006-tech/solguard-cli/blob/main/deck/solguard_v13_colosseum_accelerator_deck.pdf) (SHA-256 `fc762c02...`)
   - **Product Demo Video (`150s`)**: [`https://youtu.be/RmHduZjUdmw`](https://youtu.be/RmHduZjUdmw)
   - **Founder Pitch Video (`115s`)**: [`https://youtu.be/-sfSrBUHJcA`](https://youtu.be/-sfSrBUHJcA)
   - **Media & Deck Provenance Spec**: [`README_MEDIA_AND_DECK.md`](https://github.com/duongynhi000006-tech/solguard-cli/blob/main/README_MEDIA_AND_DECK.md)

## Non-Conflicting Live Repository Overlay

This stage omits root `README.md` (documenting itself in `README_PAGES_MEDIA_UPGRADE.md`) and `.github/workflows/*`, preserves the verbatim Apache-2.0 `LICENSE` (`df9859f7...`), verbatim `docs/data/v13_benchmark_and_vectors.json` (`4d1c779c...`), verbatim `docs/lib/solguard-verify.mjs` (`0527eba4...`), and verbatim `docs/media/*.png` files already committed on `main`.

## Offline Verification & End-to-End Testing

```bash
# 1. Verify pinned SHA-256 checksums
sha256sum -c SHA256SUMS.txt

# 2. Run Strict-CSP, media pin, YouTube/Deck link & hygiene auditor
python3 scripts/verify_v13_pages_release.py

# 3. Verify pinned telemetry JSON invariants without writes
python3 scripts/build_v13_pages_data.py --verify-only

# 4. Run full unittest suite (includes Node.js @solguard/verify 7/7 receipt parity & INC-01 guards)
python3 -m unittest discover -s tests -v

# 5. Run offline headless Chromium Playwright E2E
python3 scripts/playwright_e2e_v13_pages.py
```

## Honest Solana Devnet Scope Disclosure

- `devnet_program_deployed = false`
- `live_mainnet_program_deployed = false`
- Prepared ephemeral Devnet deployer pubkey: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (pending free Devnet SOL faucet funding; `0` fabricated TX hashes).
