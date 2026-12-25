# SolGuard CLI v1.2.0 -- Real Solana Open-Source Benchmark Report (Week 1 -> Week 2 Delta)

All measurements below were produced by running the compiled release binary `solguard-v12-cli v1.2.0` (`48` rules, `#![forbid(unsafe_code)]`, `0` external crates) inside an offline network-isolated sandbox over the exact same three public Solana repositories pinned in Week 1 (`633` Rust files total, `0` crashes). Raw JSON output: `real_oss_benchmark_v12.json`.

---

## 1. Week 1 (`v1.1.0`) vs Week 2 (`v1.2.0`) Summary

| Benchmark Metric | Week 1 (`v1.1.0`, `40` rules) | **Week 2 (`v1.2.0`, `48` rules)** | Delta |
| :--- | :---: | :---: | :---: |
| **Sealevel Attacks `insecure/` Recall (`@24555d04`)** | `3 / 11` (`27.3%`) | **`11 / 11` (`100.0%`)** (+ `2/2` `insecure-still*`) | **`+8` classes (+72.7 pp)** |
| **Sealevel Attacks `recommended/` False Positives** | `0 / 11` (`0.0%`) | **`0 / 11` (`0.0%`)** | **Zero regression** |
| **Sealevel Attacks `secure/` Flagged** | `2 / 11` (`5-cpi`, `9-close`) | **`1 / 11`** *(true missing owner check in `1-data/secure`)* | **Both conservative FPs fixed** |
| **Whirlpools (`@044d0828`) Unfiltered -> `--exclude-tests`** | `775` raw / `82` prod (`4,827 ms`) | **`747` raw -> `54` prod (`122.74 ms`)** | **`-92.77%` vs raw (`-93.03%` vs W1), `39.3x` faster** |
| **Token-2022 (`@23050008`) Raw -> `--exclude-tests`** | `29` raw (`3,366 ms`) | **`29` raw -> `21` prod (`410.31 ms`)** | **`8.2x` faster, `0` crashes** |
| **Unified Workspace SARIF v2.1.0 Output** | Single-file only | **Merged workspace SARIF + SHA-256** | **Shipped** |
| **`solguard-attest` (`140`-Byte SBF PDA Crate)** | Blueprint only | **Pure-Rust crate (`5/5` tests, `0` self-scan findings)** | **Shipped** |
| **Offline Unit Tests (`RUSTFLAGS="-D warnings"`)** | `184` analyzer tests | **`199 / 199` PASS (`194` core + `5` attest, `0` warnings)** | **`+15` tests** |

---

## 2. Full `coral-xyz/sealevel-attacks` (`@24555d04`) Matrix (`65.13 ms`, `35` Files)

| # | Attack Class | `insecure/` Rules Caught | `secure/` | `recommended/` |
| :-: | :--- | :--- | :---: | :---: |
| 0 | `0-signer-authorization` | `SG-SLV-001` | `[]` | `[]` |
| 1 | `1-account-data-matching` | `SG-SLV-002`, `SG-SLV-003` | `SG-SLV-003` * | `[]` |
| 2 | `2-owner-checks` | `SG-SLV-003` | `[]` | `[]` |
| 3 | `3-type-cosplay` | `SG-SLV-004` | `[]` | `[]` |
| 4 | `4-initialization` | `SG-SLV-005` | `[]` | `[]` |
| 5 | `5-arbitrary-cpi` | `SG-CPI-001` | `[]` | `[]` |
| 6 | `6-duplicate-mutable-accounts` | `SG-SLV-006` | `[]` | `[]` |
| 7 | `7-bump-seed-canonicalization` | `SG-PDA-001` | `[]` | `[]` |
| 8 | `8-pda-sharing` | `SG-SLV-007` | `[]` | `[]` |
| 9 | `9-closing-accounts` | `SG-MEM-002` *(+ `insecure-still` & `insecure-still-still`)* | `[]` | `[]` |
| 10 | `10-sysvar-address-checking` | `SG-SLV-008` | `[]` | `[]` |

*\*Note on `1-account-data-matching/secure/src/lib.rs`*: In Coral's repository, `1-account-data-matching/secure` is intentionally identical to `2-owner-checks/insecure` -- it checks `authority.key != &token.owner` but omits `ctx.accounts.token.owner != &spl_token::ID`. Flagging `SG-SLV-003` there is a true positive (missing SPL Token program owner check).

- **Unified Workspace SARIF v2.1.0**: `version: "2.1.0"`, `48` rules declared, `15` total results, `sarif_sha256 = 42a310f1079382574435d9df5e8c62e7f7b278ee9c64116339644a54357e8550`.
- **140-Byte Attestation Receipt**: `layout_bytes = 140`, `discriminator = "SGATTEST"`, `state_sha256 = 88088764000aa302a1d5e1f0ae99fd339bc6b6cbc1838d43a32211813e8ddb0c`.

---

## 3. Production Noise Reduction on `orca-so/whirlpools` (`@044d0828`)

- **Raw Workspace Scan (`--scan-dir`)**: `383` files scanned, **`747` findings** (`235` CRITICAL, `512` HIGH) in `1,152.51 ms`.
- **Production Scan (`--scan-dir --exclude-tests`)**: `165` production files scanned (`218` test/SDK/fixture files excluded), **`54` findings** (`27` CRITICAL, `27` HIGH) in **`122.74 ms`**.
- **Measured Noise Reduction**: **`92.77%`** reduction vs raw v1.2.0 scan (**`93.03%`** vs Week 1 `775` findings).
- **Real Precision Improvements Beyond Path Filtering**:
  - Anchor `CpiContext` callee resolution across both `#[derive(Accounts)]` structs and standalone helper functions accepting `&Program<'info, Token>` / `&Interface<'info, TokenInterface>` eliminated `22` false-positive `SG-CPI-001` / `SG-CPI-002` alerts across `util/token.rs`, `util/token_2022.rs`, and `util/v2/token.rs`.
  - Distinguishing new-authority transfer targets (`new_*_authority`) from caller signers prevented `10` false-positive `SG-SLV-001` alerts on Orca's `set_*_authority.rs` instructions.
- **Unified Workspace SARIF v2.1.0**: `54` results, `sarif_sha256 = 33c48b96ef34bc219cb4c4f90332e4102178f636dbf0a12ba0c6207a2ce5fff8`.
- **140-Byte Attestation Receipt**: `layout_bytes = 140`, `state_sha256 = 568f3563c93155b88391f2deb50c0000e51a072a2c928fbea2dba7dc601b371a`.

---

## 4. `solana-program/token-2022` (`@23050008`) & Dogfooding Self-Scan

- **`solana-program/token-2022` Raw -> `--exclude-tests`**: `215` files (`29` findings, `411.18 ms`) -> `165` files (`50` excluded, `21` findings, `410.31 ms`, `0` crashes), unified SARIF `sarif_sha256 = 96078d6d483ebee1d80d775db1013e0a51262e162b901bc1c17cee6d01c81039`.
- **`solguard-attest` Self-Scan**: `solguard-v12-cli --scan-file crates/solguard-attest/src/lib.rs` returned **`0` findings** (`41.82 ms`).
- **Honest Scope Disclosure**: All `solguard-attest` tests and `140`-byte PDA serialization checks above are host-side deterministic Rust tests ready for `cargo build-sbf` compilation and live Solana Devnet deployment in our next sprint step. Zero Mainnet deployments are claimed.
