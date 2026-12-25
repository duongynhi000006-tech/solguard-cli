# SolGuard CLI (`v1.2.0`) -- Expanded 6-Repository Real Solana OSS Benchmark (`1,049` Files / `403,343` LOC)

> **Security & Isolation Methodology**: Every newly added flagship Solana repository below (`drift-labs/protocol-v2`, `kamino-finance/klend`, `marinade-finance/liquid-staking-program`) was shallow-cloned read-only (`git clone --depth 1 --no-tags -c protocol.ext.allow=never -c submodule.recurse=false -c core.symlinks=false`), statically analyzed inside a network-isolated read-only `nobody` sandbox (`bwrap --ro-bind / / --unshare-net --unshare-user --uid 65534 --gid 65534`) using our compiled `#![forbid(unsafe_code)]`, `0`-external-crate `solguard-v12-cli` binary (`0` untrusted code or `cargo` commands executed from any target repo), and purged immediately after telemetry capture. Machine-readable telemetry: [`real_oss_5repo_benchmark_v12.json`](real_oss_5repo_benchmark_v12.json).

---

## 1. Grand Totals Across `6` Flagship Solana Open-Source Repositories (`0` Crashes)

| Corpus Metric | Week 2 Baseline (`3` Repos) | **Expanded Ecosystem Suite (`6` Repos)** | Delta |
| :--- | :---: | :---: | :---: |
| **Repositories Scanned** | `3` (`Sealevel`, `Whirlpools`, `Token-2022`) | **`6`** (+ `Drift v2`, `Kamino klend`, `Marinade`) | **`+3` Flagship DeFi Protocols** |
| **Real Solana `.rs` Files Scanned** | `633` | **`1,049`** | **`+416` files (`> 1,000` milestone)** |
| **Total Solana Rust LOC** | `201,987` | **`403,343`** | **`+201,356` LOC (`2.0x` scale)** |
| **Total Raw Scan Wall-Clock** | `1.63 s` (`1,628.82 ms`) | **`2.75 s` (`2,750.55 ms`)** | **`381.4` files/s, `146,641` LOC/s** |
| **Production (`--exclude-tests`) Wall-Clock** | `0.60 s` (`598.18 ms`) | **`1.60 s` (`1,600.51 ms`)** | **`0` crashes, `0` OOMs** |
| **Findings (Raw -> `--exclude-tests`)** | `791 -> 90` | **`1,054 -> 345`** | **`-67.27%` corpus-wide noise cut** |
| **OASIS SARIF v2.1.0 & `140`B `SGATTEST`** | `3/3` valid | **`6/6` valid SARIF + `5/5` pinned `140`B receipts** | **`100%` deterministic SHA-256** |

---

## 2. Per-Repository Breakdown (Exact Pinned Commits & Telemetry)

| # | Repository | Commit | `.rs` Files (Raw -> Prod) | LOC | Raw -> Prod Findings | Noise Cut | Raw / Prod Wall-Clock | SARIF v2.1.0 SHA-256 | `140`B `state_sha256` |
| :-: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | `coral-xyz/sealevel-attacks` | `24555d04` | `35` (`11/11` `insecure/`, `0/11` `rec` FP) | `1,134` | `15 -> 15` | -- | `65.13 ms` | `42a310f1...` | `88088764...` |
| 2 | `orca-so/whirlpools` | `044d0828` | `383 -> 165` (`218` excl.) | *in 201,987* | `747 -> 54` (`27C / 27H`) | **`-92.77%`** | `1,152.51 / 122.74 ms` | `33c48b96...` | `568f3563...` |
| 3 | `solana-program/token-2022` | `23050008` | `215 -> 165` (`50` excl.) | *in 201,987* | `29 -> 21` (`17C / 4H`) | **`-27.59%`** | `411.18 / 410.31 ms` | `96078d6d...` | *(SARIF pinned)* |
| 4 | **`drift-labs/protocol-v2`** | **`13e8e9b8`** | **`187 -> 137`** (`50` excl.) | **`152,968`** | **`138 -> 132`** (`64C / 68H`) | **`-4.35%`** | **`859.35 / 642.59 ms`** | **`3ae51c81...`** | **`aa1090d9...`** |
| 5 | **`kamino-finance/klend`** | **`412225a7`** | **`177 -> 154`** (`23` excl.) | **`40,492`** | **`97 -> 95`** (`65C / 30H`) | **`-2.06%`** | **`207.74 / 263.07 ms`** | **`58a74f05...`** | **`bb04468c...`** |
| 6 | **`marinade-finance/liquid-staking-program`** | **`ee498aa5`** | **`52 -> 52`** (`0` excl.) | **`7,896`** | **`28 -> 28`** (`19C / 9H`) | `0.00%` | **`54.64 / 96.67 ms`** | **`39ae25e8...`** | **`7bd71709...`** |

---

## 3. Security Signal Analysis on the 3 New Flagship DeFi Codebases

1. **`drift-labs/protocol-v2 @13e8e9b8` (`152,968` LOC, `642.59 ms` prod)**:
   - Only `22` of `137` production files triggered alerts (`132` findings across `17` distinct rules -- `0.86` findings per `1,000` raw LOC).
   - Highest-signal production rule families: **Token-2022 Extension Custody Guards** (`SG-T22-002` `36`, `SG-T22-003` `11`, `SG-T22-001` `3` -- flagging vault mint/transfer paths handling SPL Token-2022 assets without explicit `PermanentDelegate`/`TransferHook` rejection), **Duplicate Mutable Accounts & Anchor Constraints** (`SG-ALT-001` `22`, `SG-ANC-001` `16`), **Signer Checks** (`SG-SLV-001` `15`), **Account Lifecycle** (`SG-MEM-001` `11`), and **Oracle Staleness/Confidence Checks** (`SG-ORC-001..004` `5`).
2. **`kamino-finance/klend @412225a7` (`40,492` LOC, `263.07 ms` prod)**:
   - `95` focused production findings across `13` distinct rules (`65` CRITICAL, `30` HIGH): **Duplicate Mutable Account Constraints** (`SG-ALT-001` `24`), **Token-2022 Extensions** (`SG-T22-001` `13`, `SG-T22-002` `7`, `SG-T22-003` `3`), **CPI Signer / Program ID Verification** (`SG-CPI-002` `14`, `SG-CPI-001` `6`), **Flash-Loan Instruction Introspection Guards** (`SG-FL-001` `9` -- directly exercising Kamino's flash-borrow/repay lending paths!), and **Signer Authorization** (`SG-SLV-001` `13`).
3. **`marinade-finance/liquid-staking-program @ee498aa5` (`7,896` LOC, `96.67 ms` prod)**:
   - Compact core program repository (`52` files, `0` excluded SDK/test directories), yielding just **`28` focused findings** across `6` rules: **Raw CPI / PDA Signer & Program ID Verification** (`SG-CPI-002` `8`, `SG-CPI-001` `7`), **Canonical Bump & Unchecked PDA Validation** (`SG-PDA-003` `4`, `SG-PDA-001` `3`), **Duplicate Mutable Token Accounts** (`SG-ALT-001` `4`, e.g. `Deposit::liq_pool_msol_leg|mint_to`), and **Account Lifecycle** (`SG-MEM-001` `2`).

> **Candid Audit Triage Note**: Static analysis alerts on audited mainnet protocols (Drift, Kamino, Marinade, Orca) highlight defense-in-depth surfaces where invariants may be enforced off-function (e.g. via upstream mint allowlists, governance-curated reserves, or manual key-inequality checks in instruction bodies) rather than asserting unpatched mainnet exploits. SolGuard's value in CI is surfacing exact line/symbol checkpoints + emitting tamper-evident `140`-byte SARIF receipts on every PR.

---

## 4. Honest Solana Devnet Scope Disclosure

- `devnet_program_deployed = false`, `live_mainnet_program_deployed = false`.
- Ephemeral Devnet deployer pubkey **`DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm`** awaits free Devnet SOL faucet funding prior to live `cargo build-sbf` + `solana program deploy`.
