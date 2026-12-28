# SolGuard CLI v10.0.0 — 352-Rule Pure-Rust Solana Security Auditor (Capstone)

[![Rules](https://img.shields.io/badge/Solana%20Rules-352%20%2F%2072%20Suites-10b981)](#measured-v100-capstone-highlights)
[![Rust Tests](https://img.shields.io/badge/Cargo%20Tests-963%20%2F%20963%20PASS-38bdf8)](#measured-v100-capstone-highlights)
[![Provenance](https://img.shields.io/badge/SBF%20Engine-8--Bit%200xff%20%2F%2022%20Hazards-a78bfa)](#full-byte-8-bit-provenance-mask-0xff)
[![Zero Deps](https://img.shields.io/badge/External%20Crates-0%20%28forbid%20unsafe%29-f59e0b)](#clean-room-reproduction)

**SolGuard CLI v10.0.0** is a **zero-dependency, `#![forbid(unsafe_code)]` pure-Rust** static security auditor, whole-workspace interprocedural SBF CPI-authority / PDA / ALUT / CEI analyzer, automated GNU `patch` remediation engine, and deterministic `140`-byte `SGATTEST` Solana attestation suite.

- **Live Core Commit (`main`)**: [`84d3867dff85`](https://github.com/duongynhi000006-tech/solguard-cli/commit/84d3867dff8537cd5b3585447243a8b61256ddb8) (`84d3867dff8537cd5b3585447243a8b61256ddb8`)
- **Interactive Strict-CSP Workbench (GitHub Pages)**: <https://duongynhi000006-tech.github.io/solguard-cli/>
- **10-Slide Pure-Vector Capstone Pitch Deck (PDF)**: [`deck/solguard_v100_colosseum_capstone_deck.pdf`](deck/solguard_v100_colosseum_capstone_deck.pdf)
- **Colosseum Eternal Hackathon Project**: <https://colosseum.com/arena/projects/solguard-cli>
- **Demo Videos**: [150s Product Demo](https://youtu.be/Y7F8NCtf-t8) | [115s Founder Walkthrough](https://youtu.be/-sfSrBUHJcA) | [60s Week-1 Sprint](https://youtu.be/jffP7NqfvQo)
- **Detailed V10.0 Benchmark & Suites 68..72 Catalog**: [`BENCHMARK_V100_REPORT.md`](BENCHMARK_V100_REPORT.md)

---

## Honest Solana Devnet Scope Disclosure

- **On-Chain Status**: `devnet_program_deployed = false` | `live_mainnet_program_deployed = false` | `claimed_zero_days = 0` | `fabricated_tx_hashes = 0`.
- **Prepared Devnet Deployer Pubkey**: `DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm` (offline registry domain ID `b56c59fc323f40e3f44313dee38941faf639156ecab2a226bf9796ae8ebc915c`; live Devnet broadcast awaits free SOL faucet funding).
- **Hard Guarantees**: `#![forbid(unsafe_code)]`, `0` external Rust crates (`Cargo.lock` contains strictly `solguard-attest` + `solguard-core`), `0` npm runtime dependencies in `@solguard/verify v10.0.0`, `0` floating-point math in security/attestation logic.

---

## Visual Overview (`300 DPI` Publication Figures)

![SolGuard CLI v10.0.0 352-Rule Expansion and 5-Layer Live Real-OSS Paths](media/fig1_solguard_v100_352rule_8bit_22hazards_300dpi.png)

![SolGuard CLI v10.0.0 6-Repo Real Solana OSS Benchmark and SGATTEST-W2-V100](media/fig2_solguard_v100_6repo_oss_week2_229vec_300dpi.png)

---

## Measured V10.0 Capstone Highlights

| Verification Surface | Metric | Verified Value |
| --- | --- | --- |
| **Static Rule Suite** | Cumulative / New V10.0 | **`352` Rules / `72` Suites** (`+25` Suites `68..72`, `0` synthetic tokens) |
| **Full-Byte 8-Bit Engine** | `V100SbfCpiAuthorityEngine` | **`0xff` (`8` bits)** + **`22` structural detectors** (quadruple lock `0xf0`) |
| **Offline Cargo Unit Tests** | `RUSTFLAGS="-D warnings"` | **`963 / 963` PASS** (`30` attest + `933` core, `0` warnings) |
| **Built-In Curated Self-Test** | `--self-test` | **`676 / 676`** (`TP=344, TN=332, FP=0, FN=0`, `100%` P/R) |
| **6-Repo Real Solana OSS** | `231,127` Prod LOC (`708` `.rs`) | **`490` prod vs `1,581` raw (`-69.01%`)**, `0` Suites `68..72` FP, `6/6` `patch --dry-run -p1` |
| **Live 5-Layer Multi-Hop Paths** | `V60 / V70 / V80 / V90 / V100` | **`303 / 193 / 115 / 58 / 17`** (`17/17` V100 checked-`u128` verified) |
| **Cross-Language `SGATTEST`** | `@solguard/verify v10.0.0` | **`229 / 229` vectors** (`15/15` PASS), `SGATTEST-W2-V100` `7/7` (`48004156d0b8...`) |
| **Automated GNU `patch -p1`** | End-to-End Remediation | **`26 / 26` multi-file suites -> `0`**, `--sarif-diff [0, 1, 0]` |

---

## Full-Byte 8-Bit Provenance Mask (`0xff`)

Defined in [`crates/solguard-core/src/v100_sbf_cpi_authority_invariant_engine.rs`](crates/solguard-core/src/v100_sbf_cpi_authority_invariant_engine.rs) (`V100_PROV_FULL_MASK = 0xff`):

| Bit | Rust Constant | Lock Type | Security Guarantee |
| :---: | --- | :---: | --- |
| Bit `0` (`0x01`) | `V100_PROV_AUTHORITY_PIN` | Verified | Program-ID, owner, Anchor typed-account & LUT allowlist pin |
| Bit `1` (`0x02`) | `V100_PROV_PROTOCOL_INVARIANT` | Verified | Rule-specific Solana protocol safety invariant check |
| Bit `2` (`0x04`) | `V100_PROV_CHECKED_U128_MATH` | Verified | Checked u128/i128 integer & fixed-point arithmetic bound |
| Bit `3` (`0x08`) | `V100_PROV_SIGNER_REPLAY_LOCK` | Verified | Signer, authority & nonce/slot replay lock verification |
| Bit `4` (`0x10`) | `V100_PROV_AST_HAZARD_FREE` | **NON-BYPASSABLE** | 0 hits across 22 structural AST/CFG/CEI/CPI/PDA/LUT/MEV hazards |
| Bit `5` (`0x20`) | `V100_PROV_CFG_ORDER_VERIFIED` | **NON-BYPASSABLE** | Intra-function Guard-Before-Sink CFG dominance check |
| Bit `6` (`0x40`) | `V100_PROV_CEI_AND_LIFECYCLE_VERIFIED` | **NON-BYPASSABLE** | Cross-function CEI reentrancy & account-lifecycle ordering |
| Bit `7` (`0x80`) | `V100_PROV_CPI_AUTHORITY_AND_PDA_VERIFIED` | **NON-BYPASSABLE** | CPI target-program pin, canonical PDA bump & LUT/sysvar auth |

---

## 6-Repository Real Solana OSS Benchmark (`231,127` Prod LOC)

| Repository (Pinned Commit) | Prod LOC | Prod Candidates | Live Multi-Hop Paths (`V60/V70/V80/V90/V100`) | Suites 68..72 FP |
| --- | :---: | :---: | :---: | :---: |
| `orca-so/whirlpools @044d0828` | `52,132` | **`82`** (`43C/39H`) | `96 / 11 / 33 / 19 / 4` | `0` |
| `drift-labs/protocol-v2 @13e8e9b8` | `77,140` | **`167`** (`94C/73H`) | `136 / 113 / 68 / 18 / 5` | `0` |
| `kamino-finance/klend @412225a7` | `37,259` | **`130`** (`90C/40H`) | `69 / 68 / 14 / 21 / 8` | `0` |
| `solana-program/token-2022 @23050008` | `55,566` | **`67`** (`42C/25H`) | `2 / 1 / 0 / 0 / 0` | `0` |
| `marinade-finance/liquid-staking-program @ee498aa5` | `7,896` | **`28`** (`19C/9H`) | `0 / 0 / 0 / 0 / 0` | `0` |
| `coral-xyz/sealevel-attacks @24555d04` | `1,134` | **`16`** (`12C/4H`) | `0 / 0 / 0 / 0 / 0` | `0` |

---

## Pinned Core Cryptographic Custody Receipts

- **LIVE Core Commit (`main`)**: `84d3867dff8537cd5b3585447243a8b61256ddb8`
- **Core `SHA256SUMS.txt` (`503` files)**: `45ee7e6519eb05ec326048adf32df31b6c2319b79d68cb120b8db4bdb65e5bf1`
- **`SGATTEST-W2-V100` `artifact_bundle_sha256`**: `48004156d0b89061b25549aecea7f72e0c67bac1763c41d2597e57897a5ca606`
- **`benchmarks/real_oss_6repo_benchmark_v100.json`**: `07691f211c6445a88009356122d57350278a4cfb7d35ca5cda90fbc869c02e7d`
- **`benchmarks/solguard_v100_week2_attestation_artifact.json`**: `61cf687858762f321fd4b8732002b793ad6d2df11ae751a4797ea8a267dcd22d`
- **`packages/solguard-verify-ts/src/index.mjs`**: `9066dd0466cd3fc6e46b1a708300ee422b3a3ddb0510df03659b2432182e53af`

---

## Clean-Room Reproduction

```bash
# 1. Run all 963 offline Rust unit tests with zero warnings
RUSTFLAGS="-D warnings" cargo test --offline --locked --workspace

# 2. Run built-in 676-fixture self-test & verify SGATTEST-W2-V100 bundle
target/release/solguard-v100-cli --self-test
target/release/solguard-v100-cli --verify-week2-attestation benchmarks/solguard_v100_week2_attestation_artifact.json

# 3. Verify 229/229 SGATTEST vectors via @solguard/verify v10.0.0 & Pages/Deck suite
node --test packages/solguard-verify-ts/test/verify.test.mjs
python3 -O -B -W error -m unittest discover -s tests -p "test_v100_pages_and_deck.py" -v
```
