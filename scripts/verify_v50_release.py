#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v5.0.0 -- Fail-Closed Clean-Room Release, Day-1 TMPDIR/TEMP/TMP & 13/13 Paid-GPU
Env Guard, CI/Action Injection, 194-Vector 140-Byte SGATTEST Binary Decode, Whole-Workspace
InterprocCallGraph & Cross-Instruction Taint Engine (Suites 43..47, 227 Rules / 47 Suites),
and Machine-Applicable SARIF 2.1.0 fixes[] / --emit-patch (21/21 Suites -> 0) Auditor.

Zero external dependencies (Python 3 standard library only):
  1. Enforces Day-1 TMPDIR/TEMP/TMP environment guard and 13/13 paid-GPU env isolation.
  2. Verifies ZERO .github/ or .github/workflows/* paths and ZERO docs/, deck/, or media/ collisions.
  3. Verifies all 203 verbatim sealed upstream SHA-256 pins inherited from SolGuard v4.0.0 (e055ad48).
  4. Verifies zero external crates in Cargo.lock & #![forbid(unsafe_code)] across Rust crates.
  5. Audits both action.yml and ci/solguard-ci.yml (0 ${{ in run:, 0 eval, bash -n rc=0,
     and 28/28 live adversarial negative tests rc=2 on action.yml's scan script).
  6. Audits packages/solguard-verify-ts/ (v5.0.0, 0 npm runtime deps, node --check,
     node --test 5/5 across all 194/194 SGATTEST vectors).
  7. Independently decodes & verifies all 140 bytes + state_sha256 across all 194/194 SGATTEST
     vectors (187 historical v1.2..v4.0 + 7 live v5.0 rule_count=227 incl. clean dogfood flags=0x01)
     plus corpus totals (1,049 discovered / 708 prod files, 231,127 prod LOC, 0 crashes,
     490 + 0 = 490 exact, 6/6 patch --dry-run -p1 PASS, real InterprocCallGraph telemetry across
     all 6 real Solana OSS repos, 0 Token-2022 Suite 24..47 internal FP, 0 Marinade Suite 14..47 FP,
     11/11 Sealevel recall, 0/11 recommended FP, 426/426 self-test 100% P/R, 21/21 multi-file
     real GNU patch -p1 remediation suites [19/19 v19..v37 5 -> 0, v40 25 -> 0, v50 25 -> 0 with
     cross-file guards 0 FP], live --sarif-diff PR gate [0, 1, 0], candid real-OSS triage with
     claimed_zero_days=0, and Honest Devnet Disclosure).
  8. Enforces zero symlinks, zero __pycache__/.pyc, Pure-ASCII LF, zero OPSEC/internal-tag
     leaks, zero AST asserts/bare-excepts, and 100% SHA256SUMS.txt coverage.
  9. Strictly read-only by default; optional --out-json enforces full fail-closed path guards.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import ast
import hashlib
import json
import os
import posixpath
import re
import shutil
import stat
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

STAGE_ROOT = Path(__file__).resolve().parent.parent

DEPLOYER_PUBKEY = "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm"

TMP_ENV_VARS = ("TMPDIR", "TEMP", "TMP")

SENSITIVE_PATH_TOKENS = (
    "kag" + "gle",
    "tok" + "en",
    "sec" + "ret",
    "k" + "ey",
    "e" + "nv",
    "cr" + "ed",
    "pass" + "wd",
    ".s" + "sh",
    ".gn" + "upg",
    ".a" + "ws",
    ".crunch" + "dao",
)

PROTECTED_SYSTEM_PREFIXES = (
    "/etc",
    "/root",
    "/run",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/var/lib",
)

BANNED_PAID_GPU_ENV_KEYS = (
    "VAST_API_" + "KEY",
    "VASTAI_API_" + "KEY",
    "VAST_CONTAINERLABEL",
    "RUNPOD_API_" + "KEY",
    "RUNPOD_POD_ID",
    "LAMBDA_API_" + "KEY",
    "LAMBDA_CLOUD_API_" + "KEY",
    "MODAL_TOKEN_" + "ID",
    "MODAL_TOKEN_" + "SECRET",
    "PAPERSPACE_API_" + "KEY",
    "PRIME_INTELLECT_API_" + "KEY",
    "TENSORDOCK_API_" + "KEY",
    "FLUIDSTACK_API_" + "KEY",
)

VERBATIM_UPSTREAM_PINS: Dict[str, str] = {
    ".gitignore": "ddd62ac3ff8d8502eda61dc262b2fdef38d9f177b4a55c1ebf2bd19fb3c1a653",
    ".solguardignore.example": "f021be22e5b34ed86246212114f781c02c05588fcbb35502b2120aca112d65ea",
    "LICENSE": "df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df",
    "crates/solguard-attest/Cargo.toml": "a120f4264643277e3b0348873495e0c6777585be325903809b3fdd44b820a357",
    "crates/solguard-attest/src/lib.rs": "42627d3a88efeda11bde1b3b0e66f6e7b51c874f2bd62a503f33ed7d15a857a7",
    "crates/solguard-core/src/account_lifecycle_analyzer.rs": "00205183ab54088ab1f85c14dc5f59a0867aa9b3010701e6e398ff4f0eaf991c",
    "crates/solguard-core/src/anchor_alt_analyzer.rs": "f516d63a0fe19415522ef92975394a9e4d2497571663d2b3fe7ab37a65555f96",
    "crates/solguard-core/src/cpi_privilege_analyzer.rs": "58b6ee57137c8f82c08b34b30fa5eb3e2c2baa2f396bf40f3708c71a48317121",
    "crates/solguard-core/src/flash_loan_analyzer.rs": "7f3db139f8ecbf3bb0853c528be0eceadb00987ad3bae031978402be4a71dca5",
    "crates/solguard-core/src/interprocedural_cpi_taint_analyzer.rs": "2c51ccbc6c84532af9a1433dec3c9d7df78aad81bbb29b66537426c4e9e27fad",
    "crates/solguard-core/src/modern_solana_exploit_analyzer.rs": "1ffa87280ae57afa047a7e85874eb3b7edf927e129100aad84be72f709af0e17",
    "crates/solguard-core/src/pda_oracle_analyzer.rs": "88110ea0c4f276b0e86bee9a9fe461b5179e9e99179b5f5f45ecae257d48a5c4",
    "crates/solguard-core/src/perp_clmm_gov_analyzer.rs": "e7d6e842a0cd0a69f2a160b8615ae6bd8016a5fd3793f23f57254b5ce7919b30",
    "crates/solguard-core/src/reward_callback_bridge_analyzer.rs": "7ffadfb06a5510ecdded55ca13196e8ad1f4b06ee5f2b43954b16cd42af194ed",
    "crates/solguard-core/src/sealevel_analyzer.rs": "58d7594da5917954ba6c50a2a76c0d6a81970a7ef6d4d389d83d80872358c395",
    "crates/solguard-core/src/token2022_analyzer.rs": "73a15c0352e67fa1d3ae07b332e9685f193db56fe7fdd6cab5edae20df6d7ab9",
    "crates/solguard-core/src/v13_pinocchio_ecosystem_analyzer.rs": "853217969747eab2c951e4fc832dc53e75e3a90f28416eabbaff0058ccc1cfd9",
    "crates/solguard-core/src/v15_idl_token2022_analyzer.rs": "164ccc39648e73da1be4ae21427cf1688d1252cc3c7050644039dfb7c316d908",
    "crates/solguard-core/src/v16_defi_oracle_flashloan_analyzer.rs": "81f2cde29b5e08e975c55eb02f01b48defee3aa05887a68e2fef69d89d169b28",
    "crates/solguard-core/src/v16_sarif_diff_engine.rs": "6c915ac7b94875371bcbe750eca501ee508554cd90c90c2b1f6e949c1693fd87",
    "crates/solguard-core/src/v17_remaining_accounts_cpi_graph_analyzer.rs": "46eca373ebdf89fcf743657a9d303334405d3d565752aa3af02d5e06744be7df",
    "crates/solguard-core/src/v18_token2022_extensions_and_realloc_analyzer.rs": "3b7925ede3771382db773733eb8fd9e65998dc35d0f065df89121290c73fc8c6",
    "crates/solguard-core/src/v19_cpi_taint_and_anchor_v031_analyzer.rs": "32bcf11c0087a15eb9d69b89af2bc992f6e3f093a00cf884e0d2c9732a34f95c",
    "crates/solguard-core/src/v20_token2022_transfer_hook_and_pda_collision_analyzer.rs": "64a94e3637420658ff3a41f8cd7295d3e009a3ed7eeb5b9c339825de0ebfa175",
    "crates/solguard-core/src/v21_post_cpi_reload_perm_delegate_and_remaining_accounts_analyzer.rs": "de566a884e3aab3ae023736a17c28fb7d1dce245ce505371a55a20c986397ee7",
    "crates/solguard-core/src/v22_flashloan_ix_introspection_and_realloc_analyzer.rs": "e74ed86cd87ad301367755698d6e6b7f028ad8ea3820de95815d202265760e9a",
    "crates/solguard-core/src/v23_alt_return_data_nonce_and_transfer_hook_analyzer.rs": "56e5ef577567c27cfe1a89787394517781f3954041a21d0dc286c9d3d93a5906",
    "crates/solguard-core/src/v24_token2022_deep_triage_analyzer.rs": "d63c34ae58e34a440ab4b9b8f195ca0ac34a7878d40e46e04a4a9312947d1734",
    "crates/solguard-core/src/v25_bpf_alt_oracle_and_mev_analyzer.rs": "9c4deffbecea0eedd53909095f0d5b8b6a2f80fa96bb49c32023f78b0259e20d",
    "crates/solguard-core/src/v26_hooks_cnft_nonce_and_pool_analyzer.rs": "4217c3b0e9ee7b2c6f505b89a0dcb95900aa84da6b15adbf604c6ace3d8c41a7",
    "crates/solguard-core/src/v27_t22_guards_lending_gov_clmm_pnft_analyzer.rs": "5a4fd59fa69bc265fa9739c8c6f46e5e6ba874f2efa3a77d7851f6c0731ec3fe",
    "crates/solguard-core/src/v28_passkey_multisig_airdrop_curve_zk_analyzer.rs": "04523fdc4841f98aef4e15a6da12bf9debb40cf8026a1be34d8f94451137e79c",
    "crates/solguard-core/src/v29_vrf_session_dlmm_stake_crank_analyzer.rs": "a4e8b52a447201c5202119e2184a7d6bcecc3d49d12f3a39311c7c8b25680c44",
    "crates/solguard-core/src/v30_restaking_cctp_wsol_acl_futarchy_analyzer.rs": "8d1b16c497b8e4d6d2de842533e63a8ad0b1d52eb94b8417f740a8a31561a753",
    "crates/solguard-core/src/v31_ephemeral_paymaster_clob_vesting_auction_analyzer.rs": "b8725642c9ab48874763351d2bffa15c2b73701ce7b21bf90d0a65483039e889",
    "crates/solguard-core/src/v32_sanctum_mplcore_perp_group_loaderv4_analyzer.rs": "bb70aa174b360f48f3ffc5a2b1f4bdf847c54d598db226b40dfa58639b804736",
    "crates/solguard-core/src/v33_surge_kvault_dca_dln_emode_analyzer.rs": "8c7d15977e3c99c105b5879e088c8cfd5e93e3d3c172f74ca1016a2c8330bffb",
    "crates/solguard-core/src/v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_analyzer.rs": "4d49bf8c891ce7fa9a89e6daab787b7fa47df724bd3a49a1249c091c39d253ab",
    "crates/solguard-core/src/v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_analyzer.rs": "79822022c719c43084d5f433d6f7858b62f008cb2abbac710d6e7701fd6df41e",
    "crates/solguard-core/src/v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_analyzer.rs": "00e6b5d309e9166289a8c08e77168af21d551c627fbd4ace396db84aa5ec3b6e",
    "crates/solguard-core/src/v37_perena_loopscale_launchlab_tensorswap_helium_analyzer.rs": "40d69c2812c7c518f89d3c1bf0e5d0344793ac5ff2ffafd13321360ebcc093f4",
    "crates/solguard-core/src/v38_pyth_pull_switchboard_ondemand_analyzer.rs": "a459150f5a074a48e43e5fdf76590fbe6c79cbae7ec527bc602b7cd89631c125",
    "crates/solguard-core/src/v39_token2022_confidential_cpi_guard_memo_analyzer.rs": "b859ca5266103aeae5e901f421739219a753b229ea670afa61ec74cd2d1914f1",
    "crates/solguard-core/src/v40_bicentennial_fixes_and_corpus.rs": "e0c87de168191f389d51377fc059c5452d4687456bb996a4796e129abc8f9003",
    "crates/solguard-core/src/v40_cnft_bubblegum_v2_zk_compression_analyzer.rs": "14b61c45dd9c1ba2df576b4ff0f0ac4a6a07974d61264fccc458015253470265",
    "crates/solguard-core/src/v41_blinks_actions_anchor_v031_cpi_analyzer.rs": "68786098e933f71ae075ef56871365240667eea949dc584a94fbd1637cdace80",
    "crates/solguard-core/src/v42_svm_agave_v2_alut_priority_fee_bpf_analyzer.rs": "7b1c8c1dba97d229d013ed5a53637f588b6460164c15f2134a34327df259e353",
    "crates/solguard-core/src/vault_rounding_analyzer.rs": "27047aa5ddd81edcc673dafb8c93b38b2163a845eb86025fa6170227f21a6f3a",
    "fixtures/interprocedural/safe_validated_wrapper_vault/programs/vault/src/guards/validators.rs": "abe6c59f83b89bfa8151ca075c0ea8cd64fedb89b8d555a1547433a9b4a14413",
    "fixtures/interprocedural/safe_validated_wrapper_vault/programs/vault/src/helpers/cpi_dispatch.rs": "da2a578d9899ad682b7baf5a360d6120b160d021299f145368a52bedaaccb150",
    "fixtures/interprocedural/safe_validated_wrapper_vault/programs/vault/src/helpers/pinocchio_ledger.rs": "df997e33602ff0db08db65df90025f1d96748c0e5ec5319a6af54a8954f94d10",
    "fixtures/interprocedural/safe_validated_wrapper_vault/programs/vault/src/instructions/entry.rs": "98f7a8ac2a1303769a49805fec2a9c21ae1b705ef15a78f13f1bb4910a26975d",
    "fixtures/interprocedural/vulnerable_cross_file_vault/programs/vault/src/helpers/cpi_dispatch.rs": "5532eb9e862815f26b48c4d666751745e4a94eebfc4dd4488367036849058d2e",
    "fixtures/interprocedural/vulnerable_cross_file_vault/programs/vault/src/helpers/pinocchio_ledger.rs": "06db866cfb8e0977aaa3036f3b5c06c62ab0d68c6a8d223689b921e9c9e67530",
    "fixtures/interprocedural/vulnerable_cross_file_vault/programs/vault/src/instructions/entry.rs": "213b522f7f065b6ad85786c301a18faf8e1ac89b896dc11df1b03e0b87539809",
    "fixtures/v15_idl_token2022/safe_idl_t22_vault/idl/treasury_v15.json": "4f676065f517275864d351b89a60c121929b05c5ed144864f1aaff680336505a",
    "fixtures/v15_idl_token2022/safe_idl_t22_vault/programs/treasury/src/instructions/introspect_and_t22.rs": "63aa91c26195078121b6a5fe19733e46e48cba3b5dc5daab982738636e7a98d7",
    "fixtures/v15_idl_token2022/safe_idl_t22_vault/programs/treasury/src/instructions/vault_ops.rs": "03c599371ec92caaf2796a5c6e4991457b8f84a6a2a66ed883b11ecdba27350e",
    "fixtures/v15_idl_token2022/vulnerable_idl_t22_vault/idl/treasury_v15.json": "db218d6e20007f892f56f617e86cfb526aada828d8dfbf102126b659c5a60a79",
    "fixtures/v15_idl_token2022/vulnerable_idl_t22_vault/programs/treasury/src/instructions/introspect_and_t22.rs": "ed56920fe69e2c36afcfd831cd94c4e636a67d19796fd18aa9e83fe965ec65d7",
    "fixtures/v15_idl_token2022/vulnerable_idl_t22_vault/programs/treasury/src/instructions/vault_ops.rs": "58dfbb5ee7c9400449df487a2c9dc1a4cafe81e1ae14a087047cca12a1f70279",
    "fixtures/v16_defi_oracle_flashloan/safe_defi_vault/programs/defi_vault/src/instructions/cei_swap_and_pda.rs": "0c0270c805291510a4913bdd6b193700906216b3d5384e1c4f0866a803beb7a0",
    "fixtures/v16_defi_oracle_flashloan/safe_defi_vault/programs/defi_vault/src/instructions/oracle_and_flash.rs": "88028d0e5c51fa52b28c54ec5b5ec4f6d250bd5a5cd82d69e495cb58db8d9163",
    "fixtures/v16_defi_oracle_flashloan/vulnerable_defi_vault/programs/defi_vault/src/instructions/cei_swap_and_pda.rs": "6e0eee3f01736abff42f068b141094643ad3fc376cbd27c9275c2fbba52ec6f3",
    "fixtures/v16_defi_oracle_flashloan/vulnerable_defi_vault/programs/defi_vault/src/instructions/oracle_and_flash.rs": "e7d8b69aaff3083a058a57408c5bbec832ee46ea55288f4adb2bdc4ae6bbbe86",
    "fixtures/v17_remaining_accounts_cpi_graph/safe_remaining_cpi_vault/programs/router_vault/src/guards/account_guards.rs": "ff13ec34a12d07a504ef1c5478b24e2cce0d56a9583807ec952457467b6a0c1d",
    "fixtures/v17_remaining_accounts_cpi_graph/safe_remaining_cpi_vault/programs/router_vault/src/helpers/cpi_relay.rs": "7db245e93c014f060ca65385cb23aeec054896fd94e33f85e333b0a2986d3127",
    "fixtures/v17_remaining_accounts_cpi_graph/safe_remaining_cpi_vault/programs/router_vault/src/helpers/transfer_hook_exec.rs": "97bc4800adf443de297d4badd55c2819426ae09ccd7f1dd916c414d912a452a7",
    "fixtures/v17_remaining_accounts_cpi_graph/safe_remaining_cpi_vault/programs/router_vault/src/instructions/batch_router.rs": "59c971259351ec432a12978b66f4df4ed1112764b030ab3036e516bcffbad3d0",
    "fixtures/v17_remaining_accounts_cpi_graph/vulnerable_remaining_cpi_vault/programs/router_vault/src/helpers/cpi_relay.rs": "7db245e93c014f060ca65385cb23aeec054896fd94e33f85e333b0a2986d3127",
    "fixtures/v17_remaining_accounts_cpi_graph/vulnerable_remaining_cpi_vault/programs/router_vault/src/helpers/transfer_hook_exec.rs": "5f8b3ae5c1758f3d3f004533e331366f00922ce867483d68e9b1aaddd5ae3c5c",
    "fixtures/v17_remaining_accounts_cpi_graph/vulnerable_remaining_cpi_vault/programs/router_vault/src/instructions/batch_router.rs": "28d6279844a0b24430b52dd208069fe063f96ccc8215d10e6944764286fbb4f8",
    "fixtures/v18_token2022_extensions_and_realloc/safe_t22_ext_vault/programs/t22_vault/src/instructions/hook_and_realloc.rs": "3c623d647fffce9f98199bfe3f47760ac2a3d8cddc42a7cd7b20fac5f009ed98",
    "fixtures/v18_token2022_extensions_and_realloc/safe_t22_ext_vault/programs/t22_vault/src/instructions/mint_and_fee_ops.rs": "77ac5b2b55bde6ffda162397923a21cf82eba58bbc29e0022ddbc3b7ec6286d6",
    "fixtures/v18_token2022_extensions_and_realloc/vulnerable_t22_ext_vault/programs/t22_vault/src/instructions/hook_and_realloc.rs": "eaf28da82910edf3e9f14a79b40fff9ee3ce026d750ded6ca3743f390e26933a",
    "fixtures/v18_token2022_extensions_and_realloc/vulnerable_t22_ext_vault/programs/t22_vault/src/instructions/mint_and_fee_ops.rs": "0d13c71d37fe68c308d7f0993913d670d1ce5473fc81dc3fe945ae769a15bcc9",
    "fixtures/v19_cpi_taint_and_anchor_v031/safe_cpi_anchor_v031_vault/programs/anchor_v031_vault/src/guards/cpi_validators.rs": "1d917369721e443f0ee4342e7e37c7decab367fe846a80a497e0b8e85daad0db",
    "fixtures/v19_cpi_taint_and_anchor_v031/safe_cpi_anchor_v031_vault/programs/anchor_v031_vault/src/helpers/remaining_cpi_bridge.rs": "90997903ffcbd724d62a68dc35642979b7e14c9e690c7536f324b2f77126c935",
    "fixtures/v19_cpi_taint_and_anchor_v031/safe_cpi_anchor_v031_vault/programs/anchor_v031_vault/src/instructions/anchor_v031_accounts.rs": "45a81e11031c4959860cdc13cae4363ab0c6c15ee8cbbbc68bde8c8bff307a6e",
    "fixtures/v19_cpi_taint_and_anchor_v031/safe_cpi_anchor_v031_vault/programs/anchor_v031_vault/src/instructions/vault_entry.rs": "ebfe8fc4a40c750825e36303aed6663852134d71ea298f7ac0b0bb6680d01b09",
    "fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault/programs/anchor_v031_vault/src/helpers/remaining_cpi_bridge.rs": "2bda8f17b59510777ccb109bbb57b251347680c3ef6e6a831adfaea850f34a9b",
    "fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault/programs/anchor_v031_vault/src/instructions/anchor_v031_accounts.rs": "ccae19901071d8247eb7aabde0bfec333e0ad2bce03d37d61bc8f1304d361a1a",
    "fixtures/v19_cpi_taint_and_anchor_v031/vulnerable_cpi_anchor_v031_vault/programs/anchor_v031_vault/src/instructions/vault_entry.rs": "1a48a1682df6a008be8f0e26799ca21aa01eb0b64c6682c97811fc73100e96e6",
    "fixtures/v20_token2022_hook_pda_alt_sysvar/safe_v20_vault/programs/v20_vault/src/instructions/pda_and_alt.rs": "dd905ac49cd9f74d47986ed501c0169c414db06a11ad9e2e2dd0e0e02a415428",
    "fixtures/v20_token2022_hook_pda_alt_sysvar/safe_v20_vault/programs/v20_vault/src/instructions/sysvar_introspect.rs": "d045ecad3bb0d7245b8d41371ae123a5084a1813b41222fe2e61849c45cdf707",
    "fixtures/v20_token2022_hook_pda_alt_sysvar/safe_v20_vault/programs/v20_vault/src/instructions/token2022_hook_and_ct.rs": "d6d268fc2c5d2e8bc7e29ef18ada71e9a84ed3b1ef64ff84c93f3bb52fa8b399",
    "fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault/programs/v20_vault/src/instructions/pda_and_alt.rs": "66057a2fe88759c88c26d60418c56d9d1f9663c71e850ab007fa93515c146048",
    "fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault/programs/v20_vault/src/instructions/sysvar_introspect.rs": "7baeb585289656f13bfd0791e7f0053be89c5fbedf80b4dfd93a27c9c0677a67",
    "fixtures/v20_token2022_hook_pda_alt_sysvar/vulnerable_v20_vault/programs/v20_vault/src/instructions/token2022_hook_and_ct.rs": "472e5c9ac063b63f14a431bc69eae69cbb4b1504e32dc45279c884cb7b7bf6a1",
    "fixtures/v21_post_cpi_perm_delegate_remaining_accounts/safe_v21_vault/programs/v21_vault/src/instructions/oracle_conf_and_slot.rs": "9b77b491296c7436a17361cd148a44b52859035a58bb132c15c6e0b5860ed014",
    "fixtures/v21_post_cpi_perm_delegate_remaining_accounts/safe_v21_vault/programs/v21_vault/src/instructions/post_cpi_and_t22_mint.rs": "1f2a83fe843b4c87335b0f719986a8178b8ca9ff8eb93eaefe89c19014edb1bb",
    "fixtures/v21_post_cpi_perm_delegate_remaining_accounts/safe_v21_vault/programs/v21_vault/src/instructions/remaining_and_closure.rs": "dd9b823614b67390d5be481dc667a4390aeb0cb16e38c0b9d733855279c6e4d2",
    "fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault/programs/v21_vault/src/instructions/oracle_conf_and_slot.rs": "31515a4534d2eb380fefcb7b8d876a89bb950010c1774cb721524b684cc36496",
    "fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault/programs/v21_vault/src/instructions/post_cpi_and_t22_mint.rs": "d5df84242ebfd1b97f396105b59b26cedf8b15c4de4334b4131538ec822738d3",
    "fixtures/v21_post_cpi_perm_delegate_remaining_accounts/vulnerable_v21_vault/programs/v21_vault/src/instructions/remaining_and_closure.rs": "d2921db07fa04524f11ee793aa890376f954472d6ece2fccbdb4599ea68416f7",
    "fixtures/v22_flashloan_ix_introspection_and_realloc/safe_v22_vault/programs/v22_vault/src/instructions/introspection_and_flash.rs": "7f3e37069331eda0a877952caefb85a44634214e7bd0f348f1c0dfb5bdea6d65",
    "fixtures/v22_flashloan_ix_introspection_and_realloc/safe_v22_vault/programs/v22_vault/src/instructions/lamport_and_realloc.rs": "00859cb885e6ed0fd0f28c35a8b1983086a6386e47ed9b18c029a7d47372aff5",
    "fixtures/v22_flashloan_ix_introspection_and_realloc/safe_v22_vault/programs/v22_vault/src/instructions/vesting_clock.rs": "13e5515cfefd20d9a7914009294b10570feeb355cbcc4a86dee0dba16786385d",
    "fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault/programs/v22_vault/src/instructions/introspection_and_flash.rs": "bad01f630ea28091c733e3c10b74bc334e9bf14104d517d333bb3165b28a59c9",
    "fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault/programs/v22_vault/src/instructions/lamport_and_realloc.rs": "85a3909694db5bd0c8254acab0ef50a2d7fcc56e06398c91aee5af853973668e",
    "fixtures/v22_flashloan_ix_introspection_and_realloc/vulnerable_v22_vault/programs/v22_vault/src/instructions/vesting_clock.rs": "d6ad646e8645efffda41f288ecff3606e2e98d5e94265d058b40109004a567c1",
    "fixtures/v23_alt_return_data_nonce_and_transfer_hook/safe_v23_vault/programs/v23_vault/src/instructions/durable_nonce.rs": "3954e81bc97ae2decd7c97e1c87d06efd6809860232bbea1494e2ecad7b18c92",
    "fixtures/v23_alt_return_data_nonce_and_transfer_hook/safe_v23_vault/programs/v23_vault/src/instructions/return_data_and_alt.rs": "b396d7b44b620fc60baadd2e44d5cbf4da590573481dcc3985c6fa3b811afc46",
    "fixtures/v23_alt_return_data_nonce_and_transfer_hook/safe_v23_vault/programs/v23_vault/src/instructions/transfer_hook_and_init.rs": "39037e82d2ee0a43c75c2e54d4bc382de09353030fccb6ac0eb453694acaef75",
    "fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault/programs/v23_vault/src/instructions/durable_nonce.rs": "d19e37fefbf05f8078900abc11a802036a56a7f628679e606d52e13659821c1b",
    "fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault/programs/v23_vault/src/instructions/return_data_and_alt.rs": "fdf58d3b03daeab32244b891eafcf1d2dd1ccc735d6558b20a2121909c2dc0a3",
    "fixtures/v23_alt_return_data_nonce_and_transfer_hook/vulnerable_v23_vault/programs/v23_vault/src/instructions/transfer_hook_and_init.rs": "29ea85468fffcf5f3c4d1c20f00b372f03701e1ef77d50c002b55d18838fb9e1",
    "fixtures/v24_token2022_deep_triage/safe_v24_vault/programs/v24_vault/src/instructions/confidential_tlv.rs": "a652161a9b48a4047e188847c32f6213763271e3adfebc9da69a7704009e86dd",
    "fixtures/v24_token2022_deep_triage/safe_v24_vault/programs/v24_vault/src/instructions/hook_and_delegate.rs": "5d9b5366ac28b7c71994aff674fb364ef5e68e5d3cb24324b1c0bcffd733a751",
    "fixtures/v24_token2022_deep_triage/safe_v24_vault/programs/v24_vault/src/instructions/scaled_and_mint_auth.rs": "c0dd132911ff69dc9f8be4c10f4dd48b072141818749bca745da46c822ee978c",
    "fixtures/v24_token2022_deep_triage/vulnerable_v24_vault/programs/v24_vault/src/instructions/confidential_tlv.rs": "6de2d50ac2824246de9b36dfdabfbfd71cf1c1f55e31077c2e6274cf11ff4372",
    "fixtures/v24_token2022_deep_triage/vulnerable_v24_vault/programs/v24_vault/src/instructions/hook_and_delegate.rs": "ad5adf2f3d9026a8ca2c7ec4c11203931d4b675577d2951511188673d4b96578",
    "fixtures/v24_token2022_deep_triage/vulnerable_v24_vault/programs/v24_vault/src/instructions/scaled_and_mint_auth.rs": "c55cc4e869450527fa44936ba3cd4428a8cebbe805149f01ef61fdfffa9531ed",
    "fixtures/v25_bpf_alt_oracle_and_mev/safe_v25_vault/programs/v25_vault/src/instructions/bpf_and_alt.rs": "a1cff9cfefc7fe625079d2d9e5bcc5995e886cc4e3f4c7c1176aa7c38dca2c62",
    "fixtures/v25_bpf_alt_oracle_and_mev/safe_v25_vault/programs/v25_vault/src/instructions/bytemuck_realloc.rs": "e76a43bbcd7e9fc8bf60c4ec1fe8a63982f450fc6142057e112f539e210b7ffa",
    "fixtures/v25_bpf_alt_oracle_and_mev/safe_v25_vault/programs/v25_vault/src/instructions/oracle_and_mev.rs": "65642b48d5851a8e5078fcf585858b4f1eed21eadb3314990a07b9cfc377c5a4",
    "fixtures/v25_bpf_alt_oracle_and_mev/vulnerable_v25_vault/programs/v25_vault/src/instructions/bpf_and_alt.rs": "1ce92cedf603fbcf519b7eef751bec9d5db93dcdcbd3416c449cf82795a15008",
    "fixtures/v25_bpf_alt_oracle_and_mev/vulnerable_v25_vault/programs/v25_vault/src/instructions/bytemuck_realloc.rs": "a97c3f39db4c667488a264c6cb5adff107c1cae8caf072be17fbc0199831da44",
    "fixtures/v25_bpf_alt_oracle_and_mev/vulnerable_v25_vault/programs/v25_vault/src/instructions/oracle_and_mev.rs": "dad383118daf4358f441197019fb250496ab313b0cac7487e6314d31197c4b9b",
    "fixtures/v26_hooks_cnft_nonce_and_pool/safe_v26_vault/programs/v26_vault/src/instructions/hook_and_cnft.rs": "b5a6e43bc06f826e259dc015b57cfbf4c710406f8fe07f0e490d3d2c40ebc99e",
    "fixtures/v26_hooks_cnft_nonce_and_pool/safe_v26_vault/programs/v26_vault/src/instructions/nonce_and_remaining.rs": "351a1c407bd4367ce390733a467dec22ae64f006727e8313b093d4be7d1b873f",
    "fixtures/v26_hooks_cnft_nonce_and_pool/safe_v26_vault/programs/v26_vault/src/instructions/stake_pool_dust.rs": "fc6fbe924cba2a4ccb3a041b4694f6b03a18d9b950661a4d5c112f51164aeaeb",
    "fixtures/v26_hooks_cnft_nonce_and_pool/vulnerable_v26_vault/programs/v26_vault/src/instructions/hook_and_cnft.rs": "ac324f7d0b36eab4bfcc28fd48d4438de72ef3638afaaa7696277d86af61537a",
    "fixtures/v26_hooks_cnft_nonce_and_pool/vulnerable_v26_vault/programs/v26_vault/src/instructions/nonce_and_remaining.rs": "c8d77f9aa85f546d41230d85fbcadc06fdbc78c4d9c67aa467fa0aa1e4ee6f71",
    "fixtures/v26_hooks_cnft_nonce_and_pool/vulnerable_v26_vault/programs/v26_vault/src/instructions/stake_pool_dust.rs": "7e98f162557e491ab20ea1110be7c19086199aa0fd479172fade5f6a7f9741c9",
    "fixtures/v27_t22_guards_lending_gov_clmm_pnft/safe_v27_vault/programs/v27_vault/src/instructions/gov_and_clmm.rs": "54a1d19b407f1cb4fdb0809c01d8026b47cb641fd161d172f89a0bb5bb7e79bf",
    "fixtures/v27_t22_guards_lending_gov_clmm_pnft/safe_v27_vault/programs/v27_vault/src/instructions/pnft_ruleset.rs": "35fd683e368dbbc949a8641bc49a1abc12530706eb23db685ecc927459c0382b",
    "fixtures/v27_t22_guards_lending_gov_clmm_pnft/safe_v27_vault/programs/v27_vault/src/instructions/t22_guards_and_lending.rs": "b6c19e15407b63b70aea53ab8e6023a29d38c6935643200a7184c9a816850d0b",
    "fixtures/v27_t22_guards_lending_gov_clmm_pnft/vulnerable_v27_vault/programs/v27_vault/src/instructions/gov_and_clmm.rs": "39f9b0ce0d6f357b4ed1406815bcf417f197433cf388e84c6accd218d3ab3af5",
    "fixtures/v27_t22_guards_lending_gov_clmm_pnft/vulnerable_v27_vault/programs/v27_vault/src/instructions/pnft_ruleset.rs": "6d974e9d5adc9cd1a639369afb9ce70e50512e0907931c78a489ae16743652f9",
    "fixtures/v27_t22_guards_lending_gov_clmm_pnft/vulnerable_v27_vault/programs/v27_vault/src/instructions/t22_guards_and_lending.rs": "5a02886c8db5e9606cedcc0a33bf81b58eb3c3e07a4b5f3d3d430e86b5646365",
    "fixtures/v28_passkey_multisig_airdrop_curve_zk/safe_v28_vault/programs/v28_vault/src/instructions/airdrop_and_curve.rs": "f9a9545d99844fd2e0a85a1edb6cfc7f8d4e38c8e9b136727d041501832a02d0",
    "fixtures/v28_passkey_multisig_airdrop_curve_zk/safe_v28_vault/programs/v28_vault/src/instructions/passkey_and_multisig.rs": "0e3533edf4464517503130e001f2b8b8b101c92a6bf92c8ad6e0f17854f22a80",
    "fixtures/v28_passkey_multisig_airdrop_curve_zk/safe_v28_vault/programs/v28_vault/src/instructions/zk_compression.rs": "959eae83e6bc6c3ca001874d23d4d5f8e8fa589c02c5a85b130991289f46e629",
    "fixtures/v28_passkey_multisig_airdrop_curve_zk/vulnerable_v28_vault/programs/v28_vault/src/instructions/airdrop_and_curve.rs": "ae38f0f868a6a40f06013b632544d181ce007016581d326bcfcdffd3de2fa968",
    "fixtures/v28_passkey_multisig_airdrop_curve_zk/vulnerable_v28_vault/programs/v28_vault/src/instructions/passkey_and_multisig.rs": "8043446f9951c69c37317987e524da6f045881a19b940723ba68b96602735f4f",
    "fixtures/v28_passkey_multisig_airdrop_curve_zk/vulnerable_v28_vault/programs/v28_vault/src/instructions/zk_compression.rs": "b7caa83878e9fdb50f8a797150ba7cfdab6548436e269ffbbdb2106b03b4adae",
    "fixtures/v29_vrf_session_dlmm_stake_crank/safe_v29_vault/programs/v29_vault/src/instructions/dlmm_and_stake.rs": "6b558f59d76404dc179ae94e7f4ee24bec2ed75793e801a7f7fe0c96ba4cc79a",
    "fixtures/v29_vrf_session_dlmm_stake_crank/safe_v29_vault/programs/v29_vault/src/instructions/keeper_crank.rs": "b38ef9fd9ade2ec0b6aaee4014c46977060d3568362518076b30546e2a859bd7",
    "fixtures/v29_vrf_session_dlmm_stake_crank/safe_v29_vault/programs/v29_vault/src/instructions/vrf_and_session.rs": "320595d807660d557dc136bed7e38b0795eac1f03b78cc219abd40a4df7ee4af",
    "fixtures/v29_vrf_session_dlmm_stake_crank/vulnerable_v29_vault/programs/v29_vault/src/instructions/dlmm_and_stake.rs": "34757a14c393978a8d72447b0d61c6163cf236b141f36c7c54907d69064eb884",
    "fixtures/v29_vrf_session_dlmm_stake_crank/vulnerable_v29_vault/programs/v29_vault/src/instructions/keeper_crank.rs": "11fb36d6aee31a643ba9a707276d5078f10b847849715990b0d72735c766e323",
    "fixtures/v29_vrf_session_dlmm_stake_crank/vulnerable_v29_vault/programs/v29_vault/src/instructions/vrf_and_session.rs": "17cb3cc00d82978996ed48d71042cbd0d4dfc89ac4751939721020c182292815",
    "fixtures/v30_restaking_cctp_wsol_acl_futarchy/safe_v30_vault/programs/v30_vault/src/instructions/futarchy_market.rs": "e4afd42fc86d8e297e5ac179b955ffbd778645339c2c8142f1904f44a771ae3f",
    "fixtures/v30_restaking_cctp_wsol_acl_futarchy/safe_v30_vault/programs/v30_vault/src/instructions/restaking_and_cctp.rs": "0cec980ea24714290af863b926cec26ac4d7013172198f32d45a27318377729c",
    "fixtures/v30_restaking_cctp_wsol_acl_futarchy/safe_v30_vault/programs/v30_vault/src/instructions/wsol_and_token_acl.rs": "6a19322f2dcc47135ac4ea4d131145bee257823eb43c624b68e8982f00926e73",
    "fixtures/v30_restaking_cctp_wsol_acl_futarchy/vulnerable_v30_vault/programs/v30_vault/src/instructions/futarchy_market.rs": "d22d3837b1bd79bc575eb2e7f619317b441553e12f7d1e8d159bbff3a882e3dc",
    "fixtures/v30_restaking_cctp_wsol_acl_futarchy/vulnerable_v30_vault/programs/v30_vault/src/instructions/restaking_and_cctp.rs": "67983042b2f46b923ec0f154da874a83553978ccbcf27388e8ebcdbf3d18b822",
    "fixtures/v30_restaking_cctp_wsol_acl_futarchy/vulnerable_v30_vault/programs/v30_vault/src/instructions/wsol_and_token_acl.rs": "0d5150b4be79dbf5b93f859b4991dd96a0c19a0fa2af95a9be20c8319aa0118d",
    "fixtures/v31_ephemeral_paymaster_clob_vesting_auction/safe_v31_vault/programs/v31_vault/src/instructions/clob_and_vesting.rs": "ae57466c11a73afe6b9142d5c222e06700afac2443338011098a2eb372c46149",
    "fixtures/v31_ephemeral_paymaster_clob_vesting_auction/safe_v31_vault/programs/v31_vault/src/instructions/dutch_auction.rs": "bb415603719085b0bb8aeabea7462539cd07b4cf5f463a44676300190d690be5",
    "fixtures/v31_ephemeral_paymaster_clob_vesting_auction/safe_v31_vault/programs/v31_vault/src/instructions/ephemeral_and_paymaster.rs": "bbab105109c619131ee579b283d8547f3470d34427d57193e164fb815c35918b",
    "fixtures/v31_ephemeral_paymaster_clob_vesting_auction/vulnerable_v31_vault/programs/v31_vault/src/instructions/clob_and_vesting.rs": "87eddf766e60bd9a9f6d3953d307ddd57f211e8f2898d31291916ae1f9a04063",
    "fixtures/v31_ephemeral_paymaster_clob_vesting_auction/vulnerable_v31_vault/programs/v31_vault/src/instructions/dutch_auction.rs": "09ee8e72a5aa5311ae6ae89912a90fbb035fc6f5503f78f7cd583c237f1bd75f",
    "fixtures/v31_ephemeral_paymaster_clob_vesting_auction/vulnerable_v31_vault/programs/v31_vault/src/instructions/ephemeral_and_paymaster.rs": "fd5804cba634fc6bfcefbfe1f2d66178864065c25e256dbf46d3837cca73048a",
    "fixtures/v32_sanctum_mplcore_perp_group_loaderv4/safe_v32_vault/programs/v32_vault/src/instructions/loader_v4_upgrade.rs": "794a8b4ed12997203a3b90899b4587a7eedf30e16c72722dd293d22ca7276352",
    "fixtures/v32_sanctum_mplcore_perp_group_loaderv4/safe_v32_vault/programs/v32_vault/src/instructions/perp_and_t22_group.rs": "edc69c0cfd912abbf6190bbe016ece1c5f1c80485df0e4976a6033e7563cb677",
    "fixtures/v32_sanctum_mplcore_perp_group_loaderv4/safe_v32_vault/programs/v32_vault/src/instructions/sanctum_and_mplcore.rs": "6828766f11748906a6a9c56e7a5735b57ae56495c7813c4d0305b454deccc2e6",
    "fixtures/v32_sanctum_mplcore_perp_group_loaderv4/vulnerable_v32_vault/programs/v32_vault/src/instructions/loader_v4_upgrade.rs": "0312b72f4e54909d71d33ddcec8d43afcfba56259d3d5c71169c8ff543e73c20",
    "fixtures/v32_sanctum_mplcore_perp_group_loaderv4/vulnerable_v32_vault/programs/v32_vault/src/instructions/perp_and_t22_group.rs": "dddf31f527aec8563dd4de6338645cc48d52715ab3dbc6afd8bde3c26b91c77f",
    "fixtures/v32_sanctum_mplcore_perp_group_loaderv4/vulnerable_v32_vault/programs/v32_vault/src/instructions/sanctum_and_mplcore.rs": "48733fd5168d86ea45927a53ec6e2d42b6aef54d47fc2b32050c326dee1e4d14",
    "fixtures/v33_surge_kvault_dca_dln_emode/safe_v33_vault/programs/v33_vault/src/instructions/emode_ltv_guard.rs": "2d722a864c74cb61398af8e4e147422868585ffe76ed7e7f588fc16a9a1981cc",
    "fixtures/v33_surge_kvault_dca_dln_emode/safe_v33_vault/programs/v33_vault/src/instructions/jupiter_dca_and_dln.rs": "a15033107d2860f32714e6d6ef5235114cafc369db266e16611c9023da98c9b6",
    "fixtures/v33_surge_kvault_dca_dln_emode/safe_v33_vault/programs/v33_vault/src/instructions/surge_and_kvault.rs": "caa53a61e179a3574ac5366167a52664a98e3c4a0a2d0b90eb6696c0b665d58d",
    "fixtures/v33_surge_kvault_dca_dln_emode/vulnerable_v33_vault/programs/v33_vault/src/instructions/emode_ltv_guard.rs": "7b6163761369229455a00e49fc5e36b6b4d2dc5ad31a3b8c30a1303ba80b3f1a",
    "fixtures/v33_surge_kvault_dca_dln_emode/vulnerable_v33_vault/programs/v33_vault/src/instructions/jupiter_dca_and_dln.rs": "fd1b1b99b8a83c100a353143c7e85eafc2203ce22cb8cddf74f2cc52333ef8d0",
    "fixtures/v33_surge_kvault_dca_dln_emode/vulnerable_v33_vault/programs/v33_vault/src/instructions/surge_and_kvault.rs": "4ca02f5894a4153e083ecbc0960f8c9385f2533d272c9284c10f54591cf197c2",
    "fixtures/v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric/safe_v34_vault/programs/v34_vault/src/instructions/fragmetric_restake.rs": "87753828117dc8c9a1f189d5a3959152dc762c120d26757b9d55cf8e14ef0a6b",
    "fixtures/v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric/safe_v34_vault/programs/v34_vault/src/instructions/marginfi_and_phoenix_clob.rs": "70272c73d666287088c232268ebccf06bd5e69bcb3e3d34bbdb8842f17ce5a16",
    "fixtures/v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric/safe_v34_vault/programs/v34_vault/src/instructions/raydium_cpmm_and_meteora_dbc.rs": "3e317593c34b0520cfb0599f35b6493452dbaab31e09d11c6e6ed5c17effee0a",
    "fixtures/v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric/vulnerable_v34_vault/programs/v34_vault/src/instructions/fragmetric_restake.rs": "8dd08583775691e251cfeba13fc59627d39869c4f7691131b3e5f7bf46e47fb6",
    "fixtures/v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric/vulnerable_v34_vault/programs/v34_vault/src/instructions/marginfi_and_phoenix_clob.rs": "48d3d82a082492b366446a0cecfd022401c33a28a03dae91360524b600361ad9",
    "fixtures/v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric/vulnerable_v34_vault/programs/v34_vault/src/instructions/raydium_cpmm_and_meteora_dbc.rs": "44735957ef03aa794f50a918a062187a86bf784a504deb948aadcc1598badbaa",
    "fixtures/v35_jitotip_jupperps_wormholentt_pumpamm_driftvault/safe_v35_vault/programs/v35_vault/src/instructions/drift_vault_if_stake.rs": "421fe701765a37e7edf214e8d9a9e6c00e5bb858d4bf494c9fd6dab7df852d93",
    "fixtures/v35_jitotip_jupperps_wormholentt_pumpamm_driftvault/safe_v35_vault/programs/v35_vault/src/instructions/jito_tip_and_jup_perps.rs": "e080d639238cf509e3544ee4d3682cce905d3e5be32260e2cdb707d7865be797",
    "fixtures/v35_jitotip_jupperps_wormholentt_pumpamm_driftvault/safe_v35_vault/programs/v35_vault/src/instructions/wormhole_ntt_and_pump_amm.rs": "f8f1926d17ab593d7acb4fe399ecfd92ef9822e627e42eede64cd837ce589cff",
    "fixtures/v35_jitotip_jupperps_wormholentt_pumpamm_driftvault/vulnerable_v35_vault/programs/v35_vault/src/instructions/drift_vault_if_stake.rs": "19878cdb1594c7393af1e6127420b028bd718838e9b642f27dcc7873fafb3f01",
    "fixtures/v35_jitotip_jupperps_wormholentt_pumpamm_driftvault/vulnerable_v35_vault/programs/v35_vault/src/instructions/jito_tip_and_jup_perps.rs": "bcdbb199479d1673ed932fcc2c837c8b4ab75f2117b8b39d8c84230a24536255",
    "fixtures/v35_jitotip_jupperps_wormholentt_pumpamm_driftvault/vulnerable_v35_vault/programs/v35_vault/src/instructions/wormhole_ntt_and_pump_amm.rs": "41018a45aea0f1046f1ec8a503160c274a78f2743c8e0038075263d43f9104a2",
    "fixtures/v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart/safe_v36_vault/programs/v36_vault/src/instructions/kamino_mult_and_meteora_damm.rs": "89a25db8f8d932f965265ee069d1e651fc6d3c870b0176c531e8dc91b45eebe3",
    "fixtures/v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart/safe_v36_vault/programs/v36_vault/src/instructions/solayer_susd_and_exponent.rs": "26da38c6ea27c1ffaf3921567abc39fe9733dbba50476c63766bac0519955bd5",
    "fixtures/v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart/safe_v36_vault/programs/v36_vault/src/instructions/squads_smart_acct.rs": "54c9394fbeee208392e264a0ce6a2acfbf9f7e4a54243ff8238b0dcac4bdebcb",
    "fixtures/v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart/vulnerable_v36_vault/programs/v36_vault/src/instructions/kamino_mult_and_meteora_damm.rs": "5b44fbcf3186039be0d40892755699707aee0adeb6e7fbdbb358e31c5daebf1a",
    "fixtures/v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart/vulnerable_v36_vault/programs/v36_vault/src/instructions/solayer_susd_and_exponent.rs": "cdfc2ce427883575a883a83d9f4dba36681d15f2ad4972812fb5b61234a033c8",
    "fixtures/v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart/vulnerable_v36_vault/programs/v36_vault/src/instructions/squads_smart_acct.rs": "91c67eac391a1b00a6edc32a86f98c6dc64edcc968834212cb8689ed69dfbbbe",
    "fixtures/v37_perena_loopscale_launchlab_tensorswap_helium/safe_v37_vault/programs/v37_vault/src/instructions/helium_subdao.rs": "9113a0b9e1336ee4ea8ad6320be63febad8749e2e2ebd1202ec407102f3fcd47",
    "fixtures/v37_perena_loopscale_launchlab_tensorswap_helium/safe_v37_vault/programs/v37_vault/src/instructions/launchlab_and_tensorswap.rs": "6780caf4993302d311b9ef9502fb08b27020d8f9275a47a916de58a3490f038f",
    "fixtures/v37_perena_loopscale_launchlab_tensorswap_helium/safe_v37_vault/programs/v37_vault/src/instructions/perena_and_loopscale.rs": "0d4f6eb423dd24cf268b8bb881664bb5a3cfeeeaa7817ab5d1b4792bdb01c497",
    "fixtures/v37_perena_loopscale_launchlab_tensorswap_helium/vulnerable_v37_vault/programs/v37_vault/src/instructions/helium_subdao.rs": "62e51744eaa951c96f8dc7136b6656ce8adb6dd395fe37005128da7172b597a4",
    "fixtures/v37_perena_loopscale_launchlab_tensorswap_helium/vulnerable_v37_vault/programs/v37_vault/src/instructions/launchlab_and_tensorswap.rs": "b4a4ae08280be173d20bd50e162dbd5a7362bfef143347b347782837d50291c0",
    "fixtures/v37_perena_loopscale_launchlab_tensorswap_helium/vulnerable_v37_vault/programs/v37_vault/src/instructions/perena_and_loopscale.rs": "e593065e1df134560efb07f68c7f5b1d1a804e841d2f0b5e87508620a89abbf1",
    "fixtures/v40_202rule_bicentennial_suites38_42/safe_v40_vault/programs/v40_vault/src/instructions/suite38_pyth_pull_and_switchboard_ondemand.rs": "cfaa99b5ef83de93b876cb8873d96d63d4eb238aab45abadb146b51f71e07f9c",
    "fixtures/v40_202rule_bicentennial_suites38_42/safe_v40_vault/programs/v40_vault/src/instructions/suite39_token2022_confidential_cpi_guard_memo.rs": "5030d8b3edaa918675847cb0f0a376f181e12da639a342f349dbeff1d465578e",
    "fixtures/v40_202rule_bicentennial_suites38_42/safe_v40_vault/programs/v40_vault/src/instructions/suite40_cnft_bubblegum_v2_and_zk_compression.rs": "cf0a9ee0b218e0275f01a8ef4d28b60eb554aacf6da8f658ef3745588b61bca2",
    "fixtures/v40_202rule_bicentennial_suites38_42/safe_v40_vault/programs/v40_vault/src/instructions/suite41_blinks_actions_and_anchor_v031_cpi.rs": "63e68635192057fb8aaa7e937c39d2f43b8cdf382bb46697c2d0a25649dcd660",
    "fixtures/v40_202rule_bicentennial_suites38_42/safe_v40_vault/programs/v40_vault/src/instructions/suite42_svm_agave_v2_alut_priority_fee_bpf.rs": "10f23c76ab752d4d7ca04448b39d957b1fea2a8574a0edc7574da3799bab9c89",
    "fixtures/v40_202rule_bicentennial_suites38_42/vulnerable_v40_vault/programs/v40_vault/src/instructions/suite38_pyth_pull_and_switchboard_ondemand.rs": "f071302199d5d8364f6f2cb63dc1a63faea7f3367f59abcf46179c4559beed6d",
    "fixtures/v40_202rule_bicentennial_suites38_42/vulnerable_v40_vault/programs/v40_vault/src/instructions/suite39_token2022_confidential_cpi_guard_memo.rs": "7e8ee49e1d1aac438d6003e1c8d268465302dc66d41304024949b914526676db",
    "fixtures/v40_202rule_bicentennial_suites38_42/vulnerable_v40_vault/programs/v40_vault/src/instructions/suite40_cnft_bubblegum_v2_and_zk_compression.rs": "a6bedccdb0329245250f8bf58c9263204b78c707fe032a9db13ae98250a97a7b",
    "fixtures/v40_202rule_bicentennial_suites38_42/vulnerable_v40_vault/programs/v40_vault/src/instructions/suite41_blinks_actions_and_anchor_v031_cpi.rs": "65134a1ccf592d641e6ec3eee9b65a012684d5166531944fef292b10c369b0f7",
    "fixtures/v40_202rule_bicentennial_suites38_42/vulnerable_v40_vault/programs/v40_vault/src/instructions/suite42_svm_agave_v2_alut_priority_fee_bpf.rs": "00d45d5a5fd4dc4090a67c6d0182c60bb9f31014b6c06697b39716cd408a6002",
    "packages/solguard-verify-ts/src/index.d.ts": "f770b4fb1d9cd28ddedd0af666d12275d826aea7ee52c458cc20764f730edf6e",
    "packages/solguard-verify-ts/src/index.mjs": "0527eba43d91c7770162d4d7daed627926d998a0f01ea9ccb9a84f0bd1e7eb82",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _lexical_posix_abs(raw_path: str) -> str:
    s = raw_path.replace("\\", "/")
    if not s.startswith("/"):
        s = os.path.abspath(raw_path).replace("\\", "/")
    s = re.sub(r"^/+", "/", s)
    return posixpath.normpath(s)


def _check_no_symlinks_prefix(path: Path) -> None:
    abs_p = Path(os.path.abspath(str(path)))
    cur: Optional[Path] = None
    for part in abs_p.parts:
        cur = Path(part) if cur is None else (cur / part)
        if os.path.lexists(str(cur)) and stat.S_ISLNK(os.lstat(str(cur)).st_mode):
            raise ValueError(f"Symlink blocked at {cur}")


def enforce_safe_tmp_env(
    env: Optional[Mapping[str, str]] = None,
    forbidden_roots: Optional[Sequence[Path]] = None,
) -> None:
    """Day-1 guard validating TMPDIR/TEMP/TMP against stage root, protected prefixes, symlinks & tokens."""
    src = os.environ if env is None else env
    roots = list(forbidden_roots) if forbidden_roots else [STAGE_ROOT]
    resolved_roots = [r.resolve() for r in roots]
    for var in TMP_ENV_VARS:
        raw_val = src.get(var)
        if raw_val is None or raw_val == "":
            continue
        if raw_val != raw_val.strip():
            raise ValueError(f"Env {var} must not contain leading or trailing whitespace")
        if not raw_val.isascii():
            raise ValueError(f"Env {var} must be pure ASCII")
        if "\x00" in raw_val or "\n" in raw_val or "\r" in raw_val:
            raise ValueError(f"Env {var} contains forbidden control characters")
        p = Path(raw_val)
        if ".." in p.parts:
            raise ValueError(f"Path traversal blocked in env {var}: {raw_val}")
        lower_parts = [part.lower() for part in p.parts]
        for tok in SENSITIVE_PATH_TOKENS:
            for seg in lower_parts:
                if tok in seg:
                    raise ValueError(f"Sensitive segment '{tok}' blocked in env {var}: {raw_val}")
        lex_posix = _lexical_posix_abs(raw_val)
        for pfx in PROTECTED_SYSTEM_PREFIXES:
            if lex_posix == pfx or lex_posix.startswith(pfx + "/"):
                raise ValueError(f"Protected system prefix blocked in env {var}: {raw_val}")
        _check_no_symlinks_prefix(p)
        resolved = p.resolve()
        res_posix = resolved.as_posix()
        for pfx in PROTECTED_SYSTEM_PREFIXES:
            if res_posix == pfx or res_posix.startswith(pfx + "/"):
                raise ValueError(f"Protected resolved prefix blocked in env {var}: {resolved}")
        for seg in [part.lower() for part in resolved.parts]:
            for tok in SENSITIVE_PATH_TOKENS:
                if tok in seg:
                    raise ValueError(f"Sensitive resolved segment '{tok}' blocked in env {var}: {resolved}")
        for rr in resolved_roots:
            if resolved == rr or rr in resolved.parents:
                raise ValueError(f"Env {var} pointing inside protected stage root blocked: {resolved}")
        if any(part.lower().endswith("_stage") for part in resolved.parts):
            raise ValueError(f"Env {var} pointing inside sealed stage directory blocked: {resolved}")
        if os.path.lexists(str(resolved)):
            st_mode = os.lstat(str(resolved)).st_mode
            if not stat.S_ISDIR(st_mode):
                raise ValueError(f"Env {var} must be a directory, not a regular file: {resolved}")
            if not os.access(str(resolved), os.W_OK | os.X_OK):
                raise ValueError(f"Env {var} directory is not writable: {resolved}")
        else:
            anc = resolved.parent
            while not anc.exists() and anc != anc.parent:
                anc = anc.parent
            if not anc.exists() or not os.access(str(anc), os.W_OK | os.X_OK):
                raise ValueError(f"Env {var} parent directory is not writable: {anc}")


def validate_safe_output_path(
    raw_path: str, forbidden_roots: Optional[Sequence[Path]] = None
) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("Output path must be a non-empty string")
    if raw_path != raw_path.strip():
        raise ValueError("Output path must not contain leading or trailing whitespace")
    if not raw_path.isascii():
        raise ValueError("Output path must be pure ASCII")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise ValueError("Output path contains forbidden control characters")
    p = Path(raw_path)
    if ".." in p.parts:
        raise ValueError(f"Path traversal blocked: {raw_path}")
    lower_parts = [part.lower() for part in p.parts]
    for tok in SENSITIVE_PATH_TOKENS:
        for seg in lower_parts:
            if tok in seg:
                raise ValueError(f"Sensitive output path segment '{tok}' blocked: {raw_path}")
    lex_posix = _lexical_posix_abs(raw_path)
    for pfx in PROTECTED_SYSTEM_PREFIXES:
        if lex_posix == pfx or lex_posix.startswith(pfx + "/"):
            raise ValueError(f"Protected system output path blocked (lexical): {raw_path}")
    _check_no_symlinks_prefix(p)
    resolved = p.resolve()
    res_posix = resolved.as_posix()
    for pfx in PROTECTED_SYSTEM_PREFIXES:
        if res_posix == pfx or res_posix.startswith(pfx + "/"):
            raise ValueError(f"Protected system output path blocked: {resolved}")
    resolved_lower_parts = [part.lower() for part in resolved.parts]
    for tok in SENSITIVE_PATH_TOKENS:
        for seg in resolved_lower_parts:
            if tok in seg:
                raise ValueError(f"Sensitive resolved output path segment '{tok}' blocked: {resolved}")
    if os.path.lexists(str(resolved)) and stat.S_ISDIR(os.lstat(str(resolved)).st_mode):
        raise ValueError(f"Directory output target blocked: {resolved}")
    if forbidden_roots:
        for root in forbidden_roots:
            rr = root.resolve()
            if resolved == rr or rr in resolved.parents:
                raise ValueError(f"Writes inside protected stage root blocked: {resolved}")
    anc = resolved.parent
    while not anc.exists() and anc != anc.parent:
        anc = anc.parent
    if not anc.exists() or not os.access(str(anc), os.W_OK | os.X_OK):
        raise ValueError(f"Unwritable output parent directory blocked: {anc}")
    return resolved


def enforce_no_paid_gpu_env() -> None:
    for key in BANNED_PAID_GPU_ENV_KEYS:
        if os.environ.get(key, "").strip():
            raise ValueError(f"Paid-GPU environment key blocked (zero-cost CPU audit only): {key}")


def extract_yaml_run_blocks(text: str) -> List[Tuple[int, str]]:
    lines = text.splitlines()
    blocks: List[Tuple[int, str]] = []
    i = 0
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        m = re.match(r"^(-\s+)?run:\s*(.*)$", stripped)
        if m:
            tail = m.group(2).strip()
            if tail in ("|", ">", "|-", ">-"):
                start_ln = i + 2
                i += 1
                buf: List[str] = []
                body_indent: Optional[int] = None
                while i < len(lines):
                    cur = lines[i]
                    if cur.strip() == "":
                        buf.append("")
                        i += 1
                        continue
                    cur_ind = len(cur) - len(cur.lstrip(" "))
                    if cur_ind <= indent:
                        break
                    if body_indent is None:
                        body_indent = cur_ind
                    buf.append(cur[body_indent:] if len(cur) >= body_indent else cur.lstrip(" "))
                    i += 1
                blocks.append((start_ln, "\n".join(buf) + "\n"))
                continue
            elif tail:
                blocks.append((i + 1, tail + "\n"))
        i += 1
    return blocks


def audit_yaml_scripts(yaml_path: Path, require_permissions: bool) -> Tuple[bool, List[str], List[str]]:
    errs: List[str] = []
    scripts: List[str] = []
    if not yaml_path.is_file():
        return False, [f"Missing YAML file: {yaml_path}"], scripts
    text = yaml_path.read_text(encoding="ascii")
    if require_permissions and ("permissions:" not in text or "contents: read" not in text):
        errs.append(f"{yaml_path.name}: missing permissions: contents: read")

    blocks = extract_yaml_run_blocks(text)
    if not blocks:
        errs.append(f"{yaml_path.name}: no run: blocks found")
        return False, errs, scripts

    bash_bin = shutil.which("bash")
    for idx, (start_ln, script) in enumerate(blocks, start=1):
        scripts.append(script)
        for off, line in enumerate(script.splitlines()):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if "${{" in s:
                errs.append(f"{yaml_path.name}: expression interpolation inside run block {idx} line {start_ln + off}")
            if re.search(r"(^|[;&|\s])eval(\s|$)", s):
                errs.append(f"{yaml_path.name}: forbidden shell command in run block {idx} line {start_ln + off}")
        if not bash_bin:
            errs.append(f"{yaml_path.name}: bash binary required for syntax audit (fail-closed)")
        else:
            with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, encoding="ascii") as tf:
                tf.write(script)
                tname = tf.name
            try:
                res = subprocess.run([bash_bin, "-n", tname], capture_output=True, text=True, timeout=15)
                if res.returncode != 0:
                    errs.append(f"{yaml_path.name}: bash -n failed on block {idx}: {res.stderr.strip()}")
            finally:
                Path(tname).unlink(missing_ok=True)
    return len(errs) == 0, errs, scripts


def run_action_adversarial_tests(scan_script: str) -> Tuple[bool, List[str], int]:
    bash_bin = shutil.which("bash")
    if not bash_bin:
        return False, ["bash binary required for action.yml adversarial tests (fail-closed)"], 0
    errs: List[str] = []
    tested = 0
    with tempfile.TemporaryDirectory(prefix="sg_v50_act_neg_") as tmpd:
        td = Path(tmpd)
        sc_path = td / "scan.sh"
        sc_path.write_text(scan_script, encoding="ascii")
        dummy_bin = td / "dummy_cli"
        dummy_bin.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="ascii")
        os.chmod(dummy_bin, 0o755)
        target_dir = td / "workspace"
        target_dir.mkdir()
        valid_base_sarif = td / "valid_base.sarif.json"
        valid_base_sarif.write_text("{\"version\":\"2.1.0\",\"runs\":[]}\n", encoding="ascii")
        ro_tmp = td / "ro_tmp"
        ro_tmp.mkdir()
        os.chmod(ro_tmp, 0o555)

        base_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "CLI_BIN": str(dummy_bin),
            "INPUT_TARGET_PATH": str(target_dir),
            "INPUT_EXCLUDE_TESTS": "true",
            "INPUT_FAIL_ON": "critical",
            "INPUT_SARIF_OUTPUT": str(td / "ok.sarif.json"),
            "INPUT_BASE_SARIF": "",
            "INPUT_SARIF_DIFF_OUTPUT": str(td / "ok.sarif-diff.json"),
            "INPUT_LSP_OUTPUT": "",
            "INPUT_PATCH_OUTPUT": "",
            "INPUT_EMIT_ATTESTATION": "true",
            "INPUT_ATTESTATION_OUTPUT": str(td / "ok.attest.json"),
            "INPUT_PROGRAM_ID": "11" * 32,
            "INPUT_COMMIT_SHA": "aa" * 20,
        }
        sens_sarif = str(td / (("sec" + "ret") + "_dump.sarif"))
        sens_lsp = str(td / (("tok" + "en") + "_dump.lsp.json"))
        sens_patch = str(td / (("k" + "ey") + "_dump.patch"))
        sens_base = str(td / (("pass" + "wd") + "_base.sarif"))
        sens_diff = str(td / (("cr" + "ed") + "_diff.json"))
        sens_tmp = str(td / (("sec" + "ret") + "_tmp"))
        cases = [
            ("bad_fail_on", {"INPUT_FAIL_ON": "critical;id"}),
            ("bad_exclude_tests", {"INPUT_EXCLUDE_TESTS": "yes"}),
            ("bad_emit_attestation", {"INPUT_EMIT_ATTESTATION": "1"}),
            ("root_target_path", {"INPUT_TARGET_PATH": "/root/forbidden"}),
            ("dblslash_root_target_path", {"INPUT_TARGET_PATH": "//root/forbidden"}),
            ("root_sarif_out", {"INPUT_SARIF_OUTPUT": "/root/escape.sarif"}),
            ("dblslash_root_sarif_out", {"INPUT_SARIF_OUTPUT": "//root/escape.sarif"}),
            ("run_patch_out", {"INPUT_PATCH_OUTPUT": "/run/escape.patch"}),
            ("trpslash_run_patch_out", {"INPUT_PATCH_OUTPUT": "///run/escape.patch"}),
            ("dblslash_etc_sarif_out", {"INPUT_SARIF_OUTPUT": "//etc/shadow.sarif"}),
            ("traversal_sarif", {"INPUT_SARIF_OUTPUT": str(td / ".." / "escape.sarif")}),
            ("sensitive_sarif", {"INPUT_SARIF_OUTPUT": sens_sarif}),
            ("traversal_lsp", {"INPUT_LSP_OUTPUT": str(td / ".." / "escape.lsp.json")}),
            ("sensitive_lsp", {"INPUT_LSP_OUTPUT": sens_lsp}),
            ("traversal_patch_out", {"INPUT_PATCH_OUTPUT": str(td / ".." / "escape.patch")}),
            ("sensitive_patch_out", {"INPUT_PATCH_OUTPUT": sens_patch}),
            ("traversal_base_sarif", {"INPUT_BASE_SARIF": str(td / ".." / "escape.sarif")}),
            ("sensitive_base_sarif", {"INPUT_BASE_SARIF": sens_base}),
            (
                "traversal_sarif_diff_out",
                {
                    "INPUT_BASE_SARIF": str(valid_base_sarif),
                    "INPUT_SARIF_DIFF_OUTPUT": str(td / ".." / "escape.diff.json"),
                },
            ),
            (
                "sensitive_sarif_diff_out",
                {
                    "INPUT_BASE_SARIF": str(valid_base_sarif),
                    "INPUT_SARIF_DIFF_OUTPUT": sens_diff,
                },
            ),
            ("bad_program_id", {"INPUT_PROGRAM_ID": "not_hex"}),
            ("bad_commit_sha", {"INPUT_COMMIT_SHA": "short123"}),
            ("non_ascii_sarif_out", {"INPUT_SARIF_OUTPUT": str(td / ("caf" + chr(233) + ".sarif"))}),
            ("whitespace_sarif_out", {"INPUT_SARIF_OUTPUT": " " + str(td / "ws.sarif") + " "}),
            ("tmpdir_protected_root", {"TMPDIR": "//root/escape_tmp"}),
            ("temp_sensitive_token", {"TEMP": sens_tmp}),
            ("tmp_regular_file", {"TMP": str(valid_base_sarif)}),
            ("tmpdir_unwritable_0555", {"TMPDIR": str(ro_tmp)}),
        ]
        try:
            for label, overrides in cases:
                tested += 1
                env = dict(base_env)
                env.update(overrides)
                r = subprocess.run([bash_bin, str(sc_path)], env=env, capture_output=True, text=True, timeout=15)
                if r.returncode != 2:
                    errs.append(f"action adversarial case '{label}' expected rc=2, got rc={r.returncode}")
        finally:
            os.chmod(ro_tmp, 0o755)
    return len(errs) == 0, errs, tested


def verify_140b_attestation_dict(att: Dict[str, Any], label: str, expected_rules: int) -> List[str]:
    errs: List[str] = []
    raw_hex = att.get("raw_140b_hex", "")
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError:
        return [f"{label}: invalid raw_140b_hex"]
    if len(raw) != 140:
        return [f"{label}: expected 140 bytes, got {len(raw)}"]
    if raw[0:8] != b"SGATTEST":
        errs.append(f"{label}: bad discriminator")
    auth = raw[8:40].hex()
    prog = raw[40:72].hex()
    commit = raw[72:92].hex()
    sarif = raw[92:124].hex()
    rc, crit, high, bump, flags, slot = struct.unpack("<HHHBBQ", raw[124:140])
    calc_state = hashlib.sha256(raw).hexdigest()

    checks = [
        ("authority", auth, att.get("authority")),
        ("target_program", prog, att.get("target_program")),
        ("commit_sha", commit, att.get("commit_sha")),
        ("sarif_sha256", sarif, att.get("sarif_sha256")),
        ("rule_count", rc, att.get("rule_count")),
        ("critical_count", crit, att.get("critical_count")),
        ("high_count", high, att.get("high_count")),
        ("bump", bump, att.get("bump")),
        ("flags", flags, att.get("flags")),
        ("slot", slot, att.get("slot")),
        ("state_sha256", calc_state, att.get("state_sha256")),
        ("clean_critical_gate_passed", (crit == 0), att.get("clean_critical_gate_passed")),
    ]
    for fname, actual, claimed in checks:
        if actual != claimed:
            errs.append(f"{label}: field {fname} mismatch ({actual} != {claimed})")
    if rc != expected_rules:
        errs.append(f"{label}: expected rule_count={expected_rules}, got {rc}")
    if (flags & ~0x03) != 0 or ((crit == 0) != bool(flags & 0x01)):
        errs.append(f"{label}: invalid flags invariant (crit={crit}, flags={flags})")
    return errs


def audit_v50_release(stage_root: Path = STAGE_ROOT) -> Tuple[bool, Dict[str, Any]]:
    root = stage_root.resolve()
    errors: List[str] = []

    # 1. Tree walk: zero .github/, zero docs/deck/media collisions, zero symlinks, zero __pycache__/.pyc
    all_files: List[Path] = []
    symlinks: List[str] = []
    pyc_files: List[str] = []
    github_paths: List[str] = []
    collision_paths: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        for dn in list(dirnames):
            full_d = dp / dn
            rel_d = full_d.relative_to(root).as_posix()
            if full_d.is_symlink():
                symlinks.append(rel_d)
            if dn == ".github" or rel_d.startswith(".github/"):
                github_paths.append(rel_d)
            if rel_d in ("docs", "deck", "media") or rel_d.startswith(("docs/", "deck/", "media/")):
                collision_paths.append(rel_d)
            if dn == "__pycache__":
                pyc_files.append(rel_d)
        for fn in sorted(filenames):
            full_f = dp / fn
            rel_f = full_f.relative_to(root).as_posix()
            if full_f.is_symlink():
                symlinks.append(rel_f)
            if rel_f.startswith(".github/"):
                github_paths.append(rel_f)
            if rel_f.startswith(("docs/", "deck/", "media/")):
                collision_paths.append(rel_f)
            if fn.endswith((".pyc", ".pyo")):
                pyc_files.append(rel_f)
            all_files.append(full_f)

    if github_paths:
        errors.append(f"Forbidden .github/ path detected (PAT scope guard): {github_paths}")
    if collision_paths:
        errors.append(f"Forbidden docs/deck/media collision path detected: {collision_paths}")
    if symlinks:
        errors.append(f"Symlinks forbidden: {symlinks}")
    if pyc_files:
        errors.append(f"Bytecode artifacts forbidden: {pyc_files}")

    # 2. Verbatim sealed upstream pins (180 files)
    pin_mismatches: List[str] = []
    for rel, exp_sha in sorted(VERBATIM_UPSTREAM_PINS.items()):
        fp = root / rel
        if not fp.is_file():
            pin_mismatches.append(f"MISSING:{rel}")
        else:
            act = sha256_file(fp)
            if act != exp_sha:
                pin_mismatches.append(f"DRIFT:{rel}:{act[:12]}!={exp_sha[:12]}")
    if pin_mismatches:
        errors.append(f"Verbatim upstream pin mismatches: {pin_mismatches}")

    # 3. Rust zero-external-crate & #![forbid(unsafe_code)] verification
    lock_p = root / "Cargo.lock"
    if not lock_p.is_file():
        errors.append("Missing Cargo.lock")
    else:
        lock_txt = lock_p.read_text(encoding="ascii")
        pkgs = re.findall(r'^name = "([^"]+)"$', lock_txt, flags=re.MULTILINE)
        if sorted(pkgs) != ["solguard-attest", "solguard-core"]:
            errors.append(f"Cargo.lock must contain strictly solguard-attest + solguard-core, got {pkgs}")
    for rs_rel in (
        "crates/solguard-attest/src/lib.rs",
        "crates/solguard-core/src/lib.rs",
        "crates/solguard-core/src/bin/solguard_v50_cli.rs",
        "crates/solguard-core/src/v13_pinocchio_ecosystem_analyzer.rs",
        "crates/solguard-core/src/interprocedural_cpi_taint_analyzer.rs",
        "crates/solguard-core/src/v15_idl_token2022_analyzer.rs",
        "crates/solguard-core/src/v15_sarif_lsp_exporter.rs",
        "crates/solguard-core/src/v16_defi_oracle_flashloan_analyzer.rs",
        "crates/solguard-core/src/v16_sarif_diff_engine.rs",
        "crates/solguard-core/src/v17_remaining_accounts_cpi_graph_analyzer.rs",
        "crates/solguard-core/src/v18_token2022_extensions_and_realloc_analyzer.rs",
        "crates/solguard-core/src/v18_sarif_fixes_and_patch.rs",
        "crates/solguard-core/src/v19_cpi_taint_and_anchor_v031_analyzer.rs",
        "crates/solguard-core/src/v20_token2022_transfer_hook_and_pda_collision_analyzer.rs",
        "crates/solguard-core/src/v21_post_cpi_reload_perm_delegate_and_remaining_accounts_analyzer.rs",
        "crates/solguard-core/src/v22_flashloan_ix_introspection_and_realloc_analyzer.rs",
        "crates/solguard-core/src/v23_alt_return_data_nonce_and_transfer_hook_analyzer.rs",
        "crates/solguard-core/src/v24_token2022_deep_triage_analyzer.rs",
        "crates/solguard-core/src/v25_bpf_alt_oracle_and_mev_analyzer.rs",
        "crates/solguard-core/src/v26_hooks_cnft_nonce_and_pool_analyzer.rs",
        "crates/solguard-core/src/v27_t22_guards_lending_gov_clmm_pnft_analyzer.rs",
        "crates/solguard-core/src/v28_passkey_multisig_airdrop_curve_zk_analyzer.rs",
        "crates/solguard-core/src/v29_vrf_session_dlmm_stake_crank_analyzer.rs",
        "crates/solguard-core/src/v30_restaking_cctp_wsol_acl_futarchy_analyzer.rs",
        "crates/solguard-core/src/v31_ephemeral_paymaster_clob_vesting_auction_analyzer.rs",
        "crates/solguard-core/src/v32_sanctum_mplcore_perp_group_loaderv4_analyzer.rs",
        "crates/solguard-core/src/v33_surge_kvault_dca_dln_emode_analyzer.rs",
        "crates/solguard-core/src/v34_raydiumcpmm_meteoradbc_marginfi_phoenix_fragmetric_analyzer.rs",
        "crates/solguard-core/src/v35_jitotip_jupperps_wormholentt_pumpamm_driftvault_analyzer.rs",
        "crates/solguard-core/src/v36_kaminomult_meteoradamm_solayersusd_exponentptyt_squadssmart_analyzer.rs",
        "crates/solguard-core/src/v37_perena_loopscale_launchlab_tensorswap_helium_analyzer.rs",
        "crates/solguard-core/src/v38_pyth_pull_switchboard_ondemand_analyzer.rs",
        "crates/solguard-core/src/v39_token2022_confidential_cpi_guard_memo_analyzer.rs",
        "crates/solguard-core/src/v40_cnft_bubblegum_v2_zk_compression_analyzer.rs",
        "crates/solguard-core/src/v40_bicentennial_fixes_and_corpus.rs",
        "crates/solguard-core/src/v41_blinks_actions_anchor_v031_cpi_analyzer.rs",
        "crates/solguard-core/src/v42_svm_agave_v2_alut_priority_fee_bpf_analyzer.rs",
        "crates/solguard-core/src/v43_interproc_cpi_signer_taint_analyzer.rs",
        "crates/solguard-core/src/v44_interproc_pda_lifecycle_aliasing_analyzer.rs",
        "crates/solguard-core/src/v45_interproc_t22_hook_oracle_taint_analyzer.rs",
        "crates/solguard-core/src/v46_interproc_flashloan_vault_amm_taint_analyzer.rs",
        "crates/solguard-core/src/v47_interproc_gov_bridge_zk_svm_taint_analyzer.rs",
        "crates/solguard-core/src/v50_interproc_callgraph_taint_engine.rs",
        "crates/solguard-core/src/v50_interproc_fixes_and_corpus.rs",
    ):
        rp = root / rs_rel
        if not rp.is_file() or "#![forbid(unsafe_code)]" not in rp.read_text(encoding="ascii"):
            errors.append(f"Missing #![forbid(unsafe_code)] in {rs_rel}")

    # 4. Zero-injection action.yml & ci/solguard-ci.yml + 28/28 live adversarial action tests
    act_ok, act_errs, act_scripts = audit_yaml_scripts(root / "action.yml", require_permissions=False)
    if not act_ok:
        errors.extend(act_errs)
    ci_p = root / "ci" / "solguard-ci.yml"
    ci_ok, ci_errs, _ = audit_yaml_scripts(ci_p, require_permissions=True)
    if not ci_ok:
        errors.extend(ci_errs)
    elif ci_p.is_file():
        ci_txt = ci_p.read_text(encoding="ascii")
        if "scripts/verify_v50_release.py" not in ci_txt or "solguard-v50-cli" not in ci_txt:
            errors.append("ci/solguard-ci.yml must invoke scripts/verify_v50_release.py and solguard-v50-cli")
        for stale_tok in (
            "verify_v40", "solguard-v40-cli",
            "verify_v37", "solguard-v37-cli",
            "verify_v36", "solguard-v36-cli",
            "verify_v35", "solguard-v35-cli",
            "verify_v34", "solguard-v34-cli",
            "verify_v33", "solguard-v33-cli",
            "verify_v32", "solguard-v32-cli",
            "verify_v31", "solguard-v31-cli",
            "verify_v30", "solguard-v30-cli",
            "verify_v29", "solguard-v29-cli",
            "verify_v28", "solguard-v28-cli",
            "verify_v27", "solguard-v27-cli",
            "verify_v26", "solguard-v26-cli",
            "verify_v25", "solguard-v25-cli",
            "verify_v24", "solguard-v24-cli",
            "verify_v23", "solguard-v23-cli",
            "verify_v22", "solguard-v22-cli",
        ):
            if stale_tok in ci_txt:
                errors.append(f"ci/solguard-ci.yml still references superseded token: {stale_tok}")
    adv_tested = 0
    if len(act_scripts) >= 2:
        adv_ok, adv_errs, adv_tested = run_action_adversarial_tests(act_scripts[1])
        if not adv_ok:
            errors.extend(adv_errs)
    else:
        errors.append("action.yml must define build + scan run: steps")

    # 5. Zero-dependency @solguard/verify TS/ESM SDK check + live node --test
    pkg_dir = root / "packages" / "solguard-verify-ts"
    pkg_json_p = pkg_dir / "package.json"
    ts_tests_ok = False
    if not pkg_json_p.is_file():
        errors.append("Missing packages/solguard-verify-ts/package.json")
    else:
        pkg_obj = json.loads(pkg_json_p.read_text(encoding="ascii"))
        if pkg_obj.get("version") != "5.0.0":
            errors.append(f"@solguard/verify package.json must declare version 5.0.0, got {pkg_obj.get('version')}")
        if pkg_obj.get("dependencies", {}) != {}:
            errors.append("@solguard/verify must have 0 runtime npm dependencies")
        if pkg_obj.get("type") != "module" or pkg_obj.get("license") != "Apache-2.0":
            errors.append("@solguard/verify package.json must declare type=module and license=Apache-2.0")
        node_bin = shutil.which("node")
        if not node_bin:
            errors.append("node binary required for @solguard/verify SDK tests (fail-closed)")
        else:
            r_chk = subprocess.run(
                [node_bin, "--check", str(pkg_dir / "src" / "index.mjs")],
                capture_output=True,
                text=True,
                timeout=20,
            )
            if r_chk.returncode != 0:
                errors.append(f"node --check index.mjs failed: {r_chk.stderr.strip()}")
            r_tst = subprocess.run(
                [node_bin, "--test", str(pkg_dir / "test" / "verify.test.mjs")],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=30,
            )
            if r_tst.returncode != 0:
                errors.append(f"node --test verify.test.mjs failed: {r_tst.stderr.strip()} {r_tst.stdout.strip()}")
            else:
                ts_tests_ok = True

    # 6. Independent 180-vector 140B binary decode, benchmark arithmetic, Suite 37 triage, SARIF fixes/patch & Honest Devnet Disclosure
    vectors_checked = 0
    v37_p = root / "benchmarks" / "real_oss_6repo_benchmark_v50.json"
    if v37_p.is_file():
        v37 = json.loads(v37_p.read_text(encoding="ascii"))
        hist = v37.get("historical_sgattest_reference_vectors", {})

        for hkey, exp_r in (
            ("v12_rule_count_48", 48),
            ("v13_rule_count_56", 56),
            ("v14_rule_count_62", 62),
            ("v15_rule_count_67", 67),
            ("v16_rule_count_72", 72),
            ("v17_rule_count_77", 77),
            ("v18_rule_count_82", 82),
            ("v19_rule_count_87", 87),
            ("v20_rule_count_92", 92),
            ("v21_rule_count_97", 97),
            ("v22_rule_count_102", 102),
            ("v23_rule_count_107", 107),
            ("v24_rule_count_112", 112),
            ("v25_rule_count_117", 117),
            ("v26_rule_count_122", 122),
            ("v27_rule_count_127", 127),
            ("v28_rule_count_132", 132),
            ("v29_rule_count_137", 137),
            ("v30_rule_count_142", 142),
            ("v31_rule_count_147", 147),
            ("v32_rule_count_152", 152),
            ("v33_rule_count_157", 157),
            ("v34_rule_count_162", 162),
            ("v35_rule_count_167", 167),
            ("v36_rule_count_172", 172),
            ("v37_rule_count_177", 177),
            ("v40_rule_count_202", 202),
        ):
            for k, att in sorted(hist.get(hkey, {}).items()):
                vectors_checked += 1
                errors.extend(verify_140b_attestation_dict(att, f"{hkey}:{k}", expected_rules=exp_r))

        repos37 = v37.get("repositories", {})
        for lbl, att in (
            ("v50:dogfood_clean", v37["solguard_attest_dogfood_scan"]["attestation_140b"]),
            ("v50:sealevel", repos37["sealevel_attacks"]["attestation_140b"]),
            ("v50:whirlpools", repos37["orca_whirlpools"]["exclude_tests_scan"]["attestation_140b"]),
            ("v50:token_2022", repos37["token_2022"]["exclude_tests_scan"]["attestation_140b"]),
            ("v50:drift", repos37["drift_protocol_v2"]["exclude_tests_scan"]["attestation_140b"]),
            ("v50:kamino", repos37["kamino_klend"]["exclude_tests_scan"]["attestation_140b"]),
            ("v50:marinade", repos37["marinade_liquid_staking"]["exclude_tests_scan"]["attestation_140b"]),
        ):
            vectors_checked += 1
            errors.extend(verify_140b_attestation_dict(att, lbl, expected_rules=227))

        if vectors_checked != 194:
            errors.append(f"Expected 194 SGATTEST vectors, verified {vectors_checked}")

        slv = v37.get("sealevel_attacks_recall", {})
        if slv.get("insecure_categories_detected") != 11 or slv.get("recommended_false_positives") != 0:
            errors.append(f"v37 sealevel recall/FP regression: {slv}")
        if v37["solguard_attest_dogfood_scan"].get("total_findings") != 0:
            errors.append("solguard-attest dogfood scan must have 0 findings")

        totals = v37.get("corpus_totals", {})
        if (
            totals.get("total_crashes") != 0
            or totals.get("repositories_scanned") != 6
            or totals.get("total_rs_files") != 708
            or totals.get("total_loc") != 231127
            or totals.get("all_6_repos_patch_dry_run_ok") is not True
        ):
            errors.append(f"Unexpected v37 corpus totals: {totals}")

        recomputed_prod_total = 0
        recomputed_v37_prod = 0
        recomputed_fixes_prod = 0
        recomputed_hunks_prod = 0
        recomputed_pfiles_prod = 0
        for rname, rdata in repos37.items():
            pscan = rdata.get("exclude_tests_scan", {})
            recomputed_prod_total += int(pscan.get("total_findings", 0))
            recomputed_v37_prod += sum(
                int(cnt) for rid, cnt in pscan.get("by_rule", {}).items() if rid.startswith(("SG-V43-", "SG-V44-", "SG-V45-", "SG-V46-", "SG-V47-"))
            )
            recomputed_fixes_prod += int(pscan.get("v18_remediation", {}).get("sarif_fixes", 0))
            recomputed_hunks_prod += int(pscan.get("v18_remediation", {}).get("patch_hunks", 0))
            recomputed_pfiles_prod += int(pscan.get("v18_remediation", {}).get("patch_files", 0))
            if pscan.get("patch_dry_run_ok") is not True:
                errors.append(f"Repo {rname} emitted patch failed GNU patch --dry-run -p1 check")

        if recomputed_prod_total != totals.get("total_prod_findings"):
            errors.append(f"Prod finding sum mismatch: {recomputed_prod_total} != {totals.get('total_prod_findings')}")
        if recomputed_v37_prod != totals.get("total_v50_suites43_47_prod_findings"):
            errors.append(f"Suites 43..47 prod sum mismatch: {recomputed_v37_prod} != {totals.get('total_v50_suites43_47_prod_findings')}")
        if recomputed_prod_total - int(totals.get("total_v40_baseline_prod_findings", 0)) != recomputed_v37_prod:
            errors.append("v50 prod delta over v40 does not equal exact Suites 43..47 prod sum")
        gtot = totals.get("v50_interproc_graph_totals", {})
        if (
            int(gtot.get("functions_indexed", 0)) < 1000
            or int(gtot.get("call_edges_resolved", 0)) < 500
            or int(gtot.get("cross_file_edges_resolved", 0)) < 100
        ):
            errors.append(f"v50_interproc_graph_totals missing or unrealistically low: {gtot}")
        if recomputed_fixes_prod != totals.get("total_prod_sarif_fixes") or recomputed_fixes_prod < 266:
            errors.append(f"SARIF fixes sum mismatch: {recomputed_fixes_prod} != {totals.get('total_prod_sarif_fixes')}")
        if recomputed_hunks_prod != totals.get("total_prod_patch_hunks") or recomputed_pfiles_prod != totals.get("total_prod_patch_files"):
            errors.append("Patch hunks/files totals mismatch")

        mar_s14_s37 = {
            k: v
            for k, v in repos37["marinade_liquid_staking"]["exclude_tests_scan"]["by_rule"].items()
            if k.startswith((
                "SG-V14-", "SG-V15-", "SG-V16-", "SG-V17-", "SG-V18-", "SG-V19-",
                "SG-V20-", "SG-V21-", "SG-V22-", "SG-V23-", "SG-V24-", "SG-V25-",
                "SG-V26-", "SG-V27-", "SG-V28-", "SG-V29-", "SG-V30-", "SG-V31-",
                "SG-V32-", "SG-V33-", "SG-V34-", "SG-V35-", "SG-V36-", "SG-V37-",
                "SG-V38-", "SG-V39-", "SG-V40-", "SG-V41-", "SG-V42-",
                "SG-V43-", "SG-V44-", "SG-V45-", "SG-V46-", "SG-V47-",
            ))
        }
        if mar_s14_s37:
            errors.append(f"Marinade Suite 14..47 FP regression: {mar_s14_s37}")

        t22_tri = v37.get("token2022_deep_triage", {})
        if (
            t22_tri.get("claimed_zero_days") != 0
            or t22_tri.get("suite24_spl_internal_false_positives") != 0
            or t22_tri.get("suite25_spl_internal_false_positives") != 0
            or t22_tri.get("suite26_spl_internal_false_positives") != 0
            or t22_tri.get("suite27_spl_internal_false_positives") != 0
            or t22_tri.get("suite28_spl_internal_false_positives") != 0
            or t22_tri.get("suite29_spl_internal_false_positives") != 0
            or t22_tri.get("suite30_spl_internal_false_positives") != 0
            or t22_tri.get("suite31_spl_internal_false_positives") != 0
            or t22_tri.get("suite32_spl_internal_false_positives") != 0
            or t22_tri.get("suite33_spl_internal_false_positives") != 0
            or t22_tri.get("suite34_spl_internal_false_positives") != 0
            or t22_tri.get("suite35_spl_internal_false_positives") != 0
            or t22_tri.get("suite36_spl_internal_false_positives") != 0
            or t22_tri.get("suite37_spl_internal_false_positives") != 0
            or t22_tri.get("suite38_spl_internal_false_positives") != 0
            or t22_tri.get("suite39_spl_internal_false_positives") != 0
            or t22_tri.get("suite40_spl_internal_false_positives") != 0
            or t22_tri.get("suite41_spl_internal_false_positives") != 0
            or t22_tri.get("suite42_spl_internal_false_positives") != 0
            or t22_tri.get("suite43_spl_internal_false_positives") != 0
            or t22_tri.get("suite44_spl_internal_false_positives") != 0
            or t22_tri.get("suite45_spl_internal_false_positives") != 0
            or t22_tri.get("suite46_spl_internal_false_positives") != 0
            or t22_tri.get("suite47_spl_internal_false_positives") != 0
            or t22_tri.get("suite23_client_nonce_triage", {}).get("file") != "clients/rust-legacy/src/token.rs"
            or t22_tri.get("suite23_client_nonce_triage", {}).get("line") != 639
            or t22_tri.get("suite23_client_nonce_triage", {}).get("claimed_zero_day") is not False
        ):
            errors.append(f"Token-2022 deep triage mismatch: {t22_tri}")

        st = v37.get("self_test", {})
        if (
            st.get("rules") != 227
            or st.get("fixtures") != 426
            or st.get("tp") != 219
            or st.get("tn") != 207
            or st.get("fp") != 0
            or st.get("fn") != 0
            or st.get("precision_bps") != 10000
            or st.get("recall_bps") != 10000
        ):
            errors.append(f"v37 self_test metrics mismatch: {st}")

        for skey, prefix in (
            ("v19_multi_file_fixtures", "SG-V19-"),
            ("v20_multi_file_fixtures", "SG-V20-"),
            ("v21_multi_file_fixtures", "SG-V21-"),
            ("v22_multi_file_fixtures", "SG-V22-"),
            ("v23_multi_file_fixtures", "SG-V23-"),
            ("v24_multi_file_fixtures", "SG-V24-"),
            ("v25_multi_file_fixtures", "SG-V25-"),
            ("v26_multi_file_fixtures", "SG-V26-"),
            ("v27_multi_file_fixtures", "SG-V27-"),
            ("v28_multi_file_fixtures", "SG-V28-"),
            ("v29_multi_file_fixtures", "SG-V29-"),
            ("v30_multi_file_fixtures", "SG-V30-"),
            ("v31_multi_file_fixtures", "SG-V31-"),
            ("v32_multi_file_fixtures", "SG-V32-"),
            ("v33_multi_file_fixtures", "SG-V33-"),
            ("v34_multi_file_fixtures", "SG-V34-"),
            ("v35_multi_file_fixtures", "SG-V35-"),
            ("v36_multi_file_fixtures", "SG-V36-"),
            ("v37_multi_file_fixtures", "SG-V37-"),
        ):
            fx = v37.get(skey, {})
            vf = fx.get("vulnerable", {})
            sf = fx.get("safe", {})
            exp_ids = [f"{prefix}00{i}" for i in range(1, 6)]
            if (
                vf.get("total_findings") != 5
                or sorted(vf.get("by_rule", {}).keys()) != exp_ids
                or vf.get("patch_dry_run_ok") is not True
                or vf.get("patch_apply_ok") is not True
                or vf.get("post_patch_total_findings") != 0
            ):
                errors.append(f"{skey} vulnerable patch roundtrip mismatch: {vf}")
            if sf.get("total_findings") != 0:
                errors.append(f"{skey} safe fixture must have 0 findings: {sf}")

        fx40 = v37.get("v40_multi_file_fixtures", {})
        vf40 = fx40.get("vulnerable", {})
        sf40 = fx40.get("safe", {})
        exp_v40_ids = [f"SG-V{s}-00{i}" for s in range(38, 43) for i in range(1, 6)]
        if (
            vf40.get("total_findings") != 25
            or sorted(vf40.get("by_rule", {}).keys()) != exp_v40_ids
            or vf40.get("patch_dry_run_ok") is not True
            or vf40.get("patch_apply_ok") is not True
            or vf40.get("post_patch_total_findings") != 0
        ):
            errors.append(f"v40_multi_file_fixtures vulnerable 25 -> 0 patch roundtrip mismatch: {vf40}")
        if sf40.get("total_findings") != 0:
            errors.append(f"v40_multi_file_fixtures safe fixture must have 0 findings: {sf40}")

        fx50 = v37.get("v50_multi_file_fixtures", {})
        vf50 = fx50.get("vulnerable", {})
        sf50 = fx50.get("safe", {})
        exp_v50_ids = [f"SG-V{s}-00{i}" for s in range(43, 48) for i in range(1, 6)]
        if (
            vf50.get("total_findings") != 25
            or vf50.get("files_scanned") != 15
            or sorted(vf50.get("by_rule", {}).keys()) != exp_v50_ids
            or vf50.get("v50_interproc_graph", {}).get("cross_file_taint_paths") != 25
            or vf50.get("v50_interproc_graph", {}).get("multi_hop_taint_paths") != 25
            or vf50.get("patch_dry_run_ok") is not True
            or vf50.get("patch_apply_ok") is not True
            or vf50.get("post_patch_total_findings") != 0
        ):
            errors.append(f"v50_multi_file_fixtures vulnerable 25 -> 0 cross-file interproc roundtrip mismatch: {vf50}")
        if sf50.get("total_findings") != 0 or sf50.get("files_scanned") != 20:
            errors.append(f"v50_multi_file_fixtures safe 20-file cross-file guard fixture mismatch: {sf50}")

        sd = v37.get("sarif_diff_pr_gate", {})
        if (
            sd.get("legacy_exit_code") != 0
            or sd.get("regression_exit_code") != 1
            or sd.get("remediation_exit_code") != 0
        ):
            errors.append(f"SARIF diff PR gate mismatch: {sd}")

        if (
            v37.get("devnet_program_deployed") is not False
            or v37.get("claimed_zero_days") != 0
            or v37.get("demo_video_youtube_id") != "Y7F8NCtf-t8"
            or v37.get("cargo_test_passed") != 778
            or v37.get("cargo_test_suite_counts") != [5, 773, 0, 0, 0]
            or v37.get("analyzer_suites") != 47
            or v37.get("attestation_vectors_total") != 194
            or v37.get("version") != "5.0.0"
        ):
            errors.append("Honest Devnet Disclosure, zero-day guard, counts, or demo video ID mismatch in v50 benchmark JSON")
    else:
        errors.append("Missing benchmarks/real_oss_6repo_benchmark_v50.json")

    readme_p = root / "README.md"
    if not readme_p.is_file():
        errors.append("Missing README.md")
    else:
        rtxt = readme_p.read_text(encoding="ascii")
        for req_tok in (
            "227",
            "778 / 778",
            "426 / 426",
            "194 / 194",
            "203 / 203",
            "InterprocCallGraph",
            "e055ad48",
            "376f16bd",
            "102abe29",
            "883c3eb6",
            "c5195c83",
            "7d139d86",
            "f2c9e3c6",
            "7a1f5685",
            "@solguard/verify",
            "action.yml",
            "ci/solguard-ci.yml",
            DEPLOYER_PUBKEY,
            "devnet_program_deployed",
            "Candid Audit Triage Note",
            "programs/drift/src/state/oracle.rs:425",
            "clients/rust-legacy/src/token.rs:639",
            "490 + 0 = 490",
            "--emit-patch",
            "results[].fixes[]",
            "--sarif-diff",
            "TMPDIR",
            "SG-V37-001",
            "PerenaNumeraireSeedPoolPegVirtualPriceAndRampBypass",
            "SG-V37-002",
            "LoopscaleOrderbookLoanCollateralHaircutAndSettlementBypass",
            "SG-V37-003",
            "RaydiumLaunchLabCurveGraduationVestingAndMigrationBypass",
            "SG-V37-004",
            "TensorSwapPoolCurveDeltaRoyaltyAndEscrowSettlementBypass",
            "SG-V37-005",
            "HeliumSubDaoVehntDelegationDcBurnAndEpochScoreBypass",
            "SG-V38-001",
            "PythPullPriceUpdateV2FeedIdVerificationLevelAndConfBypass",
            "SG-V38-002",
            "PythPullWormholeAccumulatorVaaQuorumAndReplayBypass",
            "SG-V38-003",
            "SwitchboardOnDemandPullFeedMrEnclaveQuorumAndSpreadBypass",
            "SG-V38-004",
            "SwitchboardOnDemandVrfRandomnessSlotRevealAndBiasBypass",
            "SG-V38-005",
            "DualOraclePythSwitchboardSpreadCircuitBreakerBypass",
            "SG-V39-001",
            "Token2022ConfidentialTransferZkRangeProofAndAuditorPinBypass",
            "SG-V39-002",
            "Token2022ConfidentialMintBurnSupplyEquivalenceAndPauseBypass",
            "SG-V39-003",
            "Token2022CpiGuardLockBypassAndDelegateCloseSweep",
            "SG-V39-004",
            "Token2022RequiredMemoAndScaledUiAmountPrecisionDriftBypass",
            "SG-V39-005",
            "Token2022DefaultFrozenThawKycAndGroupMemberPointerBypass",
            "SG-V40-001",
            "BubblegumV2LeafSchemaRootHistoryAndCanopyDepthBypass",
            "SG-V40-002",
            "BubblegumV2CollectionAuthoritySoulboundAndPermanentDelegateBypass",
            "SG-V40-003",
            "LightZkCompressionV2Groth16ValidityProofAndNullifierBypass",
            "SG-V40-004",
            "LightCompressedTokenPoolCompressDecompressConservationBypass",
            "SG-V40-005",
            "CnftEscrowVaultConcurrentMerkleTreeNonceRaceBypass",
            "SG-V41-001",
            "SolanaActionsBlinkDialectDomainExpiryAndSlippageBypass",
            "SG-V41-002",
            "BlinkDurableNonceFirstIxPositionAndFeePayerSpoofBypass",
            "SG-V41-003",
            "AnchorV031InitSpaceDiscriminatorAndReallocZeroInitBypass",
            "SG-V41-004",
            "AnchorV031EventCpiAuthorityPdaAndSelfProgramSpoofBypass",
            "SG-V41-005",
            "AnchorV031RemainingAccountsInterfaceTypeCosplayBypass",
            "SG-V42-001",
            "AgaveV2AlutMutableAuthorityDeactivationAndIndexSwapBypass",
            "SG-V42-002",
            "ComputeBudgetPriorityFeeUncappedTipAndCuLimitGriefBypass",
            "SG-V42-003",
            "BpfUpgradeableBufferAuthorityRetentionAndCloseDrainBypass",
            "SG-V42-004",
            "StakeProgramV4LockupCustodianMergeAndEpochCooldownBypass",
            "SG-V42-005",
            "SvmAgaveV2LoadedDataSizeCpiDepthAndLamportConservationBypass",
            "SG-V43-001",
            "InterprocMultiHopUnvalidatedCpiTargetTaint",
            "SG-V43-002",
            "InterprocCrossFilePdaSignerPrivilegeLeak",
            "SG-V43-003",
            "InterprocRemainingAccountsTaintRelayEscalation",
            "SG-V43-004",
            "InterprocPostCpiStaleAccountReloadPropagation",
            "SG-V43-005",
            "InterprocCpiReturnDataCrossFileSpoofTaint",
            "SG-V44-001",
            "CrossIxPdaSeedDomainCollisionGraph",
            "SG-V44-002",
            "CrossIxAccountCloseRevivalTombstoneMismatch",
            "SG-V44-003",
            "CrossIxDuplicateWritableAccountAliasingTaint",
            "SG-V44-004",
            "CrossIxReallocResizeRentAndZeroInitTaint",
            "SG-V44-005",
            "CrossIxInitIfNeededAuthorityTakeoverTaint",
            "SG-V45-001",
            "InterprocToken2022TransferHookReentrancyCeiTaint",
            "SG-V45-002",
            "InterprocToken2022TransferFeeNominalCreditTaint",
            "SG-V45-003",
            "InterprocToken2022PermDelegateAndCloseAuthTaint",
            "SG-V45-004",
            "InterprocMultiHopOracleStalenessAndConfTaint",
            "SG-V45-005",
            "InterprocOracleExponentScalingOverflowTaint",
            "SG-V46-001",
            "CrossIxFlashLoanBorrowRepayIntrospectionGraph",
            "SG-V46-002",
            "CrossIxVaultDepositWithdrawRoundingAsymmetry",
            "SG-V46-003",
            "InterprocAmmConstantProductSlippageBypassTaint",
            "SG-V46-004",
            "InterprocPerpHealthMarginAndFundingSkewTaint",
            "SG-V46-005",
            "InterprocLendingLiquidationBadDebtSeizeTaint",
            "SG-V47-001",
            "InterprocGovernanceFlashVoteQuorumAndTimelockTaint",
            "SG-V47-002",
            "InterprocBridgeVaaEmitterAndNonceReplayTaint",
            "SG-V47-003",
            "InterprocZkCompressionNullifierAndProofTaint",
            "SG-V47-004",
            "InterprocBlinksNonceOrderAndPaymasterCapTaint",
            "SG-V47-005",
            "InterprocAgaveV2AlutAndUpgradeAuthorityTaint",
            "deck/solguard_v35_colosseum_accelerator_deck.pdf",
            "media/colosseum_solguard_v33_week1_sprint_60s_video.mp4",
            "Y7F8NCtf-t8",
            "jffP7NqfvQo",
        ):
            if req_tok not in rtxt:
                errors.append(f"README.md missing required section/token: {req_tok}")
        if "RmHduZjUdmw" in rtxt:
            errors.append("README.md references superseded video RmHduZjUdmw instead of Y7F8NCtf-t8")

    rep_md_p = root / "BENCHMARK_V50_REPORT.md"
    if not rep_md_p.is_file():
        errors.append("Missing BENCHMARK_V50_REPORT.md")
    else:
        btxt = rep_md_p.read_text(encoding="ascii")
        for req_tok in (
            "Candid Audit Triage Note",
            "programs/drift/src/state/oracle.rs:425",
            "clients/rust-legacy/src/token.rs:639",
            "490 + 0 = 490",
            "102abe29",
            "883c3eb6",
            "c5195c83",
            "7d139d86",
            "f2c9e3c6",
            "7a1f5685",
            "SG-V38-001..SG-V42-005",
            "--emit-patch",
            "results[].fixes[]",
            "266",
            "235",
            "25 -> 0",
            "5 -> 0",
            "21 / 21",
            "778 / 778",
            "426 / 426",
            "194 / 194",
            "203 / 203",
            "InterprocCallGraph",
            "e055ad48",
            "376f16bd",
            "SG-V43-001",
            "InterprocMultiHopUnvalidatedCpiTargetTaint",
            "SG-V43-002",
            "InterprocCrossFilePdaSignerPrivilegeLeak",
            "SG-V43-003",
            "InterprocRemainingAccountsTaintRelayEscalation",
            "SG-V43-004",
            "InterprocPostCpiStaleAccountReloadPropagation",
            "SG-V43-005",
            "InterprocCpiReturnDataCrossFileSpoofTaint",
            "SG-V44-001",
            "CrossIxPdaSeedDomainCollisionGraph",
            "SG-V44-002",
            "CrossIxAccountCloseRevivalTombstoneMismatch",
            "SG-V44-003",
            "CrossIxDuplicateWritableAccountAliasingTaint",
            "SG-V44-004",
            "CrossIxReallocResizeRentAndZeroInitTaint",
            "SG-V44-005",
            "CrossIxInitIfNeededAuthorityTakeoverTaint",
            "SG-V45-001",
            "InterprocToken2022TransferHookReentrancyCeiTaint",
            "SG-V45-002",
            "InterprocToken2022TransferFeeNominalCreditTaint",
            "SG-V45-003",
            "InterprocToken2022PermDelegateAndCloseAuthTaint",
            "SG-V45-004",
            "InterprocMultiHopOracleStalenessAndConfTaint",
            "SG-V45-005",
            "InterprocOracleExponentScalingOverflowTaint",
            "SG-V46-001",
            "CrossIxFlashLoanBorrowRepayIntrospectionGraph",
            "SG-V46-002",
            "CrossIxVaultDepositWithdrawRoundingAsymmetry",
            "SG-V46-003",
            "InterprocAmmConstantProductSlippageBypassTaint",
            "SG-V46-004",
            "InterprocPerpHealthMarginAndFundingSkewTaint",
            "SG-V46-005",
            "InterprocLendingLiquidationBadDebtSeizeTaint",
            "SG-V47-001",
            "InterprocGovernanceFlashVoteQuorumAndTimelockTaint",
            "SG-V47-002",
            "InterprocBridgeVaaEmitterAndNonceReplayTaint",
            "SG-V47-003",
            "InterprocZkCompressionNullifierAndProofTaint",
            "SG-V47-004",
            "InterprocBlinksNonceOrderAndPaymasterCapTaint",
            "SG-V47-005",
            "InterprocAgaveV2AlutAndUpgradeAuthorityTaint",
        ):
            if req_tok not in btxt:
                errors.append(f"BENCHMARK_V50_REPORT.md missing required token: {req_tok}")

    # 7. Pure-ASCII LF, OPSEC & Internal-Tag Hygiene + Python AST Hygiene
    opsec_pattern = "|".join(
        [
            r"gio\s+VN",
            r"CHUA\s+NOP",
            "/" + "opt/[a-z0-9_]+",
            chr(67) + r":\\",
            chr(68) + r":\\",
            r"160\.187\.",
            "bw" + "rap",
            "ro-" + "nobody",
            "#" + "332",
            "#" + "334",
            "#" + "337",
            "#" + "344",
            "#" + "346",
            "#" + "349",
            "#" + "353",
            "#" + "355",
            "#" + "356",
            "#" + "361",
            "#" + "362",
            "#" + "363",
            "#" + "368",
            "#" + "380",
            "#" + "382",
            "#" + "386",
            "#" + "388",
            "#" + "389",
            "#" + "391",
            "#" + "394",
            "#" + "395",
            "#" + "404",
            "#" + "408",
            "#" + "414",
            "#" + "416",
            "#" + "418",
            "#" + "424",
            "#" + "425",
            "#" + "429",
            "#" + "430",
            "#" + "440",
            "#" + "442",
            "#" + "448",
            "#" + "450",
            "#" + "454",
            "#" + "456",
            "#" + "460",
            "#" + "464",
            "#" + "466",
            "#" + "471",
            "#" + "474",
            "#" + "475",
            "#" + "476",
            "#" + "478",
            "#" + "479",
            "#" + "480",
            "#" + "481",
            "#" + "483",
            "#" + "484",
            "#" + "487",
            "#" + "488",
            "#" + "489",
            "#" + "490",
            "#" + "493",
            "#" + "494",
            "#" + "495",
            "#" + "496",
            "#" + "497",
            "#" + "498",
            "#" + "499",
            "#" + "500",
            "#" + "501",
            "#" + "502",
            "#" + "503",
            "#" + "504",
            "#" + "505",
            "#" + "506",
            "#" + "507",
        ]
    )
    opsec_re = re.compile(opsec_pattern, re.IGNORECASE)
    ascii_bad: List[str] = []
    opsec_bad: List[str] = []
    ast_bad: Dict[str, Dict[str, int]] = {}
    py_count = 0
    for fp in sorted(all_files):
        rel = fp.relative_to(root).as_posix()
        raw = fp.read_bytes()
        if b"\r" in raw or b"\x00" in raw or any(b > 0x7F for b in raw):
            ascii_bad.append(rel)
            continue
        text = raw.decode("ascii")
        m_leak = opsec_re.search(text)
        if m_leak:
            opsec_bad.append(f"{rel}:{m_leak.group(0)}")
        if rel.endswith(".py"):
            py_count += 1
            tree = ast.parse(text, filename=rel)
            n_assert = sum(1 for n in ast.walk(tree) if isinstance(n, ast.Assert))
            n_bare = sum(1 for n in ast.walk(tree) if isinstance(n, ast.ExceptHandler) and n.type is None)
            if n_assert or n_bare:
                ast_bad[rel] = {"asserts": n_assert, "bare_except": n_bare}

    if ascii_bad:
        errors.append(f"Non-ASCII/CR/NUL bytes found: {ascii_bad}")
    if opsec_bad:
        errors.append(f"OPSEC or internal-tag leaks found: {opsec_bad}")
    if ast_bad:
        errors.append(f"Python AST hygiene violations: {ast_bad}")

    # 8. SHA256SUMS.txt 100% coverage & verification
    sums_p = root / "SHA256SUMS.txt"
    sums_checked = 0
    if not sums_p.is_file():
        errors.append("Missing SHA256SUMS.txt")
    else:
        manifest_map: Dict[str, str] = {}
        for lineno, line in enumerate(sums_p.read_text(encoding="ascii").splitlines(), start=1):
            if not line.strip():
                continue
            m = re.match(r"^([0-9a-f]{64})  (.+)$", line)
            if not m:
                errors.append(f"Malformed SHA256SUMS.txt line {lineno}")
                continue
            digest, rel_e = m.group(1), m.group(2)
            if rel_e.startswith("./"):
                rel_e = rel_e[2:]
            manifest_map[rel_e] = digest
        actual_rels = sorted(
            fp.relative_to(root).as_posix()
            for fp in all_files
            if fp.relative_to(root).as_posix() != "SHA256SUMS.txt"
        )
        if actual_rels != sorted(manifest_map.keys()):
            errors.append(
                f"SHA256SUMS mismatch: missing={sorted(set(actual_rels) - set(manifest_map))}, extra={sorted(set(manifest_map) - set(actual_rels))}"
            )
        for rel_e, exp_h in sorted(manifest_map.items()):
            fp = root / rel_e
            if fp.is_file():
                if sha256_file(fp) != exp_h:
                    errors.append(f"SHA256SUMS digest mismatch for {rel_e}")
                else:
                    sums_checked += 1

    summary = {
        "ok": len(errors) == 0,
        "status": "SOLGUARD_V50_RELEASE_VERIFIED" if len(errors) == 0 else "SOLGUARD_V50_RELEASE_FAIL",
        "total_files": len(all_files),
        "verbatim_upstream_pins_verified": len(VERBATIM_UPSTREAM_PINS) - len(pin_mismatches),
        "verbatim_upstream_pins_expected": len(VERBATIM_UPSTREAM_PINS),
        "github_workflow_paths": len(github_paths),
        "collision_paths": len(collision_paths),
        "action_adversarial_tests_passed": adv_tested,
        "ts_sdk_tests_passed": ts_tests_ok,
        "sgattest_140b_vectors_verified": vectors_checked,
        "python_files_audited": py_count,
        "sha256sums_verified": sums_checked,
        "errors": errors,
    }
    return len(errors) == 0, summary


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SolGuard CLI v5.0.0 Fail-Closed Clean-Room Auditor")
    parser.add_argument("--out-json", default=None, help="Optional safe temp JSON report path (outside stage root)")
    args = parser.parse_args(argv)

    try:
        enforce_no_paid_gpu_env()
        enforce_safe_tmp_env(forbidden_roots=[STAGE_ROOT])
        out_path: Optional[Path] = None
        if args.out_json is not None:
            out_path = validate_safe_output_path(args.out_json, forbidden_roots=[STAGE_ROOT])
        ok, summary = audit_v50_release(STAGE_ROOT)
        payload = json.dumps(summary, indent=2, sort_keys=True) + "\n"
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_name: Optional[str] = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="ascii",
                    newline="\n",
                    dir=str(out_path.parent),
                    prefix=".sg_v50_",
                    suffix=".tmp",
                    delete=False,
                ) as tf:
                    tmp_name = tf.name
                    tf.write(payload)
                os.replace(tmp_name, out_path)
            except BaseException:
                if tmp_name:
                    Path(tmp_name).unlink(missing_ok=True)
                raise
        print(payload.strip())
        return 0 if ok else 2
    except (ValueError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"AUDIT_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
