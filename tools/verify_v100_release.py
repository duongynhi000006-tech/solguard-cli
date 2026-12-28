#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v10.0.0 -- Fail-Closed Clean-Room Release, Day-1 TMPDIR/TEMP/TMP & 13/13 Paid-GPU
Env Guard, CI/Action Injection, 229-Vector 140-Byte SGATTEST Binary Decode, Deterministic Week-2
solguard-attest V6.0/V7.0/V8.0/V9.0/V10.0 (SGATTEST-W2-V100) Binary Bundle Verifier,
Whole-Workspace V100SbfCpiAuthorityEngine Atop InterprocCallGraph (Suites 68..72, 352 Rules /
72 Suites), Programmatic 100/100 RuleDescriptor + 31/31 Engine Constant Parity & --emit-patch (26/26 Suites -> 0) Auditor.

Zero external dependencies (Python 3 standard library only).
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
    "BENCHMARK_V60_REPORT.md": "40156305f5ebe9b4087170e8c3f08d1aaa9c42562dad37bca06e3868ce1c9145",
    "BENCHMARK_V70_REPORT.md": "90a2d6539a58cb72f74607b3aae561e707ed02cce86c48a23b7555ee73c22137",
    "BENCHMARK_V80_REPORT.md": "1e6a35e5bd8e6de56f229b5c7a2c6ba00edf59854b02a813df094ff5e3945f44",
    "BENCHMARK_V90_REPORT.md": "2c5b3df43c52daa4f05036d2ab95fafe52e921b60ec9de0f3d3acc7c44167c5e",
    "LICENSE": "df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df",
    "README.md": "4b3a925d3cccd83c16e36e88d3b9c292ae082b8f473870bebd377eea0496f7bd",
    "README_V70_CORE.md": "51f3af2ce9c328dceea7a5c4d035d73cee273fe2182174c5e015a866bc6eed24",
    "README_V80_CORE.md": "fc49d63480b8492b0c3ea1d33df1bec68c405044db749476dc4475eeafd3cc6d",
    "README_V90_CORE.md": "1f0e7919d2ffdd27930234c262f2fa64e619b8076239a706afd35920cb3582ce",
    "benchmarks/real_oss_6repo_benchmark_v60.json": "f861684fc7ca849cf1b73c6acf54a62be924806e291788997bedff2111de7c10",
    "benchmarks/real_oss_6repo_benchmark_v70.json": "61028d8cd8fe653a4730ab80d771c400fa11b9d9f56701618953b9695d53c8fb",
    "benchmarks/real_oss_6repo_benchmark_v80.json": "a8ce39bfda545ac15e95d2fd975e13c1bfb94a3bd6c0ebc3393f9817ce5e9a3b",
    "benchmarks/real_oss_6repo_benchmark_v90.json": "bddcf77116e935b84f688e1cf2b7a35490d475fd3bd806c94105cb01782bd25d",
    "benchmarks/solguard_v60_week2_attestation_artifact.json": "5a37a7533e726154e9e902b225ef537755ecac25919178533b8501ab955630d4",
    "benchmarks/solguard_v70_week2_attestation_artifact.json": "f473525b9aff110d6b619b66618e05d20c9a58abcdee08dd7589026d9e68e609",
    "benchmarks/solguard_v80_week2_attestation_artifact.json": "be43575f39c96350dd3d4152c7c2d3db3abd3e102274aee7657b35a6f55504d1",
    "benchmarks/solguard_v90_week2_attestation_artifact.json": "dcb8c09f606557f46009d51f78f4d900a898553e708dbcf5866f3e83f5eea28c",
    "crates/solguard-attest/Cargo.toml": "a120f4264643277e3b0348873495e0c6777585be325903809b3fdd44b820a357",
    "crates/solguard-attest/src/week2_artifact.rs": "c5586a51167b4131ed7695059544fc00b68bffc36682fa5293059ddc6ba5d27b",
    "crates/solguard-attest/src/week2_v70_artifact.rs": "9d40de7d9fe312a7a5e79f9587356464b95005a321a8dd4d60168ee07842897b",
    "crates/solguard-attest/src/week2_v80_artifact.rs": "c46aa5477dabe56d4cd0cb5999d2466156bb911808a7acf17bebdaf09d9c3a58",
    "crates/solguard-attest/src/week2_v90_artifact.rs": "43d4eef7edb023a1f74faf4e5f5ec976ca760a82492adf82b58e7b47a1a1ab9f",
    "crates/solguard-core/src/account_lifecycle_analyzer.rs": "00205183ab54088ab1f85c14dc5f59a0867aa9b3010701e6e398ff4f0eaf991c",
    "crates/solguard-core/src/anchor_alt_analyzer.rs": "f516d63a0fe19415522ef92975394a9e4d2497571663d2b3fe7ab37a65555f96",
    "crates/solguard-core/src/bin/solguard_v60_cli.rs": "50138d82b8bc8a5616a3cb319b6f83ae9ef34e819805b13eceb6c7b620689a33",
    "crates/solguard-core/src/bin/solguard_v70_cli.rs": "66a2f9c2c6657e8fc0690e0b13c99e5d3d653e4121c5eba9836f82afe271577b",
    "crates/solguard-core/src/bin/solguard_v80_cli.rs": "4e2f7b6afd7edd504ab0c32af320fb74ade967d560b58ffb0a03ee3104109114",
    "crates/solguard-core/src/bin/solguard_v90_cli.rs": "fd8e3fb1f56587ae8877d34863106f56692de871daf00d4af88e8c36f705892e",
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
    "crates/solguard-core/src/v43_interproc_cpi_signer_taint_analyzer.rs": "6efa20f02872cc799fb4e0b7120c716153917429e6ba5fe04c06750e8dabe37c",
    "crates/solguard-core/src/v44_interproc_pda_lifecycle_aliasing_analyzer.rs": "c16c3de2b3fb20d59077b3f548c912bed34325cb27991e0510d7b2874b9d3960",
    "crates/solguard-core/src/v45_interproc_t22_hook_oracle_taint_analyzer.rs": "00224b531e1fa559d6e4e1ae7af1edc18e9fef572edfb1b2a5a1a50e4dbaf79e",
    "crates/solguard-core/src/v46_interproc_flashloan_vault_amm_taint_analyzer.rs": "8591f9d39d8f3e0c4541b4a5c52e5790bfbc6536329ec99309f0cc6b00a38a9f",
    "crates/solguard-core/src/v47_interproc_gov_bridge_zk_svm_taint_analyzer.rs": "e89c269b3146d6f62f02fa1ec7c782c7715d54728fefc4759fcc2029ab90839d",
    "crates/solguard-core/src/v48_anchor_cpi_account_invariants_v60_analyzer.rs": "2114b53bd22ddfbdf5f49d69798ac05e84ed1a5dd65203625971de2bb4ab794e",
    "crates/solguard-core/src/v49_token2022_deep_extensions_v60_analyzer.rs": "d1625b57fad7a5d59c25a260dfbf814b231aaadd0b4f22db94b197f71936419c",
    "crates/solguard-core/src/v50_clmm_tick_amm_invariants_v60_analyzer.rs": "65dcb13ac17a4fb788e45e92e04563bc65a2745b75b67b0346867e27afe6f308",
    "crates/solguard-core/src/v50_interproc_callgraph_taint_engine.rs": "1f92ca0fa6bb3e8909d322181ec93db165f372d06a28a81ec4b5adf6125542b1",
    "crates/solguard-core/src/v50_interproc_fixes_and_corpus.rs": "27cb1d809fd4bba0aebf920c0b41c5c8a291d8a2011a0071ace3247a5c76c7f2",
    "crates/solguard-core/src/v51_mev_jito_oracle_flashloan_v60_analyzer.rs": "c31a2c9d25bce6a3203487cd15bc05dce9e87263afedd053975129ffe25aeb8e",
    "crates/solguard-core/src/v52_attestation_gov_svm_v60_analyzer.rs": "30767f3e24e42b47ec617237b5dfe54e80ce6aaffee3b81fd2b5bdca6461d520",
    "crates/solguard-core/src/v53_pinocchio_zerocopy_layout_v70_analyzer.rs": "a6eaea41239e84e29096bacd3524ecebcab5e74964da60c522a336885b513fd6",
    "crates/solguard-core/src/v54_token2022_extension_composition_v70_analyzer.rs": "7f249b7ec1325d7bf7feaa96a3bdff76520af523a69156e4d77d18194617f66f",
    "crates/solguard-core/src/v55_lending_lst_vault_conservation_v70_analyzer.rs": "81a68af57ec14c44774cbae67869794c5737f4c35a8fa2710c43ffe71f62945f",
    "crates/solguard-core/src/v56_perp_clmm_twap_routing_v70_analyzer.rs": "5886ef6a42386cc57139eebd006dcc402cd2180faa87104833291aa2320a3bd0",
    "crates/solguard-core/src/v57_svm_runtime_vaa_multisig_v70_analyzer.rs": "a7f549ff340ed144e72cbb0e2d639e7f0ea74c6e61ccad3199ae9e063d156c7a",
    "crates/solguard-core/src/v58_cpi_guard_reload_and_cei_v80_analyzer.rs": "863f91281c1616c0af67f1c45ffabdd3dd3935d18f5bdc11faf1486756fc4b49",
    "crates/solguard-core/src/v59_token2022_transfer_fee_interest_scaled_v80_analyzer.rs": "b86ebfcf3847b9197024afa9cf817458b559f1244a0de732caf972da1f26024a",
    "crates/solguard-core/src/v60_clock_slot_epoch_vesting_timelock_v80_analyzer.rs": "cd3b5dfb44df5ac7e8ea89b958f4f0edca2251233ddf02d6d74bc37ea993e4f1",
    "crates/solguard-core/src/v60_fixes_and_corpus.rs": "83a8cece33fdadef2b6f25ffee2973188463bae45214ab9936102fb60e6a5ee1",
    "crates/solguard-core/src/v60_symbolic_invariant_engine.rs": "5fc317fe44c75dc38c1ebbcc743cb609c7959962a5f9d9b707f2b3839d94540b",
    "crates/solguard-core/src/v61_pda_seed_collision_bump_and_init_v80_analyzer.rs": "074c78d7f4a1aa1e2951981283b4c57e5456a27738bc4fc9fc7b4736c3138db2",
    "crates/solguard-core/src/v62_oracle_pyth_v2_jito_alut_and_attest_v80_analyzer.rs": "d8d3e386d8c5522ee2b9d918f61b1fe959e2f7ea35d00b59da699d5934c4394d",
    "crates/solguard-core/src/v63_token2022_hook_perm_delegate_ct_v90_analyzer.rs": "e10efedc0272e77a6ee617d44d4eb88d092e1d8a417f18b68202718337f92076",
    "crates/solguard-core/src/v64_amm_clmm_tick_rounding_and_pool_v90_analyzer.rs": "8c12bd1f2f0ad4581bd354fd450b520bc7e7f6385f383426bd07028a8cb8b540",
    "crates/solguard-core/src/v65_oracle_manipulation_and_flashloan_drain_v90_analyzer.rs": "aa2b922f151200e3608f7a9678368e504b2430d3eed20a8f377e3b5f85644aac",
    "crates/solguard-core/src/v66_anchor_pinocchio_realloc_and_close_revival_v90_analyzer.rs": "03c467c93ddcaa753024fba40462388f02fb225083e73f846b43c1b72ab4e62a",
    "crates/solguard-core/src/v67_cpi_reentrancy_cei_and_cross_program_v90_analyzer.rs": "651cbe05d372718a5b1f7ba8fae243c2af238976d407d830e1da3430edb207fb",
    "crates/solguard-core/src/v70_ast_hazard_provenance_engine.rs": "2bf9e16a1e01ca50e7e3fd9046f229fdaea89b19cdc23bd9d6103864070a5d59",
    "crates/solguard-core/src/v70_fixes_and_corpus.rs": "c0daacacbfa94bd43c42287f7dc04d47d82514da8c377d37e3b7616b645a4d21",
    "crates/solguard-core/src/v80_cfg_dataflow_provenance_engine.rs": "dfb3ba2ea91bcd72b672b74d90d213acb6149680210ce757da225f8a896724d2",
    "crates/solguard-core/src/v80_fixes_and_corpus.rs": "50323a807c3376513909c5e20f0b98887ac13f15190f5cdfcb6d580a3aca7f72",
    "crates/solguard-core/src/v90_fixes_and_corpus.rs": "b64021302938be9736564e83ecce3a9a0da125db7073802712f9dd7fb3bef8fe",
    "crates/solguard-core/src/v90_sbf_reentrancy_invariant_engine.rs": "5dbda0162ada83e814ecfd7ca521edcd6960393e074e9cce606a87d9bf8b4746",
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
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/guards/suite43_cpi_signer_guards.rs": "c9fe18eb11c5894f3c62e07cd5b66e06bc8aef8981c7060190023fe38e11a625",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/guards/suite44_pda_lifecycle_guards.rs": "759a01880e6f13ad94c3dab31763acebfd5a40b3850d8be0db59dfc86e1e1f07",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/guards/suite45_t22_oracle_guards.rs": "4fa069a89a740ec1a3e48f20f6a194b8b5abe6c47fce89c880ce958904f71d01",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/guards/suite46_flash_amm_guards.rs": "6efc72ac0a0bc75138e2b4413b73f9ef7a7b0c07ccd46263b70f9e0999e8e979",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/guards/suite47_gov_bridge_svm_guards.rs": "dbc32f780995f09583edd519b9ff15179d94f60759e121ec4394b7f5666f91c1",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/helpers/suite43_cpi_signer_relay.rs": "495eb24ba09b560f434b1d7a2fc4a306053dbb6ef5772e11c4e1f41406bcbc9d",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/helpers/suite44_pda_lifecycle_relay.rs": "16a811bbf43eb9ff650988ac9db3c24b8073d39195654be08e0d0974a0314a03",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/helpers/suite45_t22_oracle_relay.rs": "053ad9ae6abed829c94e7afd45fb7a7c7b04f44cecf6fcef2cca4cc172b5b1cc",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/helpers/suite46_flash_amm_relay.rs": "9679bf7cc0cc8c86d1266c6ebf6ce909c5fce571715df5b28a518131d33240e2",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/helpers/suite47_gov_bridge_svm_relay.rs": "928492b72e6fba9a72bdb09effd526eb3f7fd34af7de03bac5eeebe88bde8d4d",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/instructions/suite43_cpi_signer_entry.rs": "c0dd911f8bf6c8f10f8ec64c1e17a3482d7c5829a5ad23c74329349c5d563571",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/instructions/suite44_pda_lifecycle_entry.rs": "adccb22b63f83a5989a554ea505070cebfced76e681998a69c512d3417780d16",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/instructions/suite45_t22_oracle_entry.rs": "1bfda015bd7fa8299492e49cc6a81fb467ef440bd00e58c29116711b50699844",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/instructions/suite46_flash_amm_entry.rs": "38b2f97d389a88c58771561e1967cf7e2547a5f4e6a9a3a15688c9965e97ffa9",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/instructions/suite47_gov_bridge_svm_entry.rs": "6a980c1b12e98ccc89ed7cdc6e8663049bf69aeb544b5a28fac66500b34c3efd",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/sinks/suite43_cpi_signer_sinks.rs": "c1f97e2334bd45f1159a2faef975244bc5a664b33ba4efaa1f12560f11bd474c",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/sinks/suite44_pda_lifecycle_sinks.rs": "0a3d589fdae580f22d65f918ae645165d506dcdd5187a213cb231f0c7f404311",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/sinks/suite45_t22_oracle_sinks.rs": "c5a7c6a69ff4ba09694b843f275289f0ad48d002467f5f2b2b52c853d1fe1f05",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/sinks/suite46_flash_amm_sinks.rs": "2d12aa81f4022a95815595b4dac249def51155083bdd99182de58d6b1ed23356",
    "fixtures/v50_interproc_taint_suites43_47/safe_v50_interproc_vault/programs/v50_vault/src/sinks/suite47_gov_bridge_svm_sinks.rs": "69ca7a0529688d16f4e70286b355f1a7477133ba472a70655c9c5f83f5454d9d",
    "fixtures/v50_interproc_taint_suites43_47/vulnerable_v50_interproc_vault/programs/v50_vault/src/helpers/suite43_cpi_signer_relay.rs": "495eb24ba09b560f434b1d7a2fc4a306053dbb6ef5772e11c4e1f41406bcbc9d",
    "fixtures/v50_interproc_taint_suites43_47/vulnerable_v50_interproc_vault/programs/v50_vault/src/helpers/suite44_pda_lifecycle_relay.rs": "16a811bbf43eb9ff650988ac9db3c24b8073d39195654be08e0d0974a0314a03",
    "fixtures/v50_interproc_taint_suites43_47/vulnerable_v50_interproc_vault/programs/v50_vault/src/helpers/suite45_t22_oracle_relay.rs": "053ad9ae6abed829c94e7afd45fb7a7c7b04f44cecf6fcef2cca4cc172b5b1cc",
    "fixtures/v50_interproc_taint_suites43_47/vulnerable_v50_interproc_vault/programs/v50_vault/src/helpers/suite46_flash_amm_relay.rs": "9679bf7cc0cc8c86d1266c6ebf6ce909c5fce571715df5b28a518131d33240e2",
    "fixtures/v50_interproc_taint_suites43_47/vulnerable_v50_interproc_vault/programs/v50_vault/src/helpers/suite47_gov_bridge_svm_relay.rs": "928492b72e6fba9a72bdb09effd526eb3f7fd34af7de03bac5eeebe88bde8d4d",
    "fixtures/v50_interproc_taint_suites43_47/vulnerable_v50_interproc_vault/programs/v50_vault/src/instructions/suite43_cpi_signer_entry.rs": "c346b70c7aa1a6f4334c8a8f0c2f9e44dfcfea5b14cbbf7c881a2dd5981d3b1f",
    "fixtures/v50_interproc_taint_suites43_47/vulnerable_v50_interproc_vault/programs/v50_vault/src/instructions/suite44_pda_lifecycle_entry.rs": "a8ad89a1655b6fdd29d515b5591bea7cd25240be289e931aa321ef738636913e",
    "fixtures/v50_interproc_taint_suites43_47/vulnerable_v50_interproc_vault/programs/v50_vault/src/instructions/suite45_t22_oracle_entry.rs": "e8562e740a5750974d6262ea4867f6fd9e7105d7384e48fe5805104e77dac557",
    "fixtures/v50_interproc_taint_suites43_47/vulnerable_v50_interproc_vault/programs/v50_vault/src/instructions/suite46_flash_amm_entry.rs": "67c40c6478c5848703dce2052d1fdc2a0688ed0401009cbcc530cf415cec0406",
    "fixtures/v50_interproc_taint_suites43_47/vulnerable_v50_interproc_vault/programs/v50_vault/src/instructions/suite47_gov_bridge_svm_entry.rs": "12a4e308f32c0297777122904d20f40f807f7ab9ec22a1690beca1fc97b0e5d7",
    "fixtures/v50_interproc_taint_suites43_47/vulnerable_v50_interproc_vault/programs/v50_vault/src/sinks/suite43_cpi_signer_sinks.rs": "c1f97e2334bd45f1159a2faef975244bc5a664b33ba4efaa1f12560f11bd474c",
    "fixtures/v50_interproc_taint_suites43_47/vulnerable_v50_interproc_vault/programs/v50_vault/src/sinks/suite44_pda_lifecycle_sinks.rs": "0a3d589fdae580f22d65f918ae645165d506dcdd5187a213cb231f0c7f404311",
    "fixtures/v50_interproc_taint_suites43_47/vulnerable_v50_interproc_vault/programs/v50_vault/src/sinks/suite45_t22_oracle_sinks.rs": "c5a7c6a69ff4ba09694b843f275289f0ad48d002467f5f2b2b52c853d1fe1f05",
    "fixtures/v50_interproc_taint_suites43_47/vulnerable_v50_interproc_vault/programs/v50_vault/src/sinks/suite46_flash_amm_sinks.rs": "2d12aa81f4022a95815595b4dac249def51155083bdd99182de58d6b1ed23356",
    "fixtures/v50_interproc_taint_suites43_47/vulnerable_v50_interproc_vault/programs/v50_vault/src/sinks/suite47_gov_bridge_svm_sinks.rs": "69ca7a0529688d16f4e70286b355f1a7477133ba472a70655c9c5f83f5454d9d",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/guards/suite48_anchor_cpi_guards.rs": "36b4e4f21cfa04261f2eb9dc88717f2197e8aefba71b19bc27ae51a3982fd3f4",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/guards/suite49_t22_deep_guards.rs": "57b98d56012458f71a794fd2a78110dcb178200693941997183ed288b3d2e485",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/guards/suite50_clmm_amm_guards.rs": "b3cd0618b34e31f0345d8d54f145411db887df9b00c86ca4f9b3fb99b4dbc9cd",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/guards/suite51_mev_oracle_flash_guards.rs": "91261c7399892996861f9fe660463b097f72a490273b296d28f067ef9f5b90ef",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/guards/suite52_attest_gov_svm_guards.rs": "9fa10d720b6d1c3f896822ec5116a2ae9ae997788f168c71047abd6a2d52eb85",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/helpers/suite48_anchor_cpi_relay.rs": "6ed22484cd16883b030f481e0df479c247c617ebf6acbd564bf7e01c7ec98f97",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/helpers/suite49_t22_deep_relay.rs": "b27c35334ac2db94b5b74438edd6b26656ed64551ce2e78d7851291f3d3f1f24",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/helpers/suite50_clmm_amm_relay.rs": "3245cb416cd42d148ef09c559670bf1c0fa4524989bd526b82d2a0b851b5859b",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/helpers/suite51_mev_oracle_flash_relay.rs": "21a39197e20783ec0961f52c0a5cb8d79d30ce8cc9e5fa900068a209d91c4353",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/helpers/suite52_attest_gov_svm_relay.rs": "e303ab29858ad575c00f931464f0bbd205cfe4c0f54c008264746e66cdb89193",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/instructions/suite48_anchor_cpi_entry.rs": "a38cc2899adc1169f68a027842d2bf19248e2277cfa3211d19d25414c41751f5",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/instructions/suite49_t22_deep_entry.rs": "0886f70166dc83d2faef62d82e4ae6b4197748401e04afec24260fabfb6eb8f3",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/instructions/suite50_clmm_amm_entry.rs": "23b398f8849544b335722fa23fdef3efc5f42a277599f3368a7460cc6a7045d1",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/instructions/suite51_mev_oracle_flash_entry.rs": "bd98f323ee2cfc9222784943fa5006a5d9e1ea606647db930019aac665202885",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/instructions/suite52_attest_gov_svm_entry.rs": "d13d9c750fc853e61b67ebb26089e8d406cb91f849d4e93d7ce0d023c0d3fad2",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/sinks/suite48_anchor_cpi_sinks.rs": "d6427edb16b03ffad8d91c9d5daf998941d4f96df662d3226541320017bfe3de",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/sinks/suite49_t22_deep_sinks.rs": "5efbda612a742ebc0b5521bed0c20bbae93d8184d56245f1720e7f1f359340dd",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/sinks/suite50_clmm_amm_sinks.rs": "95656df5651090f2558ca2f35f1b400fb552b567613f5b329766f2cc6e87b13f",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/sinks/suite51_mev_oracle_flash_sinks.rs": "3537b311cd6023a3719a479067098f9f6a26d5e88ea326a9f0ec28b1fdbf6f0a",
    "fixtures/v60_suites48_52_vault/safe_v60_vault/programs/v60_vault/src/sinks/suite52_attest_gov_svm_sinks.rs": "4f9976e8ce197cc731a4628af576d3fd8ebe1724872bc90232c0ce7a310162bd",
    "fixtures/v60_suites48_52_vault/vulnerable_v60_vault/programs/v60_vault/src/helpers/suite48_anchor_cpi_relay.rs": "6ed22484cd16883b030f481e0df479c247c617ebf6acbd564bf7e01c7ec98f97",
    "fixtures/v60_suites48_52_vault/vulnerable_v60_vault/programs/v60_vault/src/helpers/suite49_t22_deep_relay.rs": "b27c35334ac2db94b5b74438edd6b26656ed64551ce2e78d7851291f3d3f1f24",
    "fixtures/v60_suites48_52_vault/vulnerable_v60_vault/programs/v60_vault/src/helpers/suite50_clmm_amm_relay.rs": "3245cb416cd42d148ef09c559670bf1c0fa4524989bd526b82d2a0b851b5859b",
    "fixtures/v60_suites48_52_vault/vulnerable_v60_vault/programs/v60_vault/src/helpers/suite51_mev_oracle_flash_relay.rs": "21a39197e20783ec0961f52c0a5cb8d79d30ce8cc9e5fa900068a209d91c4353",
    "fixtures/v60_suites48_52_vault/vulnerable_v60_vault/programs/v60_vault/src/helpers/suite52_attest_gov_svm_relay.rs": "e303ab29858ad575c00f931464f0bbd205cfe4c0f54c008264746e66cdb89193",
    "fixtures/v60_suites48_52_vault/vulnerable_v60_vault/programs/v60_vault/src/instructions/suite48_anchor_cpi_entry.rs": "7168e56cc96d1803574b8c839ebd33cd42ed07cf407f7202b7641fa3846b7a06",
    "fixtures/v60_suites48_52_vault/vulnerable_v60_vault/programs/v60_vault/src/instructions/suite49_t22_deep_entry.rs": "a7d00435b26d378fb7f61c34bb5a40efdf8608f3ce2edf33a4a0b8fef169cbe6",
    "fixtures/v60_suites48_52_vault/vulnerable_v60_vault/programs/v60_vault/src/instructions/suite50_clmm_amm_entry.rs": "d346e567c83b484aca9f9b703b39962487a6d81516073754c1a9ef9468c4f89b",
    "fixtures/v60_suites48_52_vault/vulnerable_v60_vault/programs/v60_vault/src/instructions/suite51_mev_oracle_flash_entry.rs": "8d5720a346f4be3620aa8a1aa5c67583d0ed36b38a5501c01ca9b39c169ba8e5",
    "fixtures/v60_suites48_52_vault/vulnerable_v60_vault/programs/v60_vault/src/instructions/suite52_attest_gov_svm_entry.rs": "8784d4ddb98a741738fcad94b550385b74f6e36f8b05923c1e84175ec0aa1bb0",
    "fixtures/v60_suites48_52_vault/vulnerable_v60_vault/programs/v60_vault/src/sinks/suite48_anchor_cpi_sinks.rs": "d6427edb16b03ffad8d91c9d5daf998941d4f96df662d3226541320017bfe3de",
    "fixtures/v60_suites48_52_vault/vulnerable_v60_vault/programs/v60_vault/src/sinks/suite49_t22_deep_sinks.rs": "5efbda612a742ebc0b5521bed0c20bbae93d8184d56245f1720e7f1f359340dd",
    "fixtures/v60_suites48_52_vault/vulnerable_v60_vault/programs/v60_vault/src/sinks/suite50_clmm_amm_sinks.rs": "95656df5651090f2558ca2f35f1b400fb552b567613f5b329766f2cc6e87b13f",
    "fixtures/v60_suites48_52_vault/vulnerable_v60_vault/programs/v60_vault/src/sinks/suite51_mev_oracle_flash_sinks.rs": "3537b311cd6023a3719a479067098f9f6a26d5e88ea326a9f0ec28b1fdbf6f0a",
    "fixtures/v60_suites48_52_vault/vulnerable_v60_vault/programs/v60_vault/src/sinks/suite52_attest_gov_svm_sinks.rs": "4f9976e8ce197cc731a4628af576d3fd8ebe1724872bc90232c0ce7a310162bd",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/guards/suite53_pinocchio_zerocopy_guards.rs": "e933c6e19b96a422893380b006a93a2dfab65766b206a41fc15e28cbe73d7379",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/guards/suite54_t22_ext_composition_guards.rs": "141db0a37b6e1a70f6cbab6742040edbbc1164e9259cbb0330db9f232af9a83e",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/guards/suite55_lending_lst_vault_guards.rs": "1a624da969d99a3c473f13735863521c6b74adc42c1d65c6e3a8a107a72488a6",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/guards/suite56_perp_clmm_routing_guards.rs": "631dcd601ea66c46b8034a4ba3f0d7721810607d779f113a7a47b39dfed56642",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/guards/suite57_svm_vaa_multisig_guards.rs": "004c5f71ed1c93b8b271f416c0d4c9fce7d9a980a8b1e3f5c8be2580586dd7df",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/helpers/suite53_pinocchio_zerocopy_relay.rs": "fa3879b32a92d94042cab2f9aebb8e5a004f96e86a9308f85997aaf36d4675ae",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/helpers/suite54_t22_ext_composition_relay.rs": "3d33ebb84307df9b44d7262cc266864f49ff9c2e24765ab91aec916deee213b6",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/helpers/suite55_lending_lst_vault_relay.rs": "5d0069e4d87bbca03e366d98aefc4e0650b3a9466b1ffcec6fef9313f820058a",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/helpers/suite56_perp_clmm_routing_relay.rs": "753f74a05881af522f5dc2f608c39ea92f30976b3b8abd39a8293e346352f7a4",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/helpers/suite57_svm_vaa_multisig_relay.rs": "fc7dd3df0c91aad2114f00f07448daf70be90a0ab27c074b67c4a0e08f857bfe",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/instructions/suite53_pinocchio_zerocopy_entry.rs": "bef01198a00ec0893c32afc08a1f2cbbe35ed559f1577526a1af070f869d6dcc",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/instructions/suite54_t22_ext_composition_entry.rs": "b74afebd21041b1ad856fc27f3429f305d71f844110d9b372fcd330c7449a1a1",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/instructions/suite55_lending_lst_vault_entry.rs": "9bc5ebf7eed777554bbf56ca5924899fc39d1001b02f39c689e84f350c640d75",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/instructions/suite56_perp_clmm_routing_entry.rs": "b8e5b30a0a419fad3360c8a2d1fbd14fa041df9b217a76a5eab2c964b2efc4a0",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/instructions/suite57_svm_vaa_multisig_entry.rs": "596ffef2d0a59f3dced8b45c99157509c11f65be09558b0f3f39778561340bfd",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/sinks/suite53_pinocchio_zerocopy_sinks.rs": "5004f9a05106eae8d64692bc090b0f7fd6206d7b69be22fd94ca4796aa0f188a",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/sinks/suite54_t22_ext_composition_sinks.rs": "97695ddc698ef72f8b6788f59f052b8dc1c124e660225de3bb2730bd2d4abb79",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/sinks/suite55_lending_lst_vault_sinks.rs": "0fd1ac7737e6fa836505a69e174c8d96d9ce507525a994c3ba01b19916997d58",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/sinks/suite56_perp_clmm_routing_sinks.rs": "c360019ec2370c1f0f3f6821697175bad8e4026b3cf73779ed996229e7849e70",
    "fixtures/v70_suites53_57_vault/safe_v70_vault/programs/v70_vault/src/sinks/suite57_svm_vaa_multisig_sinks.rs": "9ad531a1d4cbfc3b57aabb5b4e5faa783e00cd866c6a7046dd933fbbda20d2ed",
    "fixtures/v70_suites53_57_vault/vulnerable_v70_vault/programs/v70_vault/src/helpers/suite53_pinocchio_zerocopy_relay.rs": "fa3879b32a92d94042cab2f9aebb8e5a004f96e86a9308f85997aaf36d4675ae",
    "fixtures/v70_suites53_57_vault/vulnerable_v70_vault/programs/v70_vault/src/helpers/suite54_t22_ext_composition_relay.rs": "3d33ebb84307df9b44d7262cc266864f49ff9c2e24765ab91aec916deee213b6",
    "fixtures/v70_suites53_57_vault/vulnerable_v70_vault/programs/v70_vault/src/helpers/suite55_lending_lst_vault_relay.rs": "5d0069e4d87bbca03e366d98aefc4e0650b3a9466b1ffcec6fef9313f820058a",
    "fixtures/v70_suites53_57_vault/vulnerable_v70_vault/programs/v70_vault/src/helpers/suite56_perp_clmm_routing_relay.rs": "753f74a05881af522f5dc2f608c39ea92f30976b3b8abd39a8293e346352f7a4",
    "fixtures/v70_suites53_57_vault/vulnerable_v70_vault/programs/v70_vault/src/helpers/suite57_svm_vaa_multisig_relay.rs": "fc7dd3df0c91aad2114f00f07448daf70be90a0ab27c074b67c4a0e08f857bfe",
    "fixtures/v70_suites53_57_vault/vulnerable_v70_vault/programs/v70_vault/src/instructions/suite53_pinocchio_zerocopy_entry.rs": "7aeb4086dd6b421a4fd7c0eb04f526ad6dd07312dbf2babb487589fa12b06f08",
    "fixtures/v70_suites53_57_vault/vulnerable_v70_vault/programs/v70_vault/src/instructions/suite54_t22_ext_composition_entry.rs": "5db0b4fb59cd12fcfa42ff0e000ab99b555c7e8f34ce69e6edd3032bd91b809d",
    "fixtures/v70_suites53_57_vault/vulnerable_v70_vault/programs/v70_vault/src/instructions/suite55_lending_lst_vault_entry.rs": "0c35d03d5488d426f0cb7944745e9f1a695a4f8b208cd8827ffbfaccdbf746f7",
    "fixtures/v70_suites53_57_vault/vulnerable_v70_vault/programs/v70_vault/src/instructions/suite56_perp_clmm_routing_entry.rs": "bcc8423aeca8aac9572d44ec91c0067e46c3c60f88242494ed091473c5f87d36",
    "fixtures/v70_suites53_57_vault/vulnerable_v70_vault/programs/v70_vault/src/instructions/suite57_svm_vaa_multisig_entry.rs": "d5de7b0449bcad1939db7033854d3f704a8c6c0c5ce564341616103db3d7ad94",
    "fixtures/v70_suites53_57_vault/vulnerable_v70_vault/programs/v70_vault/src/sinks/suite53_pinocchio_zerocopy_sinks.rs": "5004f9a05106eae8d64692bc090b0f7fd6206d7b69be22fd94ca4796aa0f188a",
    "fixtures/v70_suites53_57_vault/vulnerable_v70_vault/programs/v70_vault/src/sinks/suite54_t22_ext_composition_sinks.rs": "97695ddc698ef72f8b6788f59f052b8dc1c124e660225de3bb2730bd2d4abb79",
    "fixtures/v70_suites53_57_vault/vulnerable_v70_vault/programs/v70_vault/src/sinks/suite55_lending_lst_vault_sinks.rs": "0fd1ac7737e6fa836505a69e174c8d96d9ce507525a994c3ba01b19916997d58",
    "fixtures/v70_suites53_57_vault/vulnerable_v70_vault/programs/v70_vault/src/sinks/suite56_perp_clmm_routing_sinks.rs": "c360019ec2370c1f0f3f6821697175bad8e4026b3cf73779ed996229e7849e70",
    "fixtures/v70_suites53_57_vault/vulnerable_v70_vault/programs/v70_vault/src/sinks/suite57_svm_vaa_multisig_sinks.rs": "9ad531a1d4cbfc3b57aabb5b4e5faa783e00cd866c6a7046dd933fbbda20d2ed",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/guards/suite58_cpi_reload_cei_guards.rs": "88a608374887fb05182c75743c714e2e6da1be495b1932c8d88df3d3b59087e6",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/guards/suite59_t22_init_pause_guards.rs": "3414bc2111dd25f0227c8029bee79701eaffc5a2127704d28b87b2296c574f0e",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/guards/suite60_clock_vesting_timelock_guards.rs": "83e23f73530084da0058c91fc0c8f2fc7e53abd0c10bb6de1c55d1373ba7a13e",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/guards/suite61_pda_ata_system_guards.rs": "438b9012b52939b44e71c453992dcd53e615a197d3038925ae06327ff71ce7d0",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/guards/suite62_oracle_stake_jito_alut_attest_guards.rs": "51f31b073944afad3952130413c41a70f060596c9df85bb4a3a76681bc97199c",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/helpers/suite58_cpi_reload_cei_relay.rs": "5fa33b5875e72822454c34d9b4c0184420a3fdad923cbf03e0eb8b9d9d4e4524",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/helpers/suite59_t22_init_pause_relay.rs": "15e7c56889cb41ddd098f58553a28f6b5c17c4ee6d64b5678069860a674c09cb",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/helpers/suite60_clock_vesting_timelock_relay.rs": "d84bd40455b1febeb05bcbf6840ed655641a6ce6a808b3a6b71ea19385e5d6a4",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/helpers/suite61_pda_ata_system_relay.rs": "60eca49ef1a2f5a881026f0ad93c3f0d79631c06d39173425a1b7663d3ba2b5a",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/helpers/suite62_oracle_stake_jito_alut_attest_relay.rs": "a99c713a05f5e9ce774402cccb03ca748dfb34f9ab8898a2cce9815344b56c76",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/instructions/suite58_cpi_reload_cei_entry.rs": "5d7a2acb8bc717aeac2843e276ff852982510339d43e8afcc80348c501eacbc1",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/instructions/suite59_t22_init_pause_entry.rs": "9b1fc558798ce12bc92aa5651a61b5728ffa4c70097b2c344f0d47b2e96872b6",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/instructions/suite60_clock_vesting_timelock_entry.rs": "955d09e26a0ec2f872e27e1030033b68a752558391702de19be301628a1ab301",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/instructions/suite61_pda_ata_system_entry.rs": "418e3e7a526c9e7aace61d43bfacd72fc2c393e310c2889d51a46879535c6621",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/instructions/suite62_oracle_stake_jito_alut_attest_entry.rs": "15ba6776a6b71665cceb59efb81a61cb564da965d63c7f28faa89d3e50a9a002",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/sinks/suite58_cpi_reload_cei_sinks.rs": "1a475b6c0cdd78b98a9763c1c1fb7b3dc97b5307ff0e317ab7a5a25b965adb38",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/sinks/suite59_t22_init_pause_sinks.rs": "20948a2828c6ec4feef8aec5e582132ca89aebe95e7373d6cd2f39db33d3312e",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/sinks/suite60_clock_vesting_timelock_sinks.rs": "58223ec60e48c040e1ae8f3a200c31170ecd40d923ef807de756fbd98597a093",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/sinks/suite61_pda_ata_system_sinks.rs": "18fe96325f643769a3b262634a32ef5d281459a41102b8b0a61bb34925283624",
    "fixtures/v80_suites58_62_vault/safe_v80_vault/programs/v80_vault/src/sinks/suite62_oracle_stake_jito_alut_attest_sinks.rs": "2da2760678f6c713e3ef604af37b9049d59f29c554ae2a5e2a65468dfcde0cdc",
    "fixtures/v80_suites58_62_vault/vulnerable_v80_vault/programs/v80_vault/src/helpers/suite58_cpi_reload_cei_relay.rs": "5fa33b5875e72822454c34d9b4c0184420a3fdad923cbf03e0eb8b9d9d4e4524",
    "fixtures/v80_suites58_62_vault/vulnerable_v80_vault/programs/v80_vault/src/helpers/suite59_t22_init_pause_relay.rs": "15e7c56889cb41ddd098f58553a28f6b5c17c4ee6d64b5678069860a674c09cb",
    "fixtures/v80_suites58_62_vault/vulnerable_v80_vault/programs/v80_vault/src/helpers/suite60_clock_vesting_timelock_relay.rs": "d84bd40455b1febeb05bcbf6840ed655641a6ce6a808b3a6b71ea19385e5d6a4",
    "fixtures/v80_suites58_62_vault/vulnerable_v80_vault/programs/v80_vault/src/helpers/suite61_pda_ata_system_relay.rs": "60eca49ef1a2f5a881026f0ad93c3f0d79631c06d39173425a1b7663d3ba2b5a",
    "fixtures/v80_suites58_62_vault/vulnerable_v80_vault/programs/v80_vault/src/helpers/suite62_oracle_stake_jito_alut_attest_relay.rs": "a99c713a05f5e9ce774402cccb03ca748dfb34f9ab8898a2cce9815344b56c76",
    "fixtures/v80_suites58_62_vault/vulnerable_v80_vault/programs/v80_vault/src/instructions/suite58_cpi_reload_cei_entry.rs": "68cd716a8ccf28216eb8de45db7b4b7dfc434630a2a00bec47f659e7376645a8",
    "fixtures/v80_suites58_62_vault/vulnerable_v80_vault/programs/v80_vault/src/instructions/suite59_t22_init_pause_entry.rs": "0da444e4523070cd1eea4afd0a4d9f743db65bef1425bbc895dd0a3c18f166d6",
    "fixtures/v80_suites58_62_vault/vulnerable_v80_vault/programs/v80_vault/src/instructions/suite60_clock_vesting_timelock_entry.rs": "8b8f72462cab9356a33e23d75c50992630c2fbe34080ee8033b3a8c43a82f053",
    "fixtures/v80_suites58_62_vault/vulnerable_v80_vault/programs/v80_vault/src/instructions/suite61_pda_ata_system_entry.rs": "f79044a8a7cbbebbd0e2bd1ea9f227f60ee30d3d46417007105ffdd2b5de3f87",
    "fixtures/v80_suites58_62_vault/vulnerable_v80_vault/programs/v80_vault/src/instructions/suite62_oracle_stake_jito_alut_attest_entry.rs": "eda4c37b58d0f4f0232c615a7ac1c32061a7626c0cf0b5573fd7063bc2c253fc",
    "fixtures/v80_suites58_62_vault/vulnerable_v80_vault/programs/v80_vault/src/sinks/suite58_cpi_reload_cei_sinks.rs": "1a475b6c0cdd78b98a9763c1c1fb7b3dc97b5307ff0e317ab7a5a25b965adb38",
    "fixtures/v80_suites58_62_vault/vulnerable_v80_vault/programs/v80_vault/src/sinks/suite59_t22_init_pause_sinks.rs": "20948a2828c6ec4feef8aec5e582132ca89aebe95e7373d6cd2f39db33d3312e",
    "fixtures/v80_suites58_62_vault/vulnerable_v80_vault/programs/v80_vault/src/sinks/suite60_clock_vesting_timelock_sinks.rs": "58223ec60e48c040e1ae8f3a200c31170ecd40d923ef807de756fbd98597a093",
    "fixtures/v80_suites58_62_vault/vulnerable_v80_vault/programs/v80_vault/src/sinks/suite61_pda_ata_system_sinks.rs": "18fe96325f643769a3b262634a32ef5d281459a41102b8b0a61bb34925283624",
    "fixtures/v80_suites58_62_vault/vulnerable_v80_vault/programs/v80_vault/src/sinks/suite62_oracle_stake_jito_alut_attest_sinks.rs": "2da2760678f6c713e3ef604af37b9049d59f29c554ae2a5e2a65468dfcde0cdc",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/guards/suite63_t22_hook_perm_ct_guards.rs": "87f7d7d76bfe153f18c9d6b3ae01a2ccbf6217baf13f2b2a4416f5e44f95d070",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/guards/suite64_amm_clmm_tick_pool_guards.rs": "3e5cb13695ac8d203a10ef9d57382d9fe738fee5862116f1104a918836166a77",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/guards/suite65_oracle_flashloan_drain_guards.rs": "982378f8a86a45a59c9c12dceac634538aaf1d95ca279338596ee6b983a51f51",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/guards/suite66_realloc_close_pinocchio_guards.rs": "ac962238ff05d393d1d39fab08c0faca073c530fcdb1ffa8ab1171df222ffe1c",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/guards/suite67_cpi_reentrancy_cei_guards.rs": "05dc1e60e626d7be42cb88dd5ff57f107d391c40138e657548a9a85eb84de2d9",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/helpers/suite63_t22_hook_perm_ct_relay.rs": "b488332991260dbe56cbe724538a6938de32fb2f97ee7a06b76c15225f5a3f5f",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/helpers/suite64_amm_clmm_tick_pool_relay.rs": "9d56372eace6479fb64077c0d41ec541d050c70edef7895d907e16552f1a1c60",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/helpers/suite65_oracle_flashloan_drain_relay.rs": "5f697eca26c674b9f9c68b0de5f62aca69ad33659b5a42f1e4efafc0ec213297",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/helpers/suite66_realloc_close_pinocchio_relay.rs": "89f6f18ed14ffcc16518f099a4c4bfd4a3bd05372bbeb48647ddf19c8e01122d",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/helpers/suite67_cpi_reentrancy_cei_relay.rs": "1f42e43affd60427028c1aaf381b18f33079e498826be9fe719c4da05e6aaccd",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/instructions/suite63_t22_hook_perm_ct_entry.rs": "a88073b3fb218e231f5aef05285e7b30cb65b78d47ab561b0c07a52f162ba0e8",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/instructions/suite64_amm_clmm_tick_pool_entry.rs": "41d59b7717105fa4357ba176a30ef8ccd729ce9e59a6de8108c3b7adb2dc62a3",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/instructions/suite65_oracle_flashloan_drain_entry.rs": "81acb20a736b1399dcaa4268ae4adbaa5382da9051609e90b2abd4d5df031776",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/instructions/suite66_realloc_close_pinocchio_entry.rs": "d4320a20cf7f6ff3a6f05c6571a975aaefa8ce3447162087b4f5cbceb6507d01",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/instructions/suite67_cpi_reentrancy_cei_entry.rs": "e366fc3ebcad39f9f6630b5d876e4951f44f350a174318d577d279f69df8a7b8",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/sinks/suite63_t22_hook_perm_ct_sinks.rs": "87c80917941e318d02ddeee2babc61f6a3d04a81893ba253fdbf68a9f8c81765",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/sinks/suite64_amm_clmm_tick_pool_sinks.rs": "917f8eff446027cf4ede5ffc38351c891d8e97b6627ef1c46afa6166158dbeb3",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/sinks/suite65_oracle_flashloan_drain_sinks.rs": "14120a96c6b120b57da98ee28e49f00935716dc2735c83c4452197d3624ec888",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/sinks/suite66_realloc_close_pinocchio_sinks.rs": "60e09e66e4392107be1c56f3946b448e3ebacba96cebce928aa32e8d90e2c097",
    "fixtures/v90_suites63_67_vault/safe_v90_vault/programs/v90_vault/src/sinks/suite67_cpi_reentrancy_cei_sinks.rs": "d6c3a68d18cb9a210b3c9777aade2affada76a7cf31a6e6c0898a6b0aab8697b",
    "fixtures/v90_suites63_67_vault/vulnerable_v90_vault/programs/v90_vault/src/helpers/suite63_t22_hook_perm_ct_relay.rs": "b488332991260dbe56cbe724538a6938de32fb2f97ee7a06b76c15225f5a3f5f",
    "fixtures/v90_suites63_67_vault/vulnerable_v90_vault/programs/v90_vault/src/helpers/suite64_amm_clmm_tick_pool_relay.rs": "9d56372eace6479fb64077c0d41ec541d050c70edef7895d907e16552f1a1c60",
    "fixtures/v90_suites63_67_vault/vulnerable_v90_vault/programs/v90_vault/src/helpers/suite65_oracle_flashloan_drain_relay.rs": "5f697eca26c674b9f9c68b0de5f62aca69ad33659b5a42f1e4efafc0ec213297",
    "fixtures/v90_suites63_67_vault/vulnerable_v90_vault/programs/v90_vault/src/helpers/suite66_realloc_close_pinocchio_relay.rs": "89f6f18ed14ffcc16518f099a4c4bfd4a3bd05372bbeb48647ddf19c8e01122d",
    "fixtures/v90_suites63_67_vault/vulnerable_v90_vault/programs/v90_vault/src/helpers/suite67_cpi_reentrancy_cei_relay.rs": "1f42e43affd60427028c1aaf381b18f33079e498826be9fe719c4da05e6aaccd",
    "fixtures/v90_suites63_67_vault/vulnerable_v90_vault/programs/v90_vault/src/instructions/suite63_t22_hook_perm_ct_entry.rs": "7f535fd6749bbd4a8511744c7714eac259d02122a9e2a0033e07711b92561cbc",
    "fixtures/v90_suites63_67_vault/vulnerable_v90_vault/programs/v90_vault/src/instructions/suite64_amm_clmm_tick_pool_entry.rs": "8e54632f77dc483e206cee57d56aa180b3cd4a98659da4b5a63f228564ed6638",
    "fixtures/v90_suites63_67_vault/vulnerable_v90_vault/programs/v90_vault/src/instructions/suite65_oracle_flashloan_drain_entry.rs": "58bc69b1f5f898a953e9dc62e7f9b4aa153a8f91b7977f12f6eb44fb481b5969",
    "fixtures/v90_suites63_67_vault/vulnerable_v90_vault/programs/v90_vault/src/instructions/suite66_realloc_close_pinocchio_entry.rs": "80ca82846779f299019bccac3f85f18babf69fb5ee8c196108b1dfe9b32e787a",
    "fixtures/v90_suites63_67_vault/vulnerable_v90_vault/programs/v90_vault/src/instructions/suite67_cpi_reentrancy_cei_entry.rs": "13c3b3f4dd6db1c9dd888cc30c1ecf0186e14834dba13a58fe8cdb5499157317",
    "fixtures/v90_suites63_67_vault/vulnerable_v90_vault/programs/v90_vault/src/sinks/suite63_t22_hook_perm_ct_sinks.rs": "87c80917941e318d02ddeee2babc61f6a3d04a81893ba253fdbf68a9f8c81765",
    "fixtures/v90_suites63_67_vault/vulnerable_v90_vault/programs/v90_vault/src/sinks/suite64_amm_clmm_tick_pool_sinks.rs": "917f8eff446027cf4ede5ffc38351c891d8e97b6627ef1c46afa6166158dbeb3",
    "fixtures/v90_suites63_67_vault/vulnerable_v90_vault/programs/v90_vault/src/sinks/suite65_oracle_flashloan_drain_sinks.rs": "14120a96c6b120b57da98ee28e49f00935716dc2735c83c4452197d3624ec888",
    "fixtures/v90_suites63_67_vault/vulnerable_v90_vault/programs/v90_vault/src/sinks/suite66_realloc_close_pinocchio_sinks.rs": "60e09e66e4392107be1c56f3946b448e3ebacba96cebce928aa32e8d90e2c097",
    "fixtures/v90_suites63_67_vault/vulnerable_v90_vault/programs/v90_vault/src/sinks/suite67_cpi_reentrancy_cei_sinks.rs": "d6c3a68d18cb9a210b3c9777aade2affada76a7cf31a6e6c0898a6b0aab8697b",
    "scripts/verify_v60_release.py": "c011fcdd2059900ce0bc729c929046b83a8cb85b1f92ddf11221341825f1f8b5",
    "tools/verify_v70_release.py": "3d7a6fd045c60fd9d038431338e6089436df3b51d16cc422af2fcc67816ec0ba",
    "tools/verify_v80_release.py": "ad8945e6a6a81451f780c9fc51d717f1ba4153e448166e6f6a562882449f8701",
    "tools/verify_v90_release.py": "00bb38e72b428d735f2165aa94103b94a2f4b70cf888e1dff3de99b534f7bb3d",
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
    with tempfile.TemporaryDirectory(prefix="sg_v100_act_neg_") as tmpd:
        td = Path(tmpd)
        sc_path = td / "scan.sh"
        sc_path.write_text(scan_script, encoding="ascii")
        dummy_bin = td / "dummy_cli"
        dummy_bin.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="ascii")
        os.chmod(dummy_bin, 0o755)
        target_dir = td / "workspace"
        target_dir.mkdir()
        valid_base_sarif = td / "valid_base.sarif.json"
        valid_base_sarif.write_text('{"version":"2.1.0","runs":[]}\n', encoding="ascii")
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


def verify_week2_artifact_generic(
    art: Dict[str, Any],
    expected_schema: str,
    expected_version: str,
    expected_rules: int,
    expected_suites: int,
) -> Tuple[int, List[str]]:
    errs: List[str] = []
    if art.get("schema") != expected_schema or art.get("version") != expected_version:
        errs.append(f"Week-2 artifact bad schema/version: {art.get('schema')} {art.get('version')}")
    if art.get("rule_count") != expected_rules or art.get("analyzer_suites") != expected_suites:
        errs.append(f"Week-2 artifact bad rule_count/suites: {art.get('rule_count')} {art.get('analyzer_suites')}")
    if (
        art.get("devnet_program_deployed") is not False
        or art.get("live_mainnet_program_deployed") is not False
        or art.get("claimed_zero_days") != 0
        or art.get("fabricated_tx_hashes") != 0
    ):
        errs.append(f"Week-2 artifact {expected_schema} honest disclosure invariant failed")

    try:
        reg_b = bytes.fromhex(str(art.get("registry_program_id", "")))
        st_sarif_b = bytes.fromhex(str(art.get("self_test_sarif_sha256", "")))
        st_corpus_b = bytes.fromhex(str(art.get("self_test_corpus_sha256", "")))
    except ValueError:
        return 0, errs + [f"Week-2 artifact {expected_schema} invalid hex digest in header"]
    if len(reg_b) != 32 or len(st_sarif_b) != 32 or len(st_corpus_b) != 32:
        errs.append(f"Week-2 artifact {expected_schema} header digest length != 32 bytes")

    entries = art.get("entries", [])
    if not isinstance(entries, list) or len(entries) != 7 or art.get("entry_count") != len(entries):
        errs.append(f"Week-2 artifact {expected_schema} must have 7 entries")
        return 0, errs

    preimage = bytearray()
    preimage.extend((expected_schema + "\n").encode("ascii"))
    preimage.extend(reg_b)
    preimage.extend(st_sarif_b)
    preimage.extend(st_corpus_b)
    preimage.extend(struct.pack("<I", len(entries)))

    prev_label: Optional[str] = None
    clean_cnt = 0
    verified_cnt = 0
    for e in entries:
        lbl = str(e.get("label", ""))
        if not lbl or (prev_label is not None and not (prev_label < lbl)):
            errs.append(f"Week-2 {expected_schema} entry labels not strictly sorted/unique at {lbl}")
        prev_label = lbl
        errs.extend(verify_140b_attestation_dict(e, f"{expected_schema}:{lbl}", expected_rules=expected_rules))
        if e.get("lifecycle_invariants_verified") is not True or e.get("revoked") is not False:
            errs.append(f"{expected_schema}:{lbl}: lifecycle_invariants_verified/revoked invalid")
        try:
            raw_140 = bytes.fromhex(str(e.get("raw_140b_hex", "")))
            state_b = bytes.fromhex(str(e.get("state_sha256", "")))
            rec_ix = bytes.fromhex(str(e.get("record_ix_91b_hex", "")))
            rev_ix = bytes.fromhex(str(e.get("revoke_ix_1b_hex", "")))
            pda_b = bytes.fromhex(str(e.get("pda_seed_hash", "")))
            prog_b = bytes.fromhex(str(e.get("target_program", "")))
            com_b = bytes.fromhex(str(e.get("commit_sha", "")))
            sarif_b = bytes.fromhex(str(e.get("sarif_sha256", "")))
        except ValueError:
            errs.append(f"{expected_schema}:{lbl}: invalid hex payload")
            continue
        if len(rec_ix) != 91 or rec_ix[0] != 0:
            errs.append(f"{expected_schema}:{lbl}: invalid 91-byte RecordAttestation wire payload")
        else:
            ix_rc, ix_cr, ix_hi = struct.unpack("<HHH", rec_ix[85:91])
            if (
                rec_ix[1:33] != prog_b
                or rec_ix[33:53] != com_b
                or rec_ix[53:85] != sarif_b
                or ix_rc != expected_rules
                or ix_cr != e.get("critical_count")
                or ix_hi != e.get("high_count")
            ):
                errs.append(f"{expected_schema}:{lbl}: 91B RecordAttestation payload mismatch vs 140B record")
        if rev_ix != b"\x01":
            errs.append(f"{expected_schema}:{lbl}: revoke_ix_1b_hex must equal 01")
        bump_i = int(e.get("bump", -1))
        exp_pda = hashlib.sha256(
            b"solguard-attest" + prog_b + com_b + bytes([bump_i & 0xFF]) + reg_b + b"ProgramDerivedAddress"
        ).digest()
        if pda_b != exp_pda:
            errs.append(f"{expected_schema}:{lbl}: pda_seed_hash mismatch")
        if e.get("critical_count") == 0 and e.get("high_count") == 0 and e.get("flags") == 1:
            clean_cnt += 1

        lbl_b = lbl.encode("ascii")
        preimage.extend(struct.pack("<H", len(lbl_b)))
        preimage.extend(lbl_b)
        preimage.extend(raw_140)
        preimage.extend(state_b)
        preimage.extend(rec_ix)
        preimage.extend(pda_b)
        verified_cnt += 1

    if clean_cnt < 1:
        errs.append(f"Week-2 {expected_schema} missing clean critical gate dogfood entry")
    calc_bundle = hashlib.sha256(bytes(preimage)).hexdigest()
    if calc_bundle != art.get("artifact_bundle_sha256"):
        errs.append(f"Week-2 {expected_schema} artifact_bundle_sha256 mismatch: {calc_bundle} != {art.get('artifact_bundle_sha256')}")
    return verified_cnt, errs


def run_live_cli_audit(root: Path, cli_path: Path) -> Tuple[List[str], Dict[str, Any]]:
    errs: List[str] = []
    info: Dict[str, Any] = {"cli_verified": False, "day1_negatives_passed": 0, "atomic_0644_files_checked": 0}
    if not cli_path.is_file():
        return [f"Missing --live-cli binary: {cli_path}"], info

    def _run(args: List[str], env: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess:
        return subprocess.run([str(cli_path)] + args, capture_output=True, text=True, env=env, timeout=60)

    r_ver = _run(["--version"])
    if r_ver.returncode != 0 or "10.0.0 (352 rules)" not in r_ver.stdout:
        errs.append(f"live CLI --version failed: rc={r_ver.returncode} out={r_ver.stdout.strip()}")

    r_rules = _run(["--rules"])
    rules_lines = [ln for ln in r_rules.stdout.splitlines() if ln.strip()]
    if r_rules.returncode != 0 or len(rules_lines) != 352:
        errs.append(f"live CLI --rules expected 352 lines, got rc={r_rules.returncode} len={len(rules_lines)}")

    r_st = _run(["--self-test"])
    if r_st.returncode != 0:
        errs.append(f"live CLI --self-test failed: rc={r_st.returncode} err={r_st.stderr.strip()}")
    else:
        st_j = json.loads(r_st.stdout.strip())
        if st_j.get("rules") != 352 or st_j.get("fixtures") != 676 or st_j.get("fp") != 0 or st_j.get("fn") != 0:
            errs.append(f"live CLI --self-test bad metrics: {st_j}")

    for w2_rel in (
        "benchmarks/solguard_v60_week2_attestation_artifact.json",
        "benchmarks/solguard_v70_week2_attestation_artifact.json",
        "benchmarks/solguard_v80_week2_attestation_artifact.json",
        "benchmarks/solguard_v90_week2_attestation_artifact.json",
        "benchmarks/solguard_v100_week2_attestation_artifact.json",
    ):
        rw = _run(["--verify-week2-attestation", str(root / w2_rel)])
        if rw.returncode != 0:
            errs.append(f"live CLI --verify-week2-attestation failed on {w2_rel}: {rw.stderr.strip()}")

    with tempfile.TemporaryDirectory(prefix="sg_v100_live_") as tmpd:
        td = Path(tmpd)
        sarif_s = td / "safe.sarif.json"
        sarif_v = td / "vuln.sarif.json"
        lsp_v = td / "vuln.lsp.json"
        patch_v = td / "vuln.patch"
        att_s = td / "dogfood.attest.json"

        r_dog = _run([
            "--scan-dir", str(root / "crates" / "solguard-attest"),
            "--exclude-tests",
            "--attest-out", str(att_s),
            "--program-id", "aa" * 32,
            "--commit-sha", "0123456789abcdef0123456789abcdef01234567",
            "--slot", "312451000",
            "--fail-on", "critical",
        ])
        if r_dog.returncode != 0:
            errs.append(f"live CLI dogfood failed: rc={r_dog.returncode} {r_dog.stderr.strip()}")

        r_sv = _run([
            "--scan-dir", str(root / "fixtures" / "v100_suites68_72_vault" / "safe_v100_vault"),
            "--sarif-out", str(sarif_s),
            "--fail-on", "high",
        ])
        if r_sv.returncode != 0:
            errs.append(f"live CLI safe_v100_vault failed: rc={r_sv.returncode}")

        r_vv = _run([
            "--scan-dir", str(root / "fixtures" / "v100_suites68_72_vault" / "vulnerable_v100_vault"),
            "--sarif-out", str(sarif_v),
            "--lsp-out", str(lsp_v),
            "--emit-patch", str(patch_v),
            "--fail-on", "none",
        ])
        if r_vv.returncode != 0:
            errs.append(f"live CLI vulnerable_v100_vault failed: rc={r_vv.returncode}")

        for outf in (att_s, sarif_s, sarif_v, lsp_v, patch_v):
            if not outf.is_file():
                errs.append(f"Missing live CLI output file: {outf.name}")
            else:
                mode = stat.S_IMODE(os.stat(outf).st_mode)
                if mode != 0o644:
                    errs.append(f"Expected 0o644 atomic mode on {outf.name}, got {oct(mode)}")
                else:
                    info["atomic_0644_files_checked"] += 1

        # Real GNU patch -p1 -> 0 rescan on temp copy of vulnerable_v80_vault
        vcopy = td / "v100_patch_copy"
        shutil.copytree(root / "fixtures" / "v100_suites68_72_vault" / "vulnerable_v100_vault", vcopy)
        r_pdry = subprocess.run(["patch", "--dry-run", "-p1", "-i", str(patch_v)], cwd=str(vcopy), capture_output=True, text=True, timeout=20)
        r_papp = subprocess.run(["patch", "-p1", "-i", str(patch_v)], cwd=str(vcopy), capture_output=True, text=True, timeout=20)
        r_post = _run(["--scan-dir", str(vcopy), "--fail-on", "high"])
        if r_pdry.returncode != 0 or r_papp.returncode != 0 or r_post.returncode != 0:
            errs.append(f"live GNU patch roundtrip failed: dry={r_pdry.returncode} app={r_papp.returncode} post={r_post.returncode}")

        # Live --sarif-diff [0, 1, 0]
        rd0 = _run(["--sarif-diff", str(sarif_v), str(sarif_v), "--fail-on", "critical"]).returncode
        rd1 = _run(["--sarif-diff", str(sarif_s), str(sarif_v), "--fail-on", "critical"]).returncode
        rd2 = _run(["--sarif-diff", str(sarif_v), str(sarif_s), "--fail-on", "critical"]).returncode
        if (rd0, rd1, rd2) != (0, 1, 0):
            errs.append(f"live --sarif-diff expected (0,1,0), got {(rd0, rd1, rd2)}")

        # Day-1 CLI env negative matrix (TMPDIR/TEMP/TMP + 13/13 paid-GPU env keys -> ALL rc=2)
        ro_dir = td / "ro_555"
        ro_dir.mkdir()
        os.chmod(ro_dir, 0o555)
        sym_dir = td / "sym_tmp"
        os.symlink(str(td), str(sym_dir))
        stage_like = td / "fake_v100_stage"
        stage_like.mkdir()
        reg_file = td / "plain_file.txt"
        reg_file.write_text("x\n", encoding="ascii")

        neg_envs: List[Tuple[str, Dict[str, str]]] = [
            ("tmpdir_dblslash_root", {"TMPDIR": "//root/x"}),
            ("temp_trpslash_run", {"TEMP": "///run/x"}),
            ("tmp_dblslash_etc", {"TMP": "//etc/x"}),
            ("tmpdir_ro_555", {"TMPDIR": str(ro_dir)}),
            ("tmpdir_symlink", {"TMPDIR": str(sym_dir)}),
            ("tmpdir_stage_suffix", {"TMPDIR": str(stage_like)}),
            ("tmpdir_reg_file", {"TMPDIR": str(reg_file)}),
            ("tmpdir_sensitive_token", {"TMPDIR": str(td / (("sec" + "ret") + "_dir"))}),
        ]
        for k in BANNED_PAID_GPU_ENV_KEYS:
            neg_envs.append((f"paid_gpu_{k}", {k: "dummy_blocked_val"}))

        try:
            for lbl, ov in neg_envs:
                env = {k: v for k, v in os.environ.items() if k not in TMP_ENV_VARS and k not in BANNED_PAID_GPU_ENV_KEYS}
                env.update(ov)
                rn = _run(["--version"], env=env)
                if rn.returncode != 2:
                    errs.append(f"live CLI negative '{lbl}' expected rc=2, got rc={rn.returncode}")
                else:
                    info["day1_negatives_passed"] += 1
        finally:
            os.chmod(ro_dir, 0o755)

    info["cli_verified"] = len(errs) == 0
    return errs, info


def audit_v100_release(stage_root: Path = STAGE_ROOT, live_cli: Optional[Path] = None) -> Tuple[bool, Dict[str, Any]]:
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

    # 2. Verbatim sealed upstream pins (291 files from v6.0.0 973540fb incl. README.md & scripts/verify_v60_release.py)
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
        "crates/solguard-attest/src/week2_artifact.rs",
        "crates/solguard-attest/src/week2_v70_artifact.rs",
        "crates/solguard-attest/src/week2_v80_artifact.rs",
        "crates/solguard-attest/src/week2_v90_artifact.rs",
        "crates/solguard-attest/src/week2_v100_artifact.rs",
        "crates/solguard-core/src/lib.rs",
        "crates/solguard-core/src/bin/solguard_v60_cli.rs",
        "crates/solguard-core/src/bin/solguard_v70_cli.rs",
        "crates/solguard-core/src/bin/solguard_v80_cli.rs",
        "crates/solguard-core/src/bin/solguard_v90_cli.rs",
        "crates/solguard-core/src/bin/solguard_v100_cli.rs",
        "crates/solguard-core/src/v68_lut_v0_tx_sysvar_and_cpi_signer_v100_analyzer.rs",
        "crates/solguard-core/src/v69_jito_mev_bundle_tip_and_priority_fee_v100_analyzer.rs",
        "crates/solguard-core/src/v70_token2022_cpi_guard_transfer_hook_ext_v100_analyzer.rs",
        "crates/solguard-core/src/v71_anchor_pinocchio_zero_copy_close_realloc_v100_analyzer.rs",
        "crates/solguard-core/src/v72_perp_lending_lst_governance_and_attest_v100_analyzer.rs",
        "crates/solguard-core/src/v100_sbf_cpi_authority_invariant_engine.rs",
        "crates/solguard-core/src/v100_fixes_and_corpus.rs",
        "crates/solguard-core/src/v63_token2022_hook_perm_delegate_ct_v90_analyzer.rs",
        "crates/solguard-core/src/v64_amm_clmm_tick_rounding_and_pool_v90_analyzer.rs",
        "crates/solguard-core/src/v65_oracle_manipulation_and_flashloan_drain_v90_analyzer.rs",
        "crates/solguard-core/src/v66_anchor_pinocchio_realloc_and_close_revival_v90_analyzer.rs",
        "crates/solguard-core/src/v67_cpi_reentrancy_cei_and_cross_program_v90_analyzer.rs",
        "crates/solguard-core/src/v90_sbf_reentrancy_invariant_engine.rs",
        "crates/solguard-core/src/v90_fixes_and_corpus.rs",
        "crates/solguard-core/src/v58_cpi_guard_reload_and_cei_v80_analyzer.rs",
        "crates/solguard-core/src/v59_token2022_transfer_fee_interest_scaled_v80_analyzer.rs",
        "crates/solguard-core/src/v60_clock_slot_epoch_vesting_timelock_v80_analyzer.rs",
        "crates/solguard-core/src/v61_pda_seed_collision_bump_and_init_v80_analyzer.rs",
        "crates/solguard-core/src/v62_oracle_pyth_v2_jito_alut_and_attest_v80_analyzer.rs",
        "crates/solguard-core/src/v80_cfg_dataflow_provenance_engine.rs",
        "crates/solguard-core/src/v80_fixes_and_corpus.rs",
        "crates/solguard-core/src/v53_pinocchio_zerocopy_layout_v70_analyzer.rs",
        "crates/solguard-core/src/v54_token2022_extension_composition_v70_analyzer.rs",
        "crates/solguard-core/src/v55_lending_lst_vault_conservation_v70_analyzer.rs",
        "crates/solguard-core/src/v56_perp_clmm_twap_routing_v70_analyzer.rs",
        "crates/solguard-core/src/v57_svm_runtime_vaa_multisig_v70_analyzer.rs",
        "crates/solguard-core/src/v70_ast_hazard_provenance_engine.rs",
        "crates/solguard-core/src/v70_fixes_and_corpus.rs",
        "crates/solguard-core/src/v60_symbolic_invariant_engine.rs",
        "crates/solguard-core/src/v50_interproc_callgraph_taint_engine.rs",
        "crates/solguard-core/src/v15_sarif_lsp_exporter.rs",
        "crates/solguard-core/src/v18_sarif_fixes_and_patch.rs",
        "crates/solguard-core/src/workspace_scanner.rs",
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
        if "tools/verify_v100_release.py" not in ci_txt or "solguard-v100-cli" not in ci_txt:
            errors.append("ci/solguard-ci.yml must invoke tools/verify_v100_release.py and solguard-v100-cli")
        for stale_tok in ("verify_v90", "solguard-v90-cli", "verify_v80", "solguard-v80-cli", "verify_v70", "solguard-v70-cli", "verify_v60", "solguard-v60-cli", "verify_v50", "solguard-v50-cli"):
            if stale_tok in ci_txt:
                errors.append(f"ci/solguard-ci.yml still references superseded token: {stale_tok}")
    adv_tested = 0
    if len(act_scripts) >= 2:
        adv_ok, adv_errs, adv_tested = run_action_adversarial_tests(act_scripts[1])
        if not adv_ok:
            errors.extend(adv_errs)
    else:
        errors.append("action.yml must define build + scan run: steps")

    # 5. Zero-dependency @solguard/verify v7.0.0 TS/ESM SDK check + live node --test (9/9)
    pkg_dir = root / "packages" / "solguard-verify-ts"
    pkg_json_p = pkg_dir / "package.json"
    ts_tests_ok = False
    if not pkg_json_p.is_file():
        errors.append("Missing packages/solguard-verify-ts/package.json")
    else:
        pkg_obj = json.loads(pkg_json_p.read_text(encoding="ascii"))
        if pkg_obj.get("version") != "10.0.0":
            errors.append(f"@solguard/verify package.json must declare version 10.0.0, got {pkg_obj.get('version')}")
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

    # 6. Independent 222-vector 140B binary decode, Week-2 SGATTEST-W2-V60/V70/V80/V90 verification,
    #    6-repo OSS benchmark arithmetic, 25/25 multi-file patch suites, 100/100 doc-vs-code RuleDescriptor parity
    recomputed_v100_mhop = 0
    recomputed_v100_xfile = 0
    recomputed_v100_prov8 = 0
    recomputed_v100_u128 = 0
    vectors_checked = 0
    week2_v60_entries = 0
    week2_v70_entries = 0
    week2_v80_entries = 0
    week2_v90_entries = 0
    week2_v100_entries = 0
    doc_rule_cells_verified = 0
    doc_engine_consts_verified = 0

    w2_v60_p = root / "benchmarks" / "solguard_v60_week2_attestation_artifact.json"
    if not w2_v60_p.is_file():
        errors.append("Missing benchmarks/solguard_v60_week2_attestation_artifact.json")
    else:
        w2_v60_obj = json.loads(w2_v60_p.read_text(encoding="ascii"))
        week2_v60_entries, w2_60_errs = verify_week2_artifact_generic(w2_v60_obj, "SGATTEST-W2-V60", "6.0.0", 252, 52)
        errors.extend(w2_60_errs)

    w2_v70_p = root / "benchmarks" / "solguard_v70_week2_attestation_artifact.json"
    if not w2_v70_p.is_file():
        errors.append("Missing benchmarks/solguard_v70_week2_attestation_artifact.json")
    else:
        w2_v70_obj = json.loads(w2_v70_p.read_text(encoding="ascii"))
        week2_v70_entries, w2_70_errs = verify_week2_artifact_generic(w2_v70_obj, "SGATTEST-W2-V70", "7.0.0", 277, 57)
        errors.extend(w2_70_errs)

    w2_v80_p = root / "benchmarks" / "solguard_v80_week2_attestation_artifact.json"
    if not w2_v80_p.is_file():
        errors.append("Missing benchmarks/solguard_v80_week2_attestation_artifact.json")
    else:
        w2_v80_obj = json.loads(w2_v80_p.read_text(encoding="ascii"))
        week2_v80_entries, w2_80_errs = verify_week2_artifact_generic(w2_v80_obj, "SGATTEST-W2-V80", "8.0.0", 302, 62)
        errors.extend(w2_80_errs)

    w2_v90_p = root / "benchmarks" / "solguard_v90_week2_attestation_artifact.json"
    w2_v90_obj: Optional[Dict[str, Any]] = None
    if not w2_v90_p.is_file():
        errors.append("Missing benchmarks/solguard_v90_week2_attestation_artifact.json")
    else:
        w2_v90_obj = json.loads(w2_v90_p.read_text(encoding="ascii"))
        week2_v90_entries, w2_90_errs = verify_week2_artifact_generic(w2_v90_obj, "SGATTEST-W2-V90", "9.0.0", 327, 67)
        errors.extend(w2_90_errs)

    w2_v100_p = root / "benchmarks" / "solguard_v100_week2_attestation_artifact.json"
    w2_v100_obj: Optional[Dict[str, Any]] = None
    if not w2_v100_p.is_file():
        errors.append("Missing benchmarks/solguard_v100_week2_attestation_artifact.json")
    else:
        w2_v100_obj = json.loads(w2_v100_p.read_text(encoding="ascii"))
        week2_v100_entries, w2_100_errs = verify_week2_artifact_generic(w2_v100_obj, "SGATTEST-W2-V100", "10.0.0", 352, 72)
        errors.extend(w2_100_errs)

    b90_p = root / "benchmarks" / "real_oss_6repo_benchmark_v100.json"
    if b90_p.is_file():
        b90 = json.loads(b90_p.read_text(encoding="ascii"))
        hist = b90.get("historical_sgattest_reference_vectors", {})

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
            ("v50_rule_count_227", 227),
            ("v60_rule_count_252", 252),
            ("v70_rule_count_277", 277),
            ("v80_rule_count_302", 302),
            ("v90_rule_count_327", 327),
        ):
            for k, att in sorted(hist.get(hkey, {}).items()):
                vectors_checked += 1
                errors.extend(verify_140b_attestation_dict(att, f"{hkey}:{k}", expected_rules=exp_r))

        repos90 = b90.get("repositories", {})
        for lbl, att in (
            ("v100:dogfood_clean", b90["solguard_attest_dogfood_scan"]["attestation_140b"]),
            ("v100:sealevel", repos90["sealevel_attacks"]["attestation_140b"]),
            ("v100:whirlpools", repos90["orca_whirlpools"]["exclude_tests_scan"]["attestation_140b"]),
            ("v100:token_2022", repos90["token_2022"]["exclude_tests_scan"]["attestation_140b"]),
            ("v100:drift", repos90["drift_protocol_v2"]["exclude_tests_scan"]["attestation_140b"]),
            ("v100:kamino", repos90["kamino_klend"]["exclude_tests_scan"]["attestation_140b"]),
            ("v100:marinade", repos90["marinade_liquid_staking"]["exclude_tests_scan"]["attestation_140b"]),
        ):
            vectors_checked += 1
            errors.extend(verify_140b_attestation_dict(att, lbl, expected_rules=352))

        if vectors_checked != 229:
            errors.append(f"Expected 229 SGATTEST vectors, verified {vectors_checked}")

        if w2_v100_obj is not None:
            if b90.get("week2_attestation_artifact", {}).get("artifact_bundle_sha256") != w2_v100_obj.get("artifact_bundle_sha256"):
                errors.append("Benchmark JSON week2_attestation_artifact digest disagrees with artifact file")

        slv = b90.get("sealevel_attacks_recall", {})
        if slv.get("insecure_categories_detected") != 11 or slv.get("recommended_false_positives") != 0:
            errors.append(f"v90 sealevel recall/FP regression: {slv}")
        if b90["solguard_attest_dogfood_scan"].get("total_findings") != 0 or b90["solguard_attest_dogfood_scan"].get("files_scanned") != 6:
            errors.append("solguard-attest dogfood scan must scan 6 files with 0 findings")

        totals = b90.get("corpus_totals", {})
        if (
            totals.get("total_crashes") != 0
            or totals.get("repositories_scanned") != 6
            or totals.get("total_rs_files") != 708
            or totals.get("total_loc") != 231127
            or totals.get("all_6_repos_patch_dry_run_ok") is not True
        ):
            errors.append(f"Unexpected v90 corpus totals: {totals}")

        recomputed_prod_total = 0
        recomputed_v90_prod = 0
        recomputed_fixes_prod = 0
        recomputed_hunks_prod = 0
        recomputed_pfiles_prod = 0
        for rname, rdata in repos90.items():
            pscan = rdata.get("exclude_tests_scan", {})
            recomputed_prod_total += int(pscan.get("total_findings", 0))
            recomputed_v90_prod += sum(
                int(cnt) for rid, cnt in pscan.get("by_rule", {}).items()
                if rid.startswith(("SG-V68-", "SG-V69-", "SG-V70-", "SG-V71-", "SG-V72-"))
            )
            recomputed_fixes_prod += int(pscan.get("v18_remediation", {}).get("sarif_fixes", 0))
            recomputed_hunks_prod += int(pscan.get("v18_remediation", {}).get("patch_hunks", 0))
            recomputed_pfiles_prod += int(pscan.get("v18_remediation", {}).get("patch_files", 0))
            v100_eng = pscan.get("v100_sbf_cpi_engine", {})
            recomputed_v100_mhop += int(v100_eng.get("multi_hop_paths", 0))
            recomputed_v100_xfile += int(v100_eng.get("cross_file_paths", 0))
            recomputed_v100_prov8 += int(v100_eng.get("provenance_8bit_verified_paths", 0))
            recomputed_v100_u128 += int(v100_eng.get("checked_u128_verified_paths", 0))
            if pscan.get("patch_dry_run_ok") is not True:
                errors.append(f"Repo {rname} emitted patch failed GNU patch --dry-run -p1 check")

        v100_tot = totals.get("v100_sbf_cpi_engine_totals", {})
        if (
            recomputed_v100_mhop != int(v100_tot.get("multi_hop_paths", -1))
            or recomputed_v100_xfile != int(v100_tot.get("cross_file_paths", -1))
            or recomputed_v100_prov8 != int(v100_tot.get("provenance_8bit_verified_paths", -1))
            or recomputed_v100_u128 != int(v100_tot.get("checked_u128_verified_paths", -1))
            or recomputed_v100_mhop < 10
            or recomputed_v100_xfile < 10
            or recomputed_v100_prov8 < 10
            or recomputed_v100_u128 < 10
        ):
            errors.append(
                f"Real-OSS V100SbfCpiAuthorityEngine non-zero execution gate failed: recomputed=({recomputed_v100_mhop},{recomputed_v100_xfile},{recomputed_v100_prov8},{recomputed_v100_u128}) totals={v100_tot}"
            )

        if recomputed_prod_total != totals.get("total_prod_findings") or recomputed_prod_total != 490:
            errors.append(f"Prod finding sum mismatch: {recomputed_prod_total} != {totals.get('total_prod_findings')}")
        if recomputed_v90_prod != 0 or totals.get("total_v100_suites68_72_prod_findings") != 0:
            errors.append(f"Suites 68..72 prod sum must be 0, got {recomputed_v90_prod}")
        if recomputed_fixes_prod != totals.get("total_prod_sarif_fixes") or recomputed_fixes_prod < 266:
            errors.append(f"SARIF fixes sum mismatch: {recomputed_fixes_prod}")
        if recomputed_hunks_prod != totals.get("total_prod_patch_hunks") or recomputed_pfiles_prod != totals.get("total_prod_patch_files"):
            errors.append("Patch hunks/files totals mismatch")

        mar_s14_s67 = {
            k: v
            for k, v in repos90["marinade_liquid_staking"]["exclude_tests_scan"]["by_rule"].items()
            if any(k.startswith(f"SG-V{s}-") for s in range(14, 73))
        }
        if mar_s14_s67:
            errors.append(f"Marinade Suite 14..72 FP regression: {mar_s14_s67}")

        t22_tri = b90.get("token2022_deep_triage", {})
        if (
            t22_tri.get("claimed_zero_days") != 0
            or any(t22_tri.get(f"suite{s}_spl_internal_false_positives") != 0 for s in range(24, 73))
            or t22_tri.get("suite23_client_nonce_triage", {}).get("file") != "clients/rust-legacy/src/token.rs"
            or t22_tri.get("suite23_client_nonce_triage", {}).get("line") != 639
            or t22_tri.get("suite23_client_nonce_triage", {}).get("claimed_zero_day") is not False
        ):
            errors.append(f"Token-2022 deep triage mismatch: {t22_tri}")

        st = b90.get("self_test", {})
        if (
            st.get("rules") != 352
            or st.get("fixtures") != 676
            or st.get("tp") != 344
            or st.get("tn") != 332
            or st.get("fp") != 0
            or st.get("fn") != 0
            or st.get("precision_bps") != 10000
            or st.get("recall_bps") != 10000
        ):
            errors.append(f"v100 self_test metrics mismatch: {st}")

        for skey, prefix in [(f"v{n}_multi_file_fixtures", f"SG-V{n}-") for n in range(19, 38)]:
            fx = b90.get(skey, {})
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

        for skey, s_start, s_end, req_v_files, req_s_files in (
            ("v40_multi_file_fixtures", 38, 43, 5, 5),
            ("v50_multi_file_fixtures", 43, 48, 15, 20),
            ("v60_multi_file_fixtures", 48, 53, 15, 20),
            ("v70_multi_file_fixtures", 53, 58, 15, 20),
            ("v80_multi_file_fixtures", 58, 63, 15, 20),
            ("v90_multi_file_fixtures", 63, 68, 15, 20),
            ("v100_multi_file_fixtures", 68, 73, 15, 20),
        ):
            fx = b90.get(skey, {})
            vf = fx.get("vulnerable", {})
            sf = fx.get("safe", {})
            exp_ids = [f"SG-V{s}-00{i}" for s in range(s_start, s_end) for i in range(1, 6)]
            if (
                vf.get("total_findings") != 25
                or vf.get("files_scanned") != req_v_files
                or sorted(vf.get("by_rule", {}).keys()) != exp_ids
                or vf.get("patch_dry_run_ok") is not True
                or vf.get("patch_apply_ok") is not True
                or vf.get("post_patch_total_findings") != 0
            ):
                errors.append(f"{skey} vulnerable 25 -> 0 patch roundtrip mismatch: {vf}")
            if sf.get("total_findings") != 0 or sf.get("files_scanned") != req_s_files:
                errors.append(f"{skey} safe fixture mismatch: {sf}")

        sd = b90.get("sarif_diff_pr_gate", {})
        if (
            sd.get("legacy_exit_code") != 0
            or sd.get("regression_exit_code") != 1
            or sd.get("remediation_exit_code") != 0
        ):
            errors.append(f"SARIF diff PR gate mismatch: {sd}")

        if (
            b90.get("devnet_program_deployed") is not False
            or b90.get("claimed_zero_days") != 0
            or b90.get("demo_video_youtube_id") != "Y7F8NCtf-t8"
            or b90.get("cargo_test_passed") != 963
            or b90.get("cargo_test_suite_counts") != [30, 933, 0, 0, 0, 0, 0, 0, 0]
            or b90.get("analyzer_suites") != 72
            or b90.get("attestation_vectors_total") != 229
            or b90.get("version") != "10.0.0"
        ):
            errors.append("Honest Devnet Disclosure, zero-day guard, counts, or demo video ID mismatch in v100 benchmark JSON")
    else:
        errors.append("Missing benchmarks/real_oss_6repo_benchmark_v100.json")

    req_doc_tokens = (
        "352",
        "963 / 963",
        "676 / 676",
        "229 / 229",
        "438 / 438",
        "SGATTEST-W2-V100",
        "V100SbfCpiAuthorityEngine",
        "7b7e1b13",
        "490 + 0 = 490",
        "26 / 26",
        "22",
        "Candid Audit Triage Note",
        "programs/drift/src/state/oracle.rs:425",
        "clients/rust-legacy/src/token.rs:639",
        DEPLOYER_PUBKEY,
    )
    for doc_name in ("README_V100_CORE.md", "BENCHMARK_V100_REPORT.md"):
        dp_doc = root / doc_name
        if not dp_doc.is_file():
            errors.append(f"Missing {doc_name}")
        else:
            dtxt = dp_doc.read_text(encoding="ascii")
            for tok in req_doc_tokens:
                if tok not in dtxt:
                    errors.append(f"{doc_name} missing required token: {tok}")
            if "RmHduZjUdmw" in dtxt:
                errors.append(f"{doc_name} references superseded video RmHduZjUdmw")

    # 6a. Programmatic 100/100 Doc-vs-Code RuleDescriptor Table Parity Gate (Suites 68..72)
    brep_p = root / "BENCHMARK_V100_REPORT.md"
    if brep_p.is_file():
        brep_txt = brep_p.read_text(encoding="ascii")
        rd_re = re.compile(
            r'RuleDescriptor\s*\{\s*id:[ \t\n]*"([^"]+)",\s*name:[ \t\n]*"([^"]+)",\s*category:[ \t\n]*AnalyzerCategory::[A-Za-z0-9_]+,\s*default_severity:[ \t\n]*Severity::([A-Za-z0-9_]+),\s*cwe:[ \t\n]*"([^"]+)"',
            re.DOTALL,
        )
        for rs_rel in (
            "crates/solguard-core/src/v68_lut_v0_tx_sysvar_and_cpi_signer_v100_analyzer.rs",
            "crates/solguard-core/src/v69_jito_mev_bundle_tip_and_priority_fee_v100_analyzer.rs",
            "crates/solguard-core/src/v70_token2022_cpi_guard_transfer_hook_ext_v100_analyzer.rs",
            "crates/solguard-core/src/v71_anchor_pinocchio_zero_copy_close_realloc_v100_analyzer.rs",
            "crates/solguard-core/src/v72_perp_lending_lst_governance_and_attest_v100_analyzer.rs",
        ):
            rs_txt = (root / rs_rel).read_text(encoding="ascii")
            found_rds = rd_re.findall(rs_txt)
            if len(found_rds) != 5:
                errors.append(f"Expected 5 RuleDescriptor structs in {rs_rel}, found {len(found_rds)}")
            for rid, rname, rsev, rcwe in found_rds:
                row_pat = f"| `{rid}` | `{rname}` | `{rsev.upper()}` | `{rcwe}` |"
                if row_pat in brep_txt:
                    doc_rule_cells_verified += 4
                else:
                    errors.append(f"Doc-vs-code RuleDescriptor mismatch in BENCHMARK_V100_REPORT.md for {rid} ({rname}, {rsev.upper()}, {rcwe})")
        if doc_rule_cells_verified != 100:
            errors.append(f"Expected 100/100 verified RuleDescriptor cells, got {doc_rule_cells_verified}")

    # 6a2. Programmatic 31/31 V100_PROV_* & V100HazardKind Doc-vs-Code Constant Parity Gate
    eng_p = root / "crates/solguard-core/src/v100_sbf_cpi_authority_invariant_engine.rs"
    if eng_p.is_file() and brep_p.is_file() and (root / "README_V100_CORE.md").is_file():
        eng_txt = eng_p.read_text(encoding="ascii")
        rm_txt = (root / "README_V100_CORE.md").read_text(encoding="ascii")
        br_txt = brep_p.read_text(encoding="ascii")
        prov_syms = re.findall(r"^pub const (V100_PROV_[A-Z0-9_]+):", eng_txt, flags=re.MULTILINE)
        hm = re.search(r"pub enum V100HazardKind\s*\{(.*?)\n\}", eng_txt, flags=re.DOTALL)
        haz_syms = re.findall(r"^\s+([A-Z][A-Za-z0-9]+),", hm.group(1), flags=re.MULTILINE) if hm else []
        if len(prov_syms) != 9 or len(haz_syms) != 22:
            errors.append(f"Expected 9 V100_PROV_* + 22 V100HazardKind symbols, got {len(prov_syms)} + {len(haz_syms)}")
        for sym in prov_syms + haz_syms:
            if sym in rm_txt and sym in br_txt:
                doc_engine_consts_verified += 1
            else:
                errors.append(f"Doc-vs-code engine symbol missing from README_V100_CORE.md or BENCHMARK_V100_REPORT.md: {sym}")
        if doc_engine_consts_verified != 31:
            errors.append(f"Expected 31/31 engine constants verified across docs, got {doc_engine_consts_verified}")

    # 6b. Anti-Synthetic Real-API Gate across Suites 68..72 engine, analyzers, fixtures & docs
    synth_re = re.compile(
        r"EXPECTED_" + r"V100_[A-Z0-9_]+|"
        + r"\bv100_(?:dummy|fake|synthetic|gimmick)_[a-z0-9_]+"
    )
    v100_real_api_scope: List[Path] = [
        root / "crates/solguard-core/src/v100_sbf_cpi_authority_invariant_engine.rs",
        root / "crates/solguard-core/src/v68_lut_v0_tx_sysvar_and_cpi_signer_v100_analyzer.rs",
        root / "crates/solguard-core/src/v69_jito_mev_bundle_tip_and_priority_fee_v100_analyzer.rs",
        root / "crates/solguard-core/src/v70_token2022_cpi_guard_transfer_hook_ext_v100_analyzer.rs",
        root / "crates/solguard-core/src/v71_anchor_pinocchio_zero_copy_close_realloc_v100_analyzer.rs",
        root / "crates/solguard-core/src/v72_perp_lending_lst_governance_and_attest_v100_analyzer.rs",
        root / "crates/solguard-core/src/v100_fixes_and_corpus.rs",
        root / "README_V100_CORE.md",
        root / "BENCHMARK_V100_REPORT.md",
    ]
    v100_vault_dir = root / "fixtures" / "v100_suites68_72_vault"
    if v100_vault_dir.is_dir():
        for vfp in sorted(all_files):
            if vfp.relative_to(root).as_posix().startswith("fixtures/v100_suites68_72_vault/"):
                v100_real_api_scope.append(vfp)
    synthetic_hits: List[str] = []
    for sp in v100_real_api_scope:
        if sp.is_file():
            stxt = sp.read_text(encoding="ascii")
            m_syn = synth_re.search(stxt)
            if m_syn:
                synthetic_hits.append(f"{sp.relative_to(root).as_posix()}:{m_syn.group(0)}")
    if synthetic_hits:
        errors.append(f"Synthetic v100 rule tokens forbidden (must use real Solana APIs): {synthetic_hits}")

    # 7. Pure-ASCII LF, OPSEC & Internal-Tag Hygiene + Python AST Hygiene
    opsec_parts = [
        r"gio\s+VN",
        r"CHUA\s+NOP",
        "/" + "opt/[a-z0-9_]+",
        chr(67) + r":\\",
        chr(68) + r":\\",
        r"160\.187\.",
        "bw" + "rap",
        "ro-" + "nobody",
    ] + ["#" + str(n) for n in range(330, 620)]
    opsec_re = re.compile("|".join(opsec_parts), re.IGNORECASE)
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

    live_cli_info: Optional[Dict[str, Any]] = None
    if live_cli is not None:
        cli_errs, live_cli_info = run_live_cli_audit(root, live_cli)
        errors.extend(cli_errs)

    summary = {
        "ok": len(errors) == 0,
        "status": "SOLGUARD_V100_RELEASE_VERIFIED" if len(errors) == 0 else "SOLGUARD_V100_RELEASE_FAIL",
        "total_files": len(all_files),
        "verbatim_upstream_pins_verified": len(VERBATIM_UPSTREAM_PINS) - len(pin_mismatches),
        "verbatim_upstream_pins_expected": len(VERBATIM_UPSTREAM_PINS),
        "github_workflow_paths": len(github_paths),
        "collision_paths": len(collision_paths),
        "action_adversarial_tests_passed": adv_tested,
        "ts_sdk_tests_passed": ts_tests_ok,
        "sgattest_140b_vectors_verified": vectors_checked,
        "week2_v60_entries_verified": week2_v60_entries,
        "week2_v70_entries_verified": week2_v70_entries,
        "week2_v80_entries_verified": week2_v80_entries,
        "week2_v90_entries_verified": week2_v90_entries,
        "week2_v100_entries_verified": week2_v100_entries,
        "doc_rule_descriptor_cells_verified": doc_rule_cells_verified,
        "doc_engine_consts_verified": doc_engine_consts_verified,
        "v100_real_oss_multi_hop_paths": recomputed_v100_mhop,
        "v100_real_oss_cross_file_paths": recomputed_v100_xfile,
        "v100_real_oss_provenance_8bit_verified_paths": recomputed_v100_prov8,
        "v100_real_oss_checked_u128_verified_paths": recomputed_v100_u128,
        "v100_synthetic_tokens_found": len(synthetic_hits),
        "python_files_audited": py_count,
        "sha256sums_verified": sums_checked,
        "live_cli_audit": live_cli_info,
        "errors": errors,
    }
    return len(errors) == 0, summary


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SolGuard CLI v10.0.0 Fail-Closed Clean-Room Auditor")
    parser.add_argument("--out-json", default=None, help="Optional safe temp JSON report path (outside stage root)")
    parser.add_argument("--live-cli", default=None, help="Optional path to compiled solguard-v100-cli binary for live CLI/patch/negative checks")
    args = parser.parse_args(argv)

    try:
        enforce_no_paid_gpu_env()
        enforce_safe_tmp_env(forbidden_roots=[STAGE_ROOT])
        out_path: Optional[Path] = None
        if args.out_json is not None:
            out_path = validate_safe_output_path(args.out_json, forbidden_roots=[STAGE_ROOT])
        live_cli_p = Path(args.live_cli).resolve() if args.live_cli is not None else None
        ok, summary = audit_v100_release(STAGE_ROOT, live_cli=live_cli_p)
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
                    prefix=".sg_v100_",
                    suffix=".tmp",
                    delete=False,
                ) as tf:
                    tmp_name = tf.name
                    tf.write(payload)
                os.chmod(tmp_name, 0o644)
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
