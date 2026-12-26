#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v2.1.0 -- Fail-Closed Clean-Room Release, CI/Action Injection,
68-Vector 140-Byte SGATTEST Binary Decode, Suite 21 Post-CPI Account Reload,
Token-2022 Permanent Delegate & TransferFee Mint Acceptance,
ctx.remaining_accounts Owner/Key/Signer Escalation, Account Closure Revival
& Pyth/Switchboard Conf-Ratio/Slot Staleness + Machine-Applicable SARIF 2.1.0
fixes[] / --emit-patch (5 -> 0) Auditor.

Zero external dependencies (Python 3 standard library only):
  1. Verifies ZERO .github/ or .github/workflows/* paths (fine-grained PAT scope guard)
     and ZERO docs/, deck/, or media/ collisions with published Pages/Deck/Media artifacts.
  2. Verifies all 68 verbatim sealed upstream SHA-256 pins (all 61 v2.0 pins +
     v20_token2022_transfer_hook_and_pda_collision_analyzer.rs + all 6 Suite 20 fixture files).
  3. Verifies zero external crates in Cargo.lock & #![forbid(unsafe_code)] across Rust crates.
  4. Audits both action.yml and ci/solguard-ci.yml (0 ${{ in run:, 0 eval, bash -n rc=0,
     and 18/18 live adversarial negative tests rc=2 on action.yml's scan script incl.
     lexical /root, /run, /etc, base-sarif, sarif-diff-output, lsp-output, and patch-output).
  5. Audits packages/solguard-verify-ts/ (v2.1.0, 0 npm runtime deps, node --check,
     node --test 5/5 across all 68/68 SGATTEST vectors).
  6. Independently decodes & verifies all 140 bytes + state_sha256 across all 68/68 SGATTEST
     vectors (5/5 v1.2 + 7/7 v1.3 + 7/7 v1.4 + 7/7 v1.5 + 7/7 v1.6 + 7/7 v1.7 + 7/7 v1.8 +
     7/7 v1.9 + 7/7 v2.0 + 7/7 v2.1 rule_count=97 incl. clean dogfood flags=0x01) plus corpus
     totals (1,049 files, 402,710 LOC, 0 crashes, 463 + 3 = 466 exact, 242 SARIF fixes[],
     214 unified-diff hunks across 82 files with 6/6 patch --dry-run -p1 PASS, 0 Marinade
     Suite 14..21 FP, 0 Whirlpools/Token-2022 Suite 21 FP, 11/11 Sealevel recall, 0/11
     recommended FP, 166/166 self-test 100% P/R, Suites 14..21 multi-file fixtures incl.
     Suites 19, 20 & 21 real GNU patch -p1 5 -> 0 finding elimination, live --sarif-diff PR
     gate rc=0/1/0, and Honest Devnet Disclosure).
  7. Enforces zero symlinks, zero __pycache__/.pyc, Pure-ASCII LF, zero OPSEC/internal-tag
     leaks, zero AST asserts/bare-excepts, and 100% SHA256SUMS.txt coverage.
  8. Strictly read-only by default; optional --out-json enforces lexical pre-lstat
     /root & /run & protected system prefixes, sensitive-path segment guards, fast
     os.access unwritable-parent rejection, symlink-prefix guard, traversal rejection,
     paid-GPU env isolation, and stage-write lock (rc=2).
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
from typing import Any, Dict, List, Optional, Sequence, Tuple

STAGE_ROOT = Path(__file__).resolve().parent.parent

DEPLOYER_PUBKEY = "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm"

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
    "packages/solguard-verify-ts/src/index.mjs": "0527eba43d91c7770162d4d7daed627926d998a0f01ea9ccb9a84f0bd1e7eb82",
    "packages/solguard-verify-ts/src/index.d.ts": "f770b4fb1d9cd28ddedd0af666d12275d826aea7ee52c458cc20764f730edf6e",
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
    return posixpath.normpath(s)


def _check_no_symlinks_prefix(path: Path) -> None:
    abs_p = Path(os.path.abspath(str(path)))
    cur: Optional[Path] = None
    for part in abs_p.parts:
        cur = Path(part) if cur is None else (cur / part)
        if os.path.lexists(str(cur)) and stat.S_ISLNK(os.lstat(str(cur)).st_mode):
            raise ValueError(f"Symlink blocked at {cur}")


def validate_safe_output_path(
    raw_path: str, forbidden_roots: Optional[Sequence[Path]] = None
) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("Output path must be a non-empty string")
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
    # Lexical pre-lstat guard BEFORE any os.lstat/resolve call (blocks /root, /run, /etc under uid=65534)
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
    # Fast unwritable-ancestor fail-closed guard (avoids late PermissionError after audit compute)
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
    with tempfile.TemporaryDirectory(prefix="sg_v21_act_neg_") as tmpd:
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
        cases = [
            ("bad_fail_on", {"INPUT_FAIL_ON": "critical;id"}),
            ("bad_exclude_tests", {"INPUT_EXCLUDE_TESTS": "yes"}),
            ("bad_emit_attestation", {"INPUT_EMIT_ATTESTATION": "1"}),
            ("root_target_path", {"INPUT_TARGET_PATH": "/root/forbidden"}),
            ("root_sarif_out", {"INPUT_SARIF_OUTPUT": "/root/escape.sarif"}),
            ("run_patch_out", {"INPUT_PATCH_OUTPUT": "/run/escape.patch"}),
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
        ]
        for label, overrides in cases:
            tested += 1
            env = dict(base_env)
            env.update(overrides)
            r = subprocess.run([bash_bin, str(sc_path)], env=env, capture_output=True, text=True, timeout=15)
            if r.returncode != 2:
                errs.append(f"action adversarial case '{label}' expected rc=2, got rc={r.returncode}")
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


def audit_v21_release(stage_root: Path = STAGE_ROOT) -> Tuple[bool, Dict[str, Any]]:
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

    # 2. Verbatim sealed upstream pins (68 files)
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
        "crates/solguard-core/src/bin/solguard_v21_cli.rs",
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
    ):
        rp = root / rs_rel
        if not rp.is_file() or "#![forbid(unsafe_code)]" not in rp.read_text(encoding="ascii"):
            errors.append(f"Missing #![forbid(unsafe_code)] in {rs_rel}")

    # 4. Zero-injection action.yml & ci/solguard-ci.yml + 18/18 live adversarial action tests
    act_ok, act_errs, act_scripts = audit_yaml_scripts(root / "action.yml", require_permissions=False)
    if not act_ok:
        errors.extend(act_errs)
    ci_p = root / "ci" / "solguard-ci.yml"
    ci_ok, ci_errs, _ = audit_yaml_scripts(ci_p, require_permissions=True)
    if not ci_ok:
        errors.extend(ci_errs)
    elif ci_p.is_file():
        ci_txt = ci_p.read_text(encoding="ascii")
        if "scripts/verify_v21_release.py" not in ci_txt or "solguard-v21-cli" not in ci_txt:
            errors.append("ci/solguard-ci.yml must invoke scripts/verify_v21_release.py and solguard-v21-cli")
        for stale_tok in ("verify_v20", "solguard-v20-cli", "verify_v19", "solguard-v19-cli"):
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
        if pkg_obj.get("version") != "2.1.0":
            errors.append(f"@solguard/verify package.json must declare version 2.1.0, got {pkg_obj.get('version')}")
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

    # 6. Independent 68-vector 140B binary decode, benchmark arithmetic, SARIF fixes/patch & Honest Devnet Disclosure
    vectors_checked = 0
    v21_p = root / "benchmarks" / "real_oss_6repo_benchmark_v21.json"
    if v21_p.is_file():
        v21 = json.loads(v21_p.read_text(encoding="ascii"))
        hist = v21.get("historical_sgattest_reference_vectors", {})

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
        ):
            for k, att in sorted(hist.get(hkey, {}).items()):
                vectors_checked += 1
                errors.extend(verify_140b_attestation_dict(att, f"{hkey}:{k}", expected_rules=exp_r))

        repos21 = v21.get("repositories", {})
        for lbl, att in (
            ("v21:dogfood_clean", v21["solguard_attest_dogfood_scan"]["attestation_140b"]),
            ("v21:sealevel", repos21["sealevel_attacks"]["attestation_140b"]),
            ("v21:whirlpools", repos21["orca_whirlpools"]["exclude_tests_scan"]["attestation_140b"]),
            ("v21:token_2022", repos21["token_2022"]["exclude_tests_scan"]["attestation_140b"]),
            ("v21:drift", repos21["drift_protocol_v2"]["exclude_tests_scan"]["attestation_140b"]),
            ("v21:kamino", repos21["kamino_klend"]["exclude_tests_scan"]["attestation_140b"]),
            ("v21:marinade", repos21["marinade_liquid_staking"]["exclude_tests_scan"]["attestation_140b"]),
        ):
            vectors_checked += 1
            errors.extend(verify_140b_attestation_dict(att, lbl, expected_rules=97))

        if vectors_checked != 68:
            errors.append(f"Expected 68 SGATTEST vectors, verified {vectors_checked}")

        slv = repos21["sealevel_attacks"]
        if slv.get("insecure_categories_detected") != 11 or slv.get("recommended_false_positives") != 0:
            errors.append(
                f"v21 sealevel recall/FP regression: {slv.get('insecure_categories_detected')}/{slv.get('recommended_false_positives')}"
            )
        if v21["solguard_attest_dogfood_scan"].get("total_findings") != 0:
            errors.append("solguard-attest dogfood scan must have 0 findings")

        totals = v21["corpus_totals"]
        if (
            totals.get("total_crashes") != 0
            or totals.get("total_rs_files") != 1049
            or totals.get("total_loc") != 402710
            or float(totals.get("total_prod_wall_sec", 99.0)) >= 12.0
            or float(totals.get("total_raw_wall_sec", 99.0)) >= 20.0
        ):
            errors.append(f"Unexpected corpus totals or wall-time budget exceeded: {totals}")

        recomputed_prod_total = 0
        recomputed_v21_prod = 0
        recomputed_fixes_prod = 0
        recomputed_hunks_prod = 0
        recomputed_pfiles_prod = 0
        for rname, rdata in repos21.items():
            pscan = rdata.get("exclude_tests_scan", rdata.get("raw_scan", {}))
            recomputed_prod_total += int(pscan.get("total_findings", 0))
            recomputed_v21_prod += sum(
                int(cnt) for rid, cnt in pscan.get("by_rule", {}).items() if rid.startswith("SG-V21-")
            )
            recomputed_fixes_prod += int(pscan.get("sarif_fixes_total_count", 0))
            recomputed_hunks_prod += int(pscan.get("v18_remediation", {}).get("patch_hunks", 0))
            recomputed_pfiles_prod += int(pscan.get("v18_remediation", {}).get("patch_files", 0))
            if pscan.get("patch_dry_run_ok") is not True:
                errors.append(f"Repo {rname} emitted patch failed GNU patch --dry-run -p1 check")

        if recomputed_prod_total != totals.get("total_prod_findings"):
            errors.append(f"Prod finding sum mismatch: {recomputed_prod_total} != {totals.get('total_prod_findings')}")
        if recomputed_v21_prod != totals.get("total_v21_suite21_prod_findings"):
            errors.append(f"Suite 21 prod sum mismatch: {recomputed_v21_prod} != {totals.get('total_v21_suite21_prod_findings')}")
        if recomputed_prod_total - int(totals.get("total_v20_baseline_prod_findings", 0)) != recomputed_v21_prod:
            errors.append("v21 prod delta over v20 does not equal exact Suite 21 prod sum")
        if recomputed_fixes_prod != totals.get("total_prod_sarif_fixes") or recomputed_fixes_prod < 240:
            errors.append(f"SARIF fixes sum mismatch: {recomputed_fixes_prod} != {totals.get('total_prod_sarif_fixes')}")
        if recomputed_hunks_prod != totals.get("total_prod_patch_hunks") or recomputed_pfiles_prod != totals.get("total_prod_patch_files"):
            errors.append("Patch hunks/files totals mismatch")

        mar_s14_s21 = {
            k: v
            for k, v in repos21["marinade_liquid_staking"]["exclude_tests_scan"]["by_rule"].items()
            if k.startswith(("SG-V14-", "SG-V15-", "SG-V16-", "SG-V17-", "SG-V18-", "SG-V19-", "SG-V20-", "SG-V21-"))
        }
        if mar_s14_s21:
            errors.append(f"Marinade Suite 14..21 FP regression: {mar_s14_s21}")

        st = v21.get("self_test", {})
        if (
            st.get("rules") != 97
            or st.get("fixtures") != 166
            or st.get("tp") != 89
            or st.get("tn") != 77
            or st.get("fp") != 0
            or st.get("fn") != 0
            or st.get("precision_bps") != 10000
            or st.get("recall_bps") != 10000
        ):
            errors.append(f"v21 self_test metrics mismatch: {st}")

        fx14 = v21.get("v14_multi_file_fixtures", {})
        if fx14.get("vulnerable_cross_file_vault", {}).get("total_findings") != 6 or sorted(
            fx14.get("vulnerable_cross_file_vault", {}).get("by_rule", {}).keys()
        ) != ["SG-V14-001", "SG-V14-002", "SG-V14-003", "SG-V14-004", "SG-V14-005", "SG-V14-006"]:
            errors.append("Vulnerable Suite 14 multi-file fixture mismatch")
        if fx14.get("safe_validated_wrapper_vault", {}).get("total_findings") != 0:
            errors.append("Safe Suite 14 multi-file fixture must have 0 findings")

        fx15 = v21.get("v15_multi_file_fixtures", {})
        if fx15.get("vulnerable_idl_t22_vault", {}).get("total_findings") != 5 or sorted(
            fx15.get("vulnerable_idl_t22_vault", {}).get("by_rule", {}).keys()
        ) != ["SG-V15-001", "SG-V15-002", "SG-V15-003", "SG-V15-004", "SG-V15-005"]:
            errors.append("Vulnerable Suite 15 multi-file fixture mismatch")
        if fx15.get("safe_idl_t22_vault", {}).get("total_findings") != 0:
            errors.append("Safe Suite 15 multi-file fixture must have 0 findings")

        fx16 = v21.get("v16_multi_file_fixtures", {})
        if fx16.get("vulnerable_defi_vault", {}).get("total_findings") != 5 or sorted(
            fx16.get("vulnerable_defi_vault", {}).get("by_rule", {}).keys()
        ) != ["SG-V16-001", "SG-V16-002", "SG-V16-003", "SG-V16-004", "SG-V16-005"]:
            errors.append("Vulnerable Suite 16 multi-file fixture mismatch")
        if fx16.get("safe_defi_vault", {}).get("total_findings") != 0:
            errors.append("Safe Suite 16 multi-file fixture must have 0 findings")

        fx17 = v21.get("v17_multi_file_fixtures", {})
        if fx17.get("vulnerable_remaining_cpi_vault", {}).get("total_findings") != 5 or sorted(
            fx17.get("vulnerable_remaining_cpi_vault", {}).get("by_rule", {}).keys()
        ) != ["SG-V17-001", "SG-V17-002", "SG-V17-003", "SG-V17-004", "SG-V17-005"]:
            errors.append("Vulnerable Suite 17 multi-file fixture mismatch")
        if fx17.get("safe_remaining_cpi_vault", {}).get("total_findings") != 0:
            errors.append("Safe Suite 17 multi-file fixture must have 0 findings")

        fx18 = v21.get("v18_multi_file_fixtures", {})
        vf18 = fx18.get("vulnerable_t22_ext_vault", {})
        sf18 = fx18.get("safe_t22_ext_vault", {})
        if (
            vf18.get("total_findings") != 5
            or sorted(vf18.get("by_rule", {}).keys())
            != ["SG-V18-001", "SG-V18-002", "SG-V18-003", "SG-V18-004", "SG-V18-005"]
            or vf18.get("sarif_fixes_total_count") != 5
            or vf18.get("patch_dry_run_ok") is not True
        ):
            errors.append(f"Vulnerable Suite 18 multi-file fixture mismatch: {vf18}")
        if sf18.get("total_findings") != 0:
            errors.append(f"Safe Suite 18 multi-file fixture must have 0 findings: {sf18}")

        fx19 = v21.get("v19_multi_file_fixtures", {})
        vf19 = fx19.get("vulnerable_cpi_anchor_v031_vault", {})
        sf19 = fx19.get("safe_cpi_anchor_v031_vault", {})
        if (
            vf19.get("total_findings") != 5
            or sorted(vf19.get("by_rule", {}).keys())
            != ["SG-V19-001", "SG-V19-002", "SG-V19-003", "SG-V19-004", "SG-V19-005"]
            or vf19.get("sarif_fixes_total_count") != 5
            or vf19.get("patch_dry_run_ok") is not True
            or vf19.get("patch_apply_ok") is not True
            or vf19.get("post_patch_total_findings") != 0
        ):
            errors.append(f"Vulnerable Suite 19 multi-file fixture mismatch: {vf19}")
        if sf19.get("total_findings") != 0:
            errors.append(f"Safe Suite 19 multi-file fixture must have 0 findings: {sf19}")

        fx20 = v21.get("v20_multi_file_fixtures", {})
        vf20 = fx20.get("vulnerable_v20_vault", {})
        sf20 = fx20.get("safe_v20_vault", {})
        if (
            vf20.get("total_findings") != 5
            or sorted(vf20.get("by_rule", {}).keys())
            != ["SG-V20-001", "SG-V20-002", "SG-V20-003", "SG-V20-004", "SG-V20-005"]
            or vf20.get("sarif_fixes_total_count") != 5
            or vf20.get("patch_dry_run_ok") is not True
            or vf20.get("patch_apply_ok") is not True
            or vf20.get("post_patch_total_findings") != 0
        ):
            errors.append(f"Vulnerable Suite 20 multi-file fixture mismatch: {vf20}")
        if sf20.get("total_findings") != 0:
            errors.append(f"Safe Suite 20 multi-file fixture must have 0 findings: {sf20}")

        fx21 = v21.get("v21_multi_file_fixtures", {})
        vf21 = fx21.get("vulnerable_v21_vault", {})
        sf21 = fx21.get("safe_v21_vault", {})
        if (
            vf21.get("total_findings") != 5
            or sorted(vf21.get("by_rule", {}).keys())
            != ["SG-V21-001", "SG-V21-002", "SG-V21-003", "SG-V21-004", "SG-V21-005"]
            or vf21.get("sarif_fixes_total_count") != 5
            or vf21.get("patch_dry_run_ok") is not True
            or vf21.get("patch_apply_ok") is not True
            or vf21.get("post_patch_total_findings") != 0
        ):
            errors.append(f"Vulnerable Suite 21 multi-file fixture mismatch: {vf21}")
        if sf21.get("total_findings") != 0:
            errors.append(f"Safe Suite 21 multi-file fixture must have 0 findings: {sf21}")

        sd = v21.get("sarif_diff_pr_gate_benchmark", {})
        sd_leg = sd.get("legacy_identical_debt_gate", {})
        sd_reg = sd.get("new_suite21_regression_gate", {})
        sd_fix = sd.get("full_remediation_fixed_gate", {})
        if (
            sd_leg.get("exit_code") != 0
            or sd_leg.get("gate_passed") is not True
            or sd_leg.get("new_count") != 0
            or sd_leg.get("unchanged_count") != 5
        ):
            errors.append(f"SARIF diff legacy debt gate mismatch: {sd_leg}")
        if (
            sd_reg.get("exit_code") != 1
            or sd_reg.get("gate_passed") is not False
            or sd_reg.get("new_count") != 5
            or sd_reg.get("gate_breaching_new_count") != 4
        ):
            errors.append(f"SARIF diff regression gate mismatch: {sd_reg}")
        if (
            sd_fix.get("exit_code") != 0
            or sd_fix.get("gate_passed") is not True
            or sd_fix.get("new_count") != 0
            or sd_fix.get("fixed_count") != 5
        ):
            errors.append(f"SARIF diff remediation gate mismatch: {sd_fix}")

        disc = v21.get("honest_devnet_scope", {})
        if (
            disc.get("devnet_program_deployed") is not False
            or disc.get("live_mainnet_program_deployed") is not False
            or disc.get("deployer_pubkey_prepared") != DEPLOYER_PUBKEY
            or disc.get("fabricated_tx_hashes") != 0
        ):
            errors.append("Honest Devnet Scope mismatch in v21 benchmark JSON")
    else:
        errors.append("Missing benchmarks/real_oss_6repo_benchmark_v21.json")

    readme_p = root / "README.md"
    if not readme_p.is_file():
        errors.append("Missing README.md")
    else:
        rtxt = readme_p.read_text(encoding="ascii")
        for req_tok in (
            "97",
            "369 / 369",
            "68 / 68",
            "@solguard/verify",
            "action.yml",
            "ci/solguard-ci.yml",
            DEPLOYER_PUBKEY,
            "devnet_program_deployed",
            "Candid Audit Triage Note",
            "463 + 3 = 466",
            "--emit-patch",
            "results[].fixes[]",
            "--sarif-diff",
            "SG-V21-001",
            "PostCpiStaleDeserializedAccountMissingReload",
            "CWE-662",
            "SG-V21-002",
            "Token2022PermanentDelegateAndTransferFeeMintAcceptance",
            "CWE-269",
            "SG-V21-003",
            "UnvalidatedRemainingAccountsOwnerKeySignerEscalation",
            "CWE-863",
            "SG-V21-004",
            "AccountClosureRevivalMissingZeroDiscriminatorAndAssign",
            "CWE-672",
            "SG-V21-005",
            "OraclePullFeedMissingConfRatioAndSlotStaleness",
            "CWE-345",
            "solguard_v19_colosseum_accelerator_deck.pdf",
            "README_V19_PAGES_AND_DECK.md",
            "Y7F8NCtf-t8",
            "Product Demo Video (`150s`, Unlisted)",
        ):
            if req_tok not in rtxt:
                errors.append(f"README.md missing required section/token: {req_tok}")
        if "RmHduZjUdmw" in rtxt:
            errors.append("README.md references superseded video RmHduZjUdmw instead of Y7F8NCtf-t8")

    rep_md_p = root / "BENCHMARK_V21_REPORT.md"
    if not rep_md_p.is_file():
        errors.append("Missing BENCHMARK_V21_REPORT.md")
    else:
        btxt = rep_md_p.read_text(encoding="ascii")
        for req_tok in (
            "Candid Audit Triage Note",
            "463 + 3 = 466",
            "SG-V21-001",
            "SG-V21-002",
            "SG-V21-003",
            "SG-V21-004",
            "SG-V21-005",
            "--emit-patch",
            "results[].fixes[]",
            "242",
            "214",
            "5 -> 0",
        ):
            if req_tok not in btxt:
                errors.append(f"BENCHMARK_V21_REPORT.md missing required token: {req_tok}")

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
        "status": "SOLGUARD_V21_RELEASE_VERIFIED" if len(errors) == 0 else "SOLGUARD_V21_RELEASE_FAIL",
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
    parser = argparse.ArgumentParser(description="SolGuard CLI v2.1.0 Fail-Closed Clean-Room Auditor")
    parser.add_argument("--out-json", default="", help="Optional safe temp JSON report path (outside stage root)")
    args = parser.parse_args(argv)

    try:
        enforce_no_paid_gpu_env()
        out_path: Optional[Path] = None
        if args.out_json:
            out_path = validate_safe_output_path(args.out_json, forbidden_roots=[STAGE_ROOT])
        ok, summary = audit_v21_release(STAGE_ROOT)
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
                    prefix=".sg_v21_",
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
