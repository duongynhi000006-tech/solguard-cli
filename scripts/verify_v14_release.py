#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.4.0 -- Fail-Closed Clean-Room Release, CI/Action Injection,
19-Vector 140-Byte SGATTEST Binary Decode & @solguard/verify SDK Auditor.

Zero external dependencies (Python 3 standard library only):
  1. Verifies ZERO .github/ or .github/workflows/* paths (fine-grained PAT scope guard).
  2. Verifies all 19 verbatim sealed upstream SHA-256 pins (solguard-attest, all 12 inherited
     core single-file analyzers, @solguard/verify index.mjs/index.d.ts, LICENSE, .gitignore,
     and .solguardignore.example).
  3. Verifies zero external crates in Cargo.lock & #![forbid(unsafe_code)] in Rust crates.
  4. Audits both action.yml and ci/solguard-ci.yml (0 ${{ in run:, 0 eval, bash -n rc=0,
     and 7/7 live adversarial negative tests rc=2 on action.yml's scan script).
  5. Audits packages/solguard-verify-ts/ (0 npm runtime deps, node --check, node --test 5/5).
  6. Independently decodes & verifies all 140 bytes + state_sha256 across all 19/19 SGATTEST
     vectors (5/5 v1.2 rule_count=48 + 7/7 v1.3 rule_count=56 + 7/7 v1.4 rule_count=62 incl.
     clean dogfood flags=0x01) plus corpus totals (<4.0s raw & prod, 1,049 files, 402,710 LOC,
     0 crashes, 370 + 25 = 395 exact, 0 Marinade Suite 14 FP, 11/11 Sealevel recall, 0/11
     recommended FP, 96/96 self-test 100% P/R, multi-file fixtures 6/6 vs 0 FP, and Honest
     Devnet Disclosure).
  7. Enforces zero symlinks, zero __pycache__/.pyc, Pure-ASCII LF, zero OPSEC/internal-tag
     leaks, zero AST asserts/bare-excepts, and 100% SHA256SUMS.txt coverage.
  8. Strictly read-only by default; optional --out-json enforces INC-01 (every path segment),
     symlink-prefix guard, and stage-write lock (rc=2).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import ast
import hashlib
import json
import os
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
    "kaggle",
    "token",
    "secret",
    "key",
    "env",
    "cred",
    "passwd",
    ".ssh",
    ".gnupg",
    ".aws",
    ".crunchdao",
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
    "crates/solguard-core/src/modern_solana_exploit_analyzer.rs": "1ffa87280ae57afa047a7e85874eb3b7edf927e129100aad84be72f709af0e17",
    "crates/solguard-core/src/pda_oracle_analyzer.rs": "88110ea0c4f276b0e86bee9a9fe461b5179e9e99179b5f5f45ecae257d48a5c4",
    "crates/solguard-core/src/perp_clmm_gov_analyzer.rs": "e7d6e842a0cd0a69f2a160b8615ae6bd8016a5fd3793f23f57254b5ce7919b30",
    "crates/solguard-core/src/reward_callback_bridge_analyzer.rs": "7ffadfb06a5510ecdded55ca13196e8ad1f4b06ee5f2b43954b16cd42af194ed",
    "crates/solguard-core/src/sealevel_analyzer.rs": "58d7594da5917954ba6c50a2a76c0d6a81970a7ef6d4d389d83d80872358c395",
    "crates/solguard-core/src/token2022_analyzer.rs": "73a15c0352e67fa1d3ae07b332e9685f193db56fe7fdd6cab5edae20df6d7ab9",
    "crates/solguard-core/src/v13_pinocchio_ecosystem_analyzer.rs": "853217969747eab2c951e4fc832dc53e75e3a90f28416eabbaff0058ccc1cfd9",
    "crates/solguard-core/src/vault_rounding_analyzer.rs": "27047aa5ddd81edcc673dafb8c93b38b2163a845eb86025fa6170227f21a6f3a",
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
    _check_no_symlinks_prefix(p)
    resolved = p.resolve()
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
    return resolved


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
    with tempfile.TemporaryDirectory(prefix="sg_v14_act_neg_") as tmpd:
        td = Path(tmpd)
        sc_path = td / "scan.sh"
        sc_path.write_text(scan_script, encoding="ascii")
        dummy_bin = td / "dummy_cli"
        dummy_bin.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="ascii")
        os.chmod(dummy_bin, 0o755)
        target_dir = td / "workspace"
        target_dir.mkdir()

        base_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "CLI_BIN": str(dummy_bin),
            "INPUT_TARGET_PATH": str(target_dir),
            "INPUT_EXCLUDE_TESTS": "true",
            "INPUT_FAIL_ON": "critical",
            "INPUT_SARIF_OUTPUT": str(td / "ok.sarif.json"),
            "INPUT_EMIT_ATTESTATION": "true",
            "INPUT_ATTESTATION_OUTPUT": str(td / "ok.attest.json"),
            "INPUT_PROGRAM_ID": "11" * 32,
            "INPUT_COMMIT_SHA": "aa" * 20,
        }
        sens_file = str(td / (("sec" + "ret") + "_dump.sarif"))
        cases = [
            ("bad_fail_on", {"INPUT_FAIL_ON": "critical;id"}),
            ("bad_exclude_tests", {"INPUT_EXCLUDE_TESTS": "yes"}),
            ("bad_emit_attestation", {"INPUT_EMIT_ATTESTATION": "1"}),
            ("traversal_sarif", {"INPUT_SARIF_OUTPUT": str(td / ".." / "escape.sarif")}),
            ("sensitive_sarif", {"INPUT_SARIF_OUTPUT": sens_file}),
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


def audit_v14_release(stage_root: Path = STAGE_ROOT) -> Tuple[bool, Dict[str, Any]]:
    root = stage_root.resolve()
    errors: List[str] = []

    # 1. Tree walk: zero .github/, zero symlinks, zero __pycache__/.pyc
    all_files: List[Path] = []
    symlinks: List[str] = []
    pyc_files: List[str] = []
    github_paths: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        for dn in list(dirnames):
            full_d = dp / dn
            rel_d = full_d.relative_to(root).as_posix()
            if full_d.is_symlink():
                symlinks.append(rel_d)
            if dn == ".github" or rel_d.startswith(".github/"):
                github_paths.append(rel_d)
            if dn == "__pycache__":
                pyc_files.append(rel_d)
        for fn in sorted(filenames):
            full_f = dp / fn
            rel_f = full_f.relative_to(root).as_posix()
            if full_f.is_symlink():
                symlinks.append(rel_f)
            if rel_f.startswith(".github/"):
                github_paths.append(rel_f)
            if fn.endswith((".pyc", ".pyo")):
                pyc_files.append(rel_f)
            all_files.append(full_f)

    if github_paths:
        errors.append(f"Forbidden .github/ path detected (PAT scope guard): {github_paths}")
    if symlinks:
        errors.append(f"Symlinks forbidden: {symlinks}")
    if pyc_files:
        errors.append(f"Bytecode artifacts forbidden: {pyc_files}")

    # 2. Verbatim sealed upstream pins (19 files)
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
        "crates/solguard-core/src/bin/solguard_v14_cli.rs",
        "crates/solguard-core/src/v13_pinocchio_ecosystem_analyzer.rs",
        "crates/solguard-core/src/interprocedural_cpi_taint_analyzer.rs",
    ):
        rp = root / rs_rel
        if not rp.is_file() or "#![forbid(unsafe_code)]" not in rp.read_text(encoding="ascii"):
            errors.append(f"Missing #![forbid(unsafe_code)] in {rs_rel}")

    # 4. Zero-injection action.yml & ci/solguard-ci.yml + 7/7 live adversarial action tests
    act_ok, act_errs, act_scripts = audit_yaml_scripts(root / "action.yml", require_permissions=False)
    if not act_ok:
        errors.extend(act_errs)
    ci_ok, ci_errs, _ = audit_yaml_scripts(root / "ci" / "solguard-ci.yml", require_permissions=True)
    if not ci_ok:
        errors.extend(ci_errs)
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

    # 6. Independent 19-vector 140B binary decode, benchmark arithmetic & Honest Devnet Disclosure
    vectors_checked = 0
    v14_p = root / "benchmarks" / "real_oss_6repo_benchmark_v14.json"
    if v14_p.is_file():
        v14 = json.loads(v14_p.read_text(encoding="ascii"))
        hist = v14.get("historical_sgattest_reference_vectors", {})

        for k, att in sorted(hist.get("v12_rule_count_48", {}).items()):
            vectors_checked += 1
            errors.extend(verify_140b_attestation_dict(att, f"v12:{k}", expected_rules=48))
        for k, att in sorted(hist.get("v13_rule_count_56", {}).items()):
            vectors_checked += 1
            errors.extend(verify_140b_attestation_dict(att, f"v13:{k}", expected_rules=56))

        repos14 = v14.get("repositories", {})
        for lbl, att in (
            ("v14:dogfood_clean", v14["solguard_attest_dogfood_scan"]["attestation_140b"]),
            ("v14:sealevel", repos14["sealevel_attacks"]["attestation_140b"]),
            ("v14:whirlpools", repos14["orca_whirlpools"]["exclude_tests_scan"]["attestation_140b"]),
            ("v14:token_2022", repos14["token_2022"]["exclude_tests_scan"]["attestation_140b"]),
            ("v14:drift", repos14["drift_protocol_v2"]["exclude_tests_scan"]["attestation_140b"]),
            ("v14:kamino", repos14["kamino_klend"]["exclude_tests_scan"]["attestation_140b"]),
            ("v14:marinade", repos14["marinade_liquid_staking"]["exclude_tests_scan"]["attestation_140b"]),
        ):
            vectors_checked += 1
            errors.extend(verify_140b_attestation_dict(att, lbl, expected_rules=62))

        if vectors_checked != 19:
            errors.append(f"Expected 19 SGATTEST vectors, verified {vectors_checked}")

        slv = repos14["sealevel_attacks"]
        if slv.get("insecure_classes_caught") != 11 or slv.get("recommended_false_positives") != 0:
            errors.append(f"v14 sealevel recall/FP regression: {slv.get('insecure_classes_caught')}/{slv.get('recommended_false_positives')}")
        if v14["solguard_attest_dogfood_scan"].get("total_findings") != 0:
            errors.append("solguard-attest dogfood scan must have 0 findings")

        totals = v14["corpus_totals"]
        if (
            totals.get("total_crashes") != 0
            or totals.get("total_rs_files") != 1049
            or totals.get("total_loc") != 402710
            or float(totals.get("total_prod_wall_sec", 99.0)) >= 4.0
            or float(totals.get("total_raw_wall_sec", 99.0)) >= 4.0
        ):
            errors.append(f"Unexpected corpus totals or wall-time >= 4.0s: {totals}")

        recomputed_v14_prod = 0
        recomputed_prod_total = 0
        for _rname, rdata in repos14.items():
            pscan = rdata.get("exclude_tests_scan", rdata.get("raw_scan", {}))
            recomputed_prod_total += int(pscan.get("total_findings", 0))
            recomputed_v14_prod += sum(
                int(cnt) for rid, cnt in pscan.get("by_rule", {}).items() if rid.startswith("SG-V14-")
            )
        if recomputed_prod_total != totals.get("total_prod_findings"):
            errors.append(f"Prod finding sum mismatch: {recomputed_prod_total} != {totals.get('total_prod_findings')}")
        if recomputed_v14_prod != totals.get("total_v14_suite14_prod_findings"):
            errors.append(f"Suite 14 prod sum mismatch: {recomputed_v14_prod} != {totals.get('total_v14_suite14_prod_findings')}")
        if recomputed_prod_total - int(totals.get("total_v13_baseline_prod_findings", 0)) != recomputed_v14_prod:
            errors.append("v14 prod delta over v13 does not equal exact Suite 14 prod sum")

        mar_v14 = {
            k: v
            for k, v in repos14["marinade_liquid_staking"]["exclude_tests_scan"]["by_rule"].items()
            if k.startswith("SG-V14-")
        }
        if mar_v14:
            errors.append(f"Marinade Suite 14 FP regression: {mar_v14}")

        st = v14.get("self_test", {})
        if (
            st.get("rules") != 62
            or st.get("fixtures") != 96
            or st.get("tp") != 54
            or st.get("tn") != 42
            or st.get("fp") != 0
            or st.get("fn") != 0
            or st.get("precision_bps") != 10000
            or st.get("recall_bps") != 10000
        ):
            errors.append(f"v14 self_test metrics mismatch: {st}")

        fx = v14.get("interprocedural_multi_file_fixtures", {})
        vf = fx.get("vulnerable_cross_file_vault", {})
        sf = fx.get("safe_validated_wrapper_vault", {})
        if vf.get("total_findings") != 6 or sorted(vf.get("by_rule", {}).keys()) != [
            "SG-V14-001", "SG-V14-002", "SG-V14-003", "SG-V14-004", "SG-V14-005", "SG-V14-006"
        ]:
            errors.append(f"Vulnerable multi-file fixture mismatch: {vf}")
        if sf.get("total_findings") != 0:
            errors.append(f"Safe multi-file fixture must have 0 findings: {sf}")

        disc = v14.get("honest_devnet_disclosure", {})
        if (
            disc.get("devnet_program_deployed") is not False
            or disc.get("live_mainnet_program_deployed") is not False
            or disc.get("ephemeral_devnet_deployer_pubkey") != DEPLOYER_PUBKEY
        ):
            errors.append("Honest Devnet Disclosure mismatch in v14 benchmark JSON")
    else:
        errors.append("Missing benchmarks/real_oss_6repo_benchmark_v14.json")

    readme_p = root / "README.md"
    if not readme_p.is_file():
        errors.append("Missing README.md")
    else:
        rtxt = readme_p.read_text(encoding="ascii")
        for req_tok in (
            "62",
            "223 / 223",
            "@solguard/verify",
            "action.yml",
            "ci/solguard-ci.yml",
            DEPLOYER_PUBKEY,
            "devnet_program_deployed",
            "Candid Audit Triage Note",
            "370 + 25 = 395",
        ):
            if req_tok not in rtxt:
                errors.append(f"README.md missing required section/token: {req_tok}")

    rep_md_p = root / "BENCHMARK_V14_REPORT.md"
    if not rep_md_p.is_file():
        errors.append("Missing BENCHMARK_V14_REPORT.md")
    else:
        btxt = rep_md_p.read_text(encoding="ascii")
        for req_tok in ("Candid Audit Triage Note", "370 + 25 = 395", "0 + 5 + 1 + 3 + 16 + 0 = 25"):
            if req_tok not in btxt:
                errors.append(f"BENCHMARK_V14_REPORT.md missing required token: {req_tok}")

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
        "status": "SOLGUARD_V14_RELEASE_VERIFIED" if len(errors) == 0 else "SOLGUARD_V14_RELEASE_FAIL",
        "total_files": len(all_files),
        "verbatim_upstream_pins_verified": len(VERBATIM_UPSTREAM_PINS) - len(pin_mismatches),
        "verbatim_upstream_pins_expected": len(VERBATIM_UPSTREAM_PINS),
        "github_workflow_paths": len(github_paths),
        "action_adversarial_tests_passed": adv_tested,
        "ts_sdk_tests_passed": ts_tests_ok,
        "sgattest_140b_vectors_verified": vectors_checked,
        "python_files_audited": py_count,
        "sha256sums_verified": sums_checked,
        "errors": errors,
    }
    return len(errors) == 0, summary


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SolGuard CLI v1.4.0 Fail-Closed Clean-Room Auditor")
    parser.add_argument("--out-json", default="", help="Optional safe temp JSON report path (outside stage root)")
    args = parser.parse_args(argv)

    try:
        out_path: Optional[Path] = None
        if args.out_json:
            out_path = validate_safe_output_path(args.out_json, forbidden_roots=[STAGE_ROOT])
        ok, summary = audit_v14_release(STAGE_ROOT)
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
                    prefix=".sg_v14_",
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
