#!/usr/bin/env python3
"""Offline release & Cargo verification harness for SolGuard CLI v1.2.0 Monorepo.

Verifies:
  1. Bit-exact SHA-256 identity of all 25 verbatim sealed v1.2.0 Rust/benchmark files.
  2. Pure-ASCII, strict LF, zero symlinks, and zero OPSEC/host-path/secret leaks across repo.
  3. Safety invariants: #![forbid(unsafe_code)] in all crate roots, 0 unsafe blocks, 0 external crates.
  4. GitHub Actions SARIF workflow & Honest Devnet Disclosure checks.
  5. SHA256SUMS.txt completeness and bit-exact integrity.
  6. Optional --run-cargo mode (read-only safe via isolated CARGO_TARGET_DIR under TMPDIR):
     - RUSTFLAGS="-D warnings" cargo test --workspace --offline (199/199 PASS)
     - RUSTFLAGS="-D warnings" cargo build --release --bin solguard-v12-cli --offline
     - solguard-v12-cli --version, --rules (48), --self-test (68/68 100% P/R)
     - solguard-v12-cli --scan-dir crates/solguard-attest -> OASIS SARIF v2.1.0 + 140B attestation
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple


SEALED_WEEK2_PINS: Dict[str, str] = {
    ".solguardignore.example": "f021be22e5b34ed86246212114f781c02c05588fcbb35502b2120aca112d65ea",
    "BENCHMARK_V12_REPORT.md": "60a34714d30056caeecc1a5a7c83cfa3450cab885939b35fe202d97b2e4fccfa",
    "Cargo.lock": "74710a8363715b6a40ee8794726e835ed95f6ddf8efd403a0a5564d8ccd20deb",
    "Cargo.toml": "46c7eb598142861757b47a69ddc944429ff706f637c0cba6127da3fcf69e413d",
    "LICENSE": "df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df",
    "crates/solguard-attest/Cargo.toml": "a120f4264643277e3b0348873495e0c6777585be325903809b3fdd44b820a357",
    "crates/solguard-attest/src/lib.rs": "42627d3a88efeda11bde1b3b0e66f6e7b51c874f2bd62a503f33ed7d15a857a7",
    "crates/solguard-core/Cargo.toml": "935cd90492aa07a5c20196dbe7109c2ac18af8a26a06c4ee5ef93b215323d1ea",
    "crates/solguard-core/src/account_lifecycle_analyzer.rs": "00205183ab54088ab1f85c14dc5f59a0867aa9b3010701e6e398ff4f0eaf991c",
    "crates/solguard-core/src/anchor_alt_analyzer.rs": "f516d63a0fe19415522ef92975394a9e4d2497571663d2b3fe7ab37a65555f96",
    "crates/solguard-core/src/bin/solguard_v12_cli.rs": "8cb7c70d3732c3775cf1c9fca39b0cc4e47b0d25cd13851c596101bdb7fb8ce7",
    "crates/solguard-core/src/cpi_privilege_analyzer.rs": "58b6ee57137c8f82c08b34b30fa5eb3e2c2baa2f396bf40f3708c71a48317121",
    "crates/solguard-core/src/flash_loan_analyzer.rs": "7f3db139f8ecbf3bb0853c528be0eceadb00987ad3bae031978402be4a71dca5",
    "crates/solguard-core/src/lib.rs": "ac8d5cfe88a2f0f38e17e8aad7763bbad5323d2fc8b20bb1d5190ffb1e1fce9a",
    "crates/solguard-core/src/modern_solana_exploit_analyzer.rs": "1ffa87280ae57afa047a7e85874eb3b7edf927e129100aad84be72f709af0e17",
    "crates/solguard-core/src/pda_oracle_analyzer.rs": "88110ea0c4f276b0e86bee9a9fe461b5179e9e99179b5f5f45ecae257d48a5c4",
    "crates/solguard-core/src/perp_clmm_gov_analyzer.rs": "e7d6e842a0cd0a69f2a160b8615ae6bd8016a5fd3793f23f57254b5ce7919b30",
    "crates/solguard-core/src/reward_callback_bridge_analyzer.rs": "7ffadfb06a5510ecdded55ca13196e8ad1f4b06ee5f2b43954b16cd42af194ed",
    "crates/solguard-core/src/sarif_benchmark.rs": "0e57be6b85fe9290409f1ad65188631266ded4d9186ea24d5ab475f963f76aa5",
    "crates/solguard-core/src/sealevel_analyzer.rs": "58d7594da5917954ba6c50a2a76c0d6a81970a7ef6d4d389d83d80872358c395",
    "crates/solguard-core/src/solana_ir.rs": "a81f8026a66502a8c9d493b54c0cf996dea979195f1d1cd09feb7dbe9a20a21e",
    "crates/solguard-core/src/token2022_analyzer.rs": "73a15c0352e67fa1d3ae07b332e9685f193db56fe7fdd6cab5edae20df6d7ab9",
    "crates/solguard-core/src/vault_rounding_analyzer.rs": "27047aa5ddd81edcc673dafb8c93b38b2163a845eb86025fa6170227f21a6f3a",
    "crates/solguard-core/src/workspace_scanner.rs": "06c8d1f57640983b99115503415ed5cc9b33f6240321982c653705734b76b894",
    "real_oss_benchmark_v12.json": "91bbe06eb09f5d91864c728bb6d1f63fac4f725b44716cf936aeb2cde6ba8866",
}

SENSITIVE_PATH_TOKENS: Tuple[str, ...] = (
    "kaggle",
    "token",
    "secret",
    "key",
    "env",
    "cred",
    "passwd",
)

OPSEC_FORBIDDEN_RE = re.compile(
    r"(?:(?:^|[^a-zA-Z])[CDE]:\\|/opt/[a-z0-9_]+|/root/|/home/[a-z0-9_]+|ghp_[A-Za-z0-9]+|AIza[0-9A-Za-z_-]{20,}|gio VN|CHUA NOP)",
    re.IGNORECASE,
)

EXPECTED_SELF_TEST_SARIF_SHA = "4b348afa4304d4411557fd335af2d7af530ac68cd1c1374de34d6ebc9ea07346"
EXPECTED_DEPLOYER_PUBKEY = "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def validate_safe_out_json(raw_path: str) -> Path:
    if not raw_path or "\x00" in raw_path:
        raise ValueError("Invalid --out-json path")
    lower = raw_path.lower()
    for tok in SENSITIVE_PATH_TOKENS:
        if tok in lower:
            raise ValueError(f"Refusing sensitive --out-json path matching '{tok}'")
    p = Path(raw_path)
    if ".." in p.parts:
        raise ValueError("Refusing parent traversal in --out-json path")
    if p.exists() and p.is_symlink():
        raise ValueError("Refusing symlink target for --out-json")
    return p


def iter_repo_files(repo_dir: Path) -> List[Path]:
    found: List[Path] = []
    for root, dirs, files in os.walk(repo_dir):
        dirs.sort()
        for d in list(dirs):
            dp = Path(root) / d
            if dp.is_symlink():
                found.append(dp)
                dirs.remove(d)
        for f in sorted(files):
            found.append(Path(root) / f)
    return sorted(found, key=lambda p: p.relative_to(repo_dir).as_posix())


def check_sealed_pins(repo_dir: Path) -> List[str]:
    errors: List[str] = []
    for rel, expected in sorted(SEALED_WEEK2_PINS.items()):
        fp = repo_dir / rel
        if not fp.is_file() or fp.is_symlink():
            errors.append(f"Missing or symlinked sealed v1.2 pin: {rel}")
            continue
        actual = sha256_file(fp)
        if actual != expected:
            errors.append(f"Sealed v1.2 pin mismatch for {rel}: {actual} != {expected}")
    return errors


def check_hygiene(repo_dir: Path) -> Tuple[List[str], int]:
    errors: List[str] = []
    checked = 0
    self_rel = Path(__file__).resolve().relative_to(repo_dir).as_posix()
    for path in iter_repo_files(repo_dir):
        rel = path.relative_to(repo_dir).as_posix()
        if path.is_symlink():
            errors.append(f"Forbidden symlink: {rel}")
            continue
        if not path.is_file():
            errors.append(f"Unexpected non-file entry: {rel}")
            continue
        checked += 1
        raw = path.read_bytes()
        if b"\r" in raw:
            errors.append(f"CRLF detected in {rel}")
        non_ascii = [b for b in raw if b > 127]
        if non_ascii:
            errors.append(f"Non-ASCII byte(s) ({len(non_ascii)}) in {rel}")
        if rel != self_rel:
            text = raw.decode("ascii", errors="ignore")
            hit = OPSEC_FORBIDDEN_RE.search(text)
            if hit:
                errors.append(f"OPSEC pattern match in {rel}: {hit.group(0)}")
    return errors, checked


def check_rust_and_release_invariants(repo_dir: Path) -> List[str]:
    errors: List[str] = []
    for root_rs in (
        "crates/solguard-attest/src/lib.rs",
        "crates/solguard-core/src/lib.rs",
        "crates/solguard-core/src/bin/solguard_v12_cli.rs",
    ):
        fp = repo_dir / root_rs
        if not fp.is_file():
            errors.append(f"Missing crate root: {root_rs}")
            continue
        src = fp.read_text(encoding="ascii")
        if "#![forbid(unsafe_code)]" not in src:
            errors.append(f"Missing #![forbid(unsafe_code)] in {root_rs}")

    lock_path = repo_dir / "Cargo.lock"
    if lock_path.is_file():
        pkgs = re.findall(r'^name\s*=\s*"([^"]+)"', lock_path.read_text(encoding="ascii"), re.M)
        if sorted(pkgs) != ["solguard-attest", "solguard-core"]:
            errors.append(f"Unexpected Cargo.lock packages (expected 0 external crates): {pkgs}")
    else:
        errors.append("Missing Cargo.lock")

    wf_path = repo_dir / ".github/workflows/solguard-sarif.yml"
    if not wf_path.is_file():
        errors.append("Missing .github/workflows/solguard-sarif.yml")
    else:
        wf = wf_path.read_text(encoding="ascii")
        for tok in (
            'RUSTFLAGS: "-D warnings"',
            "cargo test --workspace --offline",
            "cargo build --release --bin solguard-v12-cli --offline",
            "--self-test",
            "--scan-dir crates/solguard-attest",
            "github/codeql-action/upload-sarif@v3",
            "security-events: write",
        ):
            if tok not in wf:
                errors.append(f"Workflow missing required token: {tok}")

    readme_path = repo_dir / "README_MONOREPO.md"
    if not readme_path.is_file():
        errors.append("Missing README_MONOREPO.md")
    else:
        rm = readme_path.read_text(encoding="ascii")
        for tok in (
            "https://duongynhi000006-tech.github.io/solguard-cli/",
            "https://github.com/duongynhi000006-tech/solguard-cli",
            "devnet_program_deployed",
            EXPECTED_DEPLOYER_PUBKEY,
            "199/199",
            "solguard-v12-cli",
        ):
            if tok not in rm:
                errors.append(f"README_MONOREPO.md missing required token: {tok}")

    return errors


def check_sha256sums(repo_dir: Path) -> Tuple[List[str], int]:
    sums_path = repo_dir / "SHA256SUMS.txt"
    if not sums_path.is_file():
        return [], 0
    errors: List[str] = []
    listed: Dict[str, str] = {}
    for idx, line in enumerate(sums_path.read_text(encoding="ascii").splitlines(), start=1):
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            errors.append(f"Malformed SHA256SUMS.txt line {idx}")
            continue
        digest, rel = parts
        if rel in listed:
            errors.append(f"Duplicate SHA256SUMS.txt entry: {rel}")
            continue
        listed[rel] = digest
        fp = repo_dir / rel
        if not fp.is_file():
            errors.append(f"Missing file in SHA256SUMS.txt: {rel}")
            continue
        actual = sha256_file(fp)
        if actual != digest:
            errors.append(f"SHA256 mismatch for {rel}: {actual} != {digest}")

    actual_files = {
        p.relative_to(repo_dir).as_posix()
        for p in iter_repo_files(repo_dir)
        if p.is_file() and p.relative_to(repo_dir).as_posix() != "SHA256SUMS.txt"
    }
    unlisted = sorted(actual_files - set(listed.keys()))
    if unlisted:
        errors.append(f"Unlisted files not in SHA256SUMS.txt: {', '.join(unlisted)}")
    return errors, len(listed)


def run_cargo_checks(repo_dir: Path) -> Tuple[List[str], Dict[str, object]]:
    errors: List[str] = []
    report: Dict[str, object] = {}
    cargo_bin = shutil.which("cargo")
    if not cargo_bin:
        return ["cargo binary not found on PATH"], report
    report["cargo_bin"] = cargo_bin

    with tempfile.TemporaryDirectory(prefix="solguard_v12_cargo_") as tmp_root:
        target_dir = Path(tmp_root) / "target"
        out_dir = Path(tmp_root) / "out"
        target_dir.mkdir(mode=0o700)
        out_dir.mkdir(mode=0o700)

        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(target_dir)
        env["RUSTFLAGS"] = "-D warnings"
        env["CARGO_BUILD_JOBS"] = "1"
        env["OMP_NUM_THREADS"] = "1"

        # 1. cargo test --workspace --offline
        p_test = subprocess.run(
            [cargo_bin, "test", "--workspace", "--offline"],
            cwd=repo_dir,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        test_out = (p_test.stdout or "") + "\n" + (p_test.stderr or "")
        if p_test.returncode != 0:
            errors.append(f"cargo test failed (rc={p_test.returncode}): {test_out.strip()[:600]}")
            return errors, report

        passed_total = 0
        failed_total = 0
        for m in re.finditer(r"test result:\s*ok\.\s*(\d+)\s*passed;\s*(\d+)\s*failed", test_out):
            passed_total += int(m.group(1))
            failed_total += int(m.group(2))
        report["cargo_tests_passed"] = passed_total
        report["cargo_tests_failed"] = failed_total
        if failed_total != 0 or passed_total != 199:
            errors.append(f"Expected 199 passed / 0 failed, got {passed_total} passed / {failed_total} failed")

        # 2. cargo build --release --bin solguard-v12-cli --offline
        p_build = subprocess.run(
            [cargo_bin, "build", "--release", "--bin", "solguard-v12-cli", "--offline"],
            cwd=repo_dir,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if p_build.returncode != 0:
            build_out = (p_build.stdout or "") + "\n" + (p_build.stderr or "")
            errors.append(f"cargo release build failed: {build_out.strip()[:600]}")
            return errors, report

        cli_bin = target_dir / "release" / "solguard-v12-cli"
        if not cli_bin.is_file():
            errors.append("Missing compiled release binary solguard-v12-cli")
            return errors, report

        # 3. --version & --rules (48)
        p_ver = subprocess.run([str(cli_bin), "--version"], capture_output=True, text=True, check=False)
        ver_str = (p_ver.stdout or "").strip()
        report["cli_version"] = ver_str
        if p_ver.returncode != 0 or "solguard-v12-cli 1.2.0 (48 rules)" not in ver_str:
            errors.append(f"Unexpected --version output: {ver_str}")

        p_rules = subprocess.run([str(cli_bin), "--rules"], capture_output=True, text=True, check=False)
        rule_lines = [ln for ln in (p_rules.stdout or "").splitlines() if ln.strip()]
        report["cli_rules_count"] = len(rule_lines)
        if p_rules.returncode != 0 or len(rule_lines) != 48:
            errors.append(f"Expected 48 rules from --rules, got {len(rule_lines)}")

        # 4. --self-test (68/68 100% P/R)
        p_st = subprocess.run([str(cli_bin), "--self-test"], capture_output=True, text=True, check=False)
        if p_st.returncode != 0:
            errors.append(f"--self-test failed (rc={p_st.returncode})")
        else:
            st_obj = json.loads(p_st.stdout)
            report["self_test"] = st_obj
            if (
                not st_obj.get("ok")
                or st_obj.get("fixtures") != 68
                or st_obj.get("fp") != 0
                or st_obj.get("fn") != 0
                or st_obj.get("precision_bps") != 10000
                or st_obj.get("recall_bps") != 10000
                or st_obj.get("sarif_sha256") != EXPECTED_SELF_TEST_SARIF_SHA
            ):
                errors.append(f"--self-test metrics mismatch: {st_obj}")

        # 5. Dogfood self-scan of crates/solguard-attest -> SARIF v2.1.0 + 140B attestation
        sarif_path = out_dir / "solguard.sarif.json"
        attest_path = out_dir / "solguard.attest.json"
        p_scan = subprocess.run(
            [
                str(cli_bin),
                "--scan-dir",
                str(repo_dir / "crates" / "solguard-attest"),
                "--exclude-tests",
                "--sarif-out",
                str(sarif_path),
                "--attest-out",
                str(attest_path),
                "--program-id",
                "0" * 64,
                "--commit-sha",
                "24555d044802db4022112a94d6d70e74291a4b6d",
                "--fail-on",
                "critical",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if p_scan.returncode != 0:
            errors.append(f"Self-scan failed (rc={p_scan.returncode}): {(p_scan.stderr or '')[:300]}")
        else:
            sarif_obj = json.loads(sarif_path.read_text(encoding="utf-8"))
            att_obj = json.loads(attest_path.read_text(encoding="utf-8"))
            runs = sarif_obj.get("runs", [])
            rules_n = len(runs[0]["tool"]["driver"]["rules"]) if runs else 0
            results_n = len(runs[0]["results"]) if runs else -1
            raw_hex = str(att_obj.get("raw_140b_hex", ""))
            computed_state_sha = hashlib.sha256(bytes.fromhex(raw_hex)).hexdigest() if len(raw_hex) == 280 else ""
            report["dogfood_self_scan"] = {
                "sarif_version": sarif_obj.get("version"),
                "sarif_rules": rules_n,
                "sarif_results": results_n,
                "layout_bytes": att_obj.get("layout_bytes"),
                "discriminator": att_obj.get("discriminator"),
                "clean_critical_gate_passed": att_obj.get("clean_critical_gate_passed"),
                "state_sha256_verified": computed_state_sha == att_obj.get("state_sha256"),
            }
            if (
                sarif_obj.get("version") != "2.1.0"
                or rules_n != 48
                or results_n != 0
                or att_obj.get("layout_bytes") != 140
                or att_obj.get("discriminator") != "SGATTEST"
                or not att_obj.get("clean_critical_gate_passed")
                or computed_state_sha != att_obj.get("state_sha256")
            ):
                errors.append(f"Dogfood self-scan SARIF/attestation check failed: {report['dogfood_self_scan']}")

    return errors, report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify SolGuard CLI v1.2.0 Monorepo Release")
    parser.add_argument(
        "--repo-dir",
        default=str(Path(__file__).resolve().parent.parent),
        help="Path to colosseum_solguard_v12_github_release_stage root",
    )
    parser.add_argument(
        "--run-cargo",
        action="store_true",
        help="Run offline cargo test (199/199), release build, self-test, and SARIF self-scan in isolated TMPDIR",
    )
    parser.add_argument(
        "--out-json",
        default=None,
        help="Optional safe path to write JSON verification report",
    )
    args = parser.parse_args(argv)

    repo_dir = Path(args.repo_dir).resolve()
    if not repo_dir.is_dir():
        print(json.dumps({"ok": False, "errors": [f"Not a directory: {repo_dir}"]}, indent=2))
        return 2

    out_path: Optional[Path] = None
    if args.out_json is not None:
        try:
            out_path = validate_safe_out_json(args.out_json)
        except ValueError as exc:
            print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2))
            return 2

    all_errors: List[str] = []
    all_errors.extend(check_sealed_pins(repo_dir))
    hygiene_errs, files_checked = check_hygiene(repo_dir)
    all_errors.extend(hygiene_errs)
    all_errors.extend(check_rust_and_release_invariants(repo_dir))
    sum_errs, sums_verified = check_sha256sums(repo_dir)
    all_errors.extend(sum_errs)

    cargo_report: Dict[str, object] = {}
    if args.run_cargo:
        c_errs, cargo_report = run_cargo_checks(repo_dir)
        all_errors.extend(c_errs)

    result = {
        "schema": "solguard.v12.monorepo_release_verification",
        "ok": len(all_errors) == 0,
        "sealed_week2_pins_verified": len(SEALED_WEEK2_PINS),
        "files_hygiene_checked": files_checked,
        "sha256sums_verified": sums_verified,
        "cargo_executed": bool(args.run_cargo),
        "cargo": cargo_report,
        "errors": all_errors,
    }

    serialized = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(serialized, encoding="ascii")
    sys.stdout.write(serialized)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
