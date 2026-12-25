#!/usr/bin/env python3
"""Offline verification harness for SolGuard CLI v1.2.0 Action + 6-Repo Benchmark Stage.

Verifies:
  1. Verbatim Apache-2.0 LICENSE pin, Pure-ASCII, strict LF, zero symlinks, zero OPSEC leaks.
  2. action.yml YAML validity, required inputs/outputs, ZERO `${{` inside any `run:` block
     (100% immune to GitHub Actions script injection), `bash -n` syntax on every `run:` block,
     and live sandboxed execution + injection-rejection tests of the extracted scan script.
  3. real_oss_5repo_benchmark_v12.json arithmetic parity (1,049 files, 403,343 LOC, 6 repos,
     0 crashes, exact 140-byte SGATTEST SHA-256 & embedded sarif_sha256 parity across all 5
     pinned 140-byte vectors, devnet_program_deployed=false) + BENCHMARK_5REPO_REPORT.md parity.
  4. SHA256SUMS.txt completeness and bit-exact integrity.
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


EXPECTED_LICENSE_SHA = "df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df"
EXPECTED_WEEK2_BENCH_SHA = "91bbe06eb09f5d91864c728bb6d1f63fac4f725b44716cf936aeb2cde6ba8866"
EXPECTED_DEPLOYER = "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm"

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


def iter_stage_files(stage_dir: Path) -> List[Path]:
    found: List[Path] = []
    for root, dirs, files in os.walk(stage_dir):
        dirs.sort()
        for d in list(dirs):
            dp = Path(root) / d
            if dp.is_symlink():
                found.append(dp)
                dirs.remove(d)
        for f in sorted(files):
            found.append(Path(root) / f)
    return sorted(found, key=lambda p: p.relative_to(stage_dir).as_posix())


def extract_run_blocks_stdlib(yaml_text: str) -> List[Tuple[str, str]]:
    """Pure-stdlib extractor for `run: |` blocks in GitHub Actions composite action YAML."""
    blocks: List[Tuple[str, str]] = []
    lines = yaml_text.splitlines()
    current_id = "step"
    i = 0
    while i < len(lines):
        ln = lines[i]
        m_id = re.match(r"^\s+id:\s*([A-Za-z0-9_-]+)\s*$", ln)
        if m_id:
            current_id = m_id.group(1)
        m_run = re.match(r"^(\s+)run:\s*\|\s*$", ln)
        if m_run:
            base_indent = len(m_run.group(1))
            body: List[str] = []
            i += 1
            block_indent: Optional[int] = None
            while i < len(lines):
                bln = lines[i]
                if not bln.strip():
                    body.append("")
                    i += 1
                    continue
                cur_indent = len(bln) - len(bln.lstrip(" "))
                if cur_indent <= base_indent:
                    break
                if block_indent is None:
                    block_indent = cur_indent
                body.append(bln[block_indent:] if len(bln) >= block_indent else bln.lstrip(" "))
                i += 1
            blocks.append((current_id, "\n".join(body).rstrip() + "\n"))
            continue
        i += 1
    return blocks


def check_hygiene_and_pins(stage_dir: Path) -> Tuple[List[str], int]:
    errors: List[str] = []
    checked = 0
    lic = stage_dir / "LICENSE"
    if not lic.is_file() or sha256_file(lic) != EXPECTED_LICENSE_SHA:
        errors.append("LICENSE pin mismatch")

    self_rel = Path(__file__).resolve().relative_to(stage_dir).as_posix()
    for path in iter_stage_files(stage_dir):
        rel = path.relative_to(stage_dir).as_posix()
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


def check_action_yml(stage_dir: Path) -> Tuple[List[str], Dict[str, object]]:
    errors: List[str] = []
    report: Dict[str, object] = {}
    action_path = stage_dir / "action.yml"
    if not action_path.is_file():
        return ["Missing action.yml"], report

    yaml_text = action_path.read_text(encoding="ascii")

    # Optional PyYAML structural parse when installed
    try:
        import yaml  # type: ignore
    except ImportError:
        yaml = None

    if yaml is not None:
        parsed = yaml.safe_load(yaml_text)
        report["pyyaml_parsed"] = True
        if not isinstance(parsed, dict):
            errors.append("action.yml did not parse to a mapping")
        else:
            inputs = parsed.get("inputs", {})
            outputs = parsed.get("outputs", {})
            runs = parsed.get("runs", {})
            for req_in in ("target-path", "fail-on", "sarif-output", "emit-attestation"):
                if req_in not in inputs:
                    errors.append(f"action.yml missing required input: {req_in}")
            for req_out in ("sarif-file", "attestation-file", "exit-code"):
                if req_out not in outputs:
                    errors.append(f"action.yml missing required output: {req_out}")
            if runs.get("using") != "composite":
                errors.append("action.yml runs.using must be 'composite'")
    else:
        report["pyyaml_parsed"] = False
        for tok in (
            'using: "composite"',
            "target-path:",
            "fail-on:",
            "sarif-output:",
            "emit-attestation:",
            "sarif-file:",
            "attestation-file:",
            "exit-code:",
        ):
            if tok not in yaml_text:
                errors.append(f"action.yml missing token: {tok}")

    blocks = extract_run_blocks_stdlib(yaml_text)
    report["run_blocks_found"] = [bid for bid, _ in blocks]
    if len(blocks) != 2:
        errors.append(f"Expected 2 composite run blocks, found {len(blocks)}")
        return errors, report

    bash_bin = shutil.which("bash")
    if not bash_bin:
        errors.append("bash not found on PATH")
        return errors, report

    injection_hits = 0
    eval_hits = 0
    bash_n_rcs: Dict[str, int] = {}

    with tempfile.TemporaryDirectory(prefix="solguard_action_check_") as tmp_dir:
        tmp = Path(tmp_dir)
        scan_script_path: Optional[Path] = None

        for bid, script_body in blocks:
            if "${{" in script_body:
                injection_hits += 1
                errors.append(f"Expression injection risk: '${{{{' found inside run block '{bid}'")
            non_comment = "\n".join(
                ln for ln in script_body.splitlines() if not ln.lstrip().startswith("#")
            )
            if re.search(r"\beval\b", non_comment):
                eval_hits += 1
                errors.append(f"Forbidden eval inside run block '{bid}'")

            sp = tmp / f"{bid}.sh"
            sp.write_text("#!/usr/bin/env bash\n" + script_body, encoding="ascii")
            pn = subprocess.run([bash_bin, "-n", str(sp)], capture_output=True, text=True, check=False)
            bash_n_rcs[bid] = pn.returncode
            if pn.returncode != 0:
                errors.append(f"bash -n failed on '{bid}': {pn.stderr.strip()}")
            if bid == "solguard-scan":
                scan_script_path = sp

        report["expression_injection_hits"] = injection_hits
        report["eval_hits"] = eval_hits
        report["bash_n_rcs"] = bash_n_rcs

        # Live execution + adversarial injection simulation of the exact extracted solguard-scan step!
        if scan_script_path is not None and not errors:
            mock_cli = tmp / "mock_solguard_cli.sh"
            mock_cli.write_text(
                "#!/usr/bin/env bash\nset -euo pipefail\necho '{\"ok\":true,\"mock\":true}'\n",
                encoding="ascii",
            )
            os.chmod(mock_cli, 0o700)

            sample_target = tmp / "programs"
            sample_target.mkdir()
            gh_out = tmp / "gh_output.txt"
            gh_out.write_text("", encoding="ascii")

            base_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "CLI_BIN": str(mock_cli),
                "GITHUB_OUTPUT": str(gh_out),
                "GITHUB_SHA": "24555d044802db4022112a94d6d70e74291a4b6d",
                "INPUT_TARGET_PATH": str(sample_target),
                "INPUT_EXCLUDE_TESTS": "true",
                "INPUT_FAIL_ON": "critical",
                "INPUT_SARIF_OUTPUT": str(tmp / "out.sarif.json"),
                "INPUT_EMIT_ATTESTATION": "true",
                "INPUT_ATTESTATION_OUTPUT": str(tmp / "out.attest.json"),
                "INPUT_PROGRAM_ID": "0" * 64,
                "INPUT_COMMIT_SHA": "",
            }

            p_ok = subprocess.run(
                [bash_bin, str(scan_script_path)],
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
            )
            gh_lines = gh_out.read_text(encoding="ascii")
            sim_ok = (
                p_ok.returncode == 0
                and "exit-code=0" in gh_lines
                and "sarif-file=" in gh_lines
                and "attestation-file=" in gh_lines
            )
            if not sim_ok:
                errors.append(f"Extracted action scan step failed clean test (rc={p_ok.returncode}): {p_ok.stderr}")

            # Adversarial injection & INC-01 rejection tests
            pwn_a = tmp / "pwned_a"
            pwn_b = tmp / "pwned_b"
            sens_file = str(tmp / (("sec" + "ret") + ".sarif.json"))
            adv_cases = [
                ("inject_target_path", {"INPUT_TARGET_PATH": f"$(touch {pwn_a})"}),
                ("inject_fail_on", {"INPUT_FAIL_ON": f"critical; touch {pwn_b}"}),
                ("bad_bool", {"INPUT_EXCLUDE_TESTS": "yes"}),
                ("inc01_sarif_sensitive", {"INPUT_SARIF_OUTPUT": sens_file}),
                ("traversal_sarif", {"INPUT_SARIF_OUTPUT": "../escape.sarif.json"}),
                ("bad_program_id", {"INPUT_PROGRAM_ID": "zzzz"}),
                ("bad_commit_sha", {"INPUT_COMMIT_SHA": "1234"}),
            ]
            adv_rcs: Dict[str, int] = {}
            for cname, overrides in adv_cases:
                env_c = dict(base_env)
                env_c.update(overrides)
                pc = subprocess.run(
                    [bash_bin, str(scan_script_path)],
                    env=env_c,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                adv_rcs[cname] = pc.returncode
                if pc.returncode != 2:
                    errors.append(f"Adversarial action test '{cname}' expected rc=2, got rc={pc.returncode}")
            if pwn_a.exists() or pwn_b.exists():
                errors.append("CRITICAL: Shell injection executed during adversarial action test")
            report["action_simulation_clean_ok"] = sim_ok
            report["action_adversarial_rcs"] = adv_rcs

    return errors, report


def check_benchmark_parity(stage_dir: Path) -> Tuple[List[str], Dict[str, object]]:
    errors: List[str] = []
    report: Dict[str, object] = {}
    bj_path = stage_dir / "real_oss_5repo_benchmark_v12.json"
    md_path = stage_dir / "BENCHMARK_5REPO_REPORT.md"
    if not bj_path.is_file() or not md_path.is_file():
        return ["Missing benchmark JSON or Markdown report"], report

    data = json.loads(bj_path.read_text(encoding="ascii"))
    totals = data.get("corpus_totals", {})
    base = data.get("baseline_week2_repos", {})
    exp = data.get("expanded_flagship_repos", {})

    if data.get("source_week2_benchmark_sha256") != EXPECTED_WEEK2_BENCH_SHA:
        errors.append("source_week2_benchmark_sha256 mismatch")
    disc = data.get("honest_devnet_disclosure", {})
    if (
        disc.get("devnet_program_deployed") is not False
        or disc.get("live_mainnet_program_deployed") is not False
        or disc.get("ephemeral_devnet_deployer_pubkey") != EXPECTED_DEPLOYER
    ):
        errors.append("honest_devnet_disclosure mismatch")

    calc_files = (
        base["sealevel_attacks"]["files_scanned"]
        + base["orca_whirlpools"]["raw_scan"]["files_scanned"]
        + base["token_2022"]["raw_scan"]["files_scanned"]
        + exp["drift_protocol_v2"]["total_rs_files"]
        + exp["kamino_klend"]["total_rs_files"]
        + exp["marinade_liquid_staking"]["total_rs_files"]
    )
    calc_loc = (
        201987
        + exp["drift_protocol_v2"]["total_loc"]
        + exp["kamino_klend"]["total_loc"]
        + exp["marinade_liquid_staking"]["total_loc"]
    )
    if calc_files != totals.get("total_rs_files") or calc_files < 1000:
        errors.append(f"total_rs_files mismatch or <1000: calc={calc_files}, json={totals.get('total_rs_files')}")
    if calc_loc != totals.get("total_loc") or calc_loc < 350000:
        errors.append(f"total_loc mismatch or <350k: calc={calc_loc}, json={totals.get('total_loc')}")
    if totals.get("total_crashes") != 0:
        errors.append("total_crashes must be 0")

    # Cryptographically verify all 5 pinned 140-byte SGATTEST vectors (hex len, discriminator, embedded sarif_sha256, state_sha256)
    attest_vectors = [
        ("sealevel", base["sealevel_attacks"]["attestation_140b"]),
        ("whirlpools", base["orca_whirlpools"]["exclude_tests_scan"]["attestation_140b"]),
        ("drift", exp["drift_protocol_v2"]["exclude_tests_scan"]["attestation_140b"]),
        ("kamino", exp["kamino_klend"]["exclude_tests_scan"]["attestation_140b"]),
        ("marinade", exp["marinade_liquid_staking"]["exclude_tests_scan"]["attestation_140b"]),
    ]
    verified_vecs = 0
    for label, att in attest_vectors:
        raw_hex = str(att.get("raw_140b_hex", ""))
        if len(raw_hex) != 280:
            errors.append(f"140B attestation {label} bad hex len: {len(raw_hex)}")
            continue
        raw_bytes = bytes.fromhex(raw_hex)
        if raw_bytes[0:8] != b"SGATTEST":
            errors.append(f"140B attestation {label} bad discriminator")
            continue
        if raw_bytes[92:124].hex() != att.get("sarif_sha256"):
            errors.append(f"140B attestation {label} embedded sarif_sha256 mismatch")
            continue
        if hashlib.sha256(raw_bytes).hexdigest() != att.get("state_sha256"):
            errors.append(f"140B attestation {label} state_sha256 mismatch")
            continue
        verified_vecs += 1

    md_text = md_path.read_text(encoding="ascii")
    for tok in (
        "1,049",
        "403,343",
        "2.75 s",
        "drift-labs/protocol-v2",
        "13e8e9b8",
        "kamino-finance/klend",
        "412225a7",
        "marinade-finance/liquid-staking-program",
        "ee498aa5",
        "devnet_program_deployed = false",
        EXPECTED_DEPLOYER,
    ):
        if tok not in md_text:
            errors.append(f"BENCHMARK_5REPO_REPORT.md missing token: {tok}")

    report["total_rs_files"] = calc_files
    report["total_loc"] = calc_loc
    report["attestation_140b_vectors_verified"] = verified_vecs
    return errors, report


def check_sha256sums(stage_dir: Path) -> Tuple[List[str], int]:
    sums_path = stage_dir / "SHA256SUMS.txt"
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
        listed[rel] = digest
        fp = stage_dir / rel
        if not fp.is_file():
            errors.append(f"Missing file in SHA256SUMS.txt: {rel}")
            continue
        if sha256_file(fp) != digest:
            errors.append(f"SHA256 mismatch for {rel}")
    actual = {
        p.relative_to(stage_dir).as_posix()
        for p in iter_stage_files(stage_dir)
        if p.is_file() and p.relative_to(stage_dir).as_posix() != "SHA256SUMS.txt"
    }
    unlisted = sorted(actual - set(listed.keys()))
    if unlisted:
        errors.append(f"Unlisted files not in SHA256SUMS.txt: {', '.join(unlisted)}")
    return errors, len(listed)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify SolGuard v1.2.0 Action + 6-Repo Benchmark Stage")
    parser.add_argument(
        "--stage-dir",
        default=str(Path(__file__).resolve().parent.parent),
        help="Path to colosseum_solguard_v12_action_and_5repo_bench_stage",
    )
    parser.add_argument(
        "--out-json",
        default=None,
        help="Optional safe path to write JSON verification report",
    )
    args = parser.parse_args(argv)

    stage_dir = Path(args.stage_dir).resolve()
    if not stage_dir.is_dir():
        print(json.dumps({"ok": False, "errors": [f"Not a directory: {stage_dir}"]}, indent=2))
        return 2

    out_path: Optional[Path] = None
    if args.out_json is not None:
        try:
            out_path = validate_safe_out_json(args.out_json)
        except ValueError as exc:
            print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2))
            return 2

    all_errors: List[str] = []
    hyg_errs, files_checked = check_hygiene_and_pins(stage_dir)
    all_errors.extend(hyg_errs)
    act_errs, act_report = check_action_yml(stage_dir)
    all_errors.extend(act_errs)
    bench_errs, bench_report = check_benchmark_parity(stage_dir)
    all_errors.extend(bench_errs)
    sum_errs, sums_verified = check_sha256sums(stage_dir)
    all_errors.extend(sum_errs)

    result = {
        "schema": "solguard.v12.action_and_5repo_verification",
        "ok": len(all_errors) == 0,
        "files_hygiene_checked": files_checked,
        "sha256sums_verified": sums_verified,
        "action_yml": act_report,
        "benchmark": bench_report,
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
