#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v3.3.0 -- Deterministic 60-Second Colosseum Eternal Week-1 Sprint
Milestone & Live Product Proof Video Builder (1920x1080, 30fps, H.264/AAC, $0 Paid GPU / $0 Flow).

Produces a broadcast-grade 60.00s (1,800 exact video frames + 60.00s AAC stereo audio)
1920x1080 30fps H.264/AAC MP4 (`<= 5 MiB`, `+faststart`, zero external media APIs, zero GPU)
anchored honestly to LIVE shipped `main` v3.3.0 Core (`ab3d712c`, `157` Rules / `33` Suites --
Suite 33: SwitchboardSurge TEE Quote Signature & Staleness / Kamino kVault Allocation Cap & Idle
Liquidity Drain / Jupiter DCA Keeper Cycle Cadence & Slippage Band / deBridge DLN Order Hash Domain
& Cross-Chain Replay / Lending E-Mode Category LTV Mismatch & Collateral Elevation + Day-1 TMPDIR
Hardening / `569` Rust tests LIVE, `e1deb586...`) and LIVE `v3.3.0` Strict-CSP Pages (`3ccfc291`,
`HTTP 200`, `0928848d...` / `9d0893a4...` / `9ff6b8e2...` -- full 1:1 Core+Pages LIVE parity!),
while honestly noting that this 60s `v3.3.0` Week-1 Sprint Video overlay is offline-verified and
staged pending dual-gate promotion:
  1. Live read-only CLI execution of pinned LIVE SolGuard CLI v3.3.0 (`cargo test --offline
     --locked --workspace` 569/569 zero-crate Rust tests with external `CARGO_TARGET_DIR`,
     `node --test` 5/5 TS SDK across 152/152 140B SGATTEST vectors, compiled `solguard-v33-cli`
     `--self-test` 286/286, Suite 33 SwitchboardSurge / Kamino kVault / Jupiter DCA / deBridge DLN /
     Lending E-Mode scans + `--emit-patch` verified via REAL GNU `patch -p1` dropping findings
     5 -> 0 on live rescan + native `--sarif-diff` rc=0/1/0 + 0-finding 157-rule dogfood audit).
  2. Live headless Chromium Playwright element-scoped captures of the LIVE shipped `v3.3.0`
     Strict-CSP Workbench (`docs/index.html`, `3ccfc291` `HTTP 200`) served over ephemeral
     loopback `127.0.0.1:0` with isolated `HOME`/`XDG_*` inside `chrome_prof_sg33w1_*` deleted
     unconditionally in `try/finally`.
  3. Bespoke 1920x1080 data-driven frames for the 157-Rule / 33-Suite Week-1 Cover (leading the
     opening 10s with Suite 33 institutional Solana verticals + 490+0=490 zero-FP in 4.59s +
     15x 5 -> 0 real GNU patches + Day-1 TMPDIR guard), Suite 33 5-Rule Matrix (4 CRIT / 1 HIGH),
     Real 6-Repo Solana OSS Benchmark (`1,505 -> 490` prod in `4.59s`, `-67.44%`, exact
     `490 + 0 = 490`, `0` new Suite 33 FP across all `6/6` repos, `266` SARIF `fixes[]` / `235`
     hunks / `88` files `6/6 PASS`), and Candid Drift/Token-2022 Triage + Honest Git State
     (`1:1` LIVE `main` v3.3 Core `ab3d712c` + LIVE `v3.3.0` Pages `3ccfc291` / 60s video staged) +
     Honest Devnet Scope Disclosure (`claimed_zero_days = 0`, `devnet_program_deployed = false`).
  4. Offline local neural English narration (`Piper TTS en_US-ryan-medium.onnx`, MIT, ~165 words
     at natural ~2.7 wps cadence) calibrated to `-17.4 dBFS` (`[-18.0, -16.0] dBFS`, `max <= -1.0
     dBFS`, `0` dead silence >= 2.0s) over a subtle harmonic pad, plus synchronized 8-cue `.srt`
     captions, timestamped script, 4x2 1920x1080 contact sheet PNG, and all 8 full-res 1920x1080
     beat keyframes extracted directly from the final MP4.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import base64
import functools
import hashlib
import html
import http.server
import json
import os
import re
import shutil
import socketserver
import stat
import subprocess
import tempfile
import threading
import wave
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent

LIVE_CORE_COMMIT_SHORT = "ab3d712c"
LIVE_CORE_COMMIT_FULL = "ab3d712c717a597db1ebcd339bbabb420315bf4b"
LIVE_PAGES_COMMIT_SHORT = "3ccfc291"
LIVE_PAGES_COMMIT_FULL = "3ccfc291045267ffc01024b550701a22811c6c62"

PINNED_LICENSE_SHA256 = "df9859f7a0ea801991471cad6c6b448674eb971db7fd964b4ba5f02bc94665df"
PINNED_V33_CORE_SHA256SUMS_SHA256 = "c5575136a0f5fae76bfeedcebb96972bab6a5bc7fb53efec7c779126b197f535"
PINNED_V33_BENCH_JSON_SHA256 = "e1deb58618b4d239edf81cff84d9cfdd09a212c7eaee0183d1dba6d4ace96abd"
PINNED_V33_ANALYZER_RS_SHA256 = "8c7d15977e3c99c105b5879e088c8cfd5e93e3d3c172f74ca1016a2c8330bffb"
PINNED_V33_TS_INDEX_SHA256 = "0527eba43d91c7770162d4d7daed627926d998a0f01ea9ccb9a84f0bd1e7eb82"
PINNED_V33_ACTION_YML_SHA256 = "a9b5a3aa74290e92240e807c97cbfa9301ebdd26a6a6bdb53e86b73b34352854"
PINNED_V33_LIVE_DECK_PDF_SHA256 = "9d0893a40d0703ca1863a027bc2dd364de0a2f6a4a23dbabebc1a8e29aa2a50c"
PINNED_V33_LIVE_PAGES_DATA_SHA256 = "0928848df947d265b736bb23ffafe9866d72798749069fdcce3924ae2eb56d32"
PINNED_V33_LIVE_PAGES_SHA256SUMS_SHA256 = "9ff6b8e2a32b0dd85a9191f1392ead0ad896d6723bfdb41022fcc7896c9cfb04"
PINNED_LOGO_PNG_SHA256 = "59303385e4424338a4b8845ec02363ac1dc082ac714c9dfbb73093d9ff745b36"

EXPECTED_DEVNET_PUBKEY = "DtUUEVnRAXoSq634hc9DUmm864xsWYDJgN3koDFz78nm"
EXPECTED_SUITE33_PATCH_SHA256_PREFIX = "514a23c2504c8057"
EXPECTED_DOGFOOD_STATE_SHA256_PREFIX = "f848b47fb7232b3b"
EXPECTED_SELFTEST_SARIF_SHA256_PREFIX = "c283f501fb380c30"
LIVE_DEMO_YT_ID = "Y7F8NCtf-t8"
LIVE_PITCH_YT_ID = "-sfSrBUHJcA"

TARGET_DURATION_SEC = 60.0
FPS = 30
TOTAL_FRAMES = int(TARGET_DURATION_SEC * FPS)  # 1,800 exact frames
AUDIO_SR = 48000
TOTAL_AUDIO_SAMPLES = int(TARGET_DURATION_SEC * AUDIO_SR)
MAX_MP4_BYTES = 5 * 1024 * 1024  # 5 MiB strict cap (well under 10 MiB ceiling)

MP4_REL = "media/colosseum_solguard_v33_week1_sprint_60s_video.mp4"
CONTACT_REL = "media/contact_sheet_v33_week1_8beats_1920x1080.png"
SRT_REL = "week1_sprint_captions_v33_60s.srt"
SCRIPT_MD_REL = "WEEK1_SPRINT_SCRIPT_V33_60S.md"

KEYFRAME_TARGETS: List[Tuple[int, str]] = [
    (1, "media/keyframe_w1_v33_01_cover_157rules_live_ab3d712c.png"),
    (2, "media/keyframe_w1_v33_02_suite33_surge_kvault_dca_dln_emode.png"),
    (3, "media/keyframe_w1_v33_03_live_cli_569_tests_and_patch_5to0.png"),
    (4, "media/keyframe_w1_v33_04_6repo_490_prod_0fp_4p59s.png"),
    (5, "media/keyframe_w1_v33_05_live_workbench_and_15suite_5to0_patch.png"),
    (6, "media/keyframe_w1_v33_06_sarif_diff_pr_gate_4crit_1high.png"),
    (7, "media/keyframe_w1_v33_07_live_webcrypto_and_152_sgattest_vectors.png"),
    (8, "media/keyframe_w1_v33_08_honest_git_and_devnet_closing.png"),
]

FORBIDDEN_OUT_TOKENS = (
    "kag" + "gle",
    "tok" + "en",
    "sec" + "ret",
    "k" + "ey",
    "e" + "nv",
    "cr" + "ed",
    "pass" + "wd",
)

FORBIDDEN_PAID_GPU_ENV_KEYS = (
    "VAST_API_" + "KEY",
    "VASTAI_API_" + "KEY",
    "VAST_CONTAINERLABEL",
    "RUNPOD_API_" + "KEY",
    "RUNPOD_POD_ID",
    "LAMBDA_API_" + "KEY",
    "LAMBDA_CLOUD_API_" + "KEY",
    "MODAL_TOK" + "EN_ID",
    "MODAL_TOK" + "EN_" + "SEC" + "RET",
    "PAPERSPACE_API_" + "KEY",
    "PRIME_INTELLECT_API_" + "KEY",
    "TENSORDOCK_API_" + "KEY",
    "FLUIDSTACK_API_" + "KEY",
    "CLOUD_GPU_SPEND_USD",
    "ALLOW_PAID_GPU",
    "PAID_GPU",
)

PROTECTED_SYS_PREFIXES = (
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/root",
    "/run",
    "/var",
    "/opt",
)

PROTECTED_INPUT_PREFIXES = (
    "/root",
    "/run",
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/sbin",
)

TMP_ENV_KEYS = ("TMPDIR", "TEMP", "TMP")

CHROME_CANDIDATES = (
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)

PIPER_CANDIDATES = (
    "/usr/local/bin/piper",
    "/usr/bin/piper",
)

BEATS: List[Dict[str, Any]] = [
    {
        "id": 1,
        "chapter": "LIVE CORE v3.3 (ab3d712c): 157 RULES / 0 NEW FP",
        "speech": (
            "SolGuard 3.3 is live at ab3d712c: 157 pure-Rust rules across 33 suites "
            "securing SwitchboardSurge, Kamino kVaults, Jupiter DCA, deBridge DLN, and E-Mode "
            "with zero new false positives."
        ),
        "caption": "LIVE Core v3.3.0 (main ab3d712c) | 157 Rules / 33 Suites | Surge, kVault, DCA, DLN & E-Mode | 490+0=490 (4.59s) | 15x 5 -> 0",
    },
    {
        "id": 2,
        "chapter": "SUITE 33: SURGE, KVAULT, DCA, DLN & E-MODE",
        "speech": (
            "Suite 33 enforces Surge TEE quote signatures, kVault allocation caps, "
            "DCA slippage bounds, deBridge DLN replay locks, and E-Mode LTV parity "
            "with machine-applicable autofix patches."
        ),
        "caption": "Suite 33 (SG-V33-001..005, 4 CRIT / 1 HIGH): SwitchboardSurge TEE, kVault Cap, Jupiter DCA, deBridge DLN & E-Mode LTV",
    },
    {
        "id": 3,
        "chapter": "LIVE CLI: 569 RUST TESTS & REAL 5 -> 0 PATCH",
        "speech": (
            "Live verification passes 569 zero-crate Rust tests, 286 self-tests at "
            "100 percent precision, and real GNU patch five-to-zero."
        ),
        "caption": "Live Terminal: 569/569 Rust + 286/286 Self-Test + 5/5 TS | Real GNU patch -p1: 5 -> 0 (514a23c2...) | --sarif-diff rc=0/1/0",
    },
    {
        "id": 4,
        "chapter": "6-REPO OSS BENCHMARK: 490+0 IN 4.59s",
        "speech": (
            "Across six flagship Solana repos, noise drops 67.4 percent to 490 candidates "
            "in 4.59 seconds with zero Suite 33 false positives."
        ),
        "caption": "6-Repo OSS Benchmark (e1deb586): 1,505 -> 490 Prod (-67.44%) in 4.59s | 490+0=490 (0 S33 FP) | 266 fixes[] / 235 hunks",
    },
    {
        "id": 5,
        "chapter": "LIVE v3.3 WORKBENCH & 15-SUITE 5 -> 0 PATCHES",
        "speech": (
            "Our live zero-CDN Strict-CSP workbench inspects 266 SARIF fixes and "
            "proves real five-to-zero patches across Suites 19 through 33."
        ),
        "caption": "LIVE v3.3 Strict-CSP Workbench (3ccfc291, HTTP 200, 0 CDN) + Real 15-Suite GNU patch -p1 (Suites 19..33: 5 -> 0) | Patch 514a23c2...",
    },
    {
        "id": 6,
        "chapter": "NATIVE --SARIF-DIFF PR GATE & DAY-1 TMPDIR ACTION",
        "speech": (
            "Native SARIF diff ignores legacy debt, blocks four critical Suite 33 "
            "regressions, and halts 28 shell injections with Day-1 TMPDIR guards."
        ),
        "caption": "Native --sarif-diff PR Gate (Suite 33): Legacy rc=0 -> Regression rc=1 BLOCKED (4 CRIT / 1 HIGH) -> Fixed rc=0 | 28/28 Negs + TMPDIR",
    },
    {
        "id": 7,
        "chapter": "LIVE WEBCRYPTO: 152/152 140B SGATTEST PROOFS",
        "speech": (
            "Zero-dependency SDK solguard verify validates 152 140-byte proofs in-browser, "
            "including our 157-rule clean dogfood, with Devnet honestly false."
        ),
        "caption": "Live WebCrypto (3ccfc291) + @solguard/verify v3.3 (0 npm deps): 152/152 140B SGATTEST | 157-Rule Dogfood 0 (f848b47f...) | devnet=false",
    },
    {
        "id": 8,
        "chapter": "1:1 LIVE v3.3 PARITY, DRIFT TRIAGE & DEVNET SCOPE",
        "speech": (
            "SolGuard 3.3 Core at ab3d712c and Pages at 3ccfc291 are live in one-to-one parity; "
            "zero zero-days claimed, Devnet pending faucet SOL."
        ),
        "caption": "1:1 LIVE Core v3.3 ab3d712c + LIVE Pages v3.3 3ccfc291 (HTTP 200) | 60s video staged | claimed_zero_days=0 | devnet=false",
    },
]

VIDEO_FRAMING_CSS = """
html, body { background: #070b14 !important; }
main, .wrap, .container { max-width: 1680px !important; }
.site-footer { display: none !important; }
"""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
    except OSError as exc:
        raise ValueError(f"Unable to read file '{path}': {exc}") from exc
    return h.hexdigest()


def check_zero_paid_gpu_env() -> Optional[str]:
    for key in FORBIDDEN_PAID_GPU_ENV_KEYS:
        val = os.environ.get(key, "").strip()
        if val and val.lower() not in ("0", "false", "no", "off"):
            return f"Paid GPU environment variable '{key}' is forbidden ($0 policy)"
    return None


def _validate_ascii_clean_raw(raw: str, label: str) -> str:
    if not raw or not raw.strip():
        raise ValueError(f"{label} path must be non-empty")
    if raw != raw.strip():
        raise ValueError(f"{label} path must not have leading/trailing whitespace")
    if any(ch in raw for ch in ("\x00", "\n", "\r", "\t")):
        raise ValueError(f"{label} path contains control characters")
    if any(ord(ch) > 127 for ch in raw):
        raise ValueError(f"{label} path must be pure ASCII")
    return raw


def _collapse_posix_slashes(raw: str) -> str:
    collapsed = re.sub(r"^/+", "/", raw)
    abs_norm = os.path.normpath(os.path.abspath(collapsed))
    return re.sub(r"^/+", "/", Path(abs_norm).as_posix())


def _check_no_symlinks_prefix(path: Path) -> None:
    abs_p = Path(os.path.abspath(str(path)))
    cur: Optional[Path] = None
    for part in abs_p.parts:
        cur = Path(part) if cur is None else (cur / part)
        try:
            st = os.lstat(str(cur))
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ValueError(f"Inaccessible or forbidden path component '{cur}': {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Symlink ancestor or target forbidden: {cur}")


def _check_writable_ancestor(resolved: Path, allow_dir: bool = False) -> None:
    cand = resolved if (allow_dir and resolved.exists()) else resolved.parent
    while not cand.exists():
        nxt = cand.parent
        if nxt == cand:
            raise ValueError(f"No existing writable ancestor found for '{resolved}'")
        cand = nxt
    if not cand.is_dir():
        raise ValueError(f"Output parent ancestor is not a directory: '{cand}'")
    if not os.access(str(cand), os.W_OK | os.X_OK):
        raise ValueError(f"Output parent directory is not writable: '{cand}'")


def enforce_safe_tmp_env() -> Optional[str]:
    """Fail-closed Day-1 TMPDIR/TEMP/TMP env validation (rejects whitespace, non-ASCII, traversal, symlinks, protected prefixes, unwritable dirs)."""
    for key in TMP_ENV_KEYS:
        if key not in os.environ:
            continue
        raw = os.environ[key]
        if raw == "":
            continue
        try:
            _validate_ascii_clean_raw(raw, key)
            raw_collapsed = re.sub(r"^/+", "/", raw)
            p = Path(raw_collapsed)
            if ".." in p.parts:
                raise ValueError(f"Path traversal forbidden in {key}: {raw}")
            for part in p.parts:
                low = part.lower()
                for tok in FORBIDDEN_OUT_TOKENS:
                    if tok in low:
                        raise ValueError(f"Restricted segment '{tok}' blocked in {key}: {raw}")
            lex_posix = _collapse_posix_slashes(raw_collapsed)
            for pref in PROTECTED_SYS_PREFIXES:
                if lex_posix == pref or lex_posix.startswith(pref + "/"):
                    raise ValueError(f"Protected prefix '{pref}' forbidden in {key}: {raw}")
            _check_no_symlinks_prefix(p)
            st = os.lstat(str(p))
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Symlink forbidden in {key}: {raw}")
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"{key} must point to an existing directory: {raw}")
            resolved = p.resolve()
            res_posix = re.sub(r"^/+", "/", resolved.as_posix())
            for pref in PROTECTED_SYS_PREFIXES:
                if res_posix == pref or res_posix.startswith(pref + "/"):
                    raise ValueError(f"Resolved protected prefix '{pref}' forbidden in {key}: {resolved}")
            if not os.access(str(resolved), os.R_OK | os.W_OK | os.X_OK):
                raise ValueError(f"{key} directory is not readable/writable/executable: {raw}")
        except (ValueError, OSError) as exc:
            return f"Unsafe {key} environment variable: {exc}"
    return None


def validate_safe_out_path(
    raw: str,
    stage_root: Path,
    allow_in_stage: bool = False,
    allow_dir: bool = False,
) -> Path:
    raw = _validate_ascii_clean_raw(raw, "output")

    raw_collapsed = re.sub(r"^/+", "/", raw)
    p = Path(raw_collapsed)
    if ".." in p.parts:
        raise ValueError(f"Path traversal forbidden in output path: {raw}")

    for part in p.parts:
        low = part.lower()
        for tok in FORBIDDEN_OUT_TOKENS:
            if tok in low:
                raise ValueError(f"Restricted segment '{tok}' blocked in output path: {raw}")

    lex_posix = _collapse_posix_slashes(raw_collapsed)
    for pref in PROTECTED_SYS_PREFIXES:
        if lex_posix == pref or lex_posix.startswith(pref + "/"):
            if not allow_in_stage:
                raise ValueError(f"Writing into protected system prefix '{pref}' is forbidden: {raw}")

    _check_no_symlinks_prefix(p)
    try:
        resolved = p.resolve() if p.is_absolute() else (Path.cwd().resolve() / p).resolve()
    except OSError as exc:
        raise ValueError(f"Cannot resolve output path '{raw}': {exc}") from exc

    for part in resolved.parts:
        low = part.lower()
        for tok in FORBIDDEN_OUT_TOKENS:
            if tok in low:
                raise ValueError(f"Restricted segment '{tok}' blocked in resolved path: {resolved}")

    res_posix = re.sub(r"^/+", "/", resolved.as_posix())
    for pref in PROTECTED_SYS_PREFIXES:
        if res_posix == pref or res_posix.startswith(pref + "/"):
            if not allow_in_stage:
                raise ValueError(f"Resolved output into protected system prefix '{pref}' is forbidden: {resolved}")

    resolved_stage = stage_root.resolve()
    if not allow_in_stage:
        try:
            resolved.relative_to(resolved_stage)
            in_stage = True
        except ValueError:
            in_stage = False
        if in_stage:
            raise ValueError(f"Refusing to write inside immutable stage tree: {resolved}")

    if os.path.lexists(str(resolved)):
        try:
            st = os.lstat(str(resolved))
        except OSError as exc:
            raise ValueError(f"Cannot stat target '{resolved}': {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing symlink output target: {raw}")
        if not allow_dir and stat.S_ISDIR(st.st_mode):
            raise ValueError(f"Refusing directory output target: {raw}")

    _check_writable_ancestor(resolved, allow_dir=allow_dir)
    return resolved


def validate_safe_input_path(raw: str, label: str, expect_dir: bool = True) -> Path:
    raw = _validate_ascii_clean_raw(raw, label)
    raw_collapsed = re.sub(r"^/+", "/", raw)
    p = Path(raw_collapsed)
    if ".." in p.parts:
        raise ValueError(f"Traversal forbidden in {label}: {raw}")
    lex_posix = _collapse_posix_slashes(raw_collapsed)
    for blocked in PROTECTED_INPUT_PREFIXES:
        if lex_posix == blocked or lex_posix.startswith(blocked + "/"):
            raise ValueError(f"Protected prefix '{blocked}' rejected for {label}: {raw}")
    try:
        st = os.lstat(str(p))
    except OSError as exc:
        raise ValueError(f"{label} inaccessible ({raw}): {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Symlink rejected for {label}: {raw}")
    try:
        resolved = p.resolve()
    except OSError as exc:
        raise ValueError(f"Cannot resolve {label}: {exc}") from exc
    res_posix = re.sub(r"^/+", "/", resolved.as_posix())
    for blocked in PROTECTED_INPUT_PREFIXES:
        if res_posix == blocked or res_posix.startswith(blocked + "/"):
            raise ValueError(f"Resolved protected prefix '{blocked}' rejected for {label}: {resolved}")
    if expect_dir:
        if not resolved.is_dir():
            raise ValueError(f"{label} directory not found: {raw}")
        if not os.access(str(resolved), os.R_OK | os.X_OK):
            raise ValueError(f"{label} directory is not readable: {raw}")
    else:
        if not resolved.is_file():
            raise ValueError(f"{label} file not found: {raw}")
        if not os.access(str(resolved), os.R_OK):
            raise ValueError(f"{label} file is not readable: {raw}")
    return resolved


def find_executable(env_key: str, candidates: Sequence[str], which_names: Sequence[str]) -> str:
    env_v = os.environ.get(env_key, "").strip()
    if env_v and Path(env_v).is_file() and os.access(env_v, os.X_OK):
        return env_v
    py_bin_dir = Path(sys.executable).resolve().parent
    for name in which_names:
        sib = py_bin_dir / name
        if sib.is_file() and os.access(str(sib), os.X_OK):
            return str(sib)
    for cand in candidates:
        if Path(cand).is_file() and os.access(cand, os.X_OK):
            return cand
    for name in which_names:
        hit = shutil.which(name)
        if hit:
            return hit
    return ""


def _isolated_browser_env(prof_dir: Path) -> Dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = str(prof_dir)
    env["XDG_CONFIG_HOME"] = str(prof_dir / ".config")
    env["XDG_CACHE_HOME"] = str(prof_dir / ".cache")
    env["XDG_DATA_HOME"] = str(prof_dir / ".local" / "share")
    return env


class StrictCspDocsHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".mjs": "text/javascript; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".svg": "image/svg+xml",
        ".png": "image/png",
        ".css": "text/css; charset=utf-8",
        ".html": "text/html; charset=utf-8",
    }

    def do_GET(self) -> None:
        if self.path.split("?", 1)[0] == "/__video_framing.css":
            body = VIDEO_FRAMING_CSS.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/css; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()

    def end_headers(self) -> None:
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; form-action 'none';",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        return


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def format_srt_ts(sec: float) -> str:
    ms = int(round(max(0.0, sec) * 1000.0))
    hh = ms // 3600000
    ms %= 3600000
    mm = ms // 60000
    ms %= 60000
    ss = ms // 1000
    rem = ms % 1000
    return f"{hh:02d}:{mm:02d}:{ss:02d},{rem:03d}"


def format_mmss(sec: float) -> str:
    mm = int(sec) // 60
    rem = sec - (mm * 60)
    return f"{mm:02d}:{rem:05.2f}"


def synthesize_piper_beats_60s(
    piper_bin: str,
    piper_model: Path,
    ffmpeg_bin: str,
    work_dir: Path,
) -> Tuple[List[Dict[str, Any]], Path]:
    """Synthesize all 8 sprint beats with offline MIT Piper TTS, pack to exact 60.000s, calibrate to -17.4 dBFS."""
    raw_beats: List[Tuple[Dict[str, Any], Path, float]] = []
    speech_total = 0.0

    for b in BEATS:
        wav_raw = work_dir / f"beat_{b['id']:02d}_raw.wav"
        wav_48k = work_dir / f"beat_{b['id']:02d}_48k.wav"
        p = subprocess.run(
            [piper_bin, "--model", str(piper_model), "--output_file", str(wav_raw), "--length_scale", "0.96"],
            input=b["speech"] + "\n",
            text=True,
            capture_output=True,
            check=False,
        )
        if p.returncode != 0 or not wav_raw.is_file():
            raise RuntimeError(f"Piper TTS failed on beat {b['id']}: {p.stderr}")

        r = subprocess.run(
            [
                ffmpeg_bin,
                "-y",
                "-v",
                "error",
                "-i",
                str(wav_raw),
                "-ar",
                str(AUDIO_SR),
                "-ac",
                "1",
                "-sample_fmt",
                "s16",
                str(wav_48k),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if r.returncode != 0 or not wav_48k.is_file():
            raise RuntimeError(f"ffmpeg resample failed on beat {b['id']}: {r.stderr}")

        with wave.open(str(wav_48k), "rb") as wf:
            dur = wf.getnframes() / float(wf.getframerate())
        raw_beats.append((b, wav_48k, dur))
        speech_total += dur

    max_speech_budget = TARGET_DURATION_SEC - 3.2
    if speech_total > max_speech_budget:
        speed_factor = min(1.38, (speech_total / max_speech_budget) * 1.01)
        scaled_beats: List[Tuple[Dict[str, Any], Path, float]] = []
        speech_total = 0.0
        for b, wav_48k, _ in raw_beats:
            wav_sp = work_dir / f"beat_{b['id']:02d}_sp.wav"
            sp = subprocess.run(
                [
                    ffmpeg_bin,
                    "-y",
                    "-v",
                    "error",
                    "-i",
                    str(wav_48k),
                    "-filter:a",
                    f"atempo={speed_factor:.5f}",
                    "-ar",
                    str(AUDIO_SR),
                    "-ac",
                    "1",
                    "-sample_fmt",
                    "s16",
                    str(wav_sp),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if sp.returncode != 0 or not wav_sp.is_file():
                raise RuntimeError(f"ffmpeg atempo failed on beat {b['id']}: {sp.stderr}")
            with wave.open(str(wav_sp), "rb") as wf:
                dur = wf.getnframes() / float(wf.getframerate())
            scaled_beats.append((b, wav_sp, dur))
            speech_total += dur
        raw_beats = scaled_beats

    n_beats = len(raw_beats)
    slack = max(0.0, TARGET_DURATION_SEC - speech_total)
    gap_each = min(0.95, slack / float(n_beats))
    rem_extra = max(0.0, TARGET_DURATION_SEC - (speech_total + gap_each * n_beats))

    pcm_chunks: List[bytes] = []
    timeline: List[Dict[str, Any]] = []
    cur_frame = 0
    total_samples_written = 0

    for idx, (b, wav_path, dur) in enumerate(raw_beats):
        pad_after = gap_each + (rem_extra / float(n_beats))
        beat_dur = dur + pad_after
        if idx == n_beats - 1:
            frames = max(1, TOTAL_FRAMES - cur_frame)
            beat_dur = frames / float(FPS)
        else:
            frames = max(1, int(round(beat_dur * FPS)))
            beat_dur = frames / float(FPS)

        start_sec = cur_frame / float(FPS)
        end_sec = (cur_frame + frames) / float(FPS)
        cur_frame += frames

        target_samples = int(round(beat_dur * AUDIO_SR))
        if idx == n_beats - 1:
            target_samples = max(1, TOTAL_AUDIO_SAMPLES - total_samples_written)

        with wave.open(str(wav_path), "rb") as wf:
            speech_pcm = wf.readframes(wf.getnframes())

        speech_samples = len(speech_pcm) // 2
        if speech_samples >= target_samples:
            chunk = speech_pcm[: target_samples * 2]
        else:
            lead_s = min(int(0.08 * AUDIO_SR), (target_samples - speech_samples) // 3)
            trail_s = target_samples - speech_samples - lead_s
            chunk = (b"\x00\x00" * lead_s) + speech_pcm + (b"\x00\x00" * trail_s)

        pcm_chunks.append(chunk)
        total_samples_written += len(chunk) // 2
        timeline.append(
            {
                "id": b["id"],
                "chapter": b["chapter"],
                "speech": b["speech"],
                "caption": b["caption"],
                "start_sec": round(start_sec, 4),
                "end_sec": round(end_sec, 4),
                "frames": frames,
            }
        )

    voice_wav = work_dir / "voice_60s_mono.wav"
    full_pcm = b"".join(pcm_chunks)
    if len(full_pcm) < TOTAL_AUDIO_SAMPLES * 2:
        full_pcm += b"\x00\x00" * (TOTAL_AUDIO_SAMPLES - (len(full_pcm) // 2))
    else:
        full_pcm = full_pcm[: TOTAL_AUDIO_SAMPLES * 2]

    with wave.open(str(voice_wav), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(AUDIO_SR)
        wf.writeframes(full_pcm)

    master_wav = work_dir / "master_audio_60s_stereo.wav"
    filter_graph = (
        f"[0:a]highpass=f=75,lowpass=f=12500,volume=1.65,"
        f"aformat=sample_fmts=fltp:sample_rates={AUDIO_SR}:channel_layouts=stereo[v];"
        f"aevalsrc=0.011*(0.42*sin(2*PI*110*t)+0.30*sin(2*PI*165*t)+0.18*sin(2*PI*220*t)+0.10*sin(2*PI*330*t))"
        f":s={AUDIO_SR}:d={TARGET_DURATION_SEC:.3f},"
        f"afade=t=in:st=0:d=0.8,afade=t=out:st={TARGET_DURATION_SEC - 1.0:.3f}:d=1.0,"
        f"aformat=sample_fmts=fltp:sample_rates={AUDIO_SR}:channel_layouts=stereo[bg];"
        f"[v][bg]amix=inputs=2:duration=first:dropout_transition=0:normalize=0,"
        f"alimiter=limit=0.80:level=disabled:attack=5:release=50[out]"
    )
    mix = subprocess.run(
        [
            ffmpeg_bin,
            "-y",
            "-v",
            "error",
            "-i",
            str(voice_wav),
            "-filter_complex",
            filter_graph,
            "-map",
            "[out]",
            "-ar",
            str(AUDIO_SR),
            "-ac",
            "2",
            "-c:a",
            "pcm_s16le",
            "-t",
            f"{TARGET_DURATION_SEC:.3f}",
            str(master_wav),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if mix.returncode != 0 or not master_wav.is_file():
        raise RuntimeError(f"ffmpeg audio mix failed: {mix.stderr}")

    vd = subprocess.run(
        [ffmpeg_bin, "-hide_banner", "-nostats", "-i", str(master_wav), "-af", "volumedetect", "-f", "null", "-"],
        capture_output=True,
        text=True,
        check=False,
    )
    m_mean = re.search(r"mean_volume:\s*([+-]?\d+(?:\.\d+)?)\s*dB", vd.stderr)
    if m_mean:
        cur_mean = float(m_mean.group(1))
        if abs(cur_mean - (-17.4)) > 0.25:
            gain_db = -17.4 - cur_mean
            cal_wav = work_dir / "master_audio_60s_cal.wav"
            cal = subprocess.run(
                [
                    ffmpeg_bin,
                    "-y",
                    "-v",
                    "error",
                    "-i",
                    str(master_wav),
                    "-af",
                    f"volume={gain_db:+.2f}dB,alimiter=limit=0.80:level=disabled:attack=5:release=50",
                    "-ar",
                    str(AUDIO_SR),
                    "-ac",
                    "2",
                    "-c:a",
                    "pcm_s16le",
                    "-t",
                    f"{TARGET_DURATION_SEC:.3f}",
                    str(cal_wav),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if cal.returncode == 0 and cal_wav.is_file():
                master_wav = cal_wav

    return timeline, master_wav


def capture_live_v33_unified_terminal(
    v33_cli_stage: Path,
    cargo_bin: str,
    node_bin: str,
    patch_bin: str,
    work_dir: Path,
) -> Dict[str, Any]:
    """Execute live read-only v3.3.0 cargo test (569/569), node --test (5/5), compiled CLI & REAL GNU patch -p1 5 -> 0."""
    cargo_target = work_dir / "cargo_target"
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(cargo_target)
    env["RUSTFLAGS"] = "-D warnings"
    env["CARGO_BUILD_JOBS"] = "1"

    p_cargo = subprocess.run(
        [cargo_bin, "test", "--offline", "--locked", "--workspace"],
        cwd=str(v33_cli_stage),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if p_cargo.returncode != 0:
        raise RuntimeError(f"v3.3 cargo test failed: {p_cargo.stderr[-600:]}")
    passed_sum = 0
    for ln in p_cargo.stdout.splitlines():
        if ln.strip().startswith("test result: ok."):
            parts = ln.split()
            for idx, tok in enumerate(parts):
                if tok == "passed;" and idx > 0 and parts[idx - 1].isdigit():
                    passed_sum += int(parts[idx - 1])
    if passed_sum != 569:
        raise RuntimeError(f"Expected 569 passing Rust tests, got {passed_sum}")

    p_sdk = subprocess.run(
        [node_bin, "--test", "packages/solguard-verify-ts/test/verify.test.mjs"],
        cwd=str(v33_cli_stage),
        capture_output=True,
        text=True,
        check=False,
    )
    if p_sdk.returncode != 0:
        raise RuntimeError(f"v3.3 node --test failed: {p_sdk.stderr[-600:]}")

    p_build = subprocess.run(
        [cargo_bin, "build", "--offline", "--locked", "--bin", "solguard-v33-cli"],
        cwd=str(v33_cli_stage),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if p_build.returncode != 0:
        raise RuntimeError(f"v3.3 cargo build failed: {p_build.stderr[-600:]}")

    cli_bin = cargo_target / "debug" / "solguard-v33-cli"
    r_st = subprocess.run([str(cli_bin), "--self-test"], capture_output=True, text=True, check=False)
    if r_st.returncode != 0:
        raise RuntimeError(f"--self-test failed: {r_st.stderr}")
    st_j = json.loads(r_st.stdout)
    if (
        int(st_j.get("fixtures", 0)) != 286
        or int(st_j.get("rules", 0)) != 157
        or int(st_j.get("tp", -1)) != 149
        or int(st_j.get("tn", -1)) != 137
        or int(st_j.get("fp", -1)) != 0
        or int(st_j.get("fn", -1)) != 0
        or not str(st_j.get("sarif_sha256", "")).startswith(EXPECTED_SELFTEST_SARIF_SHA256_PREFIX)
        or not st_j.get("ok")
    ):
        raise RuntimeError(f"Unexpected v3.3 self-test payload: {st_j}")

    base_sarif = work_dir / "base_safe_v33.sarif"
    head_sarif = work_dir / "head_vuln_v33.sarif"
    patch_file = work_dir / "suite33_remediation.patch"
    safe_dir = v33_cli_stage / "fixtures" / "v33_surge_kvault_dca_dln_emode" / "safe_v33_vault"
    vuln_dir = v33_cli_stage / "fixtures" / "v33_surge_kvault_dca_dln_emode" / "vulnerable_v33_vault"

    r_safe = subprocess.run(
        [str(cli_bin), "--scan-dir", str(safe_dir), "--format", "json", "--sarif-out", str(base_sarif), "--fail-on", "none"],
        capture_output=True,
        text=True,
        check=False,
    )
    r_vuln = subprocess.run(
        [
            str(cli_bin),
            "--scan-dir",
            str(vuln_dir),
            "--format",
            "json",
            "--sarif-out",
            str(head_sarif),
            "--emit-patch",
            str(patch_file),
            "--fail-on",
            "none",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if r_safe.returncode != 0 or r_vuln.returncode != 0 or not patch_file.is_file():
        raise RuntimeError("Suite 33 live safe/vuln scan failed")

    safe_cnt = int(json.loads(r_safe.stdout).get("total_findings", -1))
    vuln_cnt = int(json.loads(r_vuln.stdout).get("total_findings", -1))
    patch_sha = sha256_file(patch_file)
    patch_text = patch_file.read_text(encoding="ascii", errors="replace")
    if safe_cnt != 0 or vuln_cnt != 5 or not patch_sha.startswith(EXPECTED_SUITE33_PATCH_SHA256_PREFIX):
        raise RuntimeError(f"Suite 33 live mismatch: safe={safe_cnt} vuln={vuln_cnt} patch={patch_sha}")

    patch_sandbox = work_dir / "patch_apply_sandbox"
    shutil.copytree(vuln_dir, patch_sandbox)
    r_patch = subprocess.run(
        [patch_bin, "-p1", "-i", str(patch_file)],
        cwd=str(patch_sandbox),
        capture_output=True,
        text=True,
        check=False,
    )
    r_post = subprocess.run(
        [str(cli_bin), "--scan-dir", str(patch_sandbox), "--format", "json", "--fail-on", "critical"],
        capture_output=True,
        text=True,
        check=False,
    )
    if r_patch.returncode != 0 or r_post.returncode != 0:
        raise RuntimeError("Real GNU patch -p1 or post-patch rescan failed")
    post_cnt = int(json.loads(r_post.stdout).get("total_findings", -1))
    if post_cnt != 0:
        raise RuntimeError(f"Expected 0 post-patch findings, got {post_cnt}")

    r_dl = subprocess.run(
        [str(cli_bin), "--sarif-diff", str(head_sarif), str(head_sarif), "--format", "json", "--fail-on", "critical"],
        capture_output=True,
        text=True,
        check=False,
    )
    r_dr = subprocess.run(
        [str(cli_bin), "--sarif-diff", str(base_sarif), str(head_sarif), "--format", "json", "--fail-on", "critical"],
        capture_output=True,
        text=True,
        check=False,
    )
    r_df = subprocess.run(
        [str(cli_bin), "--sarif-diff", str(head_sarif), str(base_sarif), "--format", "json", "--fail-on", "any"],
        capture_output=True,
        text=True,
        check=False,
    )
    r_dog = subprocess.run(
        [str(cli_bin), "--scan-dir", str(v33_cli_stage / "crates" / "solguard-attest" / "src"), "--format", "json", "--fail-on", "critical"],
        capture_output=True,
        text=True,
        check=False,
    )
    dog_cnt = int(json.loads(r_dog.stdout).get("total_findings", -1))
    if (r_dl.returncode, r_dr.returncode, r_df.returncode, dog_cnt) != (0, 1, 0, 0):
        raise RuntimeError(
            f"Unexpected --sarif-diff or dogfood output: {(r_dl.returncode, r_dr.returncode, r_df.returncode, dog_cnt)}"
        )

    lines = [
        f"# LIVE EXECUTION AGAINST SHIPPED SOLGUARD CLI v3.3.0 (157 Rules / 33 Suites | LIVE main {LIVE_CORE_COMMIT_SHORT} | Bench {PINNED_V33_BENCH_JSON_SHA256[:8]})",
        '$ RUSTFLAGS="-D warnings" cargo test --offline --locked --workspace',
        f"  [PASS] {passed_sum} / {passed_sum} Zero-Crate Rust Tests (564 solguard-core + 5 solguard-attest | #![forbid(unsafe_code)])",
        "",
        "$ solguard-v33-cli --self-test && node --test packages/solguard-verify-ts/test/verify.test.mjs",
        f"  [PASS] 286 / 286 Self-Test Corpus (157 rules, TP={st_j.get('tp')}, TN={st_j.get('tn')}, FP=0, FN=0, 100.00% P/R)",
        "  [PASS] 5 / 5 @solguard/verify TypeScript SDK Suites (0 npm deps | 152 / 152 140B SGATTEST vectors bit-exact)",
        "",
        "$ solguard-v33-cli --scan-dir fixtures/v33_surge_kvault_dca_dln_emode/safe_v33_vault --sarif-out base.sarif",
        f"  [SAFE] {safe_cnt} findings (0% FP on hardened SwitchboardSurge, kVault, Jupiter DCA, deBridge DLN & E-Mode)",
        "$ solguard-v33-cli --scan-dir fixtures/v33_surge_kvault_dca_dln_emode/vulnerable_v33_vault --sarif-out head.sarif --emit-patch s33.patch",
        f"  [VULN] {vuln_cnt} findings (SG-V33-001..005: 4 CRIT / 1 HIGH | 5/5 SARIF fixes[] | patch SHA {patch_sha[:14]}...)",
        "",
        "$ patch -p1 -i s33.patch && solguard-v33-cli --scan-dir ./patched_v33_vault --fail-on critical",
        f"  [REMEDIATED] REAL GNU patch -p1 rc={r_patch.returncode} -> POST-PATCH RESCAN = {post_cnt} FINDINGS ({vuln_cnt} -> {post_cnt} ELIMINATED!)",
        "",
        "$ solguard-v33-cli --sarif-diff (legacy / regression / fixed) && dogfood crates/solguard-attest/src",
        f"  [PR GATE] legacy_debt rc={r_dl.returncode} PASS | new_suite33_regression rc={r_dr.returncode} BLOCKED | remediated rc={r_df.returncode} PASS",
        f"  [DOGFOOD] crates/solguard-attest/src: {dog_cnt} findings (flags=0x01 CLEAN | rule_count=157 | state={EXPECTED_DOGFOOD_STATE_SHA256_PREFIX[:8]}...)",
    ]
    patch_excerpt = "\n".join(patch_text.splitlines()[:10])
    return {
        "terminal_text": "\n".join(lines),
        "patch_sha256": patch_sha,
        "patch_excerpt": patch_excerpt,
        "diff_rcs": [r_dl.returncode, r_dr.returncode, r_df.returncode],
        "dogfood_findings": dog_cnt,
    }


def build_beat01_hero_html(logo_b64: str) -> str:
    return (
        '<div class="hero-wrap">'
        '<div class="hero-top">'
        f'<img class="hero-logo" src="data:image/png;base64,{logo_b64}" alt="SolGuard Logo">'
        '<div>'
        f'<div class="hero-kicker">COLOSSEUM ETERNAL PROJECT #18310 &middot; WEEK-1 SPRINT (1:1 LIVE Core v3.3 {LIVE_CORE_COMMIT_SHORT} &middot; LIVE Pages v3.3 {LIVE_PAGES_COMMIT_SHORT})</div>'
        '<div class="hero-title">SolGuard CLI v3.3.0 -- <span class="accent">157</span> Pure-Rust Rules: Surge, kVault, DCA, DLN &amp; E-Mode</div>'
        f'<div class="hero-sub">33 Suites &middot; 490+0=490 Zero-FP (4.59s) &middot; 15x 5 -&gt; 0 Patches &middot; Day-1 TMPDIR Guard &middot; LIVE Pages ({PINNED_V33_LIVE_PAGES_DATA_SHA256[:8]}...) / Deck ({PINNED_V33_LIVE_DECK_PDF_SHA256[:8]}...)</div>'
        '</div>'
        '</div>'
        '<div class="kpi4">'
        '<div class="kpi-card hi"><div class="kpi-val">157 / 33</div><div class="kpi-lbl">PURE-RUST RULES / SUITES</div><div class="kpi-sub">+5 Suite 33 SwitchboardSurge, Kamino kVault, Jupiter DCA, deBridge DLN &amp; E-Mode</div></div>'
        '<div class="kpi-card"><div class="kpi-val">569 + 5</div><div class="kpi-lbl">OFFLINE RUST &amp; TS TESTS</div><div class="kpi-sub">286/286 Self-Test &middot; 100.00% P/R &middot; 0 Warnings</div></div>'
        '<div class="kpi-card"><div class="kpi-val">490 / 266</div><div class="kpi-lbl">6-REPO PROD / SARIF FIXES[]</div><div class="kpi-sub">-67.44% Noise in 4.59s &middot; 490+0=490 (0 S33 FP)</div></div>'
        '<div class="kpi-card"><div class="kpi-val">152 / 152</div><div class="kpi-lbl">140B SGATTEST PROOFS</div><div class="kpi-sub">rule_count=157 &middot; 0-Finding Dogfood (0x01)</div></div>'
        '</div>'
        '<div class="pillar-row">'
        '<div class="pillar-chip"><strong>0 External Rust Crates</strong> &middot; Cargo.lock = solguard-core + solguard-attest</div>'
        '<div class="pillar-chip"><strong>#![forbid(unsafe_code)]</strong> &middot; Day-1 TMPDIR Guard &middot; 28/28 Action Negs Blocked</div>'
        '<div class="pillar-chip"><strong>15-Suite Real 5 -&gt; 0 Patch</strong> &middot; Suites 19 through 33 Verified via GNU patch -p1</div>'
        '<div class="pillar-chip"><strong>Zero-FP Precision</strong> &middot; 490 + 0 = 490 &middot; Drift oracle.rs:425 triaged &middot; claimed_zero_days=0</div>'
        '</div>'
        '<div class="hero-note">'
        f'<strong>Honest Release Status:</strong> SolGuard v3.3.0 Core ({LIVE_CORE_COMMIT_SHORT}) &amp; v3.3.0 Strict-CSP Pages/Deck ({LIVE_PAGES_COMMIT_SHORT}, HTTP 200, 0 rasters) are LIVE in 1:1 parity on GitHub main; this 60s v3.3.0 Week-1 video overlay is offline-verified and staged pending dual-gate promotion.'
        '</div>'
        '</div>'
    )


def build_beat02_suite33_html() -> str:
    rows = [
        (
            "SG-V33-001",
            "CRITICAL",
            "CWE-347",
            "SwitchboardSurge TEE Quote Signature & Staleness Bypass",
            "Consumes SwitchboardSurge feed without EXPECTED_SWITCHBOARD_SURGE_PROGRAM_ID, verify_ed25519_tee_quote_sig, EXPECTED_SURGE_MR_ENCLAVE, checked slot age & u128 bps cap",
            "0 OSS FP (Fixture 1/1)",
        ),
        (
            "SG-V33-002",
            "CRITICAL",
            "CWE-682",
            "Kamino kVault Allocation Cap & Idle Liquidity Drain Bypass",
            "Rebalances kVault without EXPECTED_KVAULT_PROGRAM_ID pin, kvault_admin.is_signer, checked sum_alloc_bps <= 10_000 & idle_liquidity_after >= min_idle_liquidity_floor",
            "0 OSS FP (Fixture 1/1)",
        ),
        (
            "SG-V33-003",
            "HIGH",
            "CWE-682",
            "Jupiter DCA Keeper Cycle Cadence & Slippage Band Bypass",
            "Fills Jupiter DCA without EXPECTED_JUPITER_DCA_PROGRAM_ID pin, current_dca_ts >= next_cycle_ts, min_out_amount_per_cycle, keeper fee cap & !dca_order_closed check",
            "0 OSS FP (Fixture 1/1)",
        ),
        (
            "SG-V33-004",
            "CRITICAL",
            "CWE-345",
            "deBridge DLN Order Hash Domain & Cross-Chain Replay Bypass",
            "Fulfills DLN order without EXPECTED_DLN_DST_PROGRAM_ID, computed_order_id == expected_dln_order_id, src_chain_id match, receiver/amount checks & !dln_order_fulfilled lock",
            "0 OSS FP (Fixture 1/1)",
        ),
        (
            "SG-V33-005",
            "CRITICAL",
            "CWE-284",
            "Lending E-Mode Category LTV Mismatch & Collateral Elevation Bypass",
            "Borrows in E-Mode without obligation_owner.is_signer, emode_category_enabled, collateral/debt category == obligation_emode_category & checked u128 LTV bound",
            "0 OSS FP (Fixture 1/1)",
        ),
    ]
    tr_html = []
    for rid, sev, cwe, title, desc, oss in rows:
        sev_cls = "sev-crit" if sev == "CRITICAL" else "sev-high"
        tr_html.append(
            "<tr>"
            f'<td><span class="rule-id">{rid}</span></td>'
            f'<td><span class="sev-badge {sev_cls}">{sev}</span></td>'
            f'<td><span class="cwe-tag">{cwe}</span></td>'
            f'<td><div class="r-title">{html.escape(title)}</div><div class="r-desc">{html.escape(desc)}</div></td>'
            f'<td><span class="oss-tag">{html.escape(oss)}</span></td>'
            "</tr>"
        )
    return (
        '<div class="suite-wrap">'
        '<div class="sec-hdr">'
        '<div>'
        '<div class="sec-title">Suite 33 Canonical Rules -- SwitchboardSurge, Kamino kVault, Jupiter DCA, deBridge DLN &amp; E-Mode</div>'
        f'<div class="sec-sub">Analyzer SHA {PINNED_V33_ANALYZER_RS_SHA256[:12]}... &middot; 5 Machine-Applicable SARIF fixes[] + Unified-Diff Autofix Rules &middot; 0 New OSS FP</div>'
        '</div>'
        '<span class="hdr-pill">RULES 153..157 OF 157</span>'
        '</div>'
        '<table class="suite-tbl">'
        '<thead><tr><th>Rule ID</th><th>Severity</th><th>CWE</th><th>Vulnerability Class &amp; Auto-Fix Guard</th><th>6-Repo OSS Delta (+0)</th></tr></thead>'
        f'<tbody>{"".join(tr_html)}</tbody>'
        '</table>'
        '<div class="suite-foot">'
        f'<span><strong>Suite 33 Fixture Proof:</strong> vulnerable_v33_vault (5 findings: 4 CRIT / 1 HIGH) -&gt; REAL GNU patch -p1 ({EXPECTED_SUITE33_PATCH_SHA256_PREFIX[:8]}...) -&gt; <strong>0 findings</strong></span>'
        '<span><strong>Hardened Control:</strong> safe_v33_vault = <strong>0 FP</strong> across all 5 Suite 33 sites</span>'
        '</div>'
        '</div>'
    )


def build_beat04_benchmark_html(bench_data: Dict[str, Any]) -> str:
    repos_meta = [
        ("drift_protocol_v2", "drift-labs/protocol-v2", "13e8e9b8", "+0 (S25 oracle.rs triaged)"),
        ("kamino_klend", "kamino-finance/klend", "412225a7", "+0 (0 S33 kVault/EMode FP)"),
        ("orca_whirlpools", "orca-so/whirlpools", "044d0828", "+0 (0 S33 Surge/DCA FP)"),
        ("token_2022", "solana-program/token-2022", "23050008", "+0 (0 S24..33 SPL FP)"),
        ("marinade_liquid_staking", "marinade-finance/liquid-staking", "ee498aa5", "+0 (0 S14..33 FP)"),
        ("sealevel_attacks", "coral-xyz/sealevel-attacks", "24555d04", "+0 (11/11, 0/11 rec)"),
    ]
    repos_obj = bench_data["repositories"]
    rows_html = []
    tot_wall = 0.0
    tot_disc = 0
    for key, label, commit_s, s33_note in repos_meta:
        r = repos_obj[key]
        ex = r["exclude_tests_scan"]
        rw = r["raw_scan"]
        disc = int(ex["files_discovered"])
        prod_f = int(ex["files_scanned"])
        loc = int(ex["total_loc"])
        raw_n = int(rw["total_findings"])
        prod_n = int(ex["total_findings"])
        noise = ((raw_n - prod_n) * 100.0 / float(raw_n)) if raw_n > 0 else 0.0
        wall = float(ex["wall_ms"])
        rem = ex["v18_remediation"]
        fixes = int(rem["sarif_fixes"])
        hunks = int(rem["patch_hunks"])
        pfiles = int(rem["patch_files"])
        tot_wall += wall
        tot_disc += disc
        noise_txt = f"-{noise:.2f}%" if noise > 0 else "0.00%"
        rows_html.append(
            "<tr>"
            f'<td><div class="repo-nm">{html.escape(label)}</div><div class="repo-cm">commit {commit_s}</div></td>'
            f'<td class="num">{disc} -&gt; {prod_f}</td>'
            f'<td class="num">{loc:,}</td>'
            f'<td class="num">{raw_n:,} -&gt; <strong>{prod_n}</strong></td>'
            f'<td class="num teal">{noise_txt}</td>'
            f'<td class="num"><span class="s33-pill">{html.escape(s33_note)}</span></td>'
            f'<td class="num">{fixes} / {hunks} / {pfiles} <span class="pass-tag">PASS</span></td>'
            f'<td class="num">{wall:,.2f} ms</td>'
            "</tr>"
        )
    ct = bench_data["corpus_totals"]
    return (
        '<div class="bench-wrap">'
        '<div class="sec-hdr">'
        '<div>'
        '<div class="sec-title">Real 6-Repo Solana OSS Benchmark -- Exact 490 + 0 = 490 Prod Candidates in 4.59s</div>'
        f'<div class="sec-sub">Pinned Telemetry {PINNED_V33_BENCH_JSON_SHA256[:12]}... &middot; Unprivileged Airgapped RO Sandbox &middot; 0 Crashes Across 1,049 Files (402,710 Total / 231,127 Prod LOC)</div>'
        '</div>'
        '<span class="hdr-pill">6 / 6 GNU PATCH PASS</span>'
        '</div>'
        '<table class="bench-tbl">'
        '<thead><tr><th>Solana OSS Repository</th><th class="num">Files</th><th class="num">Prod LOC</th><th class="num">Raw -&gt; Prod</th><th class="num">Noise Cut</th><th class="num">Suite 33 Delta</th><th class="num">Fixes / Hunks / Files</th><th class="num">Prod Wall</th></tr></thead>'
        f'<tbody>{"".join(rows_html)}</tbody>'
        '<tfoot><tr>'
        '<td>TOTAL (6 PINNED REPOS)</td>'
        f'<td class="num">{tot_disc:,} -&gt; {int(ct["total_rs_files"])}</td>'
        f'<td class="num">{int(ct["total_loc"]):,}</td>'
        f'<td class="num">{int(ct["total_raw_findings"]):,} -&gt; <strong>{int(ct["total_prod_findings"])}</strong></td>'
        f'<td class="num teal">-{float(ct["corpus_noise_reduction_pct"]):.2f}%</td>'
        f'<td class="num"><strong>+{int(ct["total_v33_suite33_prod_findings"])} (490+0)</strong></td>'
        f'<td class="num"><strong>{int(ct["total_prod_sarif_fixes"])} / {int(ct["total_prod_patch_hunks"])} / {int(ct["total_prod_patch_files"])} (6/6)</strong></td>'
        f'<td class="num"><strong>{tot_wall:,.2f} ms</strong></td>'
        '</tr></tfoot>'
        '</table>'
        '<div class="bench-foot">'
        '<strong>Candid Drift &amp; OSS Triage Note:</strong> Suite 33 adds 0 new FP across 6 flagship repos (490 + 0 = 490 in 4.59s). Preserved drift-labs/protocol-v2 programs/drift/src/state/oracle.rs:425 (SG-V25-003 get_pyth_price, INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER) and token-2022 clients/rust-legacy/src/token.rs:639 are heuristic static audit candidates (claimed_zero_days = 0). Sealevel 11/11 (0/11 rec FP); Marinade 0 S14..33 FP.'
        '</div>'
        '</div>'
    )


def build_beat05_split_html(pw_patch_b64: str, patch_excerpt: str, patch_sha: str) -> str:
    return (
        '<div class="split-wrap">'
        '<div class="split-left">'
        f'<div class="pane-lbl">LIVE v3.3 STRICT-CSP WORKBENCH (HTTP 200 AT {LIVE_PAGES_COMMIT_SHORT} &middot; default-src &apos;self&apos; &middot; 0 CDN &middot; 0 ERRORS)</div>'
        f'<div class="shot-box"><img src="data:image/png;base64,{pw_patch_b64}" alt="Live v3.3 Workbench Patch Inspector"></div>'
        '</div>'
        '<div class="split-right">'
        '<div class="side-card">'
        '<div class="side-title">15-Suite Real GNU patch -p1 (5 -&gt; 0) Proof</div>'
        '<div class="mini-grid-2col">'
        '<div class="mini-row"><span>S19 CPI Taint / v0.31</span><strong class="teal">5-&gt;0</strong></div>'
        '<div class="mini-row"><span>S26 cNFT / Nonce</span><strong class="teal">5-&gt;0</strong></div>'
        '<div class="mini-row"><span>S20 T22 Hook / ALT</span><strong class="teal">5-&gt;0</strong></div>'
        '<div class="mini-row"><span>S27 Lend / CLMM</span><strong class="teal">5-&gt;0</strong></div>'
        '<div class="mini-row"><span>S21 Post-CPI / Rem</span><strong class="teal">5-&gt;0</strong></div>'
        '<div class="mini-row"><span>S28 Passkey / ZK</span><strong class="teal">5-&gt;0</strong></div>'
        '<div class="mini-row"><span>S22 Flash / Realloc</span><strong class="teal">5-&gt;0</strong></div>'
        '<div class="mini-row"><span>S29 VRF / DLMM</span><strong class="teal">5-&gt;0</strong></div>'
        '<div class="mini-row"><span>S23 RetData / Hook</span><strong class="teal">5-&gt;0</strong></div>'
        '<div class="mini-row"><span>S30 Restake / ACL</span><strong class="teal">5-&gt;0</strong></div>'
        '<div class="mini-row"><span>S24 T22 Deep Triage</span><strong class="teal">5-&gt;0</strong></div>'
        '<div class="mini-row"><span>S31 Rollup / Blinks</span><strong class="teal">5-&gt;0</strong></div>'
        '<div class="mini-row"><span>S25 BPF v3 / Oracle</span><strong class="teal">5-&gt;0</strong></div>'
        '<div class="mini-row"><span>S32 Sanctum / v4</span><strong class="teal">5-&gt;0</strong></div>'
        '<div class="mini-row hi span2"><span>S33 SwitchboardSurge / kVault / DCA / DLN / E-Mode</span><strong class="teal">5-&gt;0</strong></div>'
        '</div>'
        '<div class="mini-meta">Real 6-Repo OSS: <strong>266 SARIF fixes[]</strong> / 235 hunks / 88 files (6/6 dry-run PASS)</div>'
        '</div>'
        '<div class="side-card code-card">'
        f'<div class="side-title">LIVE SUITE 33 --emit-patch EXCERPT ({patch_sha[:12]}...)</div>'
        f'<pre class="mini-pre">{html.escape(patch_excerpt)}</pre>'
        '</div>'
        '</div>'
        '</div>'
    )


def build_beat06_sarif_diff_html(pw_diff_b64: str, diff_rcs: List[int]) -> str:
    return (
        '<div class="split-wrap">'
        '<div class="split-left">'
        f'<div class="pane-lbl">LIVE v3.3 WORKBENCH --sarif-diff PR COMMENT PREVIEW ({LIVE_PAGES_COMMIT_SHORT} &middot; LOCALHOST STRICT-CSP)</div>'
        f'<div class="shot-box"><img src="data:image/png;base64,{pw_diff_b64}" alt="Live v3.3 SARIF Diff Inspector"></div>'
        '</div>'
        '<div class="split-right">'
        '<div class="side-card">'
        '<div class="side-title">Live v3.3.0 Suite 33 --sarif-diff PR Gate</div>'
        '<div class="gate-list">'
        f'<div class="gate-item ok"><strong>1. Legacy Debt Unchanged</strong><span>exit rc={diff_rcs[0]} PASS (0 alert fatigue on baseline)</span></div>'
        f'<div class="gate-item blk"><strong>2. New Suite 33 Regression</strong><span>exit rc={diff_rcs[1]} BLOCKED (+5 new: 4 CRIT / 1 HIGH)</span></div>'
        f'<div class="gate-item ok"><strong>3. Post-Patch Remediated</strong><span>exit rc={diff_rcs[2]} PASS (0 regressions, merge cleared)</span></div>'
        '</div>'
        '</div>'
        '<div class="side-card">'
        '<div class="side-title">Hardened GitHub Composite Action (action.yml)</div>'
        '<div class="bullet-list">'
        f'<div>&bull; Pinned action.yml SHA: <code>{PINNED_V33_ACTION_YML_SHA256[:12]}...</code></div>'
        '<div>&bull; 28/28 adversarial bash negatives blocked rc=2 (0 injection)</div>'
        '<div>&bull; Day-1 TMPDIR/TEMP/TMP guard + //root &amp; ///run pre-lstat</div>'
        '<div>&bull; Native OASIS SARIF 2.1.0 + LSP 3.17 IDE diagnostics</div>'
        '</div>'
        '</div>'
        '<div class="side-card grow-card">'
        '<div class="side-title">Deterministic PR Fingerprint Matching</div>'
        '<div class="bullet-list">'
        '<div>&bull; Primary key: <code>(ruleId, partialFingerprints)</code></div>'
        '<div>&bull; Line-shift fallback: <code>(ruleId, uri, symbol, snippet)</code></div>'
        '<div>&bull; Zero alert fatigue on pre-existing baseline findings</div>'
        '</div>'
        '</div>'
        '</div>'
        '</div>'
    )


def build_beat07_webcrypto_html(pw_webcrypto_b64: str) -> str:
    return (
        '<div class="split-wrap">'
        '<div class="split-left">'
        f'<div class="pane-lbl">LIVE BROWSER WEBCRYPTO VERIFIER ({LIVE_PAGES_COMMIT_SHORT} &middot; crypto.subtle SHA-256 == PURE-JS FIPS 180-4)</div>'
        f'<div class="shot-box"><img src="data:image/png;base64,{pw_webcrypto_b64}" alt="Live v3.3 WebCrypto Verifier"></div>'
        '</div>'
        '<div class="split-right">'
        '<div class="side-card">'
        '<div class="side-title">@solguard/verify v3.3.0 (152 / 152 Vectors)</div>'
        '<div class="mini-grid">'
        '<div class="mini-row"><span>Historical Reference Proofs (v1.2..v3.2)</span><strong class="teal">145 / 145 VALID</strong></div>'
        '<div class="mini-row hi"><span>Shipped v3.3.0 Proofs (rule_count=157)</span><strong class="teal">7 / 7 VALID</strong></div>'
        '<div class="mini-row"><span>Node.js ESM / WebCrypto Test Suites</span><strong class="teal">5 / 5 PASS</strong></div>'
        '<div class="mini-row"><span>Tamper Rejection (1-bit / magic / flags)</span><strong class="teal">3 / 3 BLOCKED</strong></div>'
        '</div>'
        f'<div class="mini-meta">SDK Module SHA <code>{PINNED_V33_TS_INDEX_SHA256[:12]}...</code> &middot; <strong>0 npm runtime dependencies</strong></div>'
        '</div>'
        '<div class="side-card">'
        '<div class="side-title">v3.3.0 Dogfood Clean Gate (crates/solguard-attest)</div>'
        '<div class="bullet-list">'
        '<div>&bull; Files Scanned: <strong>1 file (772 LOC) -&gt; 0 findings</strong></div>'
        '<div>&bull; Layout: <strong>140 bytes</strong> (magic <code>SGATTEST</code>, <code>flags=0x01 CLEAN</code>)</div>'
        '<div>&bull; Rule Count: <strong>157</strong> (<code>critical=0, high=0</code>)</div>'
        f'<div>&bull; state_sha256: <code>{EXPECTED_DOGFOOD_STATE_SHA256_PREFIX}...</code></div>'
        '</div>'
        '</div>'
        '<div class="side-card grow-card">'
        '<div class="side-title">Honest Solana Devnet Attestation Scope</div>'
        '<div class="bullet-list">'
        '<div>&bull; <code>devnet_program_deployed = false</code> &middot; <code>0</code> fabricated TX</div>'
        f'<div>&bull; Prepared Deployer: <code>{EXPECTED_DEVNET_PUBKEY[:24]}...</code></div>'
        '</div>'
        '</div>'
        '</div>'
        '</div>'
    )


def build_frame_html(
    beat_id: int,
    total_beats: int,
    chapter: str,
    caption: str,
    body_html: str,
    logo_b64: str,
) -> str:
    pct = int(round((beat_id / float(total_beats)) * 100.0))
    sub_tag = (
        f"SolGuard CLI v3.3.0 (157 Rules / 33 Suites | 1:1 LIVE Core {LIVE_CORE_COMMIT_SHORT} + LIVE Pages {LIVE_PAGES_COMMIT_SHORT} | 60s video staged) | "
        f"claimed_zero_days = 0 | devnet_program_deployed = false | Pubkey {EXPECTED_DEVNET_PUBKEY}"
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: 1920px; height: 1080px; overflow: hidden;
    background: #070b14; color: #f1f5f9;
    font-family: 'DejaVu Sans', 'Liberation Sans', sans-serif;
  }}
  .frame {{
    width: 1920px; height: 1080px;
    display: flex; flex-direction: column;
    background: radial-gradient(circle at 14% 12%, rgba(153,69,255,0.16), transparent 44%),
                radial-gradient(circle at 86% 84%, rgba(20,241,149,0.12), transparent 46%),
                #070b14;
  }}
  .topbar {{
    height: 60px; padding: 0 36px;
    display: flex; align-items: center; justify-content: space-between;
    background: rgba(11,17,32,0.96);
    border-bottom: 1px solid rgba(148,163,184,0.20);
    position: relative;
  }}
  .brand {{ display: flex; align-items: center; gap: 14px; font-weight: 800; font-size: 19px; letter-spacing: 0.4px; }}
  .brand img {{ width: 32px; height: 32px; border-radius: 7px; }}
  .brand .accent, .accent {{ color: #14f195; }}
  .teal {{ color: #14f195; }}
  .pill {{
    background: rgba(153,69,255,0.18); border: 1px solid rgba(153,69,255,0.52);
    color: #e9d5ff; padding: 6px 18px; border-radius: 999px;
    font-size: 15px; font-weight: 700; letter-spacing: 0.4px;
    white-space: nowrap; flex-shrink: 0;
  }}
  .prog-track {{ position: absolute; left: 0; right: 0; bottom: 0; height: 3px; background: rgba(148,163,184,0.18); }}
  .prog-fill {{ height: 3px; width: {pct}%; background: linear-gradient(90deg, #14f195, #9945ff); }}
  .stage {{
    flex: 1; padding: 14px 28px 10px 28px;
    display: flex; align-items: center; justify-content: center;
    overflow: hidden;
  }}
  .viewport {{
    width: 100%; height: 100%;
    border-radius: 14px; border: 1px solid rgba(148,163,184,0.24);
    background: #0b1120; overflow: hidden;
    display: flex; align-items: center; justify-content: center;
    box-shadow: 0 18px 46px rgba(0,0,0,0.48);
  }}
  .hero-wrap {{
    width: 100%; height: 100%; padding: 44px 56px;
    display: flex; flex-direction: column; justify-content: space-between;
    background: radial-gradient(circle at 18% 18%, rgba(153,69,255,0.24), transparent 48%),
                radial-gradient(circle at 82% 82%, rgba(20,241,149,0.18), transparent 48%), #09101f;
  }}
  .hero-top {{ display: flex; align-items: center; gap: 30px; }}
  .hero-logo {{ width: 122px; height: 122px; border-radius: 24px; border: 2px solid rgba(20,241,149,0.45); box-shadow: 0 12px 32px rgba(20,241,149,0.18); }}
  .hero-kicker {{ font-size: 14.8px; font-weight: 800; color: #c4b5fd; letter-spacing: 1.0px; margin-bottom: 10px; }}
  .hero-title {{ font-size: 38.5px; font-weight: 900; color: #f8fafc; letter-spacing: -0.5px; line-height: 1.14; }}
  .hero-sub {{ font-size: 15.6px; color: #cbd5e1; margin-top: 10px; }}
  .kpi4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; }}
  .kpi-card {{
    background: rgba(15,23,42,0.92); border: 1px solid rgba(148,163,184,0.28);
    border-radius: 14px; padding: 22px 22px;
  }}
  .kpi-card.hi {{ border-color: rgba(20,241,149,0.62); background: rgba(20,241,149,0.08); }}
  .kpi-val {{ font-size: 44px; font-weight: 900; color: #f8fafc; letter-spacing: -0.5px; }}
  .kpi-lbl {{ font-size: 14.2px; font-weight: 800; color: #14f195; margin-top: 8px; letter-spacing: 0.4px; }}
  .kpi-sub {{ font-size: 13.6px; color: #cbd5e1; margin-top: 8px; line-height: 1.38; }}
  .pillar-row {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 15px; }}
  .pillar-chip {{
    background: rgba(153,69,255,0.12); border: 1px solid rgba(153,69,255,0.36);
    border-radius: 10px; padding: 14px 20px; font-size: 15.0px; color: #e2e8f0;
  }}
  .pillar-chip strong {{ color: #14f195; }}
  .hero-note {{
    background: rgba(20,241,149,0.08); border: 1px solid rgba(20,241,149,0.34);
    border-radius: 10px; padding: 15px 22px; font-size: 15.0px; color: #e2e8f0; line-height: 1.44;
  }}
  .hero-note strong {{ color: #14f195; }}
  .suite-wrap, .bench-wrap {{
    width: 100%; height: 100%; padding: 30px 44px;
    display: flex; flex-direction: column; justify-content: space-between;
    background: #09101f;
  }}
  .sec-hdr {{ display: flex; align-items: center; justify-content: space-between; gap: 20px; }}
  .sec-title {{ font-size: 26.5px; font-weight: 900; color: #f8fafc; letter-spacing: -0.3px; }}
  .sec-sub {{ font-size: 14.6px; color: #94a3b8; margin-top: 6px; }}
  .hdr-pill {{
    background: rgba(20,241,149,0.14); border: 1px solid rgba(20,241,149,0.52);
    color: #14f195; padding: 9px 18px; border-radius: 999px;
    font-size: 15px; font-weight: 800; white-space: nowrap; flex-shrink: 0;
  }}
  .suite-tbl, .bench-tbl {{ width: 100%; border-collapse: collapse; margin: 12px 0; }}
  .suite-tbl th, .bench-tbl th {{
    text-align: left; font-size: 14px; font-weight: 800; color: #94a3b8;
    text-transform: uppercase; letter-spacing: 0.6px;
    padding: 13px 14px; background: #101a30; border-bottom: 2px solid #263a5e;
  }}
  .suite-tbl td, .bench-tbl td {{
    padding: 13px 14px; border-bottom: 1px solid rgba(148,163,184,0.16);
    vertical-align: middle; font-size: 15.2px; color: #e2e8f0;
  }}
  .bench-tbl td {{ padding: 13px 14px; }}
  .bench-tbl tfoot td {{
    background: rgba(20,241,149,0.10); border-top: 2px solid rgba(20,241,149,0.5);
    font-size: 16px; color: #f8fafc; font-weight: 800; padding: 15px 14px;
  }}
  .num {{ text-align: right !important; font-family: 'DejaVu Sans Mono', monospace; white-space: nowrap; }}
  .rule-id {{ font-family: 'DejaVu Sans Mono', monospace; font-weight: 800; color: #7dd3fc; font-size: 16px; white-space: nowrap; }}
  .sev-badge {{
    display: inline-block; padding: 4px 11px; border-radius: 6px;
    font-size: 13px; font-weight: 800; white-space: nowrap;
  }}
  .sev-crit {{ background: rgba(239,68,68,0.22); border: 1px solid #ef4444; color: #fca5a5; }}
  .sev-high {{ background: rgba(245,158,11,0.22); border: 1px solid #f59e0b; color: #fcd34d; }}
  .cwe-tag {{ font-family: 'DejaVu Sans Mono', monospace; color: #c4b5fd; font-weight: 700; white-space: nowrap; }}
  .r-title {{ font-weight: 800; color: #f8fafc; font-size: 15.6px; }}
  .r-desc {{ color: #94a3b8; font-size: 13.4px; margin-top: 4px; }}
  .oss-tag, .s33-pill {{
    display: inline-block; padding: 4px 10px; border-radius: 6px;
    background: rgba(153,69,255,0.18); border: 1px solid rgba(153,69,255,0.42);
    color: #e9d5ff; font-size: 12.6px; font-weight: 700; white-space: nowrap;
  }}
  .repo-nm {{ font-weight: 800; color: #f8fafc; font-size: 16px; }}
  .repo-cm {{ font-family: 'DejaVu Sans Mono', monospace; font-size: 12.5px; color: #94a3b8; margin-top: 2px; }}
  .pass-tag {{
    display: inline-block; margin-left: 6px; padding: 2px 7px; border-radius: 4px;
    background: rgba(20,241,149,0.18); color: #14f195; font-size: 12px; font-weight: 800;
  }}
  .suite-foot {{
    display: flex; justify-content: space-between; align-items: center; gap: 20px;
    background: rgba(20,241,149,0.09); border: 1px solid rgba(20,241,149,0.38);
    border-radius: 10px; padding: 14px 22px; font-size: 15.0px; color: #e2e8f0;
  }}
  .suite-foot strong {{ color: #14f195; }}
  .bench-foot {{
    background: rgba(245,158,11,0.12); border: 1px solid rgba(245,158,11,0.52);
    border-radius: 10px; padding: 13px 20px; font-size: 13.6px; color: #fde68a; line-height: 1.44;
  }}
  .term-box {{
    width: 100%; height: 100%; display: flex; flex-direction: column;
    background: #080d18; font-family: 'DejaVu Sans Mono', 'Liberation Mono', monospace;
  }}
  .term-hdr {{
    height: 44px; padding: 0 22px; background: #10192b;
    border-bottom: 1px solid rgba(148,163,184,0.2);
    display: flex; align-items: center; justify-content: space-between;
    font-size: 15px; color: #94a3b8;
  }}
  .dots {{ display: flex; gap: 9px; }}
  .dot {{ width: 13px; height: 13px; border-radius: 50%; }}
  .dot.r {{ background: #ef4444; }} .dot.y {{ background: #f59e0b; }} .dot.g {{ background: #14f195; }}
  .term-pre {{
    flex: 1; padding: 24px 32px; font-size: 17.6px; line-height: 1.56;
    color: #e2e8f0; white-space: pre-wrap; overflow: hidden;
  }}
  .split-wrap {{
    width: 100%; height: 100%; padding: 20px 24px;
    display: grid; grid-template-columns: 1.48fr 1fr; gap: 22px;
    background: #09101f;
  }}
  .split-left {{ display: flex; flex-direction: column; gap: 10px; overflow: hidden; }}
  .pane-lbl {{
    font-size: 12.6px; font-weight: 800; color: #7dd3fc; letter-spacing: 0.4px;
    background: rgba(56,189,248,0.12); border: 1px solid rgba(56,189,248,0.34);
    border-radius: 8px; padding: 8px 14px; white-space: nowrap; overflow: hidden;
  }}
  .shot-box {{
    flex: 1; border-radius: 10px; border: 1px solid #2a3e66;
    background: #070b14; overflow: hidden;
    display: flex; align-items: center; justify-content: center;
  }}
  .shot-box img {{ width: 100%; height: 100%; object-fit: contain; display: block; }}
  .split-right {{ display: flex; flex-direction: column; gap: 10px; justify-content: flex-start; overflow: hidden; }}
  .side-card {{
    background: rgba(15,23,42,0.92); border: 1px solid rgba(148,163,184,0.28);
    border-radius: 12px; padding: 11px 16px; display: flex; flex-direction: column; gap: 6px;
  }}
  .code-card {{ flex: 1; overflow: hidden; }}
  .grow-card {{ flex: 1; justify-content: center; }}
  .side-title {{ font-size: 15.4px; font-weight: 800; color: #14f195; }}
  .mini-grid {{ display: flex; flex-direction: column; gap: 4px; }}
  .mini-grid-2col {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 4px 8px; }}
  .mini-row {{
    display: flex; justify-content: space-between; align-items: center; gap: 8px;
    padding: 4px 10px; border-radius: 6px; background: rgba(30,41,59,0.72);
    font-size: 11.6px; color: #e2e8f0; white-space: nowrap;
  }}
  .mini-row.hi {{ background: rgba(20,241,149,0.14); border: 1px solid rgba(20,241,149,0.48); }}
  .mini-row.span2 {{ grid-column: 1 / -1; }}
  .mini-meta {{ font-size: 12.0px; color: #cbd5e1; }}
  .mini-meta code, .bullet-list code {{ font-family: 'DejaVu Sans Mono', monospace; color: #7dd3fc; }}
  .mini-pre {{
    flex: 1; font-family: 'DejaVu Sans Mono', monospace; font-size: 11.0px; line-height: 1.32;
    color: #cbd5e1; background: #070b14; border: 1px solid #24385c;
    border-radius: 8px; padding: 8px 12px; overflow: hidden; white-space: pre-wrap; word-break: break-word;
  }}
  .gate-list {{ display: flex; flex-direction: column; gap: 11px; }}
  .gate-item {{
    padding: 12px 15px; border-radius: 9px; display: flex; flex-direction: column; gap: 4px;
    font-size: 14.8px;
  }}
  .gate-item.ok {{ background: rgba(20,241,149,0.10); border: 1px solid rgba(20,241,149,0.44); color: #d1fae5; }}
  .gate-item.blk {{ background: rgba(239,68,68,0.16); border: 1px solid rgba(239,68,68,0.56); color: #fee2e2; }}
  .bullet-list {{ display: flex; flex-direction: column; gap: 9px; font-size: 14.4px; color: #e2e8f0; line-height: 1.40; }}
  .closing-wrap {{
    width: 100%; height: 100%; padding: 34px 52px;
    display: flex; flex-direction: column; justify-content: space-between;
    background: radial-gradient(circle at 20% 20%, rgba(153,69,255,0.22), transparent 50%),
                radial-gradient(circle at 80% 80%, rgba(20,241,149,0.16), transparent 50%), #09101f;
  }}
  .closing-title {{ font-size: 36px; font-weight: 900; color: #f8fafc; letter-spacing: -0.5px; }}
  .closing-sub {{ font-size: 15.8px; color: #94a3b8; margin-top: 8px; }}
  .grid4 {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 15px; margin-top: 18px; }}
  .card4 {{
    background: rgba(15,23,42,0.88); border: 1px solid rgba(148,163,184,0.26);
    border-radius: 12px; padding: 15px 20px;
  }}
  .card4 h3 {{ font-size: 17.0px; color: #14f195; margin-bottom: 5px; }}
  .card4 .url {{ font-size: 14.0px; color: #e2e8f0; font-family: 'DejaVu Sans Mono', monospace; }}
  .card4 .desc {{ font-size: 13.0px; color: #94a3b8; margin-top: 5px; line-height: 1.38; }}
  .stats4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin-top: 16px; }}
  .stat-tile {{
    background: rgba(153,69,255,0.12); border: 1px solid rgba(153,69,255,0.38);
    border-radius: 10px; padding: 14px 18px;
  }}
  .stat-tile .val {{ font-size: 30px; font-weight: 900; color: #f8fafc; }}
  .stat-tile .lbl {{ font-size: 12.5px; color: #14f195; font-weight: 700; margin-top: 4px; }}
  .stat-tile .sub {{ font-size: 12px; color: #cbd5e1; margin-top: 4px; }}
  .prov-bar {{
    background: rgba(20,241,149,0.08); border: 1px solid rgba(20,241,149,0.34);
    border-radius: 10px; padding: 12px 20px; font-size: 12.8px; color: #cbd5e1;
    font-family: 'DejaVu Sans Mono', monospace; display: flex; justify-content: space-between; gap: 14px;
  }}
  .prov-bar strong {{ color: #14f195; }}
  .honest-box {{
    background: rgba(245,158,11,0.13); border: 1px solid rgba(245,158,11,0.60);
    border-radius: 10px; padding: 13px 20px; font-size: 13.0px; line-height: 1.44; color: #fde68a;
  }}
  .capbar {{
    height: 100px; padding: 10px 38px 12px 38px;
    background: rgba(7,11,20,0.98);
    border-top: 1px solid rgba(148,163,184,0.22);
    display: flex; flex-direction: column; justify-content: center; align-items: center; gap: 6px;
  }}
  .captext {{
    font-size: 17.0px; font-weight: 700; color: #f8fafc; text-align: center;
  }}
  .subtag {{
    font-size: 12.0px; font-weight: 600; color: #94a3b8; text-align: center;
  }}
</style>
</head>
<body>
<div class="frame">
  <div class="topbar">
    <div class="brand">
      <img src="data:image/png;base64,{logo_b64}" alt="SolGuard">
      <span>SOLGUARD CLI v3.3.0 &middot; <span class="accent">COLOSSEUM ETERNAL #18310 &middot; WEEK-1 SPRINT (60s)</span></span>
    </div>
    <div class="pill">BEAT {beat_id:02d} / {total_beats:02d} &middot; {html.escape(chapter)}</div>
    <div class="prog-track"><div class="prog-fill"></div></div>
  </div>
  <div class="stage">
    <div class="viewport">
      {body_html}
    </div>
  </div>
  <div class="capbar">
    <div class="captext">{html.escape(caption)}</div>
    <div class="subtag">{html.escape(sub_tag)}</div>
  </div>
</div>
</body>
</html>
"""


def build_week1_60s_video(
    v33_cli_stage: Path,
    v33_live_pages_stage: Path,
    out_dir: Path,
    piper_model: Path,
) -> Dict[str, Any]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(f"playwright unavailable: {exc}") from exc

    home_cargo = str(Path.home() / ".cargo" / "bin" / "cargo")
    chrome_bin = find_executable("SOLGUARD_CHROME_BIN", CHROME_CANDIDATES, ("google-chrome", "chromium"))
    piper_bin = find_executable("SOLGUARD_PIPER_BIN", PIPER_CANDIDATES, ("piper", "piper-tts"))
    ffmpeg_bin = find_executable("SOLGUARD_FFMPEG_BIN", ("/usr/bin/ffmpeg",), ("ffmpeg",))
    cargo_bin = find_executable(
        "SOLGUARD_CARGO_BIN",
        (home_cargo, "/usr/local/rust-1.100.0/bin/cargo", "/usr/local/cargo/bin/cargo", "/usr/bin/cargo"),
        ("cargo",),
    )
    node_bin = find_executable("SOLGUARD_NODE_BIN", ("/usr/bin/node", "/usr/local/bin/node"), ("node",))
    patch_bin = find_executable("SOLGUARD_PATCH_BIN", ("/usr/bin/patch", "/bin/patch"), ("patch",))

    if not all((chrome_bin, piper_bin, ffmpeg_bin, cargo_bin, node_bin, patch_bin)):
        raise RuntimeError(
            f"Missing binaries: chrome={chrome_bin} piper={piper_bin} ffmpeg={ffmpeg_bin} "
            f"cargo={cargo_bin} node={node_bin} patch={patch_bin}"
        )

    bench_p = v33_cli_stage / "benchmarks" / "real_oss_6repo_benchmark_v33.json"
    analyzer_p = v33_cli_stage / "crates" / "solguard-core" / "src" / "v33_surge_kvault_dca_dln_emode_analyzer.rs"
    ts_index_p = v33_cli_stage / "packages" / "solguard-verify-ts" / "src" / "index.mjs"
    action_p = v33_cli_stage / "action.yml"
    core_sums_p = v33_cli_stage / "SHA256SUMS.txt"
    lic_v33_p = v33_cli_stage / "LICENSE"
    deck_p = v33_live_pages_stage / "deck" / "solguard_v33_colosseum_accelerator_deck.pdf"
    pages_data_p = v33_live_pages_stage / "docs" / "data" / "v33_benchmark_and_vectors.json"
    pages_sums_p = v33_live_pages_stage / "SHA256SUMS.txt"
    logo_p = v33_live_pages_stage / "docs" / "media" / "logo_solguard_v13_1024x1024.png"
    lic_pages_p = v33_live_pages_stage / "LICENSE"
    docs_dir = v33_live_pages_stage / "docs"

    for p, exp in (
        (bench_p, PINNED_V33_BENCH_JSON_SHA256),
        (analyzer_p, PINNED_V33_ANALYZER_RS_SHA256),
        (ts_index_p, PINNED_V33_TS_INDEX_SHA256),
        (action_p, PINNED_V33_ACTION_YML_SHA256),
        (core_sums_p, PINNED_V33_CORE_SHA256SUMS_SHA256),
        (lic_v33_p, PINNED_LICENSE_SHA256),
        (deck_p, PINNED_V33_LIVE_DECK_PDF_SHA256),
        (pages_data_p, PINNED_V33_LIVE_PAGES_DATA_SHA256),
        (pages_sums_p, PINNED_V33_LIVE_PAGES_SHA256SUMS_SHA256),
        (logo_p, PINNED_LOGO_PNG_SHA256),
        (lic_pages_p, PINNED_LICENSE_SHA256),
    ):
        if not p.is_file():
            raise RuntimeError(f"Missing pinned upstream file: {p}")
        actual = sha256_file(p)
        if actual != exp:
            raise RuntimeError(f"Upstream pin mismatch for {p.name}: {actual} != {exp}")

    bench_data = json.loads(bench_p.read_text(encoding="ascii"))
    logo_b64 = base64.b64encode(logo_p.read_bytes()).decode("ascii")

    prof_dir = tempfile.mkdtemp(prefix="chrome_prof_sg33w1_", dir="/tmp")
    work_dir = tempfile.mkdtemp(prefix="sg33w1_build_", dir="/tmp")
    work_p = Path(work_dir)

    handler_cls = functools.partial(StrictCspDocsHandler, directory=str(docs_dir))
    server = ReusableThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        # 1. Synthesize exact 60.000s Piper neural TTS audio (-17.4 dBFS) + subtle harmonic pad
        timeline, master_wav = synthesize_piper_beats_60s(piper_bin, piper_model, ffmpeg_bin, work_p)

        # 2. Execute live read-only cargo test (569/569) + node --test (5/5) + CLI + REAL patch -p1 (5 -> 0)
        live_cli = capture_live_v33_unified_terminal(v33_cli_stage, cargo_bin, node_bin, patch_bin, work_p)

        # 3. Capture element-scoped LIVE Strict-CSP Workbench views & render all 8 1920x1080 beat frames
        browser_env = _isolated_browser_env(Path(prof_dir))
        pw_shots: Dict[str, Path] = {}
        beat_frames_dir = work_p / "beat_frames"
        beat_frames_dir.mkdir(parents=True, exist_ok=True)

        with sync_playwright() as p_pw:
            ctx = p_pw.chromium.launch_persistent_context(
                user_data_dir=prof_dir,
                executable_path=chrome_bin,
                headless=True,
                env=browser_env,
                args=[
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-extensions",
                    "--disable-background-networking",
                    "--disable-sync",
                    "--metrics-recording-only",
                    "--no-first-run",
                ],
                viewport={"width": 1340, "height": 900},
            )
            try:
                page = ctx.pages[0] if ctx.pages else ctx.new_page()
                console_errs: List[str] = []
                page.on("pageerror", lambda exc: console_errs.append(f"pageerror: {exc}"))
                page.on(
                    "console",
                    lambda msg: console_errs.append(f"console.{msg.type}: {msg.text}")
                    if msg.type == "error"
                    else None,
                )
                page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="networkidle", timeout=30000)
                page.wait_for_function("document.body.dataset.workbenchReady === 'true'", timeout=15000)
                page.evaluate(
                    """() => new Promise((resolve, reject) => {
                        const lnk = document.createElement('link');
                        lnk.rel = 'stylesheet';
                        lnk.href = '/__video_framing.css';
                        lnk.onload = () => resolve(true);
                        lnk.onerror = () => reject(new Error('framing css failed'));
                        document.head.appendChild(lnk);
                    })"""
                )
                page.wait_for_timeout(120)

                # Tab 2: LIVE v3.3 Workbench Patch Diff & --sarif-diff PR Gate
                page.locator("#btn-rules").click()
                page.wait_for_timeout(140)
                page.locator("#btnPatchModeDiff").click()
                page.wait_for_timeout(140)
                patch_card = page.locator("#v33PatchCode").locator("xpath=ancestor::div[contains(@class,'card')][1]")
                pw_shots["tab2_patch"] = work_p / "pw_tab2_patch.png"
                patch_card.screenshot(path=str(pw_shots["tab2_patch"]))

                page.locator("#btnDiffRegress").click()
                page.locator("#btnDiffFmtMd").click()
                page.wait_for_timeout(140)
                diff_gate_card = page.locator("#sarifDiffCode").locator("xpath=ancestor::div[contains(@class,'card')][1]")
                pw_shots["tab2_sarif_diff"] = work_p / "pw_tab2_sarif_diff.png"
                diff_gate_card.screenshot(path=str(pw_shots["tab2_sarif_diff"]))

                # Tab 3: Live WebCrypto SGATTEST Clean Dogfood VALID (rule_count=157)
                page.locator("#btn-attest").click()
                page.locator("#attestFilterV33").click()
                page.wait_for_timeout(100)
                page.locator("#attestPresetSelect").select_option("v33_solguard_attest_dogfood")
                page.wait_for_function(
                    "() => document.getElementById('attestVerdictBanner').dataset.presetId === 'v33_solguard_attest_dogfood'"
                    " && document.getElementById('attestVerdictBanner').dataset.status === 'VALID'",
                    timeout=10000,
                )
                page.wait_for_timeout(140)
                attest_card = page.locator("#attestVerdictBanner").locator("xpath=ancestor::div[contains(@class,'card')][1]")
                pw_shots["tab3_webcrypto"] = work_p / "pw_tab3_webcrypto.png"
                attest_card.screenshot(path=str(pw_shots["tab3_webcrypto"]))

                if console_errs:
                    raise RuntimeError(f"Strict-CSP Workbench console/page errors: {console_errs}")

                pw_patch_b64 = base64.b64encode(pw_shots["tab2_patch"].read_bytes()).decode("ascii")
                pw_diff_b64 = base64.b64encode(pw_shots["tab2_sarif_diff"].read_bytes()).decode("ascii")
                pw_webcrypto_b64 = base64.b64encode(pw_shots["tab3_webcrypto"].read_bytes()).decode("ascii")

                term_body = (
                    '<div class="term-box">'
                    '<div class="term-hdr"><div class="dots">'
                    '<span class="dot r"></span><span class="dot y"></span><span class="dot g"></span></div>'
                    '<span>bash -- live cargo test (569/569), 286/286 self-test, 5/5 TS, REAL GNU patch -p1 (5 -&gt; 0) &amp; --sarif-diff</span>'
                    f'<span>LIVE main v3.3.0 ({LIVE_CORE_COMMIT_SHORT}) &middot; 0 External Crates</span></div>'
                    f'<pre class="term-pre">{html.escape(live_cli["terminal_text"])}</pre>'
                    "</div>"
                )

                closing_body = (
                    '<div class="closing-wrap">'
                    '<div>'
                    '<div class="closing-title">SolGuard CLI v3.3.0 -- 157-Rule Colosseum Week-1 Sprint Upgrade</div>'
                    f'<div class="closing-sub">1:1 LIVE Core v3.3 ({LIVE_CORE_COMMIT_SHORT}) &middot; LIVE Pages v3.3 ({LIVE_PAGES_COMMIT_SHORT}, HTTP 200) &middot; 60s Video Staged &middot; 152/152 SGATTEST</div>'
                    '<div class="grid4">'
                    '<div class="card4"><h3>1. Apache-2.0 Open-Source Rust Core</h3>'
                    '<div class="url">github.com/duongynhi000006-tech/solguard-cli</div>'
                    f'<div class="desc">LIVE v3.3.0 Core {LIVE_CORE_COMMIT_SHORT} on main ({PINNED_V33_BENCH_JSON_SHA256[:8]}...): 157 rules, 33 suites, 0 crates, #![forbid(unsafe_code)], Day-1 TMPDIR, 28/28 negs</div></div>'
                    '<div class="card4"><h3>2. Strict-CSP Workbench &amp; Pure-Vector Deck</h3>'
                    '<div class="url">duongynhi000006-tech.github.io/solguard-cli/</div>'
                    f'<div class="desc">LIVE v3.3.0 Pages ({LIVE_PAGES_COMMIT_SHORT}, HTTP 200: Deck {PINNED_V33_LIVE_DECK_PDF_SHA256[:8]}..., 0 rasters; Manifest {PINNED_V33_LIVE_PAGES_DATA_SHA256[:8]}...; Sums {PINNED_V33_LIVE_PAGES_SHA256SUMS_SHA256[:8]}...)</div></div>'
                    '<div class="card4"><h3>3. Colosseum Eternal Project #18310</h3>'
                    '<div class="url">colosseum.com/arena/projects/solguard-cli</div>'
                    '<div class="desc">Zero-fatigue PR regression gating, 15-suite real 5 -&gt; 0 GNU patch autofix &amp; 140-byte on-chain audit standard for Solana</div></div>'
                    '<div class="card4"><h3>4. Live Unlisted Product Demo &amp; Pitch</h3>'
                    f'<div class="url">youtu.be/{LIVE_DEMO_YT_ID} &nbsp;|&nbsp; youtu.be/{LIVE_PITCH_YT_ID}</div>'
                    '<div class="desc">150s Full Product Demo + 115s Founder Pitch + this 60s v3.3.0 Week-1 Sprint Upgrade (100% offline reproducible)</div></div>'
                    '</div>'
                    '<div class="stats4">'
                    '<div class="stat-tile"><div class="val">157 / 33</div><div class="lbl">PURE-RUST RULES / SUITES</div><div class="sub">0 Crates &middot; #![forbid(unsafe_code)]</div></div>'
                    '<div class="stat-tile"><div class="val">569 + 5</div><div class="lbl">OFFLINE PASSING TESTS</div><div class="sub">286/286 Self-Test &middot; 100.00% P/R</div></div>'
                    '<div class="stat-tile"><div class="val">490 / 266</div><div class="lbl">PROD (4.59s) / FIXES[]</div><div class="sub">0 S33 FP &middot; 6/6 PASS + 15x 5-&gt;0</div></div>'
                    '<div class="stat-tile"><div class="val">152 / 152</div><div class="lbl">140B SGATTEST PROOFS</div><div class="sub">157-Rule Dogfood 0 &middot; 3/3 Tamper</div></div>'
                    '</div>'
                    '</div>'
                    '<div style="display:flex;flex-direction:column;gap:12px;">'
                    '<div class="prov-bar">'
                    f'<span><strong>LIVE Core v3.3:</strong> {LIVE_CORE_COMMIT_SHORT}</span>'
                    f'<span><strong>LIVE Pages v3.3:</strong> {LIVE_PAGES_COMMIT_SHORT}</span>'
                    f'<span><strong>v3.3 Deck (0 Rasters):</strong> {PINNED_V33_LIVE_DECK_PDF_SHA256[:8]}...</span>'
                    f'<span><strong>Suite 33 5-&gt;0 Patch:</strong> {EXPECTED_SUITE33_PATCH_SHA256_PREFIX[:8]}...</span>'
                    f'<span><strong>Dogfood SGATTEST:</strong> {EXPECTED_DOGFOOD_STATE_SHA256_PREFIX[:8]}... (0x01)</span>'
                    '</div>'
                    '<div class="honest-box">'
                    '<strong>Candid Audit Triage, Git State &amp; Honest Devnet Disclosure:</strong> '
                    'Suite 33 adds 0 new FP (490 + 0 = 490 in 4.59s); preserved drift-labs/protocol-v2 programs/drift/src/state/oracle.rs:425 (SG-V25-003, INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER) &amp; token-2022 clients/rust-legacy/src/token.rs:639 are heuristic static audit candidates (claimed_zero_days = 0). '
                    f'v3.3.0 Core ({LIVE_CORE_COMMIT_SHORT}) &amp; v3.3.0 Pages/Deck ({LIVE_PAGES_COMMIT_SHORT}, HTTP 200) are LIVE in 1:1 parity on main; this 60s video is staged pending dual-gate promotion. devnet_program_deployed = false &middot; Deployer: {EXPECTED_DEVNET_PUBKEY} (0 fabricated TX).'
                    '</div>'
                    '</div>'
                    '</div>'
                )

                beat_bodies: Dict[int, str] = {
                    1: build_beat01_hero_html(logo_b64),
                    2: build_beat02_suite33_html(),
                    3: term_body,
                    4: build_beat04_benchmark_html(bench_data),
                    5: build_beat05_split_html(pw_patch_b64, live_cli["patch_excerpt"], live_cli["patch_sha256"]),
                    6: build_beat06_sarif_diff_html(pw_diff_b64, live_cli["diff_rcs"]),
                    7: build_beat07_webcrypto_html(pw_webcrypto_b64),
                    8: closing_body,
                }

                render_page = ctx.new_page()
                render_page.set_viewport_size({"width": 1920, "height": 1080})
                beat_png_paths: List[Path] = []
                for it in timeline:
                    bid = it["id"]
                    f_html = build_frame_html(
                        beat_id=bid,
                        total_beats=len(timeline),
                        chapter=it["chapter"],
                        caption=it["caption"],
                        body_html=beat_bodies[bid],
                        logo_b64=logo_b64,
                    )
                    html_file = work_p / f"frame_{bid:02d}.html"
                    html_file.write_text(f_html, encoding="utf-8")
                    render_page.goto(html_file.as_uri(), wait_until="load", timeout=20000)
                    render_page.wait_for_timeout(80)
                    out_png = beat_frames_dir / f"beat_{bid:02d}.png"
                    render_page.screenshot(path=str(out_png), full_page=False)
                    beat_png_paths.append(out_png)
            finally:
                ctx.close()

        # 4. Encode exact 60.000s (1,800 frames) 1920x1080 30fps H.264/AAC +faststart MP4 <= 5 MiB
        out_media = out_dir / "media"
        out_media.mkdir(parents=True, exist_ok=True)
        os.chmod(out_media, 0o755)
        out_mp4 = out_dir / MP4_REL

        concat_lines: List[str] = []
        for idx, (it, png_p) in enumerate(zip(timeline, beat_png_paths)):
            dur_s = it["frames"] / float(FPS)
            if idx == len(timeline) - 1:
                dur_s += 0.10
            concat_lines.append(f"file '{png_p.as_posix()}'")
            concat_lines.append(f"duration {dur_s:.6f}")
        concat_lines.append(f"file '{beat_png_paths[-1].as_posix()}'")
        concat_txt = work_p / "concat_60s.txt"
        concat_txt.write_text("\n".join(concat_lines) + "\n", encoding="ascii")

        chosen_crf = None
        chosen_abr = None
        for crf, a_br in (("20", "192k"), ("22", "192k"), ("24", "160k"), ("26", "128k")):
            enc = subprocess.run(
                [
                    ffmpeg_bin,
                    "-y",
                    "-v",
                    "error",
                    "-f",
                    "concat",
                    "-safe",
                    "0",
                    "-i",
                    str(concat_txt),
                    "-i",
                    str(master_wav),
                    "-vf",
                    f"scale=1920:1080:flags=lanczos,fps={FPS},trim=end_frame={TOTAL_FRAMES},setpts=PTS-STARTPTS,format=yuv420p",
                    "-c:v",
                    "libx264",
                    "-preset",
                    "fast",
                    "-tune",
                    "stillimage",
                    "-crf",
                    crf,
                    "-pix_fmt",
                    "yuv420p",
                    "-r",
                    str(FPS),
                    "-g",
                    "300",
                    "-c:a",
                    "aac",
                    "-b:a",
                    a_br,
                    "-ar",
                    str(AUDIO_SR),
                    "-ac",
                    "2",
                    "-movflags",
                    "+faststart",
                    "-t",
                    f"{TARGET_DURATION_SEC:.3f}",
                    str(out_mp4),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if enc.returncode != 0 or not out_mp4.is_file():
                raise RuntimeError(f"ffmpeg MP4 encode failed (crf={crf}): {enc.stderr}")
            if out_mp4.stat().st_size <= MAX_MP4_BYTES - (200 * 1024):
                chosen_crf = crf
                chosen_abr = a_br
                break
        if out_mp4.stat().st_size > MAX_MP4_BYTES:
            raise RuntimeError(f"Encoded MP4 exceeds 5 MiB cap: {out_mp4.stat().st_size} B")
        os.chmod(out_mp4, 0o644)

        # 5. Extract all 8 full-res 1920x1080 keyframes + 4x2 8-beat 1920x1080 contact sheet from FINAL MP4
        tl_by_id = {it["id"]: it for it in timeline}
        kf_hashes: Dict[str, str] = {}
        for bid, rel_kf in KEYFRAME_TARGETS:
            it = tl_by_id[bid]
            mid_sec = (it["start_sec"] + it["end_sec"]) * 0.5
            kf_out = out_dir / rel_kf
            r_kf = subprocess.run(
                [
                    ffmpeg_bin,
                    "-y",
                    "-v",
                    "error",
                    "-ss",
                    f"{mid_sec:.3f}",
                    "-i",
                    str(out_mp4),
                    "-frames:v",
                    "1",
                    "-update",
                    "1",
                    str(kf_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if r_kf.returncode != 0 or not kf_out.is_file():
                raise RuntimeError(f"Keyframe extraction failed for beat {bid}: {r_kf.stderr}")
            os.chmod(kf_out, 0o644)
            kf_hashes[rel_kf] = sha256_file(kf_out)

        tile_cards: List[str] = []
        for it in timeline:
            mid_sec = (it["start_sec"] + it["end_sec"]) * 0.5
            tile_p = work_p / f"tile_{it['id']:02d}.png"
            r_t = subprocess.run(
                [
                    ffmpeg_bin,
                    "-y",
                    "-v",
                    "error",
                    "-ss",
                    f"{mid_sec:.3f}",
                    "-i",
                    str(out_mp4),
                    "-frames:v",
                    "1",
                    "-vf",
                    "scale=640:360:flags=lanczos",
                    "-update",
                    "1",
                    str(tile_p),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if r_t.returncode != 0 or not tile_p.is_file():
                raise RuntimeError(f"Contact-sheet tile extraction failed on beat {it['id']}: {r_t.stderr}")
            tile_b64 = base64.b64encode(tile_p.read_bytes()).decode("ascii")
            span = f"{format_mmss(it['start_sec'])} - {format_mmss(it['end_sec'])}"
            tile_cards.append(
                '<div class="card">'
                '<div class="card-top">'
                f'<span class="beat-pill">BEAT {it["id"]:02d} / 08</span>'
                f'<span class="time-pill">{html.escape(span)}</span>'
                '</div>'
                f'<div class="thumb-wrap"><img src="data:image/png;base64,{tile_b64}" alt="Beat {it["id"]:02d}"/></div>'
                f'<div class="card-chap">{html.escape(it["chapter"])}</div>'
                f'<div class="card-cap">{html.escape(it["caption"])}</div>'
                '</div>'
            )

        contact_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: 1920px; height: 1080px; overflow: hidden;
    background: radial-gradient(circle at 12% 8%, #12213d 0%, #070b14 55%, #050810 100%);
    color: #e6eef8;
    font-family: "DejaVu Sans", "Liberation Sans", Arial, sans-serif;
  }}
  .sheet {{
    width: 1920px; height: 1080px;
    display: flex; flex-direction: column;
    padding: 20px 28px 18px 28px; gap: 16px;
  }}
  .hdr {{
    height: 76px; flex: 0 0 76px;
    display: flex; align-items: center; justify-content: space-between;
    background: linear-gradient(90deg, rgba(16,29,52,0.96), rgba(10,18,34,0.94));
    border: 1px solid #263e66; border-radius: 14px;
    padding: 0 22px;
  }}
  .hdr-left {{ display: flex; align-items: center; gap: 16px; }}
  .hdr-left img {{ width: 46px; height: 46px; border-radius: 10px; }}
  .hdr-title {{ font-size: 24px; font-weight: 800; letter-spacing: 0.3px; color: #f8fafc; }}
  .hdr-sub {{ font-size: 13.5px; color: #94a3b8; margin-top: 3px; }}
  .hdr-badges {{ display: flex; gap: 10px; align-items: center; }}
  .badge {{
    padding: 6px 12px; border-radius: 999px; font-size: 12.5px; font-weight: 700;
    font-family: "DejaVu Sans Mono", monospace; white-space: nowrap; flex-shrink: 0;
    background: rgba(16, 185, 129, 0.14); border: 1px solid rgba(52, 211, 153, 0.45); color: #6ee7b7;
  }}
  .badge-cyan {{
    background: rgba(56, 189, 248, 0.14); border: 1px solid rgba(56, 189, 248, 0.45); color: #7dd3fc;
  }}
  .grid {{
    flex: 1 1 auto;
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    grid-template-rows: repeat(2, 1fr);
    gap: 18px;
  }}
  .card {{
    background: linear-gradient(180deg, rgba(14,24,44,0.95), rgba(9,15,28,0.97));
    border: 1px solid #24385c; border-radius: 14px;
    padding: 12px 13px;
    display: flex; flex-direction: column; gap: 8px;
    overflow: hidden;
  }}
  .card-top {{
    display: flex; align-items: center; justify-content: space-between;
    font-family: "DejaVu Sans Mono", monospace;
  }}
  .beat-pill {{
    font-size: 12px; font-weight: 800; color: #052e16; background: #34d399;
    padding: 3px 9px; border-radius: 999px;
  }}
  .time-pill {{
    font-size: 12px; font-weight: 700; color: #93c5fd;
    background: rgba(30, 58, 138, 0.42); border: 1px solid #2b4c8c;
    padding: 3px 9px; border-radius: 999px;
  }}
  .thumb-wrap {{
    width: 100%; height: 238px; flex: 0 0 238px;
    border-radius: 9px; overflow: hidden;
    border: 1px solid #334e7d; background: #050810;
  }}
  .thumb-wrap img {{
    width: 100%; height: 100%; object-fit: cover; display: block;
  }}
  .card-chap {{
    font-size: 12.2px; font-weight: 800; color: #f1f5f9; letter-spacing: -0.1px;
    line-height: 1.25; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }}
  .card-cap {{
    font-size: 11.6px; color: #a5b4fc; line-height: 1.35;
    display: -webkit-box; -webkit-line-clamp: 3; -webkit-box-orient: vertical; overflow: hidden;
  }}
  .ftr {{
    height: 44px; flex: 0 0 44px;
    display: flex; align-items: center; justify-content: space-between; gap: 16px;
    background: rgba(15, 23, 42, 0.92);
    border: 1px solid rgba(251, 191, 36, 0.40); border-radius: 10px;
    padding: 0 18px; font-size: 11.0px; color: #fde68a; white-space: nowrap;
  }}
  .ftr strong {{ color: #fef08a; }}
  .ftr .url {{ font-family: "DejaVu Sans Mono", monospace; color: #7dd3fc; font-weight: 700; white-space: nowrap; flex-shrink: 0; }}
</style>
</head>
<body>
<div class="sheet">
  <div class="hdr">
    <div class="hdr-left">
      <img src="data:image/png;base64,{logo_b64}" alt="SolGuard"/>
      <div>
        <div class="hdr-title">SOLGUARD CLI v3.3.0 -- 60-SECOND COLOSSEUM WEEK-1 SPRINT CONTACT SHEET</div>
        <div class="hdr-sub">8 Authentic Beats Extracted Directly From Final Encoded MP4 | 1920x1080 @ 30fps H.264/AAC (+faststart) | Offline Piper Neural TTS</div>
      </div>
    </div>
    <div class="hdr-badges">
      <span class="badge">157 RULES / 33 SUITES</span>
      <span class="badge badge-cyan">LIVE CORE {LIVE_CORE_COMMIT_SHORT}</span>
      <span class="badge">60.00s / 1,800 FRAMES</span>
    </div>
  </div>
  <div class="grid">
    {"".join(tile_cards)}
  </div>
  <div class="ftr">
    <span><strong>Honest Scope:</strong> 1:1 LIVE Core v3.3 ({LIVE_CORE_COMMIT_SHORT}) + LIVE Pages v3.3 ({LIVE_PAGES_COMMIT_SHORT}, HTTP 200) | 60s video staged | 490+0=490 (4.59s, claimed_zero_days=0) | devnet=false</span>
    <span class="url">github.com/duongynhi000006-tech/solguard-cli</span>
  </div>
</div>
</body>
</html>
"""
        contact_html_p = work_p / "contact_sheet_8beats.html"
        contact_html_p.write_text(contact_html, encoding="utf-8")
        contact_out = out_dir / CONTACT_REL
        with sync_playwright() as p_cs:
            cs_ctx = p_cs.chromium.launch_persistent_context(
                user_data_dir=prof_dir,
                executable_path=chrome_bin,
                headless=True,
                env=browser_env,
                args=[
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-extensions",
                    "--disable-background-networking",
                    "--disable-sync",
                    "--metrics-recording-only",
                    "--no-first-run",
                ],
                viewport={"width": 1920, "height": 1080},
            )
            try:
                cs_page = cs_ctx.pages[0] if cs_ctx.pages else cs_ctx.new_page()
                cs_page.set_viewport_size({"width": 1920, "height": 1080})
                cs_page.goto(contact_html_p.as_uri(), wait_until="load", timeout=20000)
                cs_page.wait_for_timeout(80)
                cs_page.screenshot(path=str(contact_out), full_page=False)
            finally:
                cs_ctx.close()
        if not contact_out.is_file():
            raise RuntimeError("Contact sheet render failed to write PNG")
        os.chmod(contact_out, 0o644)

        # 6. Emit synchronized 8-cue .srt captions and timestamped script Markdown
        srt_blocks: List[str] = []
        word_count = sum(len(b["speech"].split()) for b in BEATS)
        script_lines: List[str] = [
            "# SolGuard CLI v3.3.0 -- 60-Second Colosseum Eternal Week-1 Sprint Upgrade & Live Proof Script",
            "",
            "**Hackathon**: Colosseum Eternal Project #18310 ($25k+ Prize / $250k Pre-Seed Accelerator)",
            "**Repository**: `https://github.com/duongynhi000006-tech/solguard-cli`",
            f"**Honest Git State**: 1:1 LIVE parity on GitHub `main` -- LIVE shipped `v3.3.0` Core `{LIVE_CORE_COMMIT_SHORT}` (`{LIVE_CORE_COMMIT_FULL}`, `157` rules / `33` suites / `569` Rust tests / Day-1 `TMPDIR` guard) + LIVE `v3.3.0` Strict-CSP Pages & Pure-Vector Deck `{LIVE_PAGES_COMMIT_SHORT}` (`{LIVE_PAGES_COMMIT_FULL}`, `HTTP 200`, `SHA256SUMS_V33_PAGES.txt` `{PINNED_V33_LIVE_PAGES_SHA256SUMS_SHA256[:16]}...`, Data `{PINNED_V33_LIVE_PAGES_DATA_SHA256[:16]}...`, Deck `{PINNED_V33_LIVE_DECK_PDF_SHA256[:16]}...`); this 60s `v3.3.0` Week-1 Sprint Video overlay is offline-verified and staged pending dual-gate promotion.",
            f"**Pinned LIVE v3.3.0 Core Receipts**: Core `SHA256SUMS.txt` `{PINNED_V33_CORE_SHA256SUMS_SHA256[:16]}...` | Benchmark JSON `{PINNED_V33_BENCH_JSON_SHA256[:16]}...` | Suite 33 Analyzer `{PINNED_V33_ANALYZER_RS_SHA256[:16]}...` | TS SDK `{PINNED_V33_TS_INDEX_SHA256[:16]}...` | Action `{PINNED_V33_ACTION_YML_SHA256[:16]}...`",
            f"**Pinned LIVE v3.3.0 Strict-CSP Workbench & Deck Pins (`{LIVE_PAGES_COMMIT_SHORT}`)**: Deck PDF `{PINNED_V33_LIVE_DECK_PDF_SHA256[:16]}...` | Manifest `{PINNED_V33_LIVE_PAGES_DATA_SHA256[:16]}...` | Pages `SHA256SUMS_V33_PAGES.txt` `{PINNED_V33_LIVE_PAGES_SHA256SUMS_SHA256[:16]}...`",
            "**Live Strict-CSP Workbench (v3.3.0 LIVE)**: `https://duongynhi000006-tech.github.io/solguard-cli/` (`HTTP 200`)",
            f"**Live Unlisted Videos**: Product Demo `https://youtu.be/{LIVE_DEMO_YT_ID}` (150s) | Founder Pitch `https://youtu.be/{LIVE_PITCH_YT_ID}` (115s)",
            "**Video Spec**: `1920x1080`, `30 fps`, `H.264 (yuv420p)` + `AAC 48 kHz stereo`, `+faststart`, Exact Duration: `60.00s` (`1,800` frames, `<= 5 MiB`)",
            f"**Audio Track**: Offline local neural English narration (`Piper TTS en_US-ryan-medium`, MIT, {word_count} spoken words ~{word_count / 60.0:.1f} wps) calibrated to `-18..-16 dBFS` over subtle harmonic pad (`0` clipping, `0` dead silence >= 2.0s)",
            "",
            "## 8-Beat Timestamped Week-1 Sprint Breakdown (`00:00 -> 01:00`)",
            "",
        ]
        for idx, it in enumerate(timeline, start=1):
            s_ts = format_srt_ts(it["start_sec"])
            e_ts = format_srt_ts(it["end_sec"])
            srt_blocks.append(f"{idx}\n{s_ts} --> {e_ts}\n{it['caption']}\n")
            script_lines.extend(
                [
                    f"### Beat {idx:02d} (`{format_mmss(it['start_sec'])} - {format_mmss(it['end_sec'])}`) -- {it['chapter']}",
                    f"- **Voiceover**: {it['speech']}",
                    f"- **Caption**: {it['caption']}",
                    "",
                ]
            )

        script_lines.extend(
            [
                "## Candid Audit Triage, Git State & Explicit Honest Solana Devnet Scope Disclosure",
                f"- **Honest Git State**: `SolGuard CLI v3.3.0` Core (`{LIVE_CORE_COMMIT_SHORT}`) and `SolGuard CLI v3.3.0` Strict-CSP Pages/Deck (`{LIVE_PAGES_COMMIT_SHORT}`, `HTTP 200`, Manifest `{PINNED_V33_LIVE_PAGES_DATA_SHA256[:8]}...`, Deck `{PINNED_V33_LIVE_DECK_PDF_SHA256[:8]}...`, `SHA256SUMS_V33_PAGES.txt` `{PINNED_V33_LIVE_PAGES_SHA256SUMS_SHA256[:8]}...`) are LIVE in 1:1 parity on GitHub `main`; this 60s `v3.3.0` video overlay is offline-verified and staged pending dual-gate promotion.",
                "- **Candid Audit Triage**: Suite 33 adds **`0` new false positives** across all `6/6` flagship Solana OSS repositories (`490 + 0 = 490` in `4.59s`). All `490` production findings (including preserved `drift-labs/protocol-v2` `programs/drift/src/state/oracle.rs:425` `SG-V25-003` `get_pyth_price` explicitly triaged as `INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER`, and `solana-program/token-2022` `0` Suite `24..33` SPL-internal FP with `clients/rust-legacy/src/token.rs:639` explicitly triaged as `CLIENT_SIDE_TX_BUILDER_NOT_ONCHAIN_SBF_ENTRYPOINT`) across `6` mature Solana OSS repos (`Drift v2`, `Kamino klend`, `Whirlpools`, `Token-2022`, `Marinade`, `Sealevel-Attacks`) are heuristic static audit candidates requiring developer triage (`claimed_zero_days = 0`, `fabricated_tx_hashes = 0`).",
                f"- **Honest Devnet Scope**: `devnet_program_deployed = false` | `live_mainnet_program_deployed = false` | Ephemeral Devnet deployer pubkey `{EXPECTED_DEVNET_PUBKEY}` (pending free Devnet SOL faucet funding; cluster RPC `requestAirdrop` returned HTTP 410 Gone; `0` fabricated TX hashes).",
                f"- **Verified Offline Receipts (1:1 LIVE `v3.3.0` Core `{LIVE_CORE_COMMIT_SHORT}` / Pin `{PINNED_V33_BENCH_JSON_SHA256[:8]}...` + LIVE `v3.3.0` Pages `{LIVE_PAGES_COMMIT_SHORT}`)**: `157` rules / `33` suites, `569/569` Rust (`564` core + `5` attest) + `5/5` TS tests, `286/286` self-test (`TP=149, TN=137, FP=0, FN=0`, `100.00%` P/R, `{EXPECTED_SELFTEST_SARIF_SHA256_PREFIX[:8]}...`), `490 + 0 = 490` prod in `4.59s` (`-67.44%`, `0` new Suite 33 FP), `266` SARIF `fixes[]` / `235` hunks across `88` files (`6/6` GNU `patch --dry-run -p1` PASS + `15/15` Suites `19..33` real `patch -p1` `5 -> 0`, Suite 33 `4` CRIT / `1` HIGH `{EXPECTED_SUITE33_PATCH_SHA256_PREFIX[:8]}...`), `28/28` `action.yml` bash negatives blocked `rc=2` + Day-1 `TMPDIR` guard, `11/11` Sealevel (`0/11` `recommended/` FP), `0` Marinade Suite `14..33` FP, `152/152` `140B SGATTEST` vectors (`145` historical + `7` `v3.3.0` `rule_count=157`), `0`-finding dogfood scan (`flags=0x01`, `rule_count=157`, `{EXPECTED_DOGFOOD_STATE_SHA256_PREFIX[:8]}...`).",
                "",
            ]
        )

        srt_out = out_dir / SRT_REL
        srt_out.write_text("\n".join(srt_blocks), encoding="ascii", newline="\n")
        os.chmod(srt_out, 0o644)

        script_out = out_dir / SCRIPT_MD_REL
        script_out.write_text("\n".join(script_lines), encoding="ascii", newline="\n")
        os.chmod(script_out, 0o644)

        return {
            "ok": True,
            "mp4_path": str(out_mp4),
            "mp4_bytes": out_mp4.stat().st_size,
            "mp4_sha256": sha256_file(out_mp4),
            "chosen_crf": chosen_crf,
            "chosen_abr": chosen_abr,
            "contact_sheet_sha256": sha256_file(contact_out),
            "keyframe_sha256s": kf_hashes,
            "srt_sha256": sha256_file(srt_out),
            "script_sha256": sha256_file(script_out),
            "beats": len(timeline),
        }
    finally:
        try:
            server.shutdown()
            server.server_close()
        except OSError as exc:
            sys.stderr.write(f"loopback server shutdown note: {exc}\n")
        shutil.rmtree(prof_dir, ignore_errors=True)
        shutil.rmtree(work_dir, ignore_errors=True)


def main(argv: Optional[Sequence[str]] = None) -> int:
    env_err = check_zero_paid_gpu_env()
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2
    tmp_err = enforce_safe_tmp_env()
    if tmp_err:
        print(json.dumps({"ok": False, "error": tmp_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(
        description="Build SolGuard CLI v3.3.0 60s Colosseum Eternal Week-1 Sprint Upgrade Video Pack."
    )
    parser.add_argument("--v33-cli-stage", required=True, help="Read-only path to pinned LIVE SolGuard v3.3.0 Core stage")
    parser.add_argument("--v33-live-pages-stage", required=True, help="Read-only path to pinned LIVE SolGuard v3.3.0 Pages/Deck stage")
    parser.add_argument("--out-dir", required=True, help="Output directory for generated media/captions/script")
    parser.add_argument(
        "--piper-model",
        default=os.environ.get("SOLGUARD_PIPER_MODEL", ""),
        help="Path to local MIT Piper ONNX voice model",
    )
    parser.add_argument(
        "--allow-in-stage",
        action="store_true",
        help="Explicit opt-in when building directly inside this stage directory",
    )
    args = parser.parse_args(argv)

    try:
        out_dir = validate_safe_out_path(
            args.out_dir, STAGE_ROOT, allow_in_stage=args.allow_in_stage, allow_dir=True
        )
        v33_cli = validate_safe_input_path(args.v33_cli_stage, "v33-cli-stage", expect_dir=True)
        v33_live_pages = validate_safe_input_path(args.v33_live_pages_stage, "v33-live-pages-stage", expect_dir=True)
        piper_model = validate_safe_input_path(args.piper_model, "piper-model", expect_dir=False)
    except (ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(out_dir, 0o755)
        report = build_week1_60s_video(v33_cli, v33_live_pages, out_dir, piper_model)
    except (RuntimeError, ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
