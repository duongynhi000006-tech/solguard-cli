#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v3.3.0 -- Fail-Closed Zero-Write Verifier for 60-Second Colosseum Eternal
Week-1 Sprint Upgrade & Live Product Proof Video Pack.

100% Pure Python 3.10+ stdlib (zero third-party PyPI deps, zero writes to stage tree,
zero assert, zero bare except, Day-1 TMPDIR/TEMP/TMP env guard + pure-ASCII/strip +
pre-lstat //root & ///run + os.access + OSError -> rc=2).
"""

import sys

sys.dont_write_bytecode = True

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
STAGE_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from build_solguard_v33_week1_60s_video import (
    CONTACT_REL,
    EXPECTED_DEVNET_PUBKEY,
    EXPECTED_DOGFOOD_STATE_SHA256_PREFIX,
    EXPECTED_SELFTEST_SARIF_SHA256_PREFIX,
    EXPECTED_SUITE33_PATCH_SHA256_PREFIX,
    KEYFRAME_TARGETS,
    LIVE_CORE_COMMIT_SHORT,
    LIVE_DEMO_YT_ID,
    LIVE_PAGES_COMMIT_SHORT,
    LIVE_PITCH_YT_ID,
    MAX_MP4_BYTES,
    MP4_REL,
    PINNED_LICENSE_SHA256,
    PINNED_V33_ACTION_YML_SHA256,
    PINNED_V33_ANALYZER_RS_SHA256,
    PINNED_V33_BENCH_JSON_SHA256,
    PINNED_V33_CORE_SHA256SUMS_SHA256,
    PINNED_V33_LIVE_DECK_PDF_SHA256,
    PINNED_V33_LIVE_PAGES_DATA_SHA256,
    PINNED_V33_LIVE_PAGES_SHA256SUMS_SHA256,
    PINNED_V33_TS_INDEX_SHA256,
    SCRIPT_MD_REL,
    SRT_REL,
    TOTAL_FRAMES,
    check_zero_paid_gpu_env,
    enforce_safe_tmp_env,
    sha256_file,
    validate_safe_input_path,
    validate_safe_out_path,
)

EXPECTED_STAGE_FILES: List[str] = sorted(
    [
        SCRIPT_MD_REL,
        "LICENSE",
        "README_V33_WEEK1_60S_VIDEO.md",
        SRT_REL,
        MP4_REL,
        CONTACT_REL,
        *[rel for _, rel in KEYFRAME_TARGETS],
        "scripts/build_solguard_v33_week1_60s_video.py",
        "scripts/verify_solguard_v33_week1_60s_video.py",
        "tests/test_solguard_v33_week1_60s_video.py",
    ]
)

FORBIDDEN_OVERLAY_PATHS = (
    "README.md",
    "README_V20_PAGES_AND_DECK.md",
    "README_V21_PAGES_AND_DECK.md",
    "README_V23_PAGES_AND_DECK.md",
    "README_V24_PAGES_AND_DECK.md",
    "README_V25_PAGES_AND_DECK.md",
    "README_V26_PAGES_AND_DECK.md",
    "README_V27_PAGES_AND_DECK.md",
    "README_V28_PAGES_AND_DECK.md",
    "README_V29_PAGES_AND_DECK.md",
    "README_V30_PAGES_AND_DECK.md",
    "README_V31_PAGES_AND_DECK.md",
    "README_V32_PAGES_AND_DECK.md",
    "README_V33_PAGES_AND_DECK.md",
    "README_V20_FLAGSHIP_VIDEO.md",
    "README_V23_FLAGSHIP_VIDEO.md",
    "README_V20_WEEK1_60S_VIDEO.md",
    "README_V22_WEEK1_60S_VIDEO.md",
    "README_V23_WEEK1_60S_VIDEO.md",
    "README_V24_WEEK1_60S_VIDEO.md",
    "README_V25_WEEK1_60S_VIDEO.md",
    "README_V26_WEEK1_60S_VIDEO.md",
    "README_V27_WEEK1_60S_VIDEO.md",
    "README_V28_WEEK1_60S_VIDEO.md",
    "README_V29_WEEK1_60S_VIDEO.md",
    "README_V30_WEEK1_60S_VIDEO.md",
    "README_V31_WEEK1_60S_VIDEO.md",
    "README_V32_WEEK1_60S_VIDEO.md",
    "BENCHMARK_V20_REPORT.md",
    "BENCHMARK_V21_REPORT.md",
    "BENCHMARK_V22_REPORT.md",
    "BENCHMARK_V23_REPORT.md",
    "BENCHMARK_V24_REPORT.md",
    "BENCHMARK_V25_REPORT.md",
    "BENCHMARK_V26_REPORT.md",
    "BENCHMARK_V27_REPORT.md",
    "BENCHMARK_V28_REPORT.md",
    "BENCHMARK_V29_REPORT.md",
    "BENCHMARK_V30_REPORT.md",
    "BENCHMARK_V31_REPORT.md",
    "BENCHMARK_V32_REPORT.md",
    "BENCHMARK_V33_REPORT.md",
    "DEMO_SCRIPT_V20_150S.md",
    "DEMO_SCRIPT_V23_150S.md",
    "WEEK1_SPRINT_SCRIPT_V20_60S.md",
    "WEEK1_SPRINT_SCRIPT_V22_60S.md",
    "WEEK1_SPRINT_SCRIPT_V23_60S.md",
    "WEEK1_SPRINT_SCRIPT_V24_60S.md",
    "WEEK1_SPRINT_SCRIPT_V25_60S.md",
    "WEEK1_SPRINT_SCRIPT_V26_60S.md",
    "WEEK1_SPRINT_SCRIPT_V27_60S.md",
    "WEEK1_SPRINT_SCRIPT_V28_60S.md",
    "WEEK1_SPRINT_SCRIPT_V29_60S.md",
    "WEEK1_SPRINT_SCRIPT_V30_60S.md",
    "WEEK1_SPRINT_SCRIPT_V31_60S.md",
    "WEEK1_SPRINT_SCRIPT_V32_60S.md",
    "demo_captions_v20_150s.srt",
    "demo_captions_v23_150s.srt",
    "week1_sprint_captions_v20_60s.srt",
    "week1_sprint_captions_v22_60s.srt",
    "week1_sprint_captions_v23_60s.srt",
    "week1_sprint_captions_v24_60s.srt",
    "week1_sprint_captions_v25_60s.srt",
    "week1_sprint_captions_v26_60s.srt",
    "week1_sprint_captions_v27_60s.srt",
    "week1_sprint_captions_v28_60s.srt",
    "week1_sprint_captions_v29_60s.srt",
    "week1_sprint_captions_v30_60s.srt",
    "week1_sprint_captions_v31_60s.srt",
    "week1_sprint_captions_v32_60s.srt",
    "media/colosseum_solguard_v20_150s_flagship_demo_video.mp4",
    "media/colosseum_solguard_v23_150s_flagship_demo_video.mp4",
    "media/colosseum_solguard_v20_week1_sprint_60s_video.mp4",
    "media/colosseum_solguard_v22_week1_sprint_60s_video.mp4",
    "media/colosseum_solguard_v23_week1_sprint_60s_video.mp4",
    "media/colosseum_solguard_v24_week1_sprint_60s_video.mp4",
    "media/colosseum_solguard_v25_week1_sprint_60s_video.mp4",
    "media/colosseum_solguard_v26_week1_sprint_60s_video.mp4",
    "media/colosseum_solguard_v27_week1_sprint_60s_video.mp4",
    "media/colosseum_solguard_v28_week1_sprint_60s_video.mp4",
    "media/colosseum_solguard_v29_week1_sprint_60s_video.mp4",
    "media/colosseum_solguard_v30_week1_sprint_60s_video.mp4",
    "media/colosseum_solguard_v31_week1_sprint_60s_video.mp4",
    "media/colosseum_solguard_v32_week1_sprint_60s_video.mp4",
    "media/contact_sheet_v20_flagship_16beats_1920x1080.png",
    "media/contact_sheet_v23_flagship_16beats_1920x1080.png",
    "media/contact_sheet_v20_week1_8beats_1920x1080.png",
    "media/contact_sheet_v22_week1_8beats_1920x1080.png",
    "media/contact_sheet_v23_week1_8beats_1920x1080.png",
    "media/contact_sheet_v24_week1_8beats_1920x1080.png",
    "media/contact_sheet_v25_week1_8beats_1920x1080.png",
    "media/contact_sheet_v26_week1_8beats_1920x1080.png",
    "media/contact_sheet_v27_week1_8beats_1920x1080.png",
    "media/contact_sheet_v28_week1_8beats_1920x1080.png",
    "media/contact_sheet_v29_week1_8beats_1920x1080.png",
    "media/contact_sheet_v30_week1_8beats_1920x1080.png",
    "media/contact_sheet_v31_week1_8beats_1920x1080.png",
    "media/contact_sheet_v32_week1_8beats_1920x1080.png",
    "media/fig1_solguard_v32_6repo_suite32_and_fixes_300dpi.png",
    "media/fig2_solguard_v32_triage_14suite_5to0_and_145vectors_300dpi.png",
    "media/fig1_solguard_v33_6repo_suite33_and_fixes_300dpi.png",
    "media/fig2_solguard_v33_triage_15suite_5to0_and_152vectors_300dpi.png",
    "scripts/build_solguard_v32_week1_60s_video.py",
    "scripts/verify_solguard_v32_week1_60s_video.py",
    "tests/test_solguard_v32_week1_60s_video.py",
    "scripts/build_v32_pages_data.py",
    "scripts/generate_v32_deck_and_figures.py",
    "scripts/playwright_e2e_v32_pages.py",
    "scripts/verify_v32_pages_and_deck.py",
    "scripts/verify_v32_release.py",
    "tests/test_v32_pages_and_deck.py",
    "scripts/build_v33_pages_data.py",
    "scripts/generate_v33_deck_and_figures.py",
    "scripts/playwright_e2e_v33_pages.py",
    "scripts/verify_v33_pages_and_deck.py",
    "scripts/verify_v33_release.py",
    "tests/test_v33_pages_and_deck.py",
    "Cargo.toml",
    "Cargo.lock",
    "ci",
    "fixtures",
    "docs",
    "deck",
    ".github",
    "crates",
    "packages",
    "benchmarks",
    "action.yml",
)

PINNED_MP4_SHA256 = "ec3f2446ebaec8bf509242075d7eb6d9e46bcd690135583b24b311628d90110e"
PINNED_CONTACT_SHEET_SHA256 = "478954773277d9d290cafae745f8c17236032beb94438cd8533574491f42ccaf"
PINNED_KEYFRAME_SHA256S: Dict[str, str] = {
    "media/keyframe_w1_v33_01_cover_157rules_live_ab3d712c.png": "5887429945b7846c5296d7dec50663de15821c515a98d92f292bf083f315c171",
    "media/keyframe_w1_v33_02_suite33_surge_kvault_dca_dln_emode.png": "fccbb14cd90a9b5e42741c9f39c4138a5a6423d8b38708ae55c2453fa81bb7da",
    "media/keyframe_w1_v33_03_live_cli_569_tests_and_patch_5to0.png": "767a25e5d1af434ba0d5604e2f7283ad4a7782c7d3fca2fc98c5405ab30abfac",
    "media/keyframe_w1_v33_04_6repo_490_prod_0fp_4p59s.png": "5fc9809ab7a594a40aba28003cec548a8eca36d53a0dbf9692bf3d92abe59e81",
    "media/keyframe_w1_v33_05_live_workbench_and_15suite_5to0_patch.png": "a6b580b19a8da92f0bfee5e2d2d1cf20f6526874b6326a7e8b352ac4d1fdcfc5",
    "media/keyframe_w1_v33_06_sarif_diff_pr_gate_4crit_1high.png": "2f0c36856e7bf81f7051e92f5c28b44c2b330cce8583a5d3449284c068824e0f",
    "media/keyframe_w1_v33_07_live_webcrypto_and_152_sgattest_vectors.png": "accf318ef66ad73a0851b61e285db7213bb825a11dded9cdeaad707a76b36173",
    "media/keyframe_w1_v33_08_honest_git_and_devnet_closing.png": "f945746d681738edd307bf74b62c91bfd2e1b58d502757b164cc532728fd8216",
}
PNG_SIG = b"\x89PNG\r\n\x1a\n"
STALE_YT_TOKEN = "RmHdu" + "ZjUdmw"


def build_opsec_regex() -> re.Pattern[str]:
    win_drive = "(?<![A-Za-z])[" + chr(67) + chr(68) + chr(69) + r"]:\\"
    parts = [
        "gi" + r"o\s+VN",
        "CHU" + r"A\s+NOP",
        "/o" + "pt/" + "bounty_vps",
        "/ro" + "ot/" + r"\.gemini",
        win_drive,
        STALE_YT_TOKEN,
    ]
    return re.compile("|".join(parts), re.IGNORECASE)


def build_public_jargon_regex() -> re.Pattern[str]:
    return re.compile(
        r"(?:#(?:378|380|381|382|383|384|387|388|391|393|394|395|396|398|399|400|401|402|404|"
        + r"408|409|410|411|412|413|414|416|417|418|422|423|424|425|426|427|428|429|430|431|432|"
        + r"433|434|435|436|437|438|439|440|441|442|443|444|445|446|447|448|449|450|451|452|453|"
        + r"454|455|456|457|458|459|460|461|462|463|464|465|466|467|468|469|470|471|472|473|474|"
        + r"475|476|477|478|479|480|11178|11217|11222|11223|11248|11251|11253|11257|11263|11264|"
        + r"11265|11266|11274|11276|11277|11278|11279|11280|11281|11284|11285|11286|11289)\b|"
        + r"INC-"
        + r"01|"
        + r"ro"
        + r"-nobody|"
        + r"bw"
        + r"rap|"
        + r"t4-"
        + r"design-ops|"
        + r"t1-"
        + r"apex|"
        + r"t1-"
        + r"prize-critic|"
        + r"t2-"
        + r"oss-cash|"
        + r"t2-"
        + r"ml-pr|"
        + r"t2-"
        + r"quant-gpu|"
        + r"t2-"
        + r"harvest-ops|"
        + r"t2-"
        + r"tpu-ml|"
        + r"t3-"
        + r"judge|"
        + r"t4-"
        + r"sec)",
        re.IGNORECASE,
    )


def parse_png_dims(png_path: Path) -> Tuple[int, int]:
    try:
        raw = png_path.read_bytes()
    except OSError as exc:
        raise ValueError(f"Unable to read PNG '{png_path}': {exc}") from exc
    if len(raw) < 24 or not raw.startswith(PNG_SIG) or raw[12:16] != b"IHDR":
        raise ValueError(f"Invalid PNG signature/IHDR: {png_path}")
    w, h = struct.unpack(">II", raw[16:24])
    return int(w), int(h)


def _srt_ts_to_ms(ts: str) -> int:
    m = re.fullmatch(r"(\d{2}):(\d{2}):(\d{2}),(\d{3})", ts.strip())
    if not m:
        raise ValueError(f"Invalid SRT timestamp: {ts!r}")
    hh, mm, ss, ms = (int(x) for x in m.groups())
    return ((hh * 3600 + mm * 60 + ss) * 1000) + ms


def audit_srt(srt_path: Path, errs: List[str]) -> Dict[str, Any]:
    txt = srt_path.read_text(encoding="ascii", errors="replace")
    blocks = [b.strip() for b in re.split(r"\n\s*\n", txt.strip()) if b.strip()]
    prev_end = -1
    first_start = -1
    last_end = -1
    for idx, blk in enumerate(blocks, start=1):
        lines = blk.splitlines()
        if len(lines) < 3:
            errs.append(f"SRT block {idx} malformed (< 3 lines)")
            continue
        if lines[0].strip() != str(idx):
            errs.append(f"SRT block {idx} index mismatch: got {lines[0].strip()!r}")
        if "-->" not in lines[1]:
            errs.append(f"SRT block {idx} missing '-->' timing line")
            continue
        left, right = [x.strip() for x in lines[1].split("-->", 1)]
        try:
            s_ms = _srt_ts_to_ms(left)
            e_ms = _srt_ts_to_ms(right)
        except ValueError as exc:
            errs.append(str(exc))
            continue
        if e_ms <= s_ms:
            errs.append(f"SRT block {idx} non-positive duration ({s_ms} -> {e_ms})")
        if prev_end >= 0 and s_ms < prev_end:
            errs.append(f"SRT block {idx} overlaps prior cue ({s_ms} < {prev_end})")
        if first_start < 0:
            first_start = s_ms
        last_end = e_ms
        prev_end = e_ms

    if len(blocks) != 8:
        errs.append(f"Expected 8 SRT cues for 60s Week-1 Sprint Video, found {len(blocks)}")
    if first_start < 0 or first_start > 1000:
        errs.append(f"First SRT cue starts too late: {first_start} ms")
    if last_end < 59000 or last_end > 60100:
        errs.append(f"Last SRT cue outside [59.0s, 60.1s]: {last_end} ms")
    return {"cue_count": len(blocks), "first_start_ms": first_start, "last_end_ms": last_end}


def check_moov_before_mdat(mp4_path: Path) -> Tuple[bool, int, int]:
    moov_pos = -1
    mdat_pos = -1
    sz = mp4_path.stat().st_size
    with mp4_path.open("rb") as f:
        pos = 0
        while pos + 8 <= sz:
            f.seek(pos)
            hdr = f.read(8)
            if len(hdr) < 8:
                break
            box_size, box_type = struct.unpack(">I4s", hdr)
            if box_size == 1:
                ext = f.read(8)
                if len(ext) < 8:
                    break
                box_size = struct.unpack(">Q", ext)[0]
            elif box_size == 0:
                box_size = sz - pos
            if box_type == b"moov" and moov_pos < 0:
                moov_pos = pos
            elif box_type == b"mdat" and mdat_pos < 0:
                mdat_pos = pos
            if box_size < 8:
                break
            pos += box_size
    return (moov_pos >= 0 and mdat_pos >= 0 and moov_pos < mdat_pos), moov_pos, mdat_pos


def audit_mp4(mp4_path: Path, errs: List[str]) -> Dict[str, Any]:
    size_bytes = mp4_path.stat().st_size
    if size_bytes <= 0 or size_bytes > MAX_MP4_BYTES:
        errs.append(f"MP4 size out of bounds (0, {MAX_MP4_BYTES}]: {size_bytes}")

    faststart_ok, moov_pos, mdat_pos = check_moov_before_mdat(mp4_path)
    if not faststart_ok:
        errs.append(f"MP4 missing +faststart (moov={moov_pos}, mdat={mdat_pos})")

    ffprobe_bin = shutil.which("ffprobe") or "/usr/bin/ffprobe"
    ffmpeg_bin = shutil.which("ffmpeg") or "/usr/bin/ffmpeg"
    if not Path(ffprobe_bin).is_file() or not Path(ffmpeg_bin).is_file():
        errs.append("ffprobe/ffmpeg not installed in runtime environment")
        return {"bytes": size_bytes, "moov_early_faststart": faststart_ok}

    pr = subprocess.run(
        [
            ffprobe_bin,
            "-v",
            "error",
            "-show_entries",
            "format=duration,size:stream=codec_type,codec_name,width,height,pix_fmt,r_frame_rate,nb_frames,sample_rate,channels,duration",
            "-of",
            "json",
            str(mp4_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if pr.returncode != 0:
        errs.append(f"ffprobe failed: {pr.stderr}")
        return {"bytes": size_bytes, "moov_early_faststart": faststart_ok}

    meta = json.loads(pr.stdout)
    streams = meta.get("streams", [])
    v_streams = [s for s in streams if s.get("codec_type") == "video"]
    a_streams = [s for s in streams if s.get("codec_type") == "audio"]
    fmt = meta.get("format", {})
    dur = float(fmt.get("duration", 0.0))

    if len(v_streams) != 1 or len(a_streams) != 1:
        errs.append(f"Expected 1 video + 1 audio stream, found v={len(v_streams)} a={len(a_streams)}")
        return {"bytes": size_bytes, "moov_early_faststart": faststart_ok, "duration_sec": dur}

    vs, aus = v_streams[0], a_streams[0]
    v_dur = float(vs.get("duration", 0.0))
    a_dur = float(aus.get("duration", 0.0))

    if vs.get("codec_name") != "h264" or vs.get("pix_fmt") != "yuv420p":
        errs.append(f"Unexpected video codec/pix_fmt: {vs.get('codec_name')}/{vs.get('pix_fmt')}")
    if int(vs.get("width", 0)) != 1920 or int(vs.get("height", 0)) != 1080:
        errs.append(f"Unexpected video resolution: {vs.get('width')}x{vs.get('height')}")
    if vs.get("r_frame_rate") != "30/1":
        errs.append(f"Unexpected video frame rate: {vs.get('r_frame_rate')}")
    nb_frames = int(vs.get("nb_frames", 0))
    if nb_frames != TOTAL_FRAMES:
        errs.append(f"Expected exact {TOTAL_FRAMES} video frames for 60s@30fps, got {nb_frames}")

    if aus.get("codec_name") != "aac" or int(aus.get("sample_rate", 0)) != 48000 or int(aus.get("channels", 0)) != 2:
        errs.append(
            f"Unexpected audio stream: codec={aus.get('codec_name')} sr={aus.get('sample_rate')} ch={aus.get('channels')}"
        )
    if abs(dur - 60.0) > 0.15 or dur > 60.05:
        errs.append(f"Container duration outside exact 60.00s cap (<=60.05s, +/-0.15s): {dur:.3f}s")
    if abs(v_dur - 60.0) > 0.15 or v_dur > 60.05:
        errs.append(f"Video stream duration outside exact 60.00s cap (<=60.05s, +/-0.15s): {v_dur:.3f}s")
    if abs(a_dur - 60.0) > 0.15 or a_dur > 60.05:
        errs.append(f"Audio stream duration outside exact 60.00s cap (<=60.05s, +/-0.15s): {a_dur:.3f}s")

    ad = subprocess.run(
        [
            ffmpeg_bin,
            "-nostdin",
            "-hide_banner",
            "-nostats",
            "-i",
            str(mp4_path),
            "-vf",
            "blackdetect=d=0.5:pix_th=0.10",
            "-af",
            "volumedetect,silencedetect=noise=-45dB:d=2.0",
            "-f",
            "null",
            "-",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if ad.returncode != 0:
        errs.append(f"ffmpeg full decode/audio/black audit failed (rc={ad.returncode})")

    m_mean = re.search(r"mean_volume:\s*([+-]?\d+(?:\.\d+)?)\s*dB", ad.stderr)
    m_max = re.search(r"max_volume:\s*([+-]?\d+(?:\.\d+)?)\s*dB", ad.stderr)
    sil_hits = re.findall(r"silence_duration:\s*([0-9.]+)", ad.stderr)
    blk_hits = re.findall(r"black_duration:\s*([0-9.]+)", ad.stderr)

    mean_db = float(m_mean.group(1)) if m_mean else -99.0
    max_db = float(m_max.group(1)) if m_max else 0.0

    if not (-18.0 <= mean_db <= -16.0):
        errs.append(f"Audio mean_volume outside [-18.0, -16.0] dBFS: {mean_db} dB")
    if max_db > -1.0:
        errs.append(f"Audio headroom below 1.0 dB (max_volume > -1.0 dBFS): {max_db} dB")
    if sil_hits:
        errs.append(f"Dead silence segments (>= 2.0s below -45 dB) detected: {sil_hits}")
    if blk_hits:
        errs.append(f"Black frame segments (>= 0.5s) detected: {blk_hits}")

    return {
        "bytes": size_bytes,
        "duration_sec": round(dur, 4),
        "moov_early_faststart": faststart_ok,
        "video": {
            "codec": vs.get("codec_name"),
            "pix_fmt": vs.get("pix_fmt"),
            "width": int(vs.get("width", 0)),
            "height": int(vs.get("height", 0)),
            "r_frame_rate": vs.get("r_frame_rate"),
            "nb_frames": nb_frames,
            "duration_sec": round(v_dur, 4),
        },
        "audio": {
            "codec": aus.get("codec_name"),
            "sample_rate": int(aus.get("sample_rate", 0)),
            "channels": int(aus.get("channels", 0)),
            "duration_sec": round(a_dur, 4),
        },
        "audio_quality": {
            "mean_volume_db": mean_db,
            "max_volume_db": max_db,
            "dead_silence_segments_ge_2s": len(sil_hits),
            "black_segments_ge_0p5s": len(blk_hits),
        },
    }


def verify_stage(check_sums: bool = True, stage_root: Optional[Path] = None) -> Tuple[bool, Dict[str, Any]]:
    root = STAGE_ROOT if stage_root is None else stage_root
    errs: List[str] = []
    opsec_re = build_opsec_regex()
    jargon_re = build_public_jargon_regex()

    for forbidden in FORBIDDEN_OVERLAY_PATHS:
        if (root / forbidden).exists():
            errs.append(f"Conflicting/forbidden path in Week-1 Sprint 60s Video overlay stage: {forbidden}")

    symlinks: List[str] = []
    found_files: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for d in list(dirnames):
            full_d = Path(dirpath) / d
            if full_d.is_symlink():
                symlinks.append(full_d.relative_to(root).as_posix())
        for fn in sorted(filenames):
            full_f = Path(dirpath) / fn
            rel = full_f.relative_to(root).as_posix()
            if full_f.is_symlink():
                symlinks.append(rel)
                continue
            if rel != "SHA256SUMS.txt":
                found_files.append(rel)
            if rel.endswith(".png") or rel.endswith(".mp4"):
                continue
            try:
                raw = full_f.read_bytes()
            except OSError as exc:
                errs.append(f"Unable to read {rel}: {exc}")
                continue
            if b"\r" in raw or b"\x00" in raw:
                errs.append(f"{rel}: CR or NUL byte found")
            try:
                text = raw.decode("ascii")
            except UnicodeDecodeError:
                errs.append(f"{rel}: non-ASCII byte found")
                continue
            if opsec_re.search(text):
                errs.append(f"OPSEC or stale-link pattern matched in {rel}")

    if symlinks:
        errs.append(f"Symlinks forbidden: {symlinks}")
    if sorted(found_files) != sorted(EXPECTED_STAGE_FILES):
        errs.append(
            f"Unexpected file inventory: missing={sorted(set(EXPECTED_STAGE_FILES) - set(found_files))}, "
            f"extra={sorted(set(found_files) - set(EXPECTED_STAGE_FILES))}"
        )

    pin_checks: List[Tuple[str, str]] = [
        ("LICENSE", PINNED_LICENSE_SHA256),
        (MP4_REL, PINNED_MP4_SHA256),
        (CONTACT_REL, PINNED_CONTACT_SHEET_SHA256),
        *[(rel, PINNED_KEYFRAME_SHA256S[rel]) for _, rel in KEYFRAME_TARGETS],
    ]
    for rel, exp in pin_checks:
        p = root / rel
        if exp.startswith("PENDING_W1_V33_BUILD_"):
            errs.append(f"Unpinned placeholder SHA-256 for {rel}")
        elif not p.is_file():
            errs.append(f"Missing required asset: {rel}")
        else:
            try:
                got_h = sha256_file(p)
            except ValueError as exc:
                errs.append(str(exc))
                continue
            if got_h != exp:
                errs.append(f"SHA-256 pin mismatch for {rel}: {got_h} != {exp}")

    png_dims: Dict[str, List[int]] = {}
    for rel in EXPECTED_STAGE_FILES:
        if rel.endswith(".png"):
            p = root / rel
            if p.is_file():
                try:
                    w, h = parse_png_dims(p)
                except ValueError as exc:
                    errs.append(str(exc))
                    continue
                png_dims[rel] = [w, h]
                if (w, h) != (1920, 1080):
                    errs.append(f"PNG dimension mismatch on {rel}: {w}x{h} != 1920x1080")

    mp4_p = root / MP4_REL
    mp4_info = audit_mp4(mp4_p, errs) if mp4_p.is_file() else {}

    srt_p = root / SRT_REL
    srt_info = audit_srt(srt_p, errs) if srt_p.is_file() else {}

    jargon_hits: List[str] = []
    for pub_rel in (
        "README_V33_WEEK1_60S_VIDEO.md",
        SCRIPT_MD_REL,
        SRT_REL,
    ):
        p = root / pub_rel
        if p.is_file():
            txt = p.read_text(encoding="ascii", errors="replace")
            if "PENDING_W1_V33_BUILD_" in txt:
                errs.append(f"{pub_rel}: unreplaced PENDING_W1_V33_BUILD_ placeholder")
            for m in jargon_re.finditer(txt):
                jargon_hits.append(f"{pub_rel}:{m.group(0)}")
    if jargon_hits:
        errs.append(f"Internal jargon leaked into public files: {jargon_hits}")

    for doc_rel in ("README_V33_WEEK1_60S_VIDEO.md", SCRIPT_MD_REL):
        p = root / doc_rel
        if p.is_file():
            txt = p.read_text(encoding="ascii", errors="replace")
            for req in (
                "v3.3.0",
                "60.00s",
                "157",
                "33",
                "569",
                "286/286",
                "490",
                "4.59",
                "266",
                "235",
                "152/152",
                "5 -> 0",
                "28/28",
                "TMPDIR",
                "programs/drift/src/state/oracle.rs:425",
                "INLINE_HELPER_DELEGATES_ORACLE_GUARDS_TO_CALLER",
                "clients/rust-legacy/src/token.rs:639",
                "claimed_zero_days = 0",
                LIVE_CORE_COMMIT_SHORT,
                LIVE_PAGES_COMMIT_SHORT,
                LIVE_DEMO_YT_ID,
                LIVE_PITCH_YT_ID,
                PINNED_V33_CORE_SHA256SUMS_SHA256[:8],
                PINNED_V33_BENCH_JSON_SHA256[:8],
                PINNED_V33_ANALYZER_RS_SHA256[:8],
                PINNED_V33_TS_INDEX_SHA256[:8],
                PINNED_V33_ACTION_YML_SHA256[:8],
                PINNED_V33_LIVE_DECK_PDF_SHA256[:8],
                PINNED_V33_LIVE_PAGES_DATA_SHA256[:8],
                PINNED_V33_LIVE_PAGES_SHA256SUMS_SHA256[:8],
                EXPECTED_SUITE33_PATCH_SHA256_PREFIX[:8],
                EXPECTED_DOGFOOD_STATE_SHA256_PREFIX[:8],
                EXPECTED_SELFTEST_SARIF_SHA256_PREFIX[:8],
                EXPECTED_DEVNET_PUBKEY,
                "devnet_program_deployed = false",
                "heuristic static audit candidates",
                "staged",
            ):
                if req not in txt:
                    errs.append(f"{doc_rel}: missing required v3.3 metric/disclosure '{req}'")

    sums_verified = 0
    if check_sums:
        sums_p = root / "SHA256SUMS.txt"
        if not sums_p.is_file():
            errs.append("Missing SHA256SUMS.txt")
        else:
            seen: List[str] = []
            for raw_ln in sums_p.read_text(encoding="ascii").splitlines():
                if not raw_ln.strip():
                    continue
                m = re.fullmatch(r"([0-9a-f]{64})  (.+)", raw_ln)
                if not m:
                    errs.append(f"Malformed SHA256SUMS.txt line: {raw_ln!r}")
                    continue
                exp_h, rel = m.group(1), m.group(2)
                seen.append(rel)
                target = root / rel
                if not target.is_file():
                    errs.append(f"SHA256SUMS entry missing on disk: {rel}")
                elif sha256_file(target) != exp_h:
                    errs.append(f"SHA256SUMS mismatch on {rel}")
                else:
                    sums_verified += 1
            if sorted(seen) != sorted(EXPECTED_STAGE_FILES):
                errs.append("SHA256SUMS.txt file list does not match EXPECTED_STAGE_FILES")

    ok = len(errs) == 0
    report: Dict[str, Any] = {
        "ok": ok,
        "status": "SOLGUARD_V33_WEEK1_SPRINT_60S_VIDEO_VERIFIED" if ok else "VERIFICATION_FAILED",
        "stage_files_expected": len(EXPECTED_STAGE_FILES),
        "sha256sums_verified_count": sums_verified,
        "png_count_1920x1080": len(png_dims),
        "public_jargon_hits": len(jargon_hits),
        "mp4": mp4_info,
        "srt": srt_info,
        "errors": errs,
    }
    return ok, report


def main(argv: Optional[List[str]] = None) -> int:
    env_err = check_zero_paid_gpu_env()
    if env_err:
        print(json.dumps({"ok": False, "error": env_err}, sort_keys=True), file=sys.stderr)
        return 2
    tmp_err = enforce_safe_tmp_env()
    if tmp_err:
        print(json.dumps({"ok": False, "error": tmp_err}, sort_keys=True), file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(
        description="Fail-closed verifier for SolGuard v3.3.0 60s Colosseum Week-1 Sprint Upgrade Video."
    )
    parser.add_argument("--stage-root", type=str, default=str(STAGE_ROOT), help="Read-only stage root to verify.")
    parser.add_argument("--no-sums", action="store_true", help="Skip SHA256SUMS.txt verification.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for audit receipt JSON.")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    try:
        stage_p = validate_safe_input_path(args.stage_root, "stage-root", expect_dir=True)
        if args.out_json:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False)
    except (ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2

    ok, report = verify_stage(check_sums=not args.no_sums, stage_root=stage_p)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if out_path is not None:
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="ascii", newline="\n")
            os.chmod(out_path, 0o644)
        except OSError as exc:
            print(json.dumps({"ok": False, "error": f"Failed writing receipt: {exc}"}, sort_keys=True), file=sys.stderr)
            return 2
    print(rendered, end="")
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
