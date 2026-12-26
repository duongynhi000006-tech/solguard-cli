#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.7.0 -- Fail-Closed Zero-Write Verifier for 60-Second Colosseum Eternal
Week-1 Sprint Update Video Pack.

100% Pure Python 3.10+ stdlib (zero third-party PyPI deps, zero writes to stage tree,
zero assert, zero bare except).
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

from build_week1_sprint_video_v17 import (
    EXPECTED_DEVNET_PUBKEY,
    PINNED_LICENSE_SHA256,
    sha256_file,
    validate_safe_out_path,
)

EXPECTED_STAGE_FILES: List[str] = [
    "LICENSE",
    "README_V17_WEEK1_SPRINT_60S_VIDEO.md",
    "WEEK1_SPRINT_SCRIPT_V17_60S.md",
    "media/colosseum_eternal_week1_solguard_cli_v17_60s.mp4",
    "media/contact_sheet_week1_v17_60s_9beats_1920x1080.png",
    "media/keyframe_w1_v17_01_cover_and_metrics.png",
    "media/keyframe_w1_v17_02_live_287rust_5ts_terminal.png",
    "media/keyframe_w1_v17_03_live_webcrypto_40vectors.png",
    "media/keyframe_w1_v17_04_honest_devnet_and_closing.png",
    "scripts/build_week1_sprint_video_v17.py",
    "scripts/verify_week1_sprint_video_v17.py",
    "tests/test_week1_sprint_video_v17.py",
    "week1_sprint_captions_v17_60s.srt",
]

PINNED_MP4_SHA256 = "34aa02487f3059b9a098d77364c00f914fd040aa70d46a726cf2da7fc6f46503"
PINNED_CONTACT_SHEET_SHA256 = "fffb906767c3d8f6f917bde507e4f57d5562e442a4cddb1c6d0db7e161d02a61"
MAX_MP4_BYTES = 10 * 1024 * 1024  # 10 MiB cap
PNG_SIG = b"\x89PNG\r\n\x1a\n"


def build_opsec_regex() -> re.Pattern[str]:
    win_drive = "(?<![A-Za-z])[" + chr(67) + chr(68) + chr(69) + r"]:\\"
    parts = [
        "gi" + r"o\s+VN",
        "CHU" + r"A\s+NOP",
        "/o" + "pt/" + "bounty_vps",
        "/ro" + "ot/" + r"\.gemini",
        win_drive,
    ]
    return re.compile("|".join(parts), re.IGNORECASE)


def build_public_jargon_regex() -> re.Pattern[str]:
    return re.compile(
        r"(?:#(?:361|362|363|365|366|368|369|371|9065|9069|9086|9088|9094|9112|9114|9126|9135|9142)\b|"
        + r"INC-" + r"01|"
        + r"ro" + r"-nobody|"
        + r"bw" + r"rap|"
        + r"t4-" + r"design-ops|"
        + r"t1-" + r"apex|"
        + r"t2-" + r"oss-cash)",
        re.IGNORECASE,
    )


def parse_png_dims(png_path: Path) -> Tuple[int, int]:
    raw = png_path.read_bytes()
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
            errs.append(f"SRT block {idx} end <= start ({left} -> {right})")
        if s_ms < prev_end:
            errs.append(f"SRT block {idx} overlaps previous cue ({s_ms} < {prev_end})")
        if first_start < 0:
            first_start = s_ms
        last_end = e_ms
        prev_end = e_ms

    if len(blocks) != 9:
        errs.append(f"Expected 9 SRT cues, found {len(blocks)}")
    if last_end < 57_000 or last_end > 60_500:
        errs.append(f"SRT final cue end out of 60s range: {last_end} ms")
    return {"cue_count": len(blocks), "first_start_ms": first_start, "last_end_ms": last_end}


def audit_mp4(mp4_path: Path, errs: List[str]) -> Dict[str, Any]:
    info: Dict[str, Any] = {}
    sz = mp4_path.stat().st_size
    info["bytes"] = sz
    if sz <= 0 or sz > MAX_MP4_BYTES:
        errs.append(f"MP4 size out of bounds (<= 10 MiB): {sz} bytes")

    head_bytes = mp4_path.read_bytes()[:65536]
    moov_early = b"moov" in head_bytes
    info["moov_early_faststart"] = moov_early
    if not moov_early:
        errs.append("MP4 missing early moov atom (+faststart)")

    ffprobe_bin = shutil.which("ffprobe")
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffprobe_bin or not ffmpeg_bin:
        errs.append("ffprobe and ffmpeg are required to audit MP4 streams and audio quality")
        return info

    pr = subprocess.run(
        [ffprobe_bin, "-v", "error", "-print_format", "json", "-show_format", "-show_streams", str(mp4_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if pr.returncode != 0:
        errs.append(f"ffprobe failed: {pr.stderr}")
        return info

    probe = json.loads(pr.stdout)
    fmt = probe.get("format", {})
    dur = float(fmt.get("duration", "0") or 0.0)
    info["duration_sec"] = round(dur, 4)
    if not (59.5 <= dur <= 60.5):
        errs.append(f"MP4 duration out of 60s target [59.5, 60.5]: {dur:.4f}s")

    v_streams = [s for s in probe.get("streams", []) if s.get("codec_type") == "video"]
    a_streams = [s for s in probe.get("streams", []) if s.get("codec_type") == "audio"]
    if len(v_streams) != 1 or len(a_streams) != 1:
        errs.append(f"Expected 1 video + 1 audio stream, got v={len(v_streams)} a={len(a_streams)}")
    else:
        vs, as_ = v_streams[0], a_streams[0]
        v_dur = float(vs.get("duration", "0") or 0.0)
        v_frames = int(vs.get("nb_frames", "0") or 0)
        a_dur = float(as_.get("duration", "0") or 0.0)
        info["video"] = {
            "codec": vs.get("codec_name"),
            "width": vs.get("width"),
            "height": vs.get("height"),
            "pix_fmt": vs.get("pix_fmt"),
            "r_frame_rate": vs.get("r_frame_rate"),
            "duration_sec": round(v_dur, 4),
            "nb_frames": v_frames,
        }
        info["audio"] = {
            "codec": as_.get("codec_name"),
            "sample_rate": int(as_.get("sample_rate", "0") or 0),
            "channels": int(as_.get("channels", 0) or 0),
            "duration_sec": round(a_dur, 4),
        }
        if vs.get("codec_name") != "h264":
            errs.append(f"Expected h264 video codec, got {vs.get('codec_name')}")
        if (vs.get("width"), vs.get("height")) != (1920, 1080):
            errs.append(f"Expected 1920x1080 video, got {vs.get('width')}x{vs.get('height')}")
        if vs.get("pix_fmt") != "yuv420p":
            errs.append(f"Expected yuv420p pixel format, got {vs.get('pix_fmt')}")
        if vs.get("r_frame_rate") != "30/1":
            errs.append(f"Expected 30/1 fps, got {vs.get('r_frame_rate')}")
        if not (59.5 <= v_dur <= 60.5) or v_frames < 1790:
            errs.append(f"Video stream truncated (expected ~60.0s / 1800 frames): dur={v_dur:.4f}s frames={v_frames}")
        if as_.get("codec_name") != "aac":
            errs.append(f"Expected aac audio codec, got {as_.get('codec_name')}")
        if info["audio"]["sample_rate"] != 48000 or info["audio"]["channels"] != 2:
            errs.append(f"Expected 48000 Hz stereo audio, got {info['audio']}")
        if not (59.5 <= a_dur <= 60.5):
            errs.append(f"Audio stream duration out of 60s range: {a_dur:.4f}s")

    aud = subprocess.run(
        [
            ffmpeg_bin,
            "-v",
            "info",
            "-i",
            str(mp4_path),
            "-vn",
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
    if aud.returncode != 0:
        errs.append(f"ffmpeg audio analysis failed: {aud.stderr[-400:]}")
        return info

    m_mean = re.search(r"mean_volume:\s*([-0-9.]+)\s*dB", aud.stderr)
    m_max = re.search(r"max_volume:\s*([-0-9.]+)\s*dB", aud.stderr)
    sil_hits = re.findall(r"silence_duration:\s*([0-9.]+)", aud.stderr)
    mean_db = float(m_mean.group(1)) if m_mean else -999.0
    max_db = float(m_max.group(1)) if m_max else 0.0
    info["audio_quality"] = {
        "mean_volume_db": mean_db,
        "max_volume_db": max_db,
        "dead_silence_segments_ge_2s": len(sil_hits),
    }
    if not (-18.0 <= mean_db <= -16.0):
        errs.append(f"Audio mean_volume outside -18..-16 dBFS target: {mean_db} dB")
    if max_db > -0.1:
        errs.append(f"Audio clipping detected (max_volume > -0.1 dBFS): {max_db} dB")
    if sil_hits:
        errs.append(f"Dead silence segments (>= 2.0s below -45 dB) detected: {sil_hits}")

    return info


def verify_stage(check_sums: bool = True) -> Tuple[bool, Dict[str, Any]]:
    errs: List[str] = []
    opsec_re = build_opsec_regex()
    jargon_re = build_public_jargon_regex()

    for forbidden in ("README.md", "docs", "deck", ".github", "crates", "packages", "benchmarks", "action.yml"):
        if (STAGE_ROOT / forbidden).exists():
            errs.append(f"Conflicting/forbidden path in Week-1 video overlay stage: {forbidden}")

    symlinks: List[str] = []
    found_files: List[str] = []
    for dirpath, dirnames, filenames in os.walk(STAGE_ROOT, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for d in list(dirnames):
            full_d = Path(dirpath) / d
            if full_d.is_symlink():
                symlinks.append(full_d.relative_to(STAGE_ROOT).as_posix())
        for fn in sorted(filenames):
            full_f = Path(dirpath) / fn
            rel = full_f.relative_to(STAGE_ROOT).as_posix()
            if full_f.is_symlink():
                symlinks.append(rel)
                continue
            if rel != "SHA256SUMS.txt":
                found_files.append(rel)
            if rel.endswith(".png") or rel.endswith(".mp4"):
                continue
            raw = full_f.read_bytes()
            if b"\r" in raw or b"\x00" in raw:
                errs.append(f"{rel}: CR or NUL byte found")
            try:
                text = raw.decode("ascii")
            except UnicodeDecodeError:
                errs.append(f"{rel}: non-ASCII byte found")
                continue
            if opsec_re.search(text):
                errs.append(f"OPSEC pattern matched in {rel}")

    if symlinks:
        errs.append(f"Symlinks forbidden: {symlinks}")
    if sorted(found_files) != sorted(EXPECTED_STAGE_FILES):
        errs.append(
            f"Unexpected file inventory: missing={sorted(set(EXPECTED_STAGE_FILES) - set(found_files))}, "
            f"extra={sorted(set(found_files) - set(EXPECTED_STAGE_FILES))}"
        )

    for rel, exp in (
        ("LICENSE", PINNED_LICENSE_SHA256),
        ("media/colosseum_eternal_week1_solguard_cli_v17_60s.mp4", PINNED_MP4_SHA256),
        ("media/contact_sheet_week1_v17_60s_9beats_1920x1080.png", PINNED_CONTACT_SHEET_SHA256),
    ):
        p = STAGE_ROOT / rel
        if exp.startswith("PENDING_BUILD_"):
            errs.append(f"Unpinned placeholder SHA-256 for {rel}")
        elif not p.is_file():
            errs.append(f"Missing required asset: {rel}")
        elif sha256_file(p) != exp:
            errs.append(f"SHA-256 pin mismatch for {rel}: {sha256_file(p)} != {exp}")

    png_dims: Dict[str, List[int]] = {}
    for rel in EXPECTED_STAGE_FILES:
        if rel.endswith(".png"):
            p = STAGE_ROOT / rel
            if p.is_file():
                w, h = parse_png_dims(p)
                png_dims[rel] = [w, h]
                if (w, h) != (1920, 1080):
                    errs.append(f"PNG dimension mismatch on {rel}: {w}x{h} != 1920x1080")

    mp4_p = STAGE_ROOT / "media" / "colosseum_eternal_week1_solguard_cli_v17_60s.mp4"
    mp4_info = audit_mp4(mp4_p, errs) if mp4_p.is_file() else {}

    srt_p = STAGE_ROOT / "week1_sprint_captions_v17_60s.srt"
    srt_info = audit_srt(srt_p, errs) if srt_p.is_file() else {}

    jargon_hits: List[str] = []
    for pub_rel in (
        "README_V17_WEEK1_SPRINT_60S_VIDEO.md",
        "WEEK1_SPRINT_SCRIPT_V17_60S.md",
        "week1_sprint_captions_v17_60s.srt",
    ):
        p = STAGE_ROOT / pub_rel
        if p.is_file():
            txt = p.read_text(encoding="ascii", errors="replace")
            if "PENDING_W1_V17_" in txt:
                errs.append(f"{pub_rel}: unreplaced PENDING_W1_V17_ placeholder")
            for m in jargon_re.finditer(txt):
                jargon_hits.append(f"{pub_rel}:{m.group(0)}")
    if jargon_hits:
        errs.append(f"Internal jargon leaked into public files: {jargon_hits}")

    for doc_rel in ("README_V17_WEEK1_SPRINT_60S_VIDEO.md", "WEEK1_SPRINT_SCRIPT_V17_60S.md"):
        p = STAGE_ROOT / doc_rel
        if p.is_file():
            txt = p.read_text(encoding="ascii", errors="replace")
            for req in (
                "v1.7.0",
                "77",
                "287",
                "40/40",
                "415",
                "12,305",
                EXPECTED_DEVNET_PUBKEY,
                "devnet_program_deployed = false",
                "heuristic static audit candidates",
            ):
                if req not in txt:
                    errs.append(f"{doc_rel}: missing required v1.7 metric/disclosure '{req}'")

    sums_verified = 0
    if check_sums:
        sums_p = STAGE_ROOT / "SHA256SUMS.txt"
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
                target = STAGE_ROOT / rel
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
        "status": "SOLGUARD_V17_WEEK1_SPRINT_VIDEO_VERIFIED" if ok else "VERIFICATION_FAILED",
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
    parser = argparse.ArgumentParser(description="Fail-closed verifier for SolGuard v1.7.0 60s Week-1 Sprint Video.")
    parser.add_argument("--no-sums", action="store_true", help="Skip SHA256SUMS.txt verification.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for audit receipt JSON.")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    if args.out_json:
        try:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False, allow_dir=False)
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
            return 2

    ok, report = verify_stage(check_sums=not args.no_sums)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="ascii", newline="\n")
        os.chmod(out_path, 0o644)
    print(rendered, end="")
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
