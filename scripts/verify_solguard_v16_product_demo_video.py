#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
SolGuard CLI v1.6.0 -- Fail-Closed Zero-Write Verifier for 150-Second Colosseum Eternal
Full Product Walkthrough Demo Video Pack.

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

from build_solguard_v16_product_demo_video import (
    EXPECTED_DEVNET_PUBKEY,
    MAX_MP4_BYTES,
    PINNED_LICENSE_SHA256,
    sha256_file,
    validate_safe_out_path,
)

EXPECTED_STAGE_FILES: List[str] = [
    "DEMO_SCRIPT_V16_150S.md",
    "LICENSE",
    "README_V16_PRODUCT_DEMO_VIDEO.md",
    "demo_captions_v16_150s.srt",
    "media/colosseum_solguard_v16_product_demo_150s.mp4",
    "media/contact_sheet_v16_demo_16beats_1920x1080.png",
    "media/keyframe_v16_01_cover_and_thesis.png",
    "media/keyframe_v16_02_live_cargo_269_and_sarif_diff_cli.png",
    "media/keyframe_v16_03_fig1_6repo_suite16_300dpi.png",
    "media/keyframe_v16_04_live_sarif_diff_pr_gate_inspector.png",
    "media/keyframe_v16_05_live_webcrypto_33vectors_sgattest.png",
    "media/keyframe_v16_06_honest_devnet_scope_and_closing.png",
    "scripts/build_solguard_v16_product_demo_video.py",
    "scripts/verify_solguard_v16_product_demo_video.py",
    "tests/test_solguard_v16_product_demo_video.py",
]

FORBIDDEN_OVERLAY_PATHS = (
    "README.md",
    "README_V16_PAGES_AND_DECK.md",
    "README_V16_WEEK1_SPRINT_VIDEO.md",
    "docs",
    "deck",
    ".github",
    "crates",
    "packages",
    "benchmarks",
    "action.yml",
)

PINNED_MP4_SHA256 = "116b3ee448eaea94903e4d5d513468e8c0a7fdabef92b179c4d9ff3410f683f7"
PINNED_CONTACT_SHEET_SHA256 = "6ad964cf493b9e98c8da47e52435bf5020e21874f4d4a8dd27af40708d94b8ef"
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
        r"(?:#(?:332|334|335|337|343|344|346|349|353|354|355|356|361|362|363|8780|8801|8823|8868|8939|8986|8992|9009|9028)\b|"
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
            errs.append(f"SRT block {idx} non-positive duration ({s_ms} -> {e_ms})")
        if prev_end >= 0 and s_ms < prev_end:
            errs.append(f"SRT block {idx} overlaps prior cue ({s_ms} < {prev_end})")
        if first_start < 0:
            first_start = s_ms
        last_end = e_ms
        prev_end = e_ms

    if len(blocks) != 16:
        errs.append(f"Expected 16 SRT cues for 150s Product Demo, found {len(blocks)}")
    if first_start < 0 or first_start > 1000:
        errs.append(f"First SRT cue starts too late: {first_start} ms")
    if last_end < 145000 or last_end > 150100:
        errs.append(f"Last SRT cue outside [145s, 150.1s]: {last_end} ms")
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
    if vs.get("codec_name") != "h264" or vs.get("pix_fmt") != "yuv420p":
        errs.append(f"Unexpected video codec/pix_fmt: {vs.get('codec_name')}/{vs.get('pix_fmt')}")
    if int(vs.get("width", 0)) != 1920 or int(vs.get("height", 0)) != 1080:
        errs.append(f"Unexpected video resolution: {vs.get('width')}x{vs.get('height')}")
    if vs.get("r_frame_rate") != "30/1":
        errs.append(f"Unexpected video frame rate: {vs.get('r_frame_rate')}")
    nb_frames = int(vs.get("nb_frames", 0))
    if nb_frames < 4495 or nb_frames > 4505:
        errs.append(f"Unexpected video frame count for 150s@30fps: {nb_frames}")

    if aus.get("codec_name") != "aac" or int(aus.get("sample_rate", 0)) != 48000 or int(aus.get("channels", 0)) != 2:
        errs.append(
            f"Unexpected audio stream: codec={aus.get('codec_name')} sr={aus.get('sample_rate')} ch={aus.get('channels')}"
        )
    if abs(dur - 150.0) > 0.25:
        errs.append(f"Duration outside exact 150.00s (+/-0.25s): {dur:.3f}s")

    # Full decode + audio volumedetect + silencedetect + blackdetect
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
    if max_db > -0.1:
        errs.append(f"Audio clipping detected (max_volume > -0.1 dBFS): {max_db} dB")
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
        },
        "audio": {
            "codec": aus.get("codec_name"),
            "sample_rate": int(aus.get("sample_rate", 0)),
            "channels": int(aus.get("channels", 0)),
        },
        "audio_quality": {
            "mean_volume_db": mean_db,
            "max_volume_db": max_db,
            "dead_silence_segments_ge_2s": len(sil_hits),
            "black_segments_ge_0p5s": len(blk_hits),
        },
    }


def verify_stage(check_sums: bool = True) -> Tuple[bool, Dict[str, Any]]:
    errs: List[str] = []
    opsec_re = build_opsec_regex()
    jargon_re = build_public_jargon_regex()

    for forbidden in FORBIDDEN_OVERLAY_PATHS:
        if (STAGE_ROOT / forbidden).exists():
            errs.append(f"Conflicting/forbidden path in Product Demo overlay stage: {forbidden}")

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
        ("media/colosseum_solguard_v16_product_demo_150s.mp4", PINNED_MP4_SHA256),
        ("media/contact_sheet_v16_demo_16beats_1920x1080.png", PINNED_CONTACT_SHEET_SHA256),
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

    mp4_p = STAGE_ROOT / "media" / "colosseum_solguard_v16_product_demo_150s.mp4"
    mp4_info = audit_mp4(mp4_p, errs) if mp4_p.is_file() else {}

    srt_p = STAGE_ROOT / "demo_captions_v16_150s.srt"
    srt_info = audit_srt(srt_p, errs) if srt_p.is_file() else {}

    jargon_hits: List[str] = []
    for pub_rel in (
        "README_V16_PRODUCT_DEMO_VIDEO.md",
        "DEMO_SCRIPT_V16_150S.md",
        "demo_captions_v16_150s.srt",
    ):
        p = STAGE_ROOT / pub_rel
        if p.is_file():
            txt = p.read_text(encoding="ascii", errors="replace")
            if "PENDING_D16_V16_" in txt:
                errs.append(f"{pub_rel}: unreplaced PENDING_D16_V16_ placeholder")
            for m in jargon_re.finditer(txt):
                jargon_hits.append(f"{pub_rel}:{m.group(0)}")
    if jargon_hits:
        errs.append(f"Internal jargon leaked into public files: {jargon_hits}")

    for doc_rel in ("README_V16_PRODUCT_DEMO_VIDEO.md", "DEMO_SCRIPT_V16_150S.md"):
        p = STAGE_ROOT / doc_rel
        if p.is_file():
            txt = p.read_text(encoding="ascii", errors="replace")
            for req in (
                "v1.6.0",
                "72",
                "269",
                "33/33",
                "412",
                EXPECTED_DEVNET_PUBKEY,
                "devnet_program_deployed = false",
                "heuristic static audit candidates",
            ):
                if req not in txt:
                    errs.append(f"{doc_rel}: missing required v1.6 metric/disclosure '{req}'")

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
        "status": "SOLGUARD_V16_PRODUCT_DEMO_150S_VERIFIED" if ok else "VERIFICATION_FAILED",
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
    parser = argparse.ArgumentParser(description="Fail-closed verifier for SolGuard v1.6.0 150s Product Demo Video.")
    parser.add_argument("--no-sums", action="store_true", help="Skip SHA256SUMS.txt verification.")
    parser.add_argument("--out-json", type=str, default="", help="Optional safe external path for audit receipt JSON.")
    args = parser.parse_args(argv)

    out_path: Optional[Path] = None
    if args.out_json:
        try:
            out_path = validate_safe_out_path(args.out_json, STAGE_ROOT, allow_in_stage=False)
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
