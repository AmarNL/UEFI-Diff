"""UEFI-Diff — Pure-Python BIOS/UEFI firmware image comparison CLI."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass, field
import hashlib
import json
import math
from pathlib import Path
import re
import struct
import sys
import uuid

VERSION = "0.1.0"

KNOWN_UEFI_GUIDS: dict[str, str] = {
    "8c8ce578-8a3d-4f1c-9935-896185c32dd3": "EFI_FIRMWARE_FILE_SYSTEM2_GUID",
    "5473c07a-3dcb-4dca-bd6f-1e9689e7349a": "EFI_FIRMWARE_FILE_SYSTEM3_GUID",
    "7a9354d9-0468-444a-81ce-0bf617d890df": "EFI_FIRMWARE_VOLUME_TOP_FILE_GUID",
    "8be4df61-93ca-11d2-aa0d-00e098032b8c": "EFI_GLOBAL_VARIABLE_GUID",
    "d719b2cb-3d3a-4596-a3bc-dad00e67656f": "EFI_IMAGE_SECURITY_DATABASE_GUID",
    "a5c059a1-94e4-4aa7-87b5-ab155c2bf072": "EFI_CERT_X509_GUID",
    "c1c41626-504c-4092-aca9-41f936934328": "EFI_CERT_SHA256_GUID",
}


@dataclass
class ChunkDiff:
    index: int
    offset: int
    status: str  # "modified", "added", "removed"
    old_sha256: str | None
    new_sha256: str | None
    entropy_delta: float


@dataclass
class ImageSignatures:
    fv_headers: list[int] = field(default_factory=list)
    pe32_plus_offsets: list[int] = field(default_factory=list)
    pe32_offsets: list[int] = field(default_factory=list)
    intel_fd_offsets: list[int] = field(default_factory=list)
    known_guids: list[dict[str, object]] = field(default_factory=list)


@dataclass
class DiffReport:
    old_path: str
    new_path: str
    old_size: int
    new_size: int
    old_sha256: str
    new_sha256: str
    old_entropy: float
    new_entropy: float
    entropy_delta: float
    chunk_size: int
    total_chunks_old: int
    total_chunks_new: int
    unchanged_chunks: int
    changed_chunks: list[ChunkDiff]
    old_signatures: ImageSignatures
    new_signatures: ImageSignatures
    added_strings: list[str]
    removed_strings: list[str]


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 - 8.0 bits/byte)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def scan_signatures(data: bytes) -> ImageSignatures:
    """Scan a firmware image for _FVH headers, PE32/PE32+ images, Intel FD, and known UEFI GUIDs."""
    sigs = ImageSignatures()

    start = 0
    while True:
        idx = data.find(b"_FVH", start)
        if idx == -1:
            break
        sigs.fv_headers.append(idx)
        start = idx + 4

    start = 0
    while True:
        idx = data.find(b"\x5a\xa5\xf0\x0f", start)
        if idx == -1:
            break
        sigs.intel_fd_offsets.append(idx)
        start = idx + 4

    start = 0
    while True:
        idx = data.find(b"MZ", start)
        if idx == -1:
            break
        if idx + 0x40 <= len(data):
            e_lfanew = struct.unpack_from("<I", data, idx + 0x3C)[0]
            pe_off = idx + e_lfanew
            if e_lfanew < 0x1000 and pe_off + 26 <= len(data) and data[pe_off : pe_off + 4] == b"PE\x00\x00":
                opt_magic = struct.unpack_from("<H", data, pe_off + 24)[0]
                if opt_magic == 0x020B:
                    sigs.pe32_plus_offsets.append(idx)
                elif opt_magic == 0x010B:
                    sigs.pe32_offsets.append(idx)
        start = idx + 2

    for guid_str, name in KNOWN_UEFI_GUIDS.items():
        guid_bytes = uuid.UUID(guid_str).bytes_le
        pos = 0
        while True:
            idx = data.find(guid_bytes, pos)
            if idx == -1:
                break
            sigs.known_guids.append({"guid": guid_str, "name": name, "offset": idx})
            pos = idx + 16

    sigs.known_guids.sort(key=lambda item: int(item["offset"]))
    return sigs


def extract_ascii_strings(data: bytes, min_len: int = 6) -> set[str]:
    """Extract unique printable ASCII strings of length >= min_len."""
    pattern = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode("ascii") + rb",}")
    return {m.group(0).decode("ascii") for m in pattern.finditer(data)}


def compare_images(
    old_path: Path,
    new_path: Path,
    chunk_size: int = 4096,
    min_string_len: int = 6,
    max_string_diff: int = 100,
) -> DiffReport:
    """Compare two binary/ROM/BIOS images."""
    old_data = old_path.read_bytes()
    new_data = new_path.read_bytes()

    old_entropy = shannon_entropy(old_data)
    new_entropy = shannon_entropy(new_data)
    entropy_delta = round(new_entropy - old_entropy, 4)

    old_chunks = [old_data[i : i + chunk_size] for i in range(0, len(old_data), chunk_size)]
    new_chunks = [new_data[i : i + chunk_size] for i in range(0, len(new_data), chunk_size)]
    max_chunks = max(len(old_chunks), len(new_chunks))

    unchanged = 0
    changed: list[ChunkDiff] = []
    for idx in range(max_chunks):
        old_c = old_chunks[idx] if idx < len(old_chunks) else None
        new_c = new_chunks[idx] if idx < len(new_chunks) else None
        old_h = hashlib.sha256(old_c).hexdigest() if old_c is not None else None
        new_h = hashlib.sha256(new_c).hexdigest() if new_c is not None else None
        if old_h == new_h:
            unchanged += 1
            continue
        old_e = shannon_entropy(old_c) if old_c is not None else 0.0
        new_e = shannon_entropy(new_c) if new_c is not None else 0.0
        status = "modified" if (old_c is not None and new_c is not None) else ("added" if old_c is None else "removed")
        changed.append(
            ChunkDiff(
                index=idx,
                offset=idx * chunk_size,
                status=status,
                old_sha256=old_h,
                new_sha256=new_h,
                entropy_delta=round(new_e - old_e, 4),
            )
        )

    old_strings = extract_ascii_strings(old_data, min_len=min_string_len)
    new_strings = extract_ascii_strings(new_data, min_len=min_string_len)
    added_strings = sorted(new_strings - old_strings)[:max_string_diff]
    removed_strings = sorted(old_strings - new_strings)[:max_string_diff]

    return DiffReport(
        old_path=str(old_path),
        new_path=str(new_path),
        old_size=len(old_data),
        new_size=len(new_data),
        old_sha256=hashlib.sha256(old_data).hexdigest(),
        new_sha256=hashlib.sha256(new_data).hexdigest(),
        old_entropy=old_entropy,
        new_entropy=new_entropy,
        entropy_delta=entropy_delta,
        chunk_size=chunk_size,
        total_chunks_old=len(old_chunks),
        total_chunks_new=len(new_chunks),
        unchanged_chunks=unchanged,
        changed_chunks=changed,
        old_signatures=scan_signatures(old_data),
        new_signatures=scan_signatures(new_data),
        added_strings=added_strings,
        removed_strings=removed_strings,
    )


def format_text_report(report: DiffReport) -> str:
    """Format DiffReport as human-readable text."""
    lines = [
        f"UEFI-Diff v{VERSION}",
        "=" * 60,
        f"Old: {report.old_path} ({report.old_size} bytes, SHA-256: {report.old_sha256[:16]}...)",
        f"New: {report.new_path} ({report.new_size} bytes, SHA-256: {report.new_sha256[:16]}...)",
        f"Entropy: {report.old_entropy:.4f} -> {report.new_entropy:.4f} (delta {report.entropy_delta:+.4f})",
        f"Chunks ({report.chunk_size}B): {report.unchanged_chunks} unchanged, {len(report.changed_chunks)} changed",
        "",
        "Signatures:",
        f"  _FVH headers : {len(report.old_signatures.fv_headers)} -> {len(report.new_signatures.fv_headers)}",
        f"  PE32+ images : {len(report.old_signatures.pe32_plus_offsets)} -> {len(report.new_signatures.pe32_plus_offsets)}",
        f"  PE32 images  : {len(report.old_signatures.pe32_offsets)} -> {len(report.new_signatures.pe32_offsets)}",
        f"  Intel FD sigs: {len(report.old_signatures.intel_fd_offsets)} -> {len(report.new_signatures.intel_fd_offsets)}",
        f"  Known GUIDs  : {len(report.old_signatures.known_guids)} -> {len(report.new_signatures.known_guids)}",
    ]

    if report.changed_chunks:
        lines.append("\nChanged Chunks (up to 25):")
        for c in report.changed_chunks[:25]:
            lines.append(
                f"  - chunk #{c.index} @0x{c.offset:x} [{c.status}] entropy_delta={c.entropy_delta:+.4f}"
            )

    lines.append(f"\nAdded Strings ({len(report.added_strings)}):")
    for s in report.added_strings[:20]:
        lines.append(f"  + {s}")

    lines.append(f"\nRemoved Strings ({len(report.removed_strings)}):")
    for s in report.removed_strings[:20]:
        lines.append(f"  - {s}")

    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="uefi-diff",
        description="UEFI-Diff — Pure-Python BIOS/UEFI binary image comparison tool.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    diff_p = subparsers.add_parser("diff", help="Compare two firmware/ROM/BIOS images.")
    diff_p.add_argument("old_image", help="Path to baseline/old image.")
    diff_p.add_argument("new_image", help="Path to target/new image.")
    diff_p.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    diff_p.add_argument("--output", "-o", help="Optional output file path.")
    diff_p.add_argument("--chunk-size", type=int, default=4096, help="Chunk size in bytes (default: 4096).")
    diff_p.add_argument("--min-string-len", type=int, default=6, help="Minimum ASCII string length (default: 6).")
    diff_p.add_argument("--max-string-diff", type=int, default=100, help="Max added/removed strings (default: 100).")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "diff":
        old_p = Path(args.old_image)
        new_p = Path(args.new_image)
        for p in (old_p, new_p):
            if not p.is_file():
                print(f"Error: file not found: {p}", file=sys.stderr)
                return 2

        report = compare_images(
            old_p,
            new_p,
            chunk_size=args.chunk_size,
            min_string_len=args.min_string_len,
            max_string_diff=args.max_string_diff,
        )
        if args.format == "json":
            rendered = json.dumps({"version": VERSION, **asdict(report)}, indent=2) + "\n"
        else:
            rendered = format_text_report(report)

        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
