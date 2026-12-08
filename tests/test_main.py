"""Unit tests for UEFI-Diff."""

import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import uuid

from src.main import compare_images, scan_signatures


def make_pe32_plus_stub() -> bytes:
    """Create a minimal MZ + PE32+ header stub."""
    buf = bytearray(0x80)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x40)
    buf[0x40:0x44] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x40 + 24, 0x020B)  # PE32+
    return bytes(buf)


class UefiDiffTests(unittest.TestCase):
    def test_scan_signatures_fvh_pe32plus_guid(self) -> None:
        ffs2_guid = uuid.UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le
        blob = b"\x00" * 40 + b"_FVH" + ffs2_guid + make_pe32_plus_stub()
        sigs = scan_signatures(blob)
        self.assertEqual(sigs.fv_headers, [40])
        self.assertEqual(len(sigs.pe32_plus_offsets), 1)
        self.assertEqual(sigs.known_guids[0]["name"], "EFI_FIRMWARE_FILE_SYSTEM2_GUID")

    def test_compare_images_chunks_entropy_and_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old_p = Path(tmp) / "old.bin"
            new_p = Path(tmp) / "new.bin"
            old_p.write_bytes(b"\x00" * 4096 + b"OLD_DXE_DRIVER_V1" + b"\x00" * 4079)
            new_p.write_bytes(b"\x00" * 4096 + b"NEW_DXE_DRIVER_V2" + bytes(range(256)) * 15)

            report = compare_images(old_p, new_p, chunk_size=4096)
            self.assertEqual(report.unchanged_chunks, 1)
            self.assertEqual(len(report.changed_chunks), 1)
            self.assertGreater(report.entropy_delta, 0.0)
            self.assertIn("NEW_DXE_DRIVER_V2", report.added_strings)
            self.assertIn("OLD_DXE_DRIVER_V1", report.removed_strings)

            proc = subprocess.run(
                [sys.executable, "-m", "src.main", "diff", str(old_p), str(new_p), "--format", "json"],
                capture_output=True,
                text=True,
                check=True,
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["version"], "0.1.0")
            self.assertEqual(payload["unchanged_chunks"], 1)

    def test_cli_help(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "src.main", "--help"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("UEFI-Diff", proc.stdout)


if __name__ == "__main__":
    unittest.main()
