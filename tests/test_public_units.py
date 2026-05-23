from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import extract_hpmobiledisk
import file_carver
import hpdisk_tool
import recover_hp_fat32


class PublicUnitTests(unittest.TestCase):
    def test_password_file_ignores_blank_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "passwords.txt"
            path.write_text("\n alpha \n\nbeta\n", encoding="utf-8")

            self.assertEqual(hpdisk_tool.read_passwords(path), ["alpha", "beta"])

    def test_parse_offsets_supports_defaults_and_tail_aliases(self) -> None:
        self.assertEqual(hpdisk_tool.parse_offsets([], 4096), [0x400000, 0x0, 0x80])
        self.assertEqual(hpdisk_tool.parse_offsets(["0x80", "end-512"], 4096), [0x80, 3584])

    def test_fat32_boot_sector_parser_accepts_minimal_valid_sector(self) -> None:
        sector = bytearray(512)
        sector[11:13] = (512).to_bytes(2, "little")
        sector[13] = 8
        sector[14:16] = (32).to_bytes(2, "little")
        sector[16] = 2
        sector[32:36] = (4096).to_bytes(4, "little")
        sector[36:40] = (64).to_bytes(4, "little")
        sector[44:48] = (2).to_bytes(4, "little")
        sector[82:90] = b"FAT32   "
        sector[510:512] = b"\x55\xaa"

        boot = recover_hp_fat32.parse_fat32_boot(0x400000, bytes(sector))

        self.assertIsNotNone(boot)
        self.assertEqual(boot.data_offset, 0x400000)
        self.assertEqual(boot.cluster_size, 4096)

    def test_file_carver_extracts_unique_jpeg(self) -> None:
        class Reader:
            def __init__(self, data: bytes):
                self.data = data
                self.pos = 0

            def seek(self, offset: int) -> None:
                self.pos = offset

            def read(self, size: int) -> bytes:
                chunk = self.data[self.pos : self.pos + size]
                self.pos += len(chunk)
                return chunk

        jpg = b"\xff\xd8\xff" + (b"A" * 600) + b"\xff\xd9"
        data = b"prefix" + jpg + b"suffix" + jpg

        with tempfile.TemporaryDirectory() as tmp:
            stats = file_carver.carve_volume(
                reader=Reader(data),
                volume_size=len(data),
                output_dir=Path(tmp),
                specs=file_carver.parse_carve_types("jpg"),
                max_files=0,
                max_file_size=4096,
            )

            self.assertEqual(stats["candidates"], 2)
            self.assertEqual(stats["carved"], 1)
            self.assertEqual(stats["duplicates"], 1)
            self.assertEqual(len(list(Path(tmp).glob("*.jpg"))), 1)

    def test_extract_hpmobiledisk_prefers_bundled_reference_path(self) -> None:
        self.assertEqual(extract_hpmobiledisk.default_ue_path(), Path("reference") / "ue.exe")


if __name__ == "__main__":
    unittest.main()
