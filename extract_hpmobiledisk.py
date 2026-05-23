#!/usr/bin/env python3

import argparse
import struct
import sys
from pathlib import Path


RT_NAMES = {
    1: "CURSOR",
    2: "BITMAP",
    3: "ICON",
    4: "MENU",
    5: "DIALOG",
    6: "STRING",
    7: "FONTDIR",
    8: "FONT",
    9: "ACCELERATOR",
    10: "RCDATA",
    11: "MESSAGETABLE",
    12: "GROUP_CURSOR",
    14: "GROUP_ICON",
    16: "VERSION",
}


class PEFile:
    def __init__(self, data: bytes):
        self.data = data
        self.image_base = 0
        self.sections = []
        self.resource_rva = 0
        self._parse_headers()

    def _parse_headers(self) -> None:
        e_lfanew = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
            raise ValueError("not a PE file")

        coff_off = e_lfanew + 4
        _, num_sections, _, _, _, opt_size, _ = struct.unpack_from(
            "<HHIIIHH", self.data, coff_off
        )
        opt_off = coff_off + 20
        magic = struct.unpack_from("<H", self.data, opt_off)[0]
        if magic != 0x10B:
            raise ValueError("only PE32 is supported")

        self.image_base = struct.unpack_from("<I", self.data, opt_off + 28)[0]
        dd_off = opt_off + 96
        self.resource_rva, _ = struct.unpack_from("<II", self.data, dd_off + 8 * 2)

        sec_off = opt_off + opt_size
        for i in range(num_sections):
            off = sec_off + i * 40
            name = self.data[off : off + 8].split(b"\0")[0].decode("latin1")
            vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", self.data, off + 8)
            self.sections.append((name, vaddr, vsize, rptr, rsize))

    def rva_to_off(self, rva: int) -> int:
        for _, vaddr, vsize, rptr, rsize in self.sections:
            size = max(vsize, rsize)
            if vaddr <= rva < vaddr + size:
                return rptr + (rva - vaddr)
        raise ValueError(f"RVA {rva:#x} is outside sections")

    @property
    def resource_base_off(self) -> int:
        return self.rva_to_off(self.resource_rva)

    def read_resource_name(self, rel_off: int) -> str:
        base = self.resource_base_off
        length = struct.unpack_from("<H", self.data, base + rel_off)[0]
        raw = self.data[base + rel_off + 2 : base + rel_off + 2 + length * 2]
        return raw.decode("utf-16le", "ignore")

    def iter_resources(self):
        yield from self._walk_resource_dir(0, [])

    def _walk_resource_dir(self, rel_off: int, path):
        base = self.resource_base_off
        _, _, _, _, named, ids = struct.unpack_from("<IIHHHH", self.data, base + rel_off)
        entries_off = base + rel_off + 16
        total = named + ids

        for i in range(total):
            name_raw, data_raw = struct.unpack_from("<II", self.data, entries_off + i * 8)
            if name_raw & 0x80000000:
                name = self.read_resource_name(name_raw & 0x7FFFFFFF)
            else:
                name_id = name_raw & 0xFFFF
                name = RT_NAMES.get(name_id, str(name_id)) if not path else str(name_id)

            target = data_raw & 0x7FFFFFFF
            cur_path = [*path, name]

            if data_raw & 0x80000000:
                yield from self._walk_resource_dir(target, cur_path)
            else:
                data_entry_off = base + target
                data_rva, size, codepage, _ = struct.unpack_from(
                    "<IIII", self.data, data_entry_off
                )
                off = self.rva_to_off(data_rva)
                yield cur_path, self.data[off : off + size], codepage


def default_ue_path() -> Path:
    bundled = Path("reference") / "ue.exe"
    return bundled if bundled.exists() else Path("ue.exe")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Extract the HPMobileDisk driver embedded in ue.exe."
    )
    parser.add_argument("input", type=Path, nargs="?", default=default_ue_path())
    parser.add_argument("output", type=Path, nargs="?", default=Path("hpmobiledisk.sys"))
    parser.add_argument(
        "--list",
        action="store_true",
        help="List PE resources instead of extracting the driver.",
    )
    args = parser.parse_args()

    pe = PEFile(args.input.read_bytes())
    resources = list(pe.iter_resources())

    if args.list:
        for path, blob, codepage in resources:
            print(f"{'/'.join(path)} size=0x{len(blob):x} cp=0x{codepage:x}")
        return 0

    for path, blob, _ in resources:
        if path[:2] == ["SYS", "144"]:
            if blob[:2] != b"MZ":
                raise ValueError("embedded SYS resource does not look like a PE driver")
            args.output.write_bytes(blob)
            print(f"wrote {args.output} ({len(blob)} bytes)")
            return 0

    print("HPMobileDisk driver resource not found", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
