#!/usr/bin/env python3

from __future__ import annotations

import argparse
import io
import shutil
from functools import lru_cache
from pathlib import Path

from dissect.ntfs import NTFS

from file_carver import DEFAULT_CARVE_TYPES, carve_volume, parse_carve_types
import hpdisk_tool as ht


DEFAULT_EXTENSIONS = {
    ".jpg",
    ".jpeg",
    ".png",
    ".bmp",
    ".gif",
    ".tif",
    ".tiff",
    ".webp",
}
BOOT_CANDIDATE_OFFSETS = (0x200, 0x400000)
VOLUME_CHUNK_SIZE = 128 * 1024
MFT_RECORD_IN_USE = 0x01
MFT_RECORD_IS_DIRECTORY = 0x02


class LrwVolumeReader(io.RawIOBase):
    def __init__(self, image_path: Path, data_offset: int, volume_size: int, chain, secondary: bytes):
        self.image_path = image_path
        self.data_offset = data_offset
        self.volume_size = volume_size
        self.chain = chain
        self.secondary = secondary
        self._fp = image_path.open("rb")
        self._pos = 0

    @lru_cache(maxsize=32)
    def _decrypt_chunk(self, chunk_index: int) -> bytes:
        plain_off = chunk_index * VOLUME_CHUNK_SIZE
        if plain_off >= self.volume_size:
            return b""

        want = min(VOLUME_CHUNK_SIZE, self.volume_size - plain_off)
        self._fp.seek(self.data_offset + plain_off)
        ct = self._fp.read(want)
        return ht.decrypt_lrw(ct, self.secondary, self.chain, plain_off // 16 + 1)

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            self._pos = offset
        elif whence == io.SEEK_CUR:
            self._pos += offset
        elif whence == io.SEEK_END:
            self._pos = self.volume_size + offset
        else:
            raise ValueError(f"unsupported whence {whence}")

        self._pos = max(0, min(self._pos, self.volume_size))
        return self._pos

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = self.volume_size - self._pos
        else:
            size = min(size, self.volume_size - self._pos)

        if size <= 0:
            return b""

        out = bytearray()
        while size:
            chunk_index = self._pos // VOLUME_CHUNK_SIZE
            chunk_off = self._pos % VOLUME_CHUNK_SIZE
            buf = self._decrypt_chunk(chunk_index)
            take = min(size, len(buf) - chunk_off)
            out.extend(buf[chunk_off : chunk_off + take])
            self._pos += take
            size -= take
        return bytes(out)


def read_passwords(password: str | None, password_file: Path | None) -> list[str]:
    if password:
        return [password]
    if not password_file:
        raise SystemExit("provide --password or --password-file")
    return ht.read_passwords(password_file)


def probe_header(image_path: Path, passwords: list[str]) -> tuple[ht.ProbeResult, bytes]:
    with image_path.open("rb") as fp:
        fp.seek(0)
        header = fp.read(ht.HEADER_SIZE)

    layouts = ("hp-gap64", "standard")
    for password in passwords:
        for hash_name in ht.HASHES:
            for ea_name in ht.EAS:
                for layout_name in layouts:
                    result = ht.try_header(header, 0, password, hash_name, ea_name, layout_name)
                    if result is not None:
                        return result, header

    raise SystemExit("no matching header found with the supplied password(s)")


def probe_ntfs_volume(image_path: Path, passwords: list[str]):
    with image_path.open("rb") as fp:
        fp.seek(0)
        header = fp.read(ht.HEADER_SIZE)

    layouts = ("hp-gap64", "standard")
    matching_headers = 0
    for password in passwords:
        for hash_name in ht.HASHES:
            for ea_name in ht.EAS:
                for layout_name in layouts:
                    result = ht.try_header(header, 0, password, hash_name, ea_name, layout_name)
                    if result is None:
                        continue

                    matching_headers += 1
                    chain, secondary = build_chain(result)
                    try:
                        data_offset, boot_sector, volume_size = detect_ntfs_boot(
                            image_path, result, chain, secondary
                        )
                    except SystemExit:
                        continue

                    return result, chain, secondary, data_offset, boot_sector, volume_size

    if matching_headers:
        raise SystemExit("matching header(s) found, but none opened a valid NTFS volume")
    raise SystemExit("no matching header found with the supplied password(s)")


def build_chain(result: ht.ProbeResult):
    key_size = sum(ht.CIPHERS[c].key_size for c in ht.EAS[result.ea_name])
    chain = ht.build_cipher_chain(
        result.ea_name,
        result.disk_key[ht.DISK_IV_SIZE : ht.DISK_IV_SIZE + key_size],
    )
    secondary = result.disk_key[: ht.DISK_IV_SIZE]
    return chain, secondary


def detect_ntfs_boot(image_path: Path, result: ht.ProbeResult, chain, secondary: bytes) -> tuple[int, bytes, int]:
    file_size = image_path.stat().st_size
    for off in BOOT_CANDIDATE_OFFSETS:
        if off + 512 > file_size:
            continue

        with image_path.open("rb") as fp:
            fp.seek(off)
            ct = fp.read(512)

        pt = ht.decrypt_lrw(ct, secondary, chain, 1)
        if pt[3:11] != b"NTFS    " or pt[510:512] != b"\x55\xaa":
            continue

        sector_size = int.from_bytes(pt[11:13], "little")
        total_sectors = int.from_bytes(pt[40:48], "little")
        volume_size = sector_size * total_sectors
        return off, pt, volume_size

    raise SystemExit("could not locate a valid NTFS boot sector")


def iter_records(record, seen: set[int]):
    for child in record.iterdir(dereference=True, ignore_dos=True):
        if child.segment in seen:
            continue
        seen.add(child.segment)
        yield child
        if child.is_dir():
            yield from iter_records(child, seen)


def normalize_relpath(full_path: str) -> Path:
    rel = full_path.lstrip("\\").replace("\\", "/")
    return Path(rel)


def is_candidate_photo(path: Path, include_all: bool) -> bool:
    if include_all:
        return True
    return path.suffix.lower() in DEFAULT_EXTENSIONS


def is_user_content(path: Path) -> bool:
    return not path.parts or not path.parts[0].startswith("$")


def safe_stream_name(name: str) -> str:
    cleaned = name.replace("/", "_").replace("\x00", "")
    if cleaned in ("", ".", ".."):
        return "_"
    return cleaned


def safe_path_part(name: str) -> str:
    cleaned = name.replace("/", "_").replace("\\", "_").replace("\x00", "")
    if cleaned in ("", ".", ".."):
        return "_"
    return cleaned


def stream_sidecar_path(target: Path, stream_name: str) -> Path:
    return target.with_name(f"{target.name}.__streams__") / safe_stream_name(stream_name)


def extract_named_streams(record, target: Path) -> int:
    extracted = 0
    for attr in record.attributes.get(128, []):
        stream_name = getattr(attr, "name", None)
        if not stream_name:
            continue

        stream_target = stream_sidecar_path(target, stream_name)
        stream_target.parent.mkdir(parents=True, exist_ok=True)
        with attr.open() as src, stream_target.open("wb") as dst:
            shutil.copyfileobj(src, dst, length=1024 * 1024)
        extracted += 1
    return extracted


def extract_default_stream(record, target: Path) -> bool:
    try:
        with record.open() as src, target.open("wb") as dst:
            shutil.copyfileobj(src, dst, length=1024 * 1024)
    except FileNotFoundError:
        return False
    return True


def record_primary_name(record) -> str:
    for attr in record.attributes.get(48, []):
        file_name = getattr(getattr(attr, "attribute", None), "file_name", "")
        if file_name:
            return safe_path_part(str(file_name))
    try:
        for file_name in record.filenames():
            if file_name:
                return safe_path_part(str(file_name))
    except Exception:
        pass
    return f"segment_{record.segment}"


def iter_deep_candidates(ntfs: NTFS, linked_segments: set[int]):
    for record in ntfs.mft.segments():
        flags = int(getattr(record.header, "Flags", 0))
        if flags == 0:
            continue
        if record.segment < 24:
            continue

        in_use = bool(flags & MFT_RECORD_IN_USE)
        if in_use and record.segment in linked_segments:
            continue

        name = record_primary_name(record)
        if name.startswith("$"):
            continue

        is_dir = bool(flags & MFT_RECORD_IS_DIRECTORY)
        kind = "ORPHAN" if in_use else "DELETED"
        relpath = Path("__deep_recovered__") / kind.lower() / f"seg_{record.segment:06d}_{name}"
        yield record, relpath, kind, is_dir


def cmd_list(args: argparse.Namespace) -> int:
    passwords = read_passwords(args.password, args.password_file)
    result, chain, secondary, data_offset, boot_sector, volume_size = probe_ntfs_volume(
        args.image, passwords
    )

    print(f"password={result.password}")
    print(f"hash={result.hash_name}")
    print(f"ea={result.ea_name}")
    print(f"mode={result.mode_name}")
    print(f"layout={result.layout_name}")
    print(f"data_offset={hex(data_offset)}")
    print(f"ntfs_total_sectors={int.from_bytes(boot_sector[40:48], 'little')}")

    volume = LrwVolumeReader(args.image, data_offset, volume_size, chain, secondary)
    ntfs = NTFS(volume)
    seen = {ntfs.mft.root.segment}
    count = 0
    for record in iter_records(ntfs.mft.root, seen):
        path = normalize_relpath(record.full_path(ignore_dos=True) or "")
        if not path:
            continue
        if not is_user_content(path):
            continue
        if not is_candidate_photo(path, args.all_files):
            continue
        if args.limit and count >= args.limit:
            if args.deep_recover_deleted:
                continue
            break
        kind = "DIR " if record.is_dir() else "FILE"
        print(kind, path)
        count += 1

    deep_candidates = 0
    if args.deep_recover_deleted:
        linked_segments = set(seen)
        for record, relpath, status, is_dir in iter_deep_candidates(ntfs, linked_segments):
            deep_candidates += 1
            if args.limit and count >= args.limit:
                continue
            if not is_dir and not is_candidate_photo(relpath, args.all_files):
                continue
            kind = "DIR " if is_dir else "FILE"
            print(f"{kind}[{status}] {relpath}")
            count += 1

    print(f"listed={count}")
    print(f"deep_candidates={deep_candidates}")
    return 0


def cmd_extract(args: argparse.Namespace) -> int:
    passwords = read_passwords(args.password, args.password_file)
    result, chain, secondary, data_offset, boot_sector, volume_size = probe_ntfs_volume(
        args.image, passwords
    )

    print(f"password={result.password}")
    print(f"hash={result.hash_name}")
    print(f"ea={result.ea_name}")
    print(f"mode={result.mode_name}")
    print(f"layout={result.layout_name}")
    print(f"data_offset={hex(data_offset)}")
    print(f"ntfs_total_sectors={int.from_bytes(boot_sector[40:48], 'little')}")

    args.output.mkdir(parents=True, exist_ok=True)
    volume = LrwVolumeReader(args.image, data_offset, volume_size, chain, secondary)
    ntfs = NTFS(volume)

    seen = {ntfs.mft.root.segment}
    extracted = 0
    streams_extracted = 0
    for record in iter_records(ntfs.mft.root, seen):
        full_path = record.full_path(ignore_dos=True) or ""
        relpath = normalize_relpath(full_path)
        if not relpath:
            continue
        if not is_user_content(relpath):
            continue
        target = args.output / relpath
        if record.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            streams_extracted += extract_named_streams(record, target)
            continue
        if not is_candidate_photo(relpath, args.all_files):
            continue

        target.parent.mkdir(parents=True, exist_ok=True)
        print(f"extract {relpath}", flush=True)
        if not extract_default_stream(record, target):
            print(f"skip   {relpath} (no default data stream)", flush=True)
        else:
            extracted += 1
        streams_extracted += extract_named_streams(record, target)

    deep_candidates = 0
    deep_extracted = 0
    if args.deep_recover_deleted:
        linked_segments = set(seen)
        for record, relpath, status, is_dir in iter_deep_candidates(ntfs, linked_segments):
            deep_candidates += 1
            target = args.output / relpath
            if is_dir:
                target.mkdir(parents=True, exist_ok=True)
                streams_extracted += extract_named_streams(record, target)
                continue
            if not is_candidate_photo(relpath, args.all_files):
                continue

            target.parent.mkdir(parents=True, exist_ok=True)
            print(f"recover[{status}] {relpath}", flush=True)
            if not extract_default_stream(record, target):
                print(f"skip   {relpath} (no default data stream)", flush=True)
                continue
            extracted += 1
            deep_extracted += 1
            streams_extracted += extract_named_streams(record, target)

    print(f"extracted={extracted}")
    print(f"streams_extracted={streams_extracted}")
    print(f"deep_candidates={deep_candidates}")
    print(f"deep_extracted={deep_extracted}")
    return 0


def cmd_carve(args: argparse.Namespace) -> int:
    passwords = read_passwords(args.password, args.password_file)
    result, chain, secondary, data_offset, boot_sector, volume_size = probe_ntfs_volume(
        args.image, passwords
    )

    print(f"password={result.password}")
    print(f"hash={result.hash_name}")
    print(f"ea={result.ea_name}")
    print(f"mode={result.mode_name}")
    print(f"layout={result.layout_name}")
    print(f"data_offset={hex(data_offset)}")
    print(f"ntfs_total_sectors={int.from_bytes(boot_sector[40:48], 'little')}")

    try:
        specs = parse_carve_types(args.types)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    volume = LrwVolumeReader(args.image, data_offset, volume_size, chain, secondary)
    stats = carve_volume(
        reader=volume,
        volume_size=volume_size,
        output_dir=args.output,
        specs=specs,
        max_files=args.max_files,
        max_file_size=args.max_file_size_mb * 1024 * 1024,
    )
    print(f"carve_types={','.join(spec.name for spec in specs)}")
    print(f"carve_candidates={stats['candidates']}")
    print(f"carved={stats['carved']}")
    print(f"carve_failed={stats['failed']}")
    print(f"carve_duplicates={stats['duplicates']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Recover files from hp.disk by on-demand AES-LRW NTFS decryption.")
    parser.add_argument("image", type=Path)
    parser.add_argument("--password")
    parser.add_argument("--password-file", type=Path)

    sub = parser.add_subparsers(dest="cmd", required=True)

    list_cmd = sub.add_parser("list", help="List matching files inside the recovered NTFS volume.")
    list_cmd.add_argument(
        "--all-files",
        action="store_true",
        default=True,
        help="List all files. This is the default.",
    )
    list_cmd.add_argument(
        "--photos-only",
        action="store_false",
        dest="all_files",
        help="List only common image files.",
    )
    list_cmd.add_argument(
        "--deep-recover-deleted",
        action="store_true",
        help="Scan MFT for deleted/unlinked records and list deep recovery candidates.",
    )
    list_cmd.add_argument("--limit", type=int, default=200)
    list_cmd.set_defaults(func=cmd_list)

    extract_cmd = sub.add_parser("extract", help="Extract matching files from the recovered NTFS volume.")
    extract_cmd.add_argument("output", type=Path)
    extract_cmd.add_argument(
        "--all-files",
        action="store_true",
        default=True,
        help="Extract all files. This is the default.",
    )
    extract_cmd.add_argument(
        "--photos-only",
        action="store_false",
        dest="all_files",
        help="Extract only common image files.",
    )
    extract_cmd.add_argument(
        "--deep-recover-deleted",
        action="store_true",
        help="Scan MFT for deleted/unlinked records and recover them under __deep_recovered__.",
    )
    extract_cmd.set_defaults(func=cmd_extract)

    carve_cmd = sub.add_parser("carve", help="Carve known file signatures from the decrypted NTFS volume.")
    carve_cmd.add_argument("output", type=Path)
    carve_cmd.add_argument(
        "--types",
        default=",".join(DEFAULT_CARVE_TYPES),
        help=f"Comma-separated file types to carve (default: {','.join(DEFAULT_CARVE_TYPES)}).",
    )
    carve_cmd.add_argument(
        "--max-files",
        type=int,
        default=0,
        help="Stop after carving this many files (0 means no limit).",
    )
    carve_cmd.add_argument(
        "--max-file-size-mb",
        type=int,
        default=24,
        help="Maximum carved file size in MB per candidate.",
    )
    carve_cmd.set_defaults(func=cmd_carve)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
