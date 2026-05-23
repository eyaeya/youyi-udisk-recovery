#!/usr/bin/env python3

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path

from file_carver import DEFAULT_CARVE_TYPES, carve_volume, parse_carve_types
import hpdisk_tool as ht
from recover_hp_ntfs import LrwVolumeReader, build_chain, read_passwords


BOOT_CANDIDATE_OFFSETS = (0x200, 0x400000)
END_OF_CHAIN = 0x0FFFFFF8
MAX_EXTENT_READ = 8 * 1024 * 1024


@dataclass(frozen=True)
class Fat32Boot:
    data_offset: int
    bytes_per_sector: int
    sectors_per_cluster: int
    reserved_sectors: int
    num_fats: int
    total_sectors: int
    fat_size_sectors: int
    root_cluster: int

    @property
    def volume_size(self) -> int:
        return self.bytes_per_sector * self.total_sectors

    @property
    def cluster_size(self) -> int:
        return self.bytes_per_sector * self.sectors_per_cluster

    @property
    def fat_offset(self) -> int:
        return self.reserved_sectors * self.bytes_per_sector

    @property
    def data_region_offset(self) -> int:
        sectors = self.reserved_sectors + self.num_fats * self.fat_size_sectors
        return sectors * self.bytes_per_sector


@dataclass(frozen=True)
class FatEntry:
    path: Path
    is_dir: bool
    first_cluster: int
    size: int
    attr: int
    deleted: bool = False


def decode_lfn_name(entry: bytes) -> str:
    raw = entry[1:11] + entry[14:26] + entry[28:32]
    chars = []
    for pos in range(0, len(raw), 2):
        code = int.from_bytes(raw[pos : pos + 2], "little")
        if code in (0x0000, 0xFFFF):
            break
        chars.append(chr(code))
    return "".join(chars)


def decode_short_name(entry: bytes) -> str:
    name = entry[0:8].decode("cp437", "replace").rstrip()
    ext = entry[8:11].decode("cp437", "replace").rstrip()
    return f"{name}.{ext}" if ext else name


def decode_deleted_short_name(entry: bytes, ordinal: int) -> str:
    entry_copy = bytearray(entry)
    entry_copy[0] = ord("_")
    short_name = decode_short_name(bytes(entry_copy))
    return f"__deleted__{ordinal:04d}__{short_name}"


def safe_part(name: str) -> str:
    cleaned = name.replace("/", "_").replace("\x00", "")
    if cleaned in ("", ".", ".."):
        return "_"
    return cleaned


def parse_fat32_boot(data_offset: int, sector: bytes) -> Fat32Boot | None:
    if len(sector) < 512 or sector[510:512] != b"\x55\xaa":
        return None

    bytes_per_sector = int.from_bytes(sector[11:13], "little")
    sectors_per_cluster = sector[13]
    reserved_sectors = int.from_bytes(sector[14:16], "little")
    num_fats = sector[16]
    root_entries = int.from_bytes(sector[17:19], "little")
    total_sectors = int.from_bytes(sector[32:36], "little")
    fat_size_sectors = int.from_bytes(sector[36:40], "little")
    root_cluster = int.from_bytes(sector[44:48], "little")
    fs_type = sector[82:90]

    if fs_type.rstrip() != b"FAT32":
        return None
    if bytes_per_sector not in (512, 1024, 2048, 4096):
        return None
    if sectors_per_cluster == 0 or sectors_per_cluster & (sectors_per_cluster - 1):
        return None
    if root_entries != 0 or total_sectors == 0 or fat_size_sectors == 0:
        return None
    if root_cluster < 2 or num_fats == 0:
        return None

    return Fat32Boot(
        data_offset=data_offset,
        bytes_per_sector=bytes_per_sector,
        sectors_per_cluster=sectors_per_cluster,
        reserved_sectors=reserved_sectors,
        num_fats=num_fats,
        total_sectors=total_sectors,
        fat_size_sectors=fat_size_sectors,
        root_cluster=root_cluster,
    )


def detect_fat32_boot(image_path: Path, chain, secondary: bytes) -> Fat32Boot | None:
    file_size = image_path.stat().st_size
    with image_path.open("rb") as fp:
        for off in BOOT_CANDIDATE_OFFSETS:
            if off + 512 > file_size:
                continue
            fp.seek(off)
            plaintext = ht.decrypt_lrw(fp.read(512), secondary, chain, 1)
            boot = parse_fat32_boot(off, plaintext)
            if boot is not None and off + boot.volume_size <= file_size:
                return boot
    return None


def probe_fat32_volume(image_path: Path, passwords: list[str]):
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
                    boot = detect_fat32_boot(image_path, chain, secondary)
                    if boot is not None:
                        return result, chain, secondary, boot

    if matching_headers:
        raise SystemExit("matching header(s) found, but none opened a valid FAT32 volume")
    raise SystemExit("no matching header found with the supplied password(s)")


class Fat32Volume:
    def __init__(self, reader: LrwVolumeReader, boot: Fat32Boot):
        self.reader = reader
        self.boot = boot

    def read_at(self, offset: int, size: int) -> bytes:
        self.reader.seek(offset)
        return self.reader.read(size)

    def cluster_offset(self, cluster: int) -> int:
        return self.boot.data_region_offset + (cluster - 2) * self.boot.cluster_size

    def read_cluster(self, cluster: int) -> bytes:
        return self.read_at(self.cluster_offset(cluster), self.boot.cluster_size)

    def fat_entry(self, cluster: int) -> int:
        raw = self.read_at(self.boot.fat_offset + cluster * 4, 4)
        return int.from_bytes(raw, "little") & 0x0FFFFFFF

    @property
    def max_cluster(self) -> int:
        data_region_bytes = max(0, self.boot.volume_size - self.boot.data_region_offset)
        total_clusters = data_region_bytes // self.boot.cluster_size
        return total_clusters + 1

    def cluster_chain(self, start_cluster: int):
        seen = set()
        cluster = start_cluster
        while 2 <= cluster < END_OF_CHAIN and cluster not in seen:
            seen.add(cluster)
            yield cluster
            cluster = self.fat_entry(cluster)

    def read_chain(self, start_cluster: int, size: int | None = None) -> bytes:
        if start_cluster < 2:
            return b""

        chunks = []
        remaining = size
        for cluster in self.cluster_chain(start_cluster):
            data = self.read_cluster(cluster)
            if remaining is not None:
                take = min(remaining, len(data))
                chunks.append(data[:take])
                remaining -= take
                if remaining <= 0:
                    break
            else:
                chunks.append(data)
        return b"".join(chunks)

    def iter_chain_data(self, start_cluster: int, size: int):
        if start_cluster < 2 or size <= 0:
            return

        clusters = list(self.cluster_chain(start_cluster))
        remaining = size
        run_start = None
        run_count = 0

        def emit_run(cluster: int, count: int, byte_count: int):
            offset = self.cluster_offset(cluster)
            left = byte_count
            while left > 0:
                take = min(left, MAX_EXTENT_READ)
                yield self.read_at(offset, take)
                offset += take
                left -= take

        for cluster in clusters:
            if run_start is None:
                run_start = cluster
                run_count = 1
                continue
            if cluster == run_start + run_count:
                run_count += 1
                continue

            byte_count = min(remaining, run_count * self.boot.cluster_size)
            yield from emit_run(run_start, run_count, byte_count)
            remaining -= byte_count
            if remaining <= 0:
                return
            run_start = cluster
            run_count = 1

        if run_start is not None and remaining > 0:
            byte_count = min(remaining, run_count * self.boot.cluster_size)
            yield from emit_run(run_start, run_count, byte_count)

    def iter_contiguous_data(self, start_cluster: int, size: int):
        if start_cluster < 2 or size <= 0:
            return

        cluster = start_cluster
        remaining = size
        while remaining > 0 and cluster <= self.max_cluster:
            data = self.read_cluster(cluster)
            take = min(remaining, len(data))
            yield data[:take]
            remaining -= take
            cluster += 1

    def has_complete_file(self, path: Path, size: int) -> bool:
        try:
            return path.is_file() and path.stat().st_size == size
        except OSError:
            return False

    def extract_file(self, entry: FatEntry, target: Path, deep_recover_deleted: bool = False) -> bool:
        if self.has_complete_file(target, entry.size):
            return False
        with target.open("wb") as dst:
            if deep_recover_deleted and entry.deleted:
                # Deleted FAT entries often lose their chain metadata; contiguous read is a best-effort fallback.
                chunks = self.iter_contiguous_data(entry.first_cluster, entry.size)
            else:
                chunks = self.iter_chain_data(entry.first_cluster, entry.size)
            for chunk in chunks:
                dst.write(chunk)
        return True

    def iter_directory(self, cluster: int, parent: Path, include_deleted: bool = False):
        data = self.read_chain(cluster)
        lfn_parts: list[str] = []
        deleted_ordinal = 0

        for pos in range(0, len(data), 32):
            entry = data[pos : pos + 32]
            if len(entry) < 32:
                break
            marker = entry[0]
            if marker == 0x00:
                break
            if marker == 0xE5:
                if include_deleted:
                    attr = entry[11]
                    if attr != 0x0F and not (attr & 0x08):
                        deleted_ordinal += 1
                        name = safe_part(decode_deleted_short_name(entry, deleted_ordinal))
                        high = int.from_bytes(entry[20:22], "little")
                        low = int.from_bytes(entry[26:28], "little")
                        first_cluster = (high << 16) | low
                        size = int.from_bytes(entry[28:32], "little")
                        is_dir = bool(attr & 0x10)
                        yield FatEntry(parent / name, is_dir, first_cluster, size, attr=attr, deleted=True)
                lfn_parts = []
                continue

            attr = entry[11]
            if attr == 0x0F:
                lfn_parts.append(decode_lfn_name(entry))
                continue

            if attr & 0x08:
                lfn_parts = []
                continue

            name = "".join(reversed(lfn_parts)) if lfn_parts else decode_short_name(entry)
            lfn_parts = []
            if name in (".", ".."):
                continue
            name = safe_part(name)

            high = int.from_bytes(entry[20:22], "little")
            low = int.from_bytes(entry[26:28], "little")
            first_cluster = (high << 16) | low
            size = int.from_bytes(entry[28:32], "little")
            is_dir = bool(attr & 0x10)
            yield FatEntry(parent / name, is_dir, first_cluster, size, attr=attr, deleted=False)

    def walk(self, include_deleted: bool = False):
        yield from self._walk_dir(self.boot.root_cluster, Path(), set(), include_deleted)

    def _walk_dir(self, cluster: int, parent: Path, seen_dirs: set[int], include_deleted: bool):
        if cluster in seen_dirs:
            return
        seen_dirs.add(cluster)

        for entry in self.iter_directory(cluster, parent, include_deleted):
            yield entry
            if entry.is_dir and entry.first_cluster >= 2:
                yield from self._walk_dir(entry.first_cluster, entry.path, seen_dirs, include_deleted)


def open_volume(args: argparse.Namespace):
    passwords = read_passwords(args.password, args.password_file)
    result, chain, secondary, boot = probe_fat32_volume(args.image, passwords)
    reader = LrwVolumeReader(args.image, boot.data_offset, boot.volume_size, chain, secondary)
    return result, boot, Fat32Volume(reader, boot)


def print_header(result: ht.ProbeResult, boot: Fat32Boot) -> None:
    print(f"password={result.password}")
    print(f"hash={result.hash_name}")
    print(f"ea={result.ea_name}")
    print(f"mode={result.mode_name}")
    print(f"layout={result.layout_name}")
    print(f"data_offset={hex(boot.data_offset)}")
    print("fs_type=FAT32")
    print(f"fat32_total_sectors={boot.total_sectors}")


def cmd_list(args: argparse.Namespace) -> int:
    result, boot, volume = open_volume(args)
    print_header(result, boot)

    count = 0
    deleted_count = 0
    for entry in volume.walk(include_deleted=args.deep_recover_deleted):
        if args.deleted_only and not entry.deleted:
            continue
        if entry.deleted:
            deleted_count += 1
        kind = "DIR " if entry.is_dir else "FILE"
        if entry.deleted:
            kind = f"{kind}[DELETED]"
        print(kind, entry.path)
        count += 1
        if args.limit and count >= args.limit:
            break
    print(f"listed={count}")
    print(f"deleted_entries={deleted_count}")
    return 0


def cmd_extract(args: argparse.Namespace) -> int:
    result, boot, volume = open_volume(args)
    print_header(result, boot)

    args.output.mkdir(parents=True, exist_ok=True)
    extracted = 0
    skipped = 0
    deleted_extracted = 0
    for entry in volume.walk(include_deleted=args.deep_recover_deleted):
        if args.deleted_only and not entry.deleted:
            continue
        target = args.output / entry.path
        if entry.is_dir:
            target.mkdir(parents=True, exist_ok=True)
            continue

        target.parent.mkdir(parents=True, exist_ok=True)
        if volume.has_complete_file(target, entry.size):
            print(f"skip    {entry.path}", flush=True)
            skipped += 1
            continue

        action = "recover" if entry.deleted else "extract"
        print(f"{action} {entry.path}", flush=True)
        volume.extract_file(entry, target, deep_recover_deleted=args.deep_recover_deleted)
        extracted += 1
        if entry.deleted:
            deleted_extracted += 1

    print(f"extracted={extracted}")
    print(f"skipped={skipped}")
    print(f"deleted_extracted={deleted_extracted}")
    return 0


def cmd_carve(args: argparse.Namespace) -> int:
    result, boot, volume = open_volume(args)
    print_header(result, boot)

    try:
        specs = parse_carve_types(args.types)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    stats = carve_volume(
        reader=volume.reader,
        volume_size=boot.volume_size,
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
    parser = argparse.ArgumentParser(description="Recover files from a FAT32 hp.disk container.")
    parser.add_argument("image", type=Path)
    parser.add_argument("--password")
    parser.add_argument("--password-file", type=Path)

    sub = parser.add_subparsers(dest="cmd", required=True)

    list_cmd = sub.add_parser("list", help="List files inside the recovered FAT32 volume.")
    list_cmd.add_argument("--limit", type=int, default=200)
    list_cmd.add_argument(
        "--deep-recover-deleted",
        action="store_true",
        help="Include deleted directory entries (best-effort metadata recovery).",
    )
    list_cmd.add_argument(
        "--deleted-only",
        action="store_true",
        help="Only list deleted entries (use with --deep-recover-deleted).",
    )
    list_cmd.set_defaults(func=cmd_list)

    extract_cmd = sub.add_parser("extract", help="Extract files from the recovered FAT32 volume.")
    extract_cmd.add_argument("output", type=Path)
    extract_cmd.add_argument(
        "--deep-recover-deleted",
        action="store_true",
        help="Include deleted entries and recover them with best-effort contiguous reads.",
    )
    extract_cmd.add_argument(
        "--deleted-only",
        action="store_true",
        help="Only extract deleted entries (use with --deep-recover-deleted).",
    )
    extract_cmd.set_defaults(func=cmd_extract)

    carve_cmd = sub.add_parser("carve", help="Carve known file signatures from the decrypted FAT32 volume.")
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
