#!/usr/bin/env python3

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path


DEFAULT_CARVE_TYPES = ("jpg", "png", "gif", "bmp")
SCAN_CHUNK_SIZE = 4 * 1024 * 1024
SEARCH_CHUNK_SIZE = 1024 * 1024


@dataclass(frozen=True)
class SignatureSpec:
    name: str
    extension: str
    starts: tuple[bytes, ...]
    trailer: bytes | None
    min_size: int


SPECS = {
    "jpg": SignatureSpec(
        name="jpg",
        extension="jpg",
        starts=(b"\xff\xd8\xff",),
        trailer=b"\xff\xd9",
        min_size=512,
    ),
    "png": SignatureSpec(
        name="png",
        extension="png",
        starts=(b"\x89PNG\r\n\x1a\n",),
        trailer=b"\x00\x00\x00\x00IEND\xaeB`\x82",
        min_size=128,
    ),
    "gif": SignatureSpec(
        name="gif",
        extension="gif",
        starts=(b"GIF87a", b"GIF89a"),
        trailer=b"\x3b",
        min_size=128,
    ),
    "bmp": SignatureSpec(
        name="bmp",
        extension="bmp",
        starts=(b"BM",),
        trailer=None,
        min_size=128,
    ),
}


def parse_carve_types(text: str | None) -> list[SignatureSpec]:
    if not text:
        names = list(DEFAULT_CARVE_TYPES)
    else:
        names = [part.strip().lower() for part in text.split(",") if part.strip()]
        if not names:
            names = list(DEFAULT_CARVE_TYPES)

    unknown = [name for name in names if name not in SPECS]
    if unknown:
        raise ValueError(f"unsupported carve type(s): {', '.join(unknown)}")
    return [SPECS[name] for name in names]


def read_at(reader, offset: int, size: int) -> bytes:
    reader.seek(offset)
    return reader.read(size)


def find_trailer_end(
    reader,
    volume_size: int,
    start_offset: int,
    trailer: bytes,
    max_size: int,
) -> int | None:
    end_limit = min(volume_size, start_offset + max_size)
    pos = start_offset
    tail = b""
    trailer_len = len(trailer)
    overlap = max(0, trailer_len - 1)

    while pos < end_limit:
        take = min(SEARCH_CHUNK_SIZE, end_limit - pos)
        chunk = read_at(reader, pos, take)
        if not chunk:
            break

        data = tail + chunk
        idx = data.find(trailer)
        if idx >= 0:
            absolute = pos - len(tail) + idx
            return absolute + trailer_len

        if overlap > 0:
            tail = data[-overlap:]
        pos += len(chunk)

    return None


def bmp_size_from_header(reader, volume_size: int, offset: int, max_size: int) -> int | None:
    header = read_at(reader, offset, 6)
    if len(header) < 6 or header[0:2] != b"BM":
        return None
    size = int.from_bytes(header[2:6], "little")
    if size <= 0:
        return None
    if offset + size > volume_size:
        return None
    if size > max_size:
        return None
    return size


def extract_candidate(
    reader,
    volume_size: int,
    offset: int,
    spec: SignatureSpec,
    max_file_size: int,
) -> bytes | None:
    if spec.name == "bmp":
        size = bmp_size_from_header(reader, volume_size, offset, max_file_size)
        if size is None:
            return None
        data = read_at(reader, offset, size)
        return data if len(data) == size else None

    if not spec.trailer:
        return None
    end = find_trailer_end(reader, volume_size, offset + len(spec.starts[0]), spec.trailer, max_file_size)
    if end is None:
        return None
    size = end - offset
    if size <= 0:
        return None
    data = read_at(reader, offset, size)
    return data if len(data) == size else None


def iter_signature_hits(buffer: bytes, base_offset: int, specs: list[SignatureSpec]):
    for spec in specs:
        for sig in spec.starts:
            start = 0
            while True:
                idx = buffer.find(sig, start)
                if idx < 0:
                    break
                yield base_offset + idx, spec
                start = idx + 1


def carve_volume(
    reader,
    volume_size: int,
    output_dir: Path,
    specs: list[SignatureSpec],
    max_files: int,
    max_file_size: int,
) -> dict[str, int]:
    output_dir.mkdir(parents=True, exist_ok=True)
    max_sig_len = max(len(sig) for spec in specs for sig in spec.starts)
    overlap = max(0, max_sig_len - 1)

    pos = 0
    tail = b""
    seen = set()
    seen_hashes = set()
    carved = 0
    candidates = 0
    failed = 0
    duplicates = 0

    while pos < volume_size:
        take = min(SCAN_CHUNK_SIZE, volume_size - pos)
        chunk = read_at(reader, pos, take)
        if not chunk:
            break

        data = tail + chunk
        base = pos - len(tail)

        for offset, spec in iter_signature_hits(data, base, specs):
            key = (offset, spec.name)
            if key in seen:
                continue
            seen.add(key)

            if offset < 0 or offset >= volume_size:
                continue

            candidates += 1
            blob = extract_candidate(reader, volume_size, offset, spec, max_file_size)
            if blob is None:
                failed += 1
                continue
            if len(blob) < spec.min_size:
                failed += 1
                continue

            digest = hashlib.sha256(blob).hexdigest()
            if digest in seen_hashes:
                duplicates += 1
                continue
            seen_hashes.add(digest)

            carved += 1
            target = output_dir / f"carved_{carved:06d}_{spec.name}_0x{offset:08x}.{spec.extension}"
            target.write_bytes(blob)
            if max_files > 0 and carved >= max_files:
                return {
                    "carved": carved,
                    "candidates": candidates,
                    "failed": failed,
                    "duplicates": duplicates,
                }

        if overlap > 0:
            tail = data[-overlap:]
        pos += len(chunk)

    return {
        "carved": carved,
        "candidates": candidates,
        "failed": failed,
        "duplicates": duplicates,
    }

