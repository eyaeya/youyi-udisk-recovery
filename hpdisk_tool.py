#!/usr/bin/env python3

"""
Minimal macOS-oriented recovery helper for hp.disk containers that appear to
wrap an old TrueCrypt-4.3a/LRW volume.

Current scope:
- Probe candidate passwords against candidate header offsets.
- Support LRW volumes built from AES / Serpent / Twofish and common legacy
  single-cipher modes from TrueCrypt 4.3a.
- Decrypt the matching volume to a raw image file and optionally ask macOS
  to attach it through hdiutil.

This script intentionally does not write to the original hp.disk file.
"""

from __future__ import annotations

import argparse
import hashlib
import multiprocessing as mp
import os
import re
import struct
import subprocess
import sys
import types
import zlib
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Sequence


def _install_pkg_resources_shim() -> None:
    if "pkg_resources" in sys.modules:
        return

    class _Version:
        def __init__(self, text: str):
            self.parts = tuple(
                int(x) if x.isdigit() else x for x in re.split(r"[._-]+", text)
            )

        def __lt__(self, other: "_Version") -> bool:
            return self.parts < other.parts

        def __gt__(self, other: "_Version") -> bool:
            return self.parts > other.parts

        def __le__(self, other: "_Version") -> bool:
            return self.parts <= other.parts

        def __ge__(self, other: "_Version") -> bool:
            return self.parts >= other.parts

        def __eq__(self, other: object) -> bool:
            return isinstance(other, _Version) and self.parts == other.parts

    shim = types.ModuleType("pkg_resources")
    shim.parse_version = lambda text: _Version(text)
    sys.modules["pkg_resources"] = shim


_install_pkg_resources_shim()

from Crypto.Cipher import AES, Blowfish, CAST, DES3  # noqa: E402
import CryptoPlus.Cipher.python_Serpent as pySerpent  # noqa: E402
import CryptoPlus.Cipher.python_Twofish as pyTwofish  # noqa: E402
import CryptoPlus.Hash.python_whirlpool as pyWhirlpool  # noqa: E402


HEADER_SIZE = 512
SALT_SIZE = 64
DISK_IV_SIZE = 32
DISKKEY_SIZE = 256

DEFAULT_OFFSETS = ("0x400000", "0x0", "0x80")


@dataclass(frozen=True)
class CipherSpec:
    name: str
    key_size: int
    block_size: int
    factory: Callable[[bytes], object]


@dataclass(frozen=True)
class HeaderLayout:
    name: str
    salt_offset: int
    encrypted_offset: int
    encrypted_size: int
    diskkey_offset: int


def _aes_factory(key: bytes):
    return AES.new(key, AES.MODE_ECB)


def _blowfish_factory(key: bytes):
    return Blowfish.new(key, Blowfish.MODE_ECB)


def _cast_factory(key: bytes):
    return CAST.new(key, CAST.MODE_ECB)


def _des3_factory(key: bytes):
    return DES3.new(key, DES3.MODE_ECB)


def _twofish_factory(key: bytes):
    return pyTwofish.new(key)


def _serpent_factory(key: bytes):
    return pySerpent.new(key)


CIPHERS: dict[str, CipherSpec] = {
    "AES": CipherSpec("AES", 32, 16, _aes_factory),
    "BLOWFISH": CipherSpec("Blowfish", 56, 8, _blowfish_factory),
    "CAST5": CipherSpec("CAST5", 16, 8, _cast_factory),
    "TRIPLEDES": CipherSpec("Triple DES", 24, 8, _des3_factory),
    "TWOFISH": CipherSpec("Twofish", 32, 16, _twofish_factory),
    "SERPENT": CipherSpec("Serpent", 32, 16, _serpent_factory),
}

# TrueCrypt 4.3a EA ordering from Common/Crypto.c. Display names are reversed.
EAS: dict[str, tuple[str, ...]] = {
    "AES": ("AES",),
    "Blowfish": ("BLOWFISH",),
    "CAST5": ("CAST5",),
    "Serpent": ("SERPENT",),
    "Triple DES": ("TRIPLEDES",),
    "Twofish": ("TWOFISH",),
    "AES-Blowfish": ("BLOWFISH", "AES"),
    "AES-Blowfish-Serpent": ("SERPENT", "BLOWFISH", "AES"),
    "AES-Twofish": ("TWOFISH", "AES"),
    "AES-Twofish-Serpent": ("SERPENT", "TWOFISH", "AES"),
    "Serpent-AES": ("AES", "SERPENT"),
    "Serpent-Twofish-AES": ("AES", "TWOFISH", "SERPENT"),
    "Twofish-Serpent": ("SERPENT", "TWOFISH"),
}

EA_MODES: dict[str, tuple[str, ...]] = {
    "AES": ("LRW", "CBC"),
    "Blowfish": ("LRW", "CBC"),
    "CAST5": ("LRW", "CBC"),
    "Serpent": ("LRW", "CBC"),
    "Triple DES": ("LRW", "CBC"),
    "Twofish": ("LRW", "CBC"),
    "AES-Blowfish": ("INNER_CBC",),
    "AES-Blowfish-Serpent": ("INNER_CBC",),
    "AES-Twofish": ("LRW", "OUTER_CBC"),
    "AES-Twofish-Serpent": ("LRW", "OUTER_CBC"),
    "Serpent-AES": ("LRW", "OUTER_CBC"),
    "Serpent-Twofish-AES": ("LRW", "OUTER_CBC"),
    "Twofish-Serpent": ("LRW", "OUTER_CBC"),
}

HASHES = ("ripemd160", "sha1", "whirlpool")

HEADER_LAYOUTS: dict[str, HeaderLayout] = {
    "standard": HeaderLayout(
        name="standard",
        salt_offset=0x00,
        encrypted_offset=0x40,
        encrypted_size=0x1C0,
        diskkey_offset=0x100,
    ),
    "hp-gap64": HeaderLayout(
        name="hp-gap64",
        salt_offset=0x00,
        encrypted_offset=0x80,
        encrypted_size=0x180,
        diskkey_offset=0x100,
    ),
}


def whirlpool_digest(data: bytes) -> bytes:
    h = pyWhirlpool.new()
    h.update(data)
    return h.digest()


def hmac_whirlpool(key: bytes, data: bytes) -> bytes:
    block = 64
    if len(key) > block:
        key = whirlpool_digest(key)
    key = key.ljust(block, b"\x00")
    ipad = bytes((x ^ 0x36) for x in key)
    opad = bytes((x ^ 0x5C) for x in key)
    return whirlpool_digest(opad + whirlpool_digest(ipad + data))


def pbkdf2_whirlpool(password: bytes, salt: bytes, iterations: int, dklen: int) -> bytes:
    digest_size = 64
    blocks = (dklen + digest_size - 1) // digest_size
    out = bytearray()

    for block_no in range(1, blocks + 1):
        u = hmac_whirlpool(password, salt + block_no.to_bytes(4, "big"))
        t = bytearray(u)
        for _ in range(1, iterations):
            u = hmac_whirlpool(password, u)
            for i in range(digest_size):
                t[i] ^= u[i]
        out.extend(t)

    return bytes(out[:dklen])


def derive_header_material(password: bytes, salt: bytes, hash_name: str, dklen: int) -> bytes:
    if hash_name == "ripemd160":
        return hashlib.pbkdf2_hmac("ripemd160", password, salt, 2000, dklen=dklen)
    if hash_name == "sha1":
        return hashlib.pbkdf2_hmac("sha1", password, salt, 2000, dklen=dklen)
    if hash_name == "whirlpool":
        return pbkdf2_whirlpool(password, salt, 1000, dklen)
    raise ValueError(f"unsupported hash {hash_name}")


def gf_mul128(a: bytes, b: bytes) -> bytes:
    la = bytearray(a)
    p = bytearray(16)
    for bit in range(128):
        byte_i = (127 - bit) // 8
        mask = 0x80 >> ((127 - bit) % 8)
        if b[byte_i] & mask:
            for i in range(16):
                p[i] ^= la[i]

        carry = la[0] & 0x80
        x = 0
        for i in range(15, -1, -1):
            xx = (la[i] & 0x80) >> 7
            la[i] = ((la[i] << 1) & 0xFF) | x
            x = xx
        if carry:
            la[15] ^= 0x87
    return bytes(p)


def gf_mul64(a: bytes, b: bytes) -> bytes:
    la = bytearray(a)
    p = bytearray(8)
    for bit in range(64):
        byte_i = (63 - bit) // 8
        mask = 0x80 >> ((63 - bit) % 8)
        if b[byte_i] & mask:
            for i in range(8):
                p[i] ^= la[i]

        carry = la[0] & 0x80
        x = 0
        for i in range(7, -1, -1):
            xx = (la[i] & 0x80) >> 7
            la[i] = ((la[i] << 1) & 0xFF) | x
            x = xx
        if carry:
            la[7] ^= 0x1B
    return bytes(p)


def build_cipher_chain(ea_name: str, key_material: bytes):
    scheme = EAS[ea_name]
    chain = []
    pos = 0
    for cipher_id in scheme:
        spec = CIPHERS[cipher_id]
        chain.append((spec, spec.factory(key_material[pos : pos + spec.key_size])))
        pos += spec.key_size
    return chain


def decrypt_lrw(data: bytes, secondary_key: bytes, chain, start_block_index: int) -> bytes:
    block_size = chain[0][0].block_size
    out = bytearray(data)

    for block_no in range(len(out) // block_size):
        block = bytes(out[block_no * block_size : (block_no + 1) * block_size])
        index = (start_block_index + block_no).to_bytes(8, "big")
        if block_size == 16:
            tweak = gf_mul128(secondary_key[:16], index.rjust(16, b"\x00"))
        elif block_size == 8:
            tweak = gf_mul64(secondary_key[:8], index)
        else:
            raise ValueError(f"unsupported block size {block_size}")

        x = bytes(a ^ b for a, b in zip(block, tweak))
        for _, cipher in reversed(chain):
            x = cipher.decrypt(x)
        x = bytes(a ^ b for a, b in zip(x, tweak))
        out[block_no * block_size : (block_no + 1) * block_size] = x

    return bytes(out)


@dataclass(frozen=True)
class ProbeResult:
    offset: int
    password: str
    hash_name: str
    ea_name: str
    mode_name: str
    layout_name: str
    header_version: int
    required_version: int
    hidden_size: int
    disk_key: bytes


def _xor_words(block: bytes, whitening: bytes) -> bytes:
    out = bytearray(block)
    out[0:4] = bytes(a ^ b for a, b in zip(out[0:4], whitening[0:4]))
    out[4:8] = bytes(a ^ b for a, b in zip(out[4:8], whitening[4:8]))
    if len(out) == 16:
        out[8:12] = bytes(a ^ b for a, b in zip(out[8:12], whitening[0:4]))
        out[12:16] = bytes(a ^ b for a, b in zip(out[12:16], whitening[4:8]))
    return bytes(out)


def decrypt_cbc_pass(data: bytes, cipher_obj, block_size: int, iv: bytes, whitening: bytes) -> bytes:
    out = bytearray()
    buf_iv = bytearray(iv[:block_size])

    for i in range(0, len(data), block_size):
        block = data[i : i + block_size]
        x = _xor_words(block, whitening)
        ct = x
        x = cipher_obj.decrypt(x)
        x = bytes(a ^ b for a, b in zip(x, buf_iv))
        buf_iv = bytearray(ct)
        out.extend(x)

    return bytes(out)


def decrypt_header_with_mode(data: bytes, secondary_key: bytes, chain, mode_name: str) -> bytes:
    if mode_name == "LRW":
        block_size = chain[0][0].block_size
        return decrypt_lrw(data, secondary_key, chain, 1)

    whitening = secondary_key[8:16]

    if mode_name == "CBC":
        spec, cipher_obj = chain[0]
        return decrypt_cbc_pass(data, cipher_obj, spec.block_size, secondary_key, whitening)

    if mode_name == "INNER_CBC":
        out = data
        for spec, cipher_obj in reversed(chain):
            out = decrypt_cbc_pass(out, cipher_obj, spec.block_size, secondary_key, whitening)
        return out

    if mode_name == "OUTER_CBC":
        block_size = chain[0][0].block_size
        iv = secondary_key[:block_size]
        out = bytearray()
        buf_iv = bytearray(iv[:block_size])
        for i in range(0, len(data), block_size):
            block = data[i : i + block_size]
            x = _xor_words(block, whitening)
            ct = x
            for _, cipher_obj in reversed(chain):
                x = cipher_obj.decrypt(x)
            x = bytes(a ^ b for a, b in zip(x, buf_iv))
            buf_iv = bytearray(ct)
            out.extend(x)
        return bytes(out)

    raise ValueError(f"unsupported mode {mode_name}")


def try_header(
    header: bytes,
    offset: int,
    password: str,
    hash_name: str,
    ea_name: str,
    layout_name: str,
) -> ProbeResult | None:
    layout = HEADER_LAYOUTS[layout_name]
    salt = header[layout.salt_offset : layout.salt_offset + SALT_SIZE]
    encrypted = header[layout.encrypted_offset : layout.encrypted_offset + layout.encrypted_size]
    disk_key_offset = layout.diskkey_offset - layout.encrypted_offset
    if disk_key_offset < 0 or disk_key_offset + DISKKEY_SIZE > len(encrypted):
        raise ValueError(f"invalid header layout {layout_name}")

    key_size = sum(CIPHERS[c].key_size for c in EAS[ea_name])
    dk = derive_header_material(password.encode("utf-8"), salt, hash_name, DISK_IV_SIZE + key_size)
    secondary = dk[:DISK_IV_SIZE]
    chain = build_cipher_chain(ea_name, dk[DISK_IV_SIZE:])

    for mode_name in EA_MODES[ea_name]:
        decrypted = decrypt_header_with_mode(encrypted, secondary, chain, mode_name)
        if decrypted[:4] != b"TRUE":
            continue

        header_version = struct.unpack(">H", decrypted[4:6])[0]
        required_version = struct.unpack(">H", decrypted[6:8])[0]
        key_crc = struct.unpack(">I", decrypted[8:12])[0]
        hidden_size = struct.unpack(">Q", decrypted[28:36])[0]
        disk_key = decrypted[disk_key_offset : disk_key_offset + DISKKEY_SIZE]

        if zlib.crc32(disk_key) & 0xFFFFFFFF != key_crc:
            continue

        return ProbeResult(
            offset=offset,
            password=password,
            hash_name=hash_name,
            ea_name=ea_name,
            mode_name=mode_name,
            layout_name=layout_name,
            header_version=header_version,
            required_version=required_version,
            hidden_size=hidden_size,
            disk_key=disk_key,
        )

    return None


def _worker_probe(task):
    header, offset, password, hash_name, ea_name, layout_name = task
    return try_header(header, offset, password, hash_name, ea_name, layout_name)


def read_passwords(path: Path) -> list[str]:
    out = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        raw = raw.strip()
        if raw:
            out.append(raw)
    return out


def parse_offsets(raw_offsets: Sequence[str], file_size: int) -> list[int]:
    if not raw_offsets:
        raw_offsets = list(DEFAULT_OFFSETS)
    out = []
    for item in raw_offsets:
        if item == "end-512":
            out.append(file_size - 512)
        elif item == "end-1536":
            out.append(file_size - 1536)
        else:
            out.append(int(item, 0))
    return out


def cmd_probe(args: argparse.Namespace) -> int:
    file_size = args.image.stat().st_size
    offsets = parse_offsets(args.offsets, file_size)
    passwords = read_passwords(args.password_file)
    hashes = list(HASHES if not args.hashes or "all" in args.hashes else args.hashes)
    eas = list(EAS if not args.eas or "all" in args.eas else args.eas)
    layouts = list(HEADER_LAYOUTS if not args.layouts or "all" in args.layouts else args.layouts)

    headers = []
    with args.image.open("rb") as fp:
        for off in offsets:
            fp.seek(off)
            headers.append((fp.read(HEADER_SIZE), off))

    tasks = []
    for header, off in headers:
        for password in passwords:
                for hash_name in hashes:
                    for ea_name in eas:
                        for layout_name in layouts:
                            tasks.append((header, off, password, hash_name, ea_name, layout_name))

    print(f"probe tasks={len(tasks)} offsets={','.join(hex(x) for x in offsets)}", flush=True)
    found = None

    if args.workers == 1:
        for idx, task in enumerate(tasks, 1):
            res = _worker_probe(task)
            if idx % 25 == 0 or idx == len(tasks):
                print(f"checked {idx}/{len(tasks)}", flush=True)
            if res is not None:
                found = res
                break
    else:
        with ProcessPoolExecutor(max_workers=args.workers, mp_context=mp.get_context("spawn")) as ex:
            future_map = {ex.submit(_worker_probe, task): task for task in tasks}
            for idx, fut in enumerate(as_completed(future_map), 1):
                res = fut.result()
                if idx % 25 == 0 or idx == len(tasks):
                    print(f"checked {idx}/{len(tasks)}", flush=True)
                if res is not None:
                    found = res
                    for other in future_map:
                        other.cancel()
                    break

    if found is None:
        print("no match found", flush=True)
        return 1

    print("MATCH", flush=True)
    print(f"offset={hex(found.offset)}", flush=True)
    print(f"password={found.password}", flush=True)
    print(f"hash={found.hash_name}", flush=True)
    print(f"ea={found.ea_name}", flush=True)
    print(f"mode={found.mode_name}", flush=True)
    print(f"layout={found.layout_name}", flush=True)
    print(f"header_version={hex(found.header_version)}", flush=True)
    print(f"required_version={hex(found.required_version)}", flush=True)
    print(f"hidden_size={found.hidden_size}", flush=True)
    return 0


def decrypt_stream(
    image_path: Path,
    output_path: Path,
    offset: int,
    password: str,
    hash_name: str,
    ea_name: str,
    layout_name: str,
) -> ProbeResult:
    with image_path.open("rb") as fp:
        fp.seek(offset)
        header = fp.read(HEADER_SIZE)

    result = try_header(header, offset, password, hash_name, ea_name, layout_name)
    if result is None:
        raise SystemExit("header parameters do not validate")

    chain = build_cipher_chain(
        ea_name,
        result.disk_key[DISK_IV_SIZE : DISK_IV_SIZE + sum(CIPHERS[c].key_size for c in EAS[ea_name])],
    )
    secondary = result.disk_key[:DISK_IV_SIZE]

    file_size = image_path.stat().st_size
    clear_size = file_size - offset - HEADER_SIZE

    with image_path.open("rb") as src, output_path.open("wb") as dst:
        src.seek(offset + HEADER_SIZE)
        sector_no = HEADER_SIZE // 512
        block_size = chain[0][0].block_size
        blocks_per_sector = 512 // block_size
        while True:
            chunk = src.read(1024 * 1024)
            if not chunk:
                break
            if len(chunk) % block_size != 0:
                raise SystemExit("ciphertext chunk is not block-aligned")
            start_block_index = ((sector_no - 1) * blocks_per_sector) + 1
            plain = decrypt_lrw(chunk, secondary, chain, start_block_index)
            dst.write(plain)
            sector_no += len(chunk) // 512

    print(f"wrote raw image {output_path} ({clear_size} bytes)", flush=True)
    return result


def cmd_decrypt(args: argparse.Namespace) -> int:
    decrypt_stream(
        image_path=args.image,
        output_path=args.output,
        offset=int(args.offset, 0),
        password=args.password,
        hash_name=args.hash_name,
        ea_name=args.ea_name,
        layout_name=args.layout_name,
    )

    if args.mount:
        cmd = [
            "hdiutil",
            "attach",
            "-readonly",
            "-imagekey",
            "diskimage-class=CRawDiskImage",
            str(args.output),
        ]
        print(" ".join(cmd), flush=True)
        subprocess.run(cmd, check=False)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Probe and decrypt hp.disk as an old LRW TrueCrypt volume.")
    sub = p.add_subparsers(dest="cmd", required=True)

    probe = sub.add_parser("probe", help="Try password/hash/EA combinations against candidate offsets.")
    probe.add_argument("image", type=Path)
    probe.add_argument("password_file", type=Path)
    probe.add_argument("--offset", dest="offsets", action="append", default=[], help="Header offset, e.g. 0x400000, end-512, end-1536")
    probe.add_argument("--hash", dest="hashes", action="append", default=[], choices=["all", *HASHES], help="Hash PRF(s) to test")
    probe.add_argument("--ea", dest="eas", action="append", default=[], choices=["all", *EAS.keys()], help="EA(s) to test")
    probe.add_argument("--layout", dest="layouts", action="append", default=[], choices=["all", *HEADER_LAYOUTS.keys()], help="Header layout(s) to test")
    probe.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 4) // 2))
    probe.set_defaults(func=cmd_probe)

    dec = sub.add_parser("decrypt", help="Decrypt a validated LRW volume to a raw image.")
    dec.add_argument("image", type=Path)
    dec.add_argument("output", type=Path)
    dec.add_argument("--offset", required=True)
    dec.add_argument("--password", required=True)
    dec.add_argument("--hash", dest="hash_name", required=True, choices=HASHES)
    dec.add_argument("--ea", dest="ea_name", required=True, choices=EAS.keys())
    dec.add_argument("--layout", dest="layout_name", required=True, choices=HEADER_LAYOUTS.keys())
    dec.add_argument("--mount", action="store_true")
    dec.set_defaults(func=cmd_decrypt)

    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
