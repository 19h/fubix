#!/usr/bin/env python3
"""Normalize local Mach-O build identity, then restore an ad-hoc code signature.

Apple linker UUIDs can differ between clean builds even when every byte outside
the UUID and code signature matches. Hash the unsigned executable with its UUID
zeroed, use the first 16 digest bytes as its UUID, and regenerate the required
ad-hoc signature. This does not create a trusted release signature.
"""

from pathlib import Path
import hashlib
import struct
import subprocess
import sys


def commands(data: bytes) -> list[tuple[int, int, int]]:
    if len(data) < 32 or struct.unpack_from("<I", data)[0] != 0xFEEDFACF:
        raise ValueError("expected a little-endian 64-bit Mach-O executable")
    if struct.unpack_from("<I", data, 12)[0] != 2:
        raise ValueError("expected an executable Mach-O file type")
    count, length = struct.unpack_from("<II", data, 16)
    end = 32 + length
    if end > len(data) or count > length // 8:
        raise ValueError("invalid Mach-O load-command bounds")
    offset = 32
    result = []
    for _ in range(count):
        if offset + 8 > end:
            raise ValueError("truncated Mach-O load command")
        kind, size = struct.unpack_from("<II", data, offset)
        if size < 8 or size % 8 or offset + size > end:
            raise ValueError("invalid Mach-O load-command size")
        result.append((kind, offset, size))
        offset += size
    if offset != end:
        raise ValueError("Mach-O load-command length mismatch")
    return result


def normalize(path: Path) -> None:
    original = path.read_bytes()
    uuids = [(offset, size) for kind, offset, size in commands(original) if kind == 0x1B]
    if len(uuids) != 1 or uuids[0][1] != 24:
        raise ValueError("expected exactly one LC_UUID command")
    signing = ["codesign", "--force", "--sign", "-", "--timestamp=none",
               "--identifier", path.name, path]
    # Canonicalize the linker's signature padding before hashing. Removing a
    # compiler signature directly can retain padding that codesign itself drops
    # on subsequent runs, which would otherwise break idempotence.
    subprocess.run(signing, check=True)
    subprocess.run(["codesign", "--remove-signature", path], check=True)
    data = bytearray(path.read_bytes())
    uuids = [(offset, size) for kind, offset, size in commands(data) if kind == 0x1B]
    if len(uuids) != 1 or uuids[0][1] != 24:
        raise ValueError("expected exactly one LC_UUID command")
    start = uuids[0][0] + 8
    data[start:start + 16] = bytes(16)
    data[start:start + 16] = hashlib.sha256(data).digest()[:16]
    path.write_bytes(data)
    subprocess.run(signing, check=True)
    subprocess.run(["codesign", "--verify", "--strict", path], check=True)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: normalize-macho.py EXECUTABLE...")
    for argument in sys.argv[1:]:
        normalize(Path(argument))
