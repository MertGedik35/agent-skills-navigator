"""Bounded binary review evidence. Never executes content or authorizes acceptance."""
import argparse
import hashlib
import json
import os
import stat
from pathlib import Path

from .intake_budgets import MAX_INSPECT_BYTES
MAX_JPEG_MARKERS = 64
MAX_WEBP_CHUNKS = 32
PNG_SIG = b"\x89PNG\r\n\x1a\n"
JPEG_SOF = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
JPEG_STANDALONE = {0x01, *range(0xD0, 0xDA)}
EXTENSION_TYPES = {
    ".png": "png",
    ".jpg": "jpeg",
    ".jpeg": "jpeg",
    ".gif": "gif",
    ".webp": "webp",
}


def _u16be(raw, offset):
    if offset < 0 or offset + 2 > len(raw):
        raise ValueError("truncated")
    return int.from_bytes(raw[offset:offset + 2], "big")


def _u16le(raw, offset):
    if offset < 0 or offset + 2 > len(raw):
        raise ValueError("truncated")
    return int.from_bytes(raw[offset:offset + 2], "little")


def _u24le(raw, offset):
    if offset < 0 or offset + 3 > len(raw):
        raise ValueError("truncated")
    return int.from_bytes(raw[offset:offset + 3], "little")


def _u32be(raw, offset):
    if offset < 0 or offset + 4 > len(raw):
        raise ValueError("truncated")
    return int.from_bytes(raw[offset:offset + 4], "big")


def _u32le(raw, offset):
    if offset < 0 or offset + 4 > len(raw):
        raise ValueError("truncated")
    return int.from_bytes(raw[offset:offset + 4], "little")


def _dimensions(width, height):
    if type(width) is not int or type(height) is not int or width < 1 or height < 1:
        raise ValueError("invalid-dimensions")
    if width > 100_000 or height > 100_000:
        raise ValueError("invalid-dimensions")
    return {"width": width, "height": height}


def _png_header(raw):
    if len(raw) < 24 or raw[12:16] != b"IHDR":
        raise ValueError("truncated")
    if _u32be(raw, 8) != 13:
        raise ValueError("truncated")
    return _dimensions(_u32be(raw, 16), _u32be(raw, 20))


def _gif_header(raw):
    if len(raw) < 10:
        raise ValueError("truncated")
    return _dimensions(_u16le(raw, 6), _u16le(raw, 8))


def _jpeg_header(raw):
    if len(raw) < 4 or raw[:2] != b"\xff\xd8":
        raise ValueError("truncated")
    offset = 2
    markers = 0
    while offset + 1 < len(raw) and markers < MAX_JPEG_MARKERS:
        if raw[offset] != 0xFF:
            raise ValueError("truncated")
        while offset < len(raw) and raw[offset] == 0xFF:
            offset += 1
        if offset >= len(raw):
            raise ValueError("truncated")
        marker = raw[offset]
        offset += 1
        markers += 1
        if marker in JPEG_STANDALONE or marker == 0xD8:
            continue
        if marker == 0xDA:
            raise ValueError("truncated")
        length = _u16be(raw, offset)
        if length < 2 or offset + length > len(raw):
            raise ValueError("truncated")
        if marker in JPEG_SOF:
            if length < 7:
                raise ValueError("truncated")
            return _dimensions(_u16be(raw, offset + 5), _u16be(raw, offset + 3))
        offset += length
    raise ValueError("truncated")


def _webp_header(raw):
    if len(raw) < 20 or raw[:4] != b"RIFF" or raw[8:12] != b"WEBP":
        raise ValueError("truncated")
    offset = 12
    chunks = 0
    while offset + 8 <= len(raw) and chunks < MAX_WEBP_CHUNKS:
        tag = raw[offset:offset + 4]
        size = _u32le(raw, offset + 4)
        data = offset + 8
        end = data + size
        if size < 0 or end > len(raw):
            raise ValueError("truncated")
        payload = raw[data:end]
        if tag == b"VP8X":
            if len(payload) < 10:
                raise ValueError("truncated")
            return _dimensions(_u24le(payload, 4) + 1, _u24le(payload, 7) + 1)
        if tag == b"VP8L":
            if len(payload) < 5 or payload[0] != 0x2F:
                raise ValueError("truncated")
            bits = int.from_bytes(payload[1:5], "little")
            return _dimensions((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1)
        if tag == b"VP8 ":
            if len(payload) < 10 or payload[3:6] != b"\x9d\x01\x2a":
                raise ValueError("truncated")
            width = _u16le(payload, 6) & 0x3FFF
            height = _u16le(payload, 8) & 0x3FFF
            return _dimensions(width, height)
        offset = end + (size & 1)
        chunks += 1
    raise ValueError("truncated")


def detect_type(raw):
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("Binary inspection requires bytes")
    if raw.startswith(PNG_SIG):
        return "png", _png_header
    if raw.startswith(b"\xff\xd8\xff"):
        return "jpeg", _jpeg_header
    if raw.startswith((b"GIF87a", b"GIF89a")):
        return "gif", _gif_header
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "webp", _webp_header
    if raw.startswith(b"MZ"):
        return "pe", None
    if raw.startswith(b"\x7fELF"):
        return "elf", None
    if raw.startswith((b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                       b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")):
        return "macho", None
    return "unknown", None


def extension_hint(declared_path):
    if not isinstance(declared_path, str) or not declared_path or "/" in declared_path[-1:]:
        return None
    name = declared_path.replace("\\", "/").rsplit("/", 1)[-1]
    if "." not in name or name.startswith("."):
        return None
    suffix = "." + name.rsplit(".", 1)[-1].lower()
    if not suffix[1:].isalnum() or len(suffix) > 8:
        return None
    return suffix


def budget_evidence(size, limit):
    if type(size) is not int or type(limit) is not int or size < 0 or limit < 0:
        raise ValueError("Budget evidence requires bounded sizes")
    return {
        "schema_version": "1.0.0",
        "size": size,
        "limit": limit,
        "inspection_status": "over_budget",
        "runtime_verified": False,
        "publication_authorized": False,
        "acceptance_effect": "none",
    }


def _incomplete_file_evidence(status, size, limit):
    if status not in {"size_changed", "truncated_read"}:
        raise ValueError("Incomplete file evidence requires a fail-closed status")
    return {
        "schema_version": "1.0.0",
        "size": size,
        "limit": limit,
        "inspection_status": status,
        "runtime_verified": False,
        "publication_authorized": False,
        "acceptance_effect": "none",
    }


def inspect_binary_bytes(raw, *, declared_path=None):
    """Return public-safe structural evidence for untrusted bytes."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("Binary inspection requires bytes")
    raw = bytes(raw)
    if len(raw) > MAX_INSPECT_BYTES:
        return budget_evidence(len(raw), MAX_INSPECT_BYTES)
    result = {
        "schema_version": "1.0.0",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size": len(raw),
        "detected_type": "unknown",
        "magic_source": "content",
        "extension_hint": extension_hint(declared_path),
        "extension_matches_magic": None,
        "header": None,
        "inspection_status": "empty" if not raw else "unknown_type",
        "executable_magic": False,
        "runtime_verified": False,
        "publication_authorized": False,
        "acceptance_effect": "none",
    }
    if not raw:
        return result
    detected, parser = detect_type(raw)
    result["detected_type"] = detected
    result["executable_magic"] = detected in {"pe", "elf", "macho"}
    expected = EXTENSION_TYPES.get(result["extension_hint"])
    if expected is not None:
        result["extension_matches_magic"] = expected == detected
    if parser is None:
        result["inspection_status"] = "magic_recognized" if detected != "unknown" else "unknown_type"
        return result
    try:
        result["header"] = parser(raw)
        result["inspection_status"] = "header_parsed"
    except ValueError:
        result["header"] = None
        result["inspection_status"] = "truncated_header"
    return result


def _regular_file_size(path):
    info = Path(path).stat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Binary inspection requires a regular file")
    if type(info.st_size) is not int or info.st_size < 0:
        raise ValueError("Binary inspection requires a bounded file size")
    return info.st_size


def _read_regular_file(path, max_bytes):
    with Path(path).open("rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("Binary inspection requires a regular file")
        raw = handle.read(max_bytes + 1)
        after = os.fstat(handle.fileno())
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("Binary inspection requires bytes")
    return before.st_size, bytes(raw), after.st_size


def inspect_binary_file(path, *, declared_path=None, limit=MAX_INSPECT_BYTES):
    """Inspect a local file without loading unbounded content into memory."""
    if type(limit) is not int or limit < 0:
        raise ValueError("Binary inspection requires a bounded size limit")
    path = Path(path)
    size = _regular_file_size(path)
    if size > limit:
        return budget_evidence(size, limit)
    opened_size, raw, after_size = _read_regular_file(path, limit)
    if opened_size != size or after_size != size:
        return _incomplete_file_evidence("size_changed", size, limit)
    if len(raw) != size:
        return _incomplete_file_evidence("truncated_read", size, limit)
    return inspect_binary_bytes(raw, declared_path=declared_path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--declared-path")
    args = parser.parse_args()
    evidence = inspect_binary_file(
        args.path, declared_path=args.declared_path or args.path.name)
    print(json.dumps(evidence, sort_keys=True))


if __name__ == "__main__":
    raise SystemExit(main())
