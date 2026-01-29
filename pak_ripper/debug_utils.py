from __future__ import annotations

import os
from pathlib import Path

DEBUG = True  # set False to disable debug file dumps


def _hex_preview(b: bytes, max_len: int = 32) -> str:
    b = b[:max_len]
    return " ".join(f"{x:02X}" for x in b)


def _debug_dump(f, dump_path: Path, pos: int, n: int = 256) -> bytes:
    """Read n bytes at pos, return bytes, and optionally write to dump_path."""
    cur = f.tell()
    try:
        f.seek(pos, os.SEEK_SET)
        data = f.read(n)
        if DEBUG:
            dump_path.parent.mkdir(parents=True, exist_ok=True)
            with dump_path.open("wb") as out:
                out.write(data)
        return data
    finally:
        f.seek(cur, os.SEEK_SET)


def _debug_write_bytes(data: bytes, dump_path: Path) -> None:
    """Write bytes to dump_path if debug is enabled."""
    if not DEBUG:
        return
    dump_path.parent.mkdir(parents=True, exist_ok=True)
    with dump_path.open("wb") as out:
        out.write(data)
