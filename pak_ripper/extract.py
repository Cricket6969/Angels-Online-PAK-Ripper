from __future__ import annotations

from pathlib import Path
import threading
import zlib

from .debug_utils import _debug_dump, _hex_preview


def _find_raw_deflate_start(sample: bytes, max_skip: int = 512) -> int | None:
    """Heuristic: find a skip delta where raw-deflate decompression starts producing output."""
    candidates = [0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 24, 28, 32, 36, 40, 44, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512]
    candidates = [c for c in candidates if c <= max_skip and c < len(sample)]
    for skip in candidates:
        try:
            d = zlib.decompressobj(-zlib.MAX_WBITS)
            out = d.decompress(sample[skip:])
            if len(out) > 0:
                return skip
        except zlib.error:
            continue
    return None


def deflate_stream_to_file(
    f,
    out_path: Path,
    expected_out: int | None,
    progress_cb=None,
    stop_flag: threading.Event | None = None,
    *,
    context_label: str = "",
    debug_dir: Path | None = None,
    debug_meta: dict[str, object] | None = None,
):
    """Inflate from current file position until deflate stream EOF.

    If it fails, we dump the first bytes and also try a small "resync" scan
    (some files appear to have a short per-file header before the raw deflate stream).
    """
    out_path.parent.mkdir(parents=True, exist_ok=True)

    start_pos = f.tell()

    def _attempt(wbits: int, pos: int) -> None:
        f.seek(pos, 0)
        d = zlib.decompressobj(wbits)
        written = 0
        with out_path.open("wb") as out:
            while True:
                if stop_flag and stop_flag.is_set():
                    raise RuntimeError("Stopped by user.")

                chunk = f.read(64 * 1024)
                if not chunk:
                    break

                piece = d.decompress(chunk)
                if piece:
                    out.write(piece)
                    written += len(piece)
                    if progress_cb:
                        progress_cb(written, expected_out)

                if d.eof:
                    break

            tail = d.flush()
            if tail:
                out.write(tail)

    errors: list[str] = []

    # 1) Try as-is (raw deflate, then zlib-wrapped)
    for wbits in (-zlib.MAX_WBITS, zlib.MAX_WBITS):
        mode = "raw(-15)" if wbits < 0 else "zlib(+15)"
        try:
            _attempt(wbits, start_pos)
            return
        except Exception as e:
            errors.append(f"{mode}: {e}")
            try:
                out_path.unlink(missing_ok=True)
            except Exception:
                pass

    # 2) Heuristic recovery: scan for raw-deflate start inside the first 2KB
    recovered = None
    sample = b""
    try:
        cur = f.tell()
        f.seek(start_pos, 0)
        sample = f.read(2048)
        f.seek(cur, 0)
    except Exception:
        sample = b""

    if sample:
        recovered = _find_raw_deflate_start(sample, max_skip=512)

    if recovered is not None and recovered > 0:
        try:
            _attempt(-zlib.MAX_WBITS, start_pos + recovered)
            return
        except Exception as e:
            errors.append(f"recovery(raw@+{recovered}): {e}")
            try:
                out_path.unlink(missing_ok=True)
            except Exception:
                pass

    # 3) Debug dump
    first_bytes = b""
    if debug_dir is not None:
        try:
            dump_name = out_path.name + f".off_{start_pos:010d}.bin"
            first_bytes = _debug_dump(f, debug_dir / dump_name, start_pos, n=2048)
        except Exception:
            pass

    preview = f" FirstBytes[0:32]=[{_hex_preview(first_bytes)}]" if first_bytes else ""
    label = f" ({context_label})" if context_label else ""
    rec = f" RecoveredSkip={recovered}" if recovered is not None else ""
    if debug_dir is not None:
        try:
            info_name = out_path.name + f".off_{start_pos:010d}.info.txt"
            info_lines = [
                "PakRipper extraction failure info",
                f"Context: {context_label}",
                f"StartOffset: {start_pos}",
                f"ExpectedOutput: {expected_out}",
                f"RecoveredSkip: {recovered}",
                f"Errors: {'; '.join(errors)}",
            ]
            if first_bytes:
                info_lines.append(f"FirstBytes[0:64]: {_hex_preview(first_bytes, 64)}")
            if debug_meta:
                info_lines.append("EntryMetadata:")
                for key in sorted(debug_meta.keys()):
                    info_lines.append(f"  {key}: {debug_meta[key]}")
            (debug_dir / info_name).write_text("\n".join(info_lines) + "\n", encoding="utf-8", errors="replace")
        except Exception:
            pass
    raise RuntimeError("Failed to inflate stream" + label + ". " + "; ".join(errors) + preview + rec)
