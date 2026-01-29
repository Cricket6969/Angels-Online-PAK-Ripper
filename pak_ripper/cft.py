from __future__ import annotations

import os
import struct
from pathlib import Path
import zlib

from .debug_utils import DEBUG, _debug_dump, _debug_write_bytes, _hex_preview
from .types import Entry, Footer


def decipher_footer(data: bytearray) -> None:
    """XOR decode bytes 4..21 with key 0xB1, increment by 3 each byte."""
    key = 0xB1
    for i in range(4, 22):
        data[i] ^= key
        key = (key + 3) & 0xFF


def parse_footer(f, *, debug_dir: Path | None = None) -> Footer:
    f.seek(-22, os.SEEK_END)
    raw = bytearray(f.read(22))
    if len(raw) != 22:
        raise ValueError("File too small to contain a valid footer.")

    raw_copy = bytes(raw)
    decipher_footer(raw)
    decoded = bytes(raw)

    sig = raw[0:4].hex().upper()

    # Little-endian, matching the C# BinaryReader reads:
    # Int32 SizeCompressed, Int16 NumberOfFiles, Int16 TotalFiles,
    # Int32 SizeDecompressed, Int32 BeginCFT, then 2 bytes unused.
    size_comp = struct.unpack_from("<I", raw, 4)[0]
    num_files = struct.unpack_from("<H", raw, 8)[0]
    total_files = struct.unpack_from("<H", raw, 10)[0]
    size_decomp = struct.unpack_from("<I", raw, 12)[0]
    begin_cft = struct.unpack_from("<I", raw, 16)[0]

    footer = Footer(
        signature=sig,
        size_compressed=size_comp,
        number_of_files=num_files,
        total_files=total_files,
        size_decompressed=size_decomp,
        begin_cft=begin_cft,
    )
    if debug_dir is not None and DEBUG:
        try:
            _debug_write_bytes(raw_copy, debug_dir / "footer_raw.bin")
            _debug_write_bytes(decoded, debug_dir / "footer_decoded.bin")
            info_lines = [
                "PakRipper footer info",
                f"Signature: {footer.signature}",
                f"SizeCompressed: {footer.size_compressed}",
                f"NumberOfFiles: {footer.number_of_files}",
                f"TotalFiles: {footer.total_files}",
                f"SizeDecompressed: {footer.size_decompressed}",
                f"BeginCFT: {footer.begin_cft}",
                f"RawFooterBytes[0:22]: {_hex_preview(raw_copy, 22)}",
                f"DecodedFooterBytes[0:22]: {_hex_preview(decoded, 22)}",
            ]
            (debug_dir / "footer.info.txt").write_text("\n".join(info_lines) + "\n", encoding="utf-8", errors="replace")
        except Exception:
            pass

    return footer


def try_deflate_decompress(
    buf: bytes,
    expected_size: int,
    *,
    label: str = "",
    debug_bytes: bytes | None = None,
) -> bytes:
    """Try raw DEFLATE then zlib-wrapped DEFLATE. Adds optional debug context."""
    errors: list[str] = []
    for wbits in (-zlib.MAX_WBITS, zlib.MAX_WBITS):
        try:
            d = zlib.decompressobj(wbits)
            out = d.decompress(buf, expected_size)
            out += d.flush()
            if expected_size and len(out) >= expected_size:
                return out[:expected_size]
            if d.eof and len(out) > 0:
                return out
        except zlib.error as e:
            mode = "raw(-15)" if wbits < 0 else "zlib(+15)"
            errors.append(f"{mode}: {e}")
            continue

    ctx = f" ({label})" if label else ""
    preview = ""
    if debug_bytes:
        preview = f" FirstBytes[0:32]=[{_hex_preview(debug_bytes)}]"
    raise ValueError("Failed to deflate-decompress data (raw/zlib attempts)" + ctx + ". " + "; ".join(errors) + preview)


def read_cft(f, footer: Footer, *, pak_path: Path | None = None) -> bytes:
    """Read and inflate the compressed Central File Table."""
    # PakRipper uses BeginCFT + 6
    base = footer.begin_cft

    # Read a little before/after so we can try multiple start offsets if needed.
    f.seek(base, os.SEEK_SET)
    f.read(min(footer.size_compressed + 512, 1024))

    # We will try deflate stream starts at +6 (PakRipper), and also a couple of nearby variants.
    # If +6 works, great. If not, the debug error will show which modes failed and byte previews.
    start_offsets = [6, 4, 0, 8]

    last_err: Exception | None = None
    for so in start_offsets:
        try:
            f.seek(base + so, os.SEEK_SET)
            comp = f.read(footer.size_compressed + 256)
            if not comp:
                continue

            # Capture first bytes at this presumed deflate start for debug messaging
            first = comp[:64]
            return try_deflate_decompress(
                comp,
                footer.size_decompressed,
                label=f"CFT@BeginCFT+{so}",
                debug_bytes=first,
            )
        except Exception as e:
            last_err = e
            continue

    # Optional dump for debugging
    if DEBUG and pak_path:
        dump_path = pak_path.with_suffix(pak_path.suffix + ".cft_head.bin")
        try:
            _debug_dump(f, dump_path, base, n=2048)
        except Exception:
            pass

    raise ValueError(f"Could not decompress CFT. Last error: {last_err}")


def _sanitize_relpath(name: str) -> str | None:
    name = name.replace("\x00", "").strip()
    name = name.replace("/", "\\")

    p = Path(name)
    if p.is_absolute():
        return None

    parts: list[str] = []
    for part in p.parts:
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)

    if not parts:
        return None

    return os.path.join(*parts)


def _u16_list(buf: bytes) -> list[int]:
    count = len(buf) // 2
    return list(struct.unpack_from("<" + "H" * count, buf, 0)) if count else []


def _u32_list(buf: bytes) -> list[int]:
    count = len(buf) // 4
    return list(struct.unpack_from("<" + "I" * count, buf, 0)) if count else []


def _u64_list(buf: bytes) -> list[int]:
    count = len(buf) // 8
    return list(struct.unpack_from("<" + "Q" * count, buf, 0)) if count else []


def parse_cft_entries(cft: bytes, expected_files: int, *, debug_dir: Path | None = None) -> list[Entry]:
    """Parse CFT entries by scanning for the OD\\x01\\x02 marker."""
    entries: list[Entry] = []
    off = 0
    marker = b"OD\x01\x02"
    max_scan = len(cft)
    max_resync = 4096

    debug_lines: list[str] = []

    while off + 4 <= max_scan:
        sig = cft[off:off + 4]
        if sig != marker:
            next_pos = cft.find(marker, off + 1, min(max_scan, off + max_resync))
            if next_pos == -1:
                break
            off = next_pos
            continue

        if off + 32 > max_scan:
            break

        fname_len = struct.unpack_from("<H", cft, off + 28)[0]
        header_len = 30
        name_start = off + header_len
        name_end = name_start + fname_len
        if name_end > max_scan:
            break

        fname_bytes = cft[name_start:name_end]
        filename = fname_bytes.decode("ascii", errors="replace")
        filename = filename.replace("?", "U").replace("\x00", "").strip()

        header_bytes = cft[off:off + 48 if off + 48 <= max_scan else max_scan]
        candidate_u16 = _u16_list(header_bytes[:32])
        candidate_u32 = _u32_list(header_bytes[:32])
        candidate_u64 = _u64_list(header_bytes[:32])

        size_comp = candidate_u32[4] if len(candidate_u32) > 4 else 0
        size_decomp = candidate_u32[5] if len(candidate_u32) > 5 else 0
        file_offset = candidate_u32[6] if len(candidate_u32) > 6 else 0

        is_dir = (size_decomp == 0) or filename.endswith("/") or filename.endswith("\\")
        safe_rel = _sanitize_relpath(filename)

        entry = Entry(
            signature=sig,
            version_made_by=0,
            version_needed=0,
            flags=0,
            compression_method=0,
            mod_time=0,
            mod_date=0,
            crc32=0,
            size_compressed=size_comp,
            size_decompressed=size_decomp,
            fname_len=fname_len,
            extra_len=0,
            comment_len=0,
            disk_start=0,
            int_attr=0,
            ext_attr=0,
            file_offset=file_offset,
            filename=safe_rel or filename,
            is_dir=is_dir,
            header_bytes=header_bytes,
            candidate_u16=candidate_u16,
            candidate_u32=candidate_u32,
            candidate_u64=candidate_u64,
            entry_index=len(entries),
        )
        entries.append(entry)

        if debug_dir is not None and DEBUG and len(entries) <= 20:
            debug_lines.append(
                "Entry #{idx} Sig={sig} NameLen={name_len} Name={name}".format(
                    idx=entry.entry_index,
                    sig=entry.signature.hex().upper(),
                    name_len=entry.fname_len,
                    name=entry.filename,
                )
            )
            debug_lines.append(f"  HeaderBytes[0:48]: {_hex_preview(entry.header_bytes, 48)}")
            debug_lines.append(f"  U16: {entry.candidate_u16}")
            debug_lines.append(f"  U32: {entry.candidate_u32}")
            debug_lines.append(f"  U64: {entry.candidate_u64}")
            debug_lines.append(
                "  Chosen: offset={off} size_comp={sc} size_decomp={sd}".format(
                    off=entry.file_offset,
                    sc=entry.size_compressed,
                    sd=entry.size_decompressed,
                )
            )

        off = name_end
        if expected_files and len(entries) >= expected_files:
            break

    if debug_dir is not None and DEBUG and debug_lines:
        try:
            (debug_dir / "cft_entries_debug.txt").write_text(
                "\n".join(debug_lines) + "\n",
                encoding="utf-8",
                errors="replace",
            )
        except Exception:
            pass

    return entries
