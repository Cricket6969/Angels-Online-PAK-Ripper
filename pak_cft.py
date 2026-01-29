import os
import struct
import zlib


# =========================
# CFT decompression
# =========================


def decompress_cft(path: str, footer: dict) -> bytes:
    file_size = os.path.getsize(path)
    begin = footer["begin_cft"]
    out_len = footer["size_decompressed"]

    if begin < 0 or begin >= file_size:
        raise ValueError("BeginCFT is outside file bounds.")
    if out_len <= 0 or out_len > 200_000_000:
        raise ValueError("SizeDecompressed is not plausible.")

    # Matches the earlier tool: BeginCFT + 6
    start = begin + 6
    if start >= file_size:
        raise ValueError("BeginCFT+6 is outside file bounds.")

    # Raw deflate (DeflateStream-like)
    d = zlib.decompressobj(wbits=-15)
    produced = bytearray()

    with open(path, "rb") as f:
        f.seek(start)
        while len(produced) < out_len:
            comp = f.read(64 * 1024)
            if not comp:
                break
            chunk = d.decompress(comp, out_len - len(produced))
            if chunk:
                produced.extend(chunk)
            if d.eof:
                break

        if len(produced) < out_len:
            tail = d.flush(out_len - len(produced))
            if tail:
                produced.extend(tail)

    if len(produced) != out_len:
        # Not fatal, but usually should match.
        # Keep what we got if it's non-empty.
        if len(produced) == 0:
            raise ValueError("CFT decompression produced 0 bytes.")
    return bytes(produced)


# =========================
# Central directory parsing
# =========================


SIG_CEN_PK = b"PK\x01\x02"
SIG_CEN_OD = b"OD\x01\x02"


SIG_LOC_PK = b"PK\x03\x04"
SIG_LOC_OD = b"OD\x03\x04"


def guess_text(b: bytes) -> str:
    # Try utf-8, then cp1252-like, then latin1
    for enc in ("utf-8", "cp1252", "latin1"):
        try:
            return b.decode(enc)
        except Exception:
            pass
    return b.decode("latin1", errors="replace")


def parse_central_directory(cft: bytes) -> dict:
    if len(cft) < 46:
        raise ValueError("CFT too small.")

    sig = cft[0:4]
    if sig not in (SIG_CEN_PK, SIG_CEN_OD):
        raise ValueError(f"Unknown CFT signature: {sig!r}")

    entries = []
    off = 0

    while off + 46 <= len(cft):
        if cft[off:off + 4] != sig:
            break

        # ZIP central dir fixed part (46 bytes)
        # 0  sig (4)
        # 4  ver made (2)
        # 6  ver needed (2)
        # 8  gp flag (2)
        # 10 method (2)
        # 12 mod time (2)
        # 14 mod date (2)
        # 16 crc32 (4)
        # 20 comp size (4)
        # 24 uncomp size (4)
        # 28 fname len (2)
        # 30 extra len (2)
        # 32 comment len (2)
        # 34 disk start (2)
        # 36 int attr (2)
        # 38 ext attr (4)
        # 42 local header offset (4)
        try:
            gp_flag = struct.unpack_from("<H", cft, off + 8)[0]
            method = struct.unpack_from("<H", cft, off + 10)[0]
            crc32 = struct.unpack_from("<I", cft, off + 16)[0]
            csize = struct.unpack_from("<I", cft, off + 20)[0]
            usize = struct.unpack_from("<I", cft, off + 24)[0]
            nlen = struct.unpack_from("<H", cft, off + 28)[0]
            xlen = struct.unpack_from("<H", cft, off + 30)[0]
            clen = struct.unpack_from("<H", cft, off + 32)[0]
            lhoff = struct.unpack_from("<I", cft, off + 42)[0]
        except struct.error:
            break

        total = 46 + nlen + xlen + clen
        if off + total > len(cft):
            break

        name_bytes = cft[off + 46:off + 46 + nlen]
        name = guess_text(name_bytes).replace("\\", "/")

        entries.append({
            "name": name,
            "gp_flag": gp_flag,
            "method": method,
            "crc32": crc32,
            "csize": csize,
            "usize": usize,
            "local_off": lhoff,
        })

        off += total

    return {
        "sig": sig,
        "entries": entries,
        "parsed_entries": len(entries),
        "ended_at": off,
        "cft_size": len(cft),
    }
