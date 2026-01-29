import os
import struct


# =========================
# Footer decode (22 bytes)
# =========================


def read_last_22_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        if size < 22:
            raise ValueError("File too small to contain a footer.")
        f.seek(size - 22)
        return f.read(22)


def decipher_footer_bytes(data22: bytes) -> bytes:
    # XOR decode bytes 4..21: b=0xB1, b+=3 each byte
    b = 0xB1
    ba = bytearray(data22)
    for i in range(4, 22):
        ba[i] ^= b
        b = (b + 3) & 0xFF
    return bytes(ba)


def parse_footer(decoded22: bytes, file_size: int) -> dict:
    # Layout based on the C# extractor logic
    sig = decoded22[0:4].hex().upper()
    size_compressed = struct.unpack_from("<i", decoded22, 4)[0]
    number_of_files = struct.unpack_from("<h", decoded22, 8)[0]
    total_files = struct.unpack_from("<h", decoded22, 10)[0]
    size_decompressed = struct.unpack_from("<i", decoded22, 12)[0]
    begin_cft = struct.unpack_from("<i", decoded22, 16)[0]
    gap = file_size - begin_cft if begin_cft >= 0 else -1

    return {
        "signature_hex": sig,
        "size_compressed": size_compressed,
        "number_of_files": number_of_files,
        "total_files": total_files,
        "size_decompressed": size_decompressed,
        "begin_cft": begin_cft,
        "tail_gap_to_eof": gap,
    }
