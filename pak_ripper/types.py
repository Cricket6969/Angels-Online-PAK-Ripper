from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Footer:
    signature: str
    size_compressed: int
    number_of_files: int
    total_files: int
    size_decompressed: int
    begin_cft: int


@dataclass
class Entry:
    signature: bytes
    version_made_by: int
    version_needed: int
    flags: int
    compression_method: int
    mod_time: int
    mod_date: int
    crc32: int
    size_compressed: int
    size_decompressed: int
    fname_len: int
    extra_len: int
    comment_len: int
    disk_start: int
    int_attr: int
    ext_attr: int
    file_offset: int
    filename: str
    is_dir: bool
