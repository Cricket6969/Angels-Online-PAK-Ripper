# pak_ripper_gui.py
# Tkinter GUI + PAK extractor (PakRipper-compatible)
#
# Works like the decompiled PakRipper:
# - Read last 22 bytes (footer), XOR-decode bytes 4..21
# - Parse BeginCFT / sizes / file count
# - Seek to BeginCFT + 6, deflate-decompress CFT
# - Parse ZIP-like Central Directory entries to get FileOffset/Name/Sizes
# - For each entry: seek FileOffset, deflate-decompress file stream to disk

import os
import struct
import threading
import queue
from dataclasses import dataclass
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import zlib
import sys
import traceback

# -----------------------------
# Debug helpers
# -----------------------------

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


# -----------------------------
# Core PAK parsing / extraction
# -----------------------------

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


def decipher_footer(data: bytearray) -> None:
    """XOR decode bytes 4..21 with key 0xB1, increment by 3 each byte."""
    key = 0xB1
    for i in range(4, 22):
        data[i] ^= key
        key = (key + 3) & 0xFF


def parse_footer(f) -> Footer:
    f.seek(-22, os.SEEK_END)
    raw = bytearray(f.read(22))
    if len(raw) != 22:
        raise ValueError("File too small to contain a valid footer.")

    decipher_footer(raw)

    sig = raw[0:4].hex().upper()

    # Little-endian, matching the C# BinaryReader reads:
    # Int32 SizeCompressed, Int16 NumberOfFiles, Int16 TotalFiles,
    # Int32 SizeDecompressed, Int32 BeginCFT, then 2 bytes unused.
    size_comp = struct.unpack_from("<I", raw, 4)[0]
    num_files = struct.unpack_from("<H", raw, 8)[0]
    total_files = struct.unpack_from("<H", raw, 10)[0]
    size_decomp = struct.unpack_from("<I", raw, 12)[0]
    begin_cft = struct.unpack_from("<I", raw, 16)[0]

    return Footer(
        signature=sig,
        size_compressed=size_comp,
        number_of_files=num_files,
        total_files=total_files,
        size_decompressed=size_decomp,
        begin_cft=begin_cft,
    )


def try_deflate_decompress(buf: bytes, expected_size: int, *, label: str = "", debug_bytes: bytes | None = None) -> bytes:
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
    head = f.read(min(footer.size_compressed + 512, 1024))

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
            return try_deflate_decompress(comp, footer.size_decompressed, label=f"CFT@BeginCFT+{so}", debug_bytes=first)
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


def parse_cft_entries(cft: bytes, total_files: int) -> list[Entry]:
    entries: list[Entry] = []
    off = 0

    for _ in range(total_files):
        if off + 46 > len(cft):
            break

        sig = cft[off:off + 4]
        off += 4

        # ZIP central directory entry layout (after 4-byte signature):
        # <HHHHHHIIIHHHHHII
        (
            ver_made, ver_need, flags, method, mtime, mdate,
            crc32, size_comp, size_decomp,
            fname_len, extra_len, comment_len,
            disk_start, int_attr, ext_attr, file_offset
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", cft, off)
        off += 42

        if off + fname_len + extra_len + comment_len > len(cft):
            break

        fname_bytes = cft[off:off + fname_len]
        off += fname_len
        off += extra_len
        off += comment_len

        filename = fname_bytes.decode("ascii", errors="replace")
        filename = filename.replace("?", "U").replace("\x00", "").strip()

        is_dir = (size_decomp == 0) or filename.endswith("/") or filename.endswith("\\")
        safe_rel = _sanitize_relpath(filename)

        entries.append(Entry(
            signature=sig,
            version_made_by=ver_made,
            version_needed=ver_need,
            flags=flags,
            compression_method=method,
            mod_time=mtime,
            mod_date=mdate,
            crc32=crc32,
            size_compressed=size_comp,
            size_decompressed=size_decomp,
            fname_len=fname_len,
            extra_len=extra_len,
            comment_len=comment_len,
            disk_start=disk_start,
            int_attr=int_attr,
            ext_attr=ext_attr,
            file_offset=file_offset,
            filename=safe_rel or filename,
            is_dir=is_dir,
        ))

    return entries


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
):
    """Inflate from current file position until deflate stream EOF.

    If it fails, we dump the first bytes and also try a small "resync" scan
    (some files appear to have a short per-file header before the raw deflate stream).
    """
    out_path.parent.mkdir(parents=True, exist_ok=True)

    start_pos = f.tell()

    def _attempt(wbits: int, pos: int) -> None:
        f.seek(pos, os.SEEK_SET)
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
        f.seek(start_pos, os.SEEK_SET)
        sample = f.read(2048)
        f.seek(cur, os.SEEK_SET)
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
            first_bytes = _debug_dump(f, debug_dir / dump_name, start_pos, n=256)
        except Exception:
            pass

    preview = f" FirstBytes[0:32]=[{_hex_preview(first_bytes)}]" if first_bytes else ""
    label = f" ({context_label})" if context_label else ""
    rec = f" RecoveredSkip={recovered}" if recovered is not None else ""
    raise RuntimeError("Failed to inflate stream" + label + ". " + "; ".join(errors) + preview + rec)


# -----------------------------
# GUI
# -----------------------------

class PakRipperGUI(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title(".Pak File Ripper")
        self.geometry("720x430")
        self.minsize(680, 400)
        self.resizable(True, True)

        # IMPORTANT: these must exist, otherwise Tkinter will forward missing attrs to self.tk
        self.q: queue.Queue = queue.Queue()
        self.worker_thread: threading.Thread | None = None
        self.stop_event = threading.Event()

        # Inputs
        self.target_var = tk.StringVar()
        # Auto-update destination when user pastes/edits the target path
        self.target_var.trace_add("write", lambda *_: self.dest_var.set(self._auto_dest_for_target(self.target_var.get())))
        self.dest_var = tk.StringVar()

        pad = {"padx": 10, "pady": 6}

        frm = ttk.Frame(self)
        frm.pack(fill="both", expand=True, **pad)

        # Row 0: Target File
        ttk.Label(frm, text="Target File").grid(row=0, column=0, sticky="w")
        ttk.Entry(frm, textvariable=self.target_var).grid(row=0, column=1, sticky="we", padx=(8, 8))
        ttk.Button(frm, text="Browse", command=self.browse_file).grid(row=0, column=2)

        # Row 1: Destination Folder (auto-set)
        ttk.Label(frm, text="Destination Folder").grid(row=1, column=0, sticky="w")
        dest_entry = ttk.Entry(frm, textvariable=self.dest_var)
        dest_entry.grid(row=1, column=1, sticky="we", padx=(8, 8))
        dest_entry.configure(state="readonly")
        ttk.Label(frm, text="(auto)").grid(row=1, column=2, sticky="w")

        # Log box
        self.log = tk.Text(frm, height=12, state="disabled")
        self.log.grid(row=2, column=0, columnspan=3, sticky="nsew", pady=(10, 6))

        # Progress bars
        self.pbar1 = ttk.Progressbar(frm, orient="horizontal", mode="determinate")
        self.pbar2 = ttk.Progressbar(frm, orient="horizontal", mode="determinate")
        self.pbar1.grid(row=3, column=0, columnspan=3, sticky="we", pady=(0, 4))
        self.pbar2.grid(row=4, column=0, columnspan=3, sticky="we", pady=(0, 8))

        # Bottom bar with buttons
        btnbar = ttk.Frame(frm)
        btnbar.grid(row=5, column=0, columnspan=3, sticky="e")

        self.stop_btn = ttk.Button(btnbar, text="Stop", command=self.stop_extract, state="disabled")
        self.stop_btn.pack(side="right", padx=(8, 0))

        self.extract_btn = ttk.Button(btnbar, text="Extract!", command=self.start_extract)
        self.extract_btn.pack(side="right")

        frm.columnconfigure(1, weight=1)
        frm.rowconfigure(2, weight=1)

        self.after(80, self.process_queue)

    def browse_file(self):
        p = filedialog.askopenfilename(
            title="Select PAK file",
            filetypes=[("PAK files", "*.pak"), ("All files", "*.*")]
        )
        if p:
            self.target_var.set(p)
            # Auto-set destination based on the selected file
            self.dest_var.set(self._auto_dest_for_target(p))

    def _script_dir(self) -> Path:
        try:
            return Path(__file__).resolve().parent
        except Exception:
            return Path.cwd()

    def _auto_dest_for_target(self, target_path: str) -> str:
        """Create an output folder (path string) under the script directory named like the input file."""
        target_path = target_path.strip().strip('"')
        if not target_path:
            return ""
        stem = Path(target_path).stem
        if not stem:
            return ""
        out_root = self._script_dir() / stem
        return str(out_root) + os.sep

    def browse_folder(self):
        # Kept for compatibility; destination is auto-set now.
        messagebox.showinfo("Destination Folder", "Destination is set automatically based on the selected PAK file.")

    def log_line(self, s: str):
        self.log.configure(state="normal")
        self.log.insert("end", s + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def set_busy(self, busy: bool):
        self.extract_btn.configure(state=("disabled" if busy else "normal"))
        self.stop_btn.configure(state=("normal" if busy else "disabled"))

    def stop_extract(self):
        self.stop_event.set()
        self.log_line("Stop requested...")

    def start_extract(self):
        target = self.target_var.get().strip()
        dest = self.dest_var.get().strip()

        if not target or not os.path.isfile(target):
            messagebox.showerror("Error", "Please select a valid Target File.")
            return

        # Destination is auto-created under the script directory
        if not dest:
            dest = self._auto_dest_for_target(target)
            self.dest_var.set(dest)

        try:
            Path(dest).mkdir(parents=True, exist_ok=True)
        except Exception as e:
            messagebox.showerror("Error", f"Could not create destination folder:\n{dest}\n\n{e}")
            return

        self.stop_event.clear()
        self.set_busy(True)

        self.pbar1["value"] = 0
        self.pbar2["value"] = 0
        self.pbar1["maximum"] = 1
        self.pbar2["maximum"] = 1

        self.log_line("Starting extraction...")

        self.worker_thread = threading.Thread(
            target=self.worker_extract,
            args=(target, dest),
            daemon=True
        )
        self.worker_thread.start()

    def worker_extract(self, target: str, dest: str):
        try:
            pak_path = Path(target)
            out_root = Path(dest)

            with pak_path.open("rb") as f:
                footer = parse_footer(f)

                self.q.put(("log", f"Footer Signature: {footer.signature}"))
                self.q.put(("log", ""))
                self.q.put(("log", "Central File Table:"))
                self.q.put(("log", f"-Beginning of CFT: {footer.begin_cft} bytes"))
                self.q.put(("log", f"-Compressed Size: {footer.size_compressed} bytes"))
                self.q.put(("log", f"-Decompressed Size: {footer.size_decompressed} bytes"))
                self.q.put(("log", f"-Total Files: {footer.total_files}"))
                self.q.put(("log", ""))

                self.q.put(("log", "Decompressing CFT..."))
                cft = read_cft(f, footer, pak_path=pak_path)
                self.q.put(("log", "Decompression Complete"))
                self.q.put(("log", ""))

                self.q.put(("log", "Analyzing CFT..."))
                entries = parse_cft_entries(cft, footer.total_files)
                self.q.put(("log", f"Analysis Complete ({len(entries)} entries parsed)"))
                self.q.put(("log", ""))

                self.q.put(("pbar2_max", max(1, len(entries))))
                self.q.put(("log", "Extracting Files"))

                extracted = 0
                failed = 0

                debug_dir = out_root / "_debug"

                for i, e in enumerate(entries):
                    if self.stop_event.is_set():
                        break

                    self.q.put(("pbar2_val", i + 1))

                    if (not e.is_dir) and isinstance(e.filename, str) and e.filename.startswith("DU"):
                        continue

                    safe_rel = _sanitize_relpath(e.filename)
                    if not safe_rel:
                        self.q.put(("log", f"- Skipping unsafe path: {e.filename!r}"))
                        continue

                    out_path = out_root / safe_rel

                    if e.is_dir:
                        out_path.mkdir(parents=True, exist_ok=True)
                        continue

                    self.q.put(("log", f"- Extracting: {safe_rel}"))

                    f.seek(e.file_offset, os.SEEK_SET)

                    def progress_cb(written, expected):
                        if expected and expected > 0:
                            self.q.put(("pbar1_max", expected))
                            self.q.put(("pbar1_val", min(written, expected)))

                    try:
                        deflate_stream_to_file(
                            f=f,
                            out_path=out_path,
                            expected_out=e.size_decompressed if e.size_decompressed > 0 else None,
                            progress_cb=progress_cb,
                            stop_flag=self.stop_event,
                            context_label=f"file#{i} off={e.file_offset} size={e.size_decompressed}",
                            debug_dir=debug_dir,
                        )
                        extracted += 1
                    except Exception as file_ex:
                        failed += 1
                        # Log details and continue (PakRipper-style behavior)
                        self.q.put(("log", f"  ! Failed: {safe_rel}"))
                        self.q.put(("log", f"    Offset: {e.file_offset}  ExpectedOut: {e.size_decompressed}  Method: {e.compression_method}"))
                        self.q.put(("log", f"    Error: {file_ex}"))
                        continue

                self.q.put(("log", ""))
                if self.stop_event.is_set():
                    self.q.put(("log", f"Stopped. ({extracted} files written, {failed} failed)"))
                else:
                    self.q.put(("log", f"Extraction Complete! ({extracted} files written, {failed} failed)"))
                if failed > 0:
                    self.q.put(("log", f"Debug dumps (first 256 bytes at failure offsets) saved to: {debug_dir}"))

                self.q.put(("done", None))

        except Exception as ex:
            self.q.put(("error", str(ex)))

    def process_queue(self):
        try:
            while True:
                msg, payload = self.q.get_nowait()

                if msg == "log":
                    self.log_line(payload)
                elif msg == "pbar1_max":
                    self.pbar1["maximum"] = max(1, int(payload))
                elif msg == "pbar1_val":
                    self.pbar1["value"] = int(payload)
                elif msg == "pbar2_max":
                    self.pbar2["maximum"] = max(1, int(payload))
                elif msg == "pbar2_val":
                    self.pbar2["value"] = int(payload)
                elif msg == "error":
                    self.set_busy(False)
                    messagebox.showerror("Extraction error", payload)
                elif msg == "done":
                    self.set_busy(False)

        except queue.Empty:
            pass

        self.after(80, self.process_queue)


def _fatal_dialog(title: str, err: BaseException):
    msg = "".join(traceback.format_exception(type(err), err, err.__traceback__))
    try:
        # write crash log next to script
        script_dir = Path(__file__).resolve().parent
        log_path = script_dir / "pak_ripper_crash.log"
        log_path.write_text(msg, encoding="utf-8", errors="replace")
    except Exception:
        pass
    try:
        messagebox.showerror(title, msg)
    except Exception:
        # fallback to console
        print(msg, file=sys.stderr)


if __name__ == "__main__":
    try:
        PakRipperGUI().mainloop()
    except Exception as e:
        _fatal_dialog("PakRipper crash", e)
        raise
