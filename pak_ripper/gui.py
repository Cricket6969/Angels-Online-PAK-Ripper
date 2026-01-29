from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .cft import _sanitize_relpath, parse_cft_entries, parse_footer, read_cft
from .debug_utils import DEBUG, _debug_write_bytes, _hex_preview
from .extract import deflate_stream_to_file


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
            return Path(__file__).resolve().parent.parent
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
        self.stop_btn.configure(state="disabled")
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
                if self.stop_event.is_set():
                    self.q.put(("done", None))
                    return
                debug_dir = out_root / "_debug"
                footer = parse_footer(f, debug_dir=debug_dir if DEBUG else None)

                self.q.put(("log", f"Footer Signature: {footer.signature}"))
                self.q.put(("log", ""))
                self.q.put(("log", "Central File Table:"))
                self.q.put(("log", f"-Beginning of CFT: {footer.begin_cft} bytes"))
                self.q.put(("log", f"-Compressed Size: {footer.size_compressed} bytes"))
                self.q.put(("log", f"-Decompressed Size: {footer.size_decompressed} bytes"))
                self.q.put(("log", f"-Number Of Files: {footer.number_of_files}"))
                self.q.put(("log", f"-Footer Total Files: {footer.total_files}"))
                self.q.put(("log", ""))

                if self.stop_event.is_set():
                    self.q.put(("done", None))
                    return
                self.q.put(("log", "Decompressing CFT..."))
                cft = read_cft(f, footer, pak_path=pak_path)
                self.q.put(("log", "Decompression Complete"))
                self.q.put(("log", ""))

                if self.stop_event.is_set():
                    self.q.put(("done", None))
                    return
                self.q.put(("log", "Analyzing CFT..."))
                expected_files = footer.number_of_files if footer.number_of_files > 0 else 0
                entries = parse_cft_entries(cft, expected_files, debug_dir=debug_dir if DEBUG else None)
                self.q.put(("log", f"Analysis Complete ({len(entries)} entries parsed)"))
                self.q.put(("log", ""))
                if len(entries) == 0 and DEBUG:
                    try:
                        _debug_write_bytes(cft, debug_dir / "cft_decompressed.bin")
                        info_lines = [
                            "PakRipper CFT analysis info",
                            f"CFTDecompressedSize: {len(cft)}",
                            f"FooterNumberOfFiles: {footer.number_of_files}",
                            f"FooterTotalFiles: {footer.total_files}",
                            f"FooterBeginCFT: {footer.begin_cft}",
                            f"FooterSizeCompressed: {footer.size_compressed}",
                            f"FooterSizeDecompressed: {footer.size_decompressed}",
                            f"CFTBytes[0:64]: {_hex_preview(cft, 64)}",
                        ]
                        (debug_dir / "cft_decompressed.info.txt").write_text(
                            "\n".join(info_lines) + "\n",
                            encoding="utf-8",
                            errors="replace",
                        )
                        self.q.put(("log", f"Debug CFT dump saved to: {debug_dir}"))
                    except Exception:
                        pass
                elif DEBUG:
                    try:
                        cur = f.tell()
                        f.seek(0, os.SEEK_END)
                        pak_size = f.tell()
                        f.seek(cur, os.SEEK_SET)

                        cft_end = footer.begin_cft + footer.size_compressed
                        cft_in_range = cft_end <= pak_size

                        debug_lines = [
                            "PakRipper CFT entry diagnostics",
                            f"PakSize: {pak_size}",
                            f"BeginCFT: {footer.begin_cft}",
                            f"CompressedCFTSize: {footer.size_compressed}",
                            f"CFTCompressedEnd: {cft_end}",
                            f"CFTCompressedInRange: {cft_in_range}",
                        ]

                        for entry in entries[:20]:
                            offset_ok = 0 <= entry.file_offset < pak_size
                            if entry.size_compressed > 0:
                                range_ok = entry.file_offset + entry.size_compressed <= pak_size
                            else:
                                range_ok = entry.file_offset + entry.size_decompressed <= pak_size
                            debug_lines.extend(
                                [
                                    f"Entry #{entry.entry_index}",
                                    f"  Signature: {entry.signature.hex().upper()}",
                                    f"  NameLen: {entry.fname_len}",
                                    f"  Name: {entry.filename}",
                                    f"  HeaderBytes[0:48]: {_hex_preview(entry.header_bytes, 48)}",
                                    f"  CandidateU16: {entry.candidate_u16}",
                                    f"  CandidateU32: {entry.candidate_u32}",
                                    f"  CandidateU64: {entry.candidate_u64}",
                                    f"  ChosenOffset: {entry.file_offset}",
                                    f"  ChosenSizeCompressed: {entry.size_compressed}",
                                    f"  ChosenSizeDecompressed: {entry.size_decompressed}",
                                    f"  OffsetInRange: {offset_ok}",
                                    f"  DataRangeInRange: {range_ok}",
                                ]
                            )

                        (debug_dir / "cft_entries_validation.txt").write_text(
                            "\n".join(debug_lines) + "\n",
                            encoding="utf-8",
                            errors="replace",
                        )
                    except Exception:
                        pass

                extract_entries: list[tuple[object, str]] = []
                total_expected_bytes = 0
                for e in entries:
                    if e.is_dir:
                        safe_rel = _sanitize_relpath(e.filename)
                        extract_entries.append((e, safe_rel or ""))
                        continue
                    if isinstance(e.filename, str) and e.filename.startswith("DU"):
                        continue
                    safe_rel = _sanitize_relpath(e.filename)
                    if safe_rel:
                        extract_entries.append((e, safe_rel))
                        if e.size_decompressed and e.size_decompressed > 0:
                            total_expected_bytes += e.size_decompressed
                    else:
                        extract_entries.append((e, ""))

                total_files = sum(1 for e, safe_rel in extract_entries if safe_rel and not e.is_dir)

                self.q.put(("pbar2_max", max(1, total_files)))
                self.q.put(("pbar1_max", max(1, total_expected_bytes)))
                self.q.put(("pbar1_val", 0))
                self.q.put(("log", "Extracting Files"))

                extracted = 0
                failed = 0
                total_written = 0
                progress_lock = threading.Lock()

                file_jobs: list[tuple[int, object, str, Path]] = []

                for i, (e, safe_rel) in enumerate(extract_entries):
                    if self.stop_event.is_set():
                        break

                    if e.is_dir:
                        if not safe_rel:
                            self.q.put(("log", f"- Skipping unsafe path: {e.filename!r}"))
                            continue
                        out_path = out_root / safe_rel
                        out_path.mkdir(parents=True, exist_ok=True)
                        continue

                    if not safe_rel:
                        self.q.put(("log", f"- Skipping unsafe path: {e.filename!r}"))
                        continue

                    out_path = out_root / safe_rel
                    file_jobs.append((i, e, safe_rel, out_path))

                max_workers = min(8, max(2, (os.cpu_count() or 2)))

                def extract_one(job: tuple[int, object, str, Path]):
                    index, entry, safe_relpath, out_path = job
                    if self.stop_event.is_set():
                        return ("stopped", safe_relpath, None)

                    self.q.put(("log", f"- Extracting: {safe_relpath}"))

                    last_written = 0

                    def progress_cb(written, expected):
                        nonlocal last_written, total_written
                        if expected and expected > 0:
                            delta = max(0, written - last_written)
                            if delta:
                                with progress_lock:
                                    total_written += delta
                                    current_total = total_written
                                last_written = written
                                self.q.put(("pbar1_val", min(current_total, total_expected_bytes)))

                    try:
                        with pak_path.open("rb") as worker_file:
                            worker_file.seek(entry.file_offset, os.SEEK_SET)
                            deflate_stream_to_file(
                                f=worker_file,
                                out_path=out_path,
                                expected_out=entry.size_decompressed if entry.size_decompressed > 0 else None,
                                progress_cb=progress_cb,
                                stop_flag=self.stop_event,
                                context_label=f"file#{index} off={entry.file_offset} size={entry.size_decompressed}",
                                debug_dir=debug_dir,
                                debug_meta={
                                    "filename": entry.filename,
                                    "safe_relpath": safe_relpath,
                                    "file_index": index,
                                    "file_offset": entry.file_offset,
                                    "compressed_size": entry.size_compressed,
                                    "decompressed_size": entry.size_decompressed,
                                    "compression_method": entry.compression_method,
                                    "flags": entry.flags,
                                    "crc32": f"0x{entry.crc32:08X}",
                                },
                            )
                        if last_written and total_expected_bytes:
                            with progress_lock:
                                current_total = total_written
                            self.q.put(("pbar1_val", min(current_total, total_expected_bytes)))
                        return ("ok", safe_relpath, None)
                    except Exception as file_ex:
                        if entry.size_decompressed and entry.size_decompressed > 0:
                            remaining = max(0, entry.size_decompressed - last_written)
                            if remaining:
                                with progress_lock:
                                    total_written += remaining
                                    current_total = total_written
                                self.q.put(("pbar1_val", min(current_total, total_expected_bytes)))
                        return ("fail", safe_relpath, file_ex)

                if file_jobs:
                    with ThreadPoolExecutor(max_workers=max_workers) as executor:
                        futures = {executor.submit(extract_one, job): job for job in file_jobs}
                        for future in as_completed(futures):
                            status, safe_rel, err = future.result()
                            if status == "ok":
                                extracted += 1
                                self.q.put(("pbar2_val", extracted + failed))
                            elif status == "fail":
                                failed += 1
                                self.q.put(("pbar2_val", extracted + failed))
                                job = futures[future]
                                _, entry, safe_relpath, _ = job
                                self.q.put(("log", f"  ! Failed: {safe_relpath}"))
                                self.q.put(("log", f"    Offset: {entry.file_offset}  ExpectedOut: {entry.size_decompressed}  Method: {entry.compression_method}"))
                                self.q.put(("log", f"    Error: {err}"))
                            elif status == "stopped":
                                break

                            if self.stop_event.is_set():
                                for pending in futures:
                                    pending.cancel()
                                break

                self.q.put(("log", ""))
                if self.stop_event.is_set():
                    self.q.put(("log", f"Stopped. ({extracted} files written, {failed} failed)"))
                else:
                    self.q.put(("log", f"Extraction Complete! ({extracted} files written, {failed} failed)"))
                if failed > 0:
                    self.q.put(("log", f"Debug dumps (first 2048 bytes + info) saved to: {debug_dir}"))

                self.q.put(("done", None))

        except Exception as ex:
            self.q.put(("error", str(ex)))

    def process_queue(self):
        start = time.perf_counter()
        processed = 0
        max_items = 200
        max_seconds = 0.03
        try:
            while processed < max_items and (time.perf_counter() - start) < max_seconds:
                msg, payload = self.q.get_nowait()
                processed += 1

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

        if not self.q.empty():
            self.after(10, self.process_queue)
        else:
            self.after(80, self.process_queue)
