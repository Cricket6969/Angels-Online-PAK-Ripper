import os
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from pak_modules.pak_extract import extract_pak


# =========================
# GUI
# =========================


def script_output_dir() -> str:
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    return os.path.join(base, "Output")


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Angels Online PAK Extractor (PK/OD CFT)")
        self.geometry("900x560")

        self.mode = tk.StringVar(value="file")
        self._work_queue = queue.Queue()
        self._worker_thread = None
        self._run_event = threading.Event()
        self._stop_event = threading.Event()
        self.extract_button = None
        self.pause_button = None
        self.resume_button = None
        self.stop_button = None
        self._build_ui()
        self.after(100, self._process_queue)

    def _build_ui(self):
        pad = 10

        top = ttk.Frame(self)
        top.pack(fill="x", padx=pad, pady=(pad, 0))

        ttk.Label(top, text="Mode:").pack(side="left")
        ttk.Radiobutton(top, text="Single PAK", variable=self.mode, value="file").pack(side="left", padx=(8, 0))
        ttk.Radiobutton(top, text="Folder of PAKs", variable=self.mode, value="folder").pack(side="left", padx=(8, 0))

        mid = ttk.Frame(self)
        mid.pack(fill="x", padx=pad, pady=(pad, 0))

        self.path_entry = ttk.Entry(mid)
        self.path_entry.pack(side="left", fill="x", expand=True)

        ttk.Button(mid, text="Select…", command=self.select_path).pack(side="left", padx=(8, 0))
        self.extract_button = ttk.Button(mid, text="Extract", command=self.run_extract)
        self.extract_button.pack(side="left", padx=(8, 0))
        self.pause_button = ttk.Button(mid, text="Pause", command=self.pause_extract, state="disabled")
        self.pause_button.pack(side="left", padx=(8, 0))
        self.resume_button = ttk.Button(mid, text="Resume", command=self.resume_extract, state="disabled")
        self.resume_button.pack(side="left", padx=(8, 0))
        self.stop_button = ttk.Button(mid, text="Stop", command=self.stop_extract, state="disabled")
        self.stop_button.pack(side="left", padx=(8, 0))

        threading_row = ttk.Frame(self)
        threading_row.pack(fill="x", padx=pad, pady=(pad, 0))
        self.use_threads = tk.BooleanVar(value=True)
        self.thread_count = tk.StringVar()
        default_threads = max(1, (os.cpu_count() or 1) - 4)
        self.thread_count.set(str(default_threads))

        self.thread_toggle = ttk.Checkbutton(
            threading_row,
            text="Enable multithreading",
            variable=self.use_threads,
            command=self._toggle_thread_controls,
        )
        self.thread_toggle.pack(side="left")
        ttk.Label(threading_row, text="Threads:").pack(side="left", padx=(12, 4))
        self.thread_spin = ttk.Spinbox(
            threading_row,
            from_=1,
            to=max(1, os.cpu_count() or 1),
            textvariable=self.thread_count,
            width=6,
        )
        self.thread_spin.pack(side="left")
        self._toggle_thread_controls()

        prog = ttk.Frame(self)
        prog.pack(fill="x", padx=pad, pady=(pad, 0))
        self.progress = ttk.Progressbar(prog, mode="determinate")
        self.progress.pack(side="left", fill="x", expand=True)

        prog_row = ttk.Frame(self)
        prog_row.pack(fill="x", padx=pad, pady=(6, 0))
        ttk.Label(prog_row, text="Current file:").pack(side="left")
        self.prog_label = ttk.Label(prog_row, text="")
        self.prog_label.pack(side="left", padx=(6, 0), fill="x", expand=True)

        ttk.Label(self, text="Log:").pack(anchor="w", padx=pad, pady=(pad, 0))

        self.log = tk.Text(self, height=22, wrap="word")
        self.log.pack(fill="both", expand=True, padx=pad, pady=(0, pad))
        self.log.configure(state="disabled")

        out_dir = script_output_dir()
        ttk.Label(self, text=f"Output folder (auto): {out_dir}").pack(anchor="w", padx=pad, pady=(0, pad))

    def _append_log(self, msg: str):
        self.log.configure(state="normal")
        self.log.insert("end", msg + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")
        self.update_idletasks()

    def select_path(self):
        if self.mode.get() == "file":
            path = filedialog.askopenfilename(
                title="Select .PAK file",
                filetypes=[("PAK files", "*.pak"), ("All files", "*.*")]
            )
        else:
            path = filedialog.askdirectory(title="Select folder containing .PAK files")
        if path:
            self.path_entry.delete(0, "end")
            self.path_entry.insert(0, path)

    def _progress_cb(self, done: int, total: int, pak_name: str, inner_name: str):
        self._work_queue.put(("progress", done, total, pak_name, inner_name))

    def _enqueue_log(self, msg: str):
        self._work_queue.put(("log", msg))

    def _process_queue(self):
        while True:
            try:
                item = self._work_queue.get_nowait()
            except queue.Empty:
                break
            kind = item[0]
            if kind == "log":
                self._append_log(item[1])
            elif kind == "progress":
                _, done, total, pak_name, inner_name = item
                self.progress["maximum"] = max(1, total)
                self.progress["value"] = done
                short_inner = inner_name if len(inner_name) <= 60 else ("..." + inner_name[-57:])
                self.prog_label.config(text=f"{pak_name}: {done}/{total}  {short_inner}")
            elif kind == "done":
                self.prog_label.config(text="Done")
                self.progress["value"] = 0
                self._set_run_state(running=False, paused=False)
            elif kind == "error":
                self._set_run_state(running=False, paused=False)
                messagebox.showerror("Error", item[1])
            elif kind == "info":
                self._set_run_state(running=False, paused=False)
                messagebox.showinfo("Info", item[1])
            elif kind == "stopped":
                self.prog_label.config(text="Stopped")
                self.progress["value"] = 0
                self._set_run_state(running=False, paused=False)
        self.after(100, self._process_queue)

    def _set_run_state(self, running: bool, paused: bool):
        if self.extract_button:
            self.extract_button.config(state="disabled" if running else "normal")
        if self.pause_button:
            self.pause_button.config(state="normal" if running and not paused else "disabled")
        if self.resume_button:
            self.resume_button.config(state="normal" if running and paused else "disabled")
        if self.stop_button:
            self.stop_button.config(state="normal" if running else "disabled")

    def _toggle_thread_controls(self):
        state = "normal" if self.use_threads.get() else "disabled"
        if self.thread_spin:
            self.thread_spin.config(state=state)

    def _get_thread_count(self) -> int:
        if not self.use_threads.get():
            return 1
        try:
            value = int(self.thread_count.get())
        except ValueError:
            value = max(1, (os.cpu_count() or 1) - 4)
            self.thread_count.set(str(value))
        return max(1, value)

    def pause_extract(self):
        if self._worker_thread and self._worker_thread.is_alive():
            self._run_event.clear()
            self._set_run_state(running=True, paused=True)
            self._append_log("[INFO] Paused extraction.")

    def resume_extract(self):
        if self._worker_thread and self._worker_thread.is_alive():
            self._run_event.set()
            self._set_run_state(running=True, paused=False)
            self._append_log("[INFO] Resumed extraction.")

    def stop_extract(self):
        if self._worker_thread and self._worker_thread.is_alive():
            self._stop_event.set()
            self._run_event.set()
            if self.stop_button:
                self.stop_button.config(state="disabled")
            self._append_log("[INFO] Stop requested.")

    def run_extract(self):
        path = self.path_entry.get().strip()
        if not path:
            messagebox.showerror("No input", "Please select a file or folder.")
            return
        if not os.path.exists(path):
            messagebox.showerror("Not found", "That path does not exist.")
            return

        out_base = script_output_dir()
        os.makedirs(out_base, exist_ok=True)

        self.progress["value"] = 0
        self.prog_label.config(text="")
        self._stop_event.clear()
        self._run_event.set()
        self._set_run_state(running=True, paused=False)

        def worker():
            try:
                self._enqueue_log("========================================")
                self._enqueue_log(f"Output: {out_base}")
                threads = self._get_thread_count()
                self._enqueue_log(f"[INFO] Threads: {threads}")
                if self.mode.get() == "file":
                    self._enqueue_log(f"[START] {path}")
                    rep = extract_pak(
                        path,
                        out_base,
                        progress_cb=self._progress_cb,
                        log_cb=self._enqueue_log,
                        threads=threads,
                        run_event=self._run_event,
                        stop_event=self._stop_event,
                    )
                    if rep.get("stopped"):
                        self._enqueue_log("[STOPPED] Extraction halted by user.")
                    else:
                        self._enqueue_log(
                            f"[DONE] entries={rep['entries']} ok={rep['ok']} failed={rep['failed']}"
                        )
                        self._enqueue_log(f"       output: {rep['output']}")
                else:
                    pak_files = [
                        os.path.join(path, n) for n in sorted(os.listdir(path))
                        if n.lower().endswith(".pak")
                    ]
                    if not pak_files:
                        self._work_queue.put(("info", "No .pak files found in that folder."))
                        return

                    self._enqueue_log(f"[START] Folder: {path}")
                    self._enqueue_log(f"[INFO] Found {len(pak_files)} PAK(s).")

                    for idx, pak in enumerate(pak_files, start=1):
                        if self._stop_event.is_set():
                            break
                        self._enqueue_log("")
                        self._enqueue_log(f"[PAK {idx}/{len(pak_files)}] {pak}")
                        rep = extract_pak(
                            pak,
                            out_base,
                            progress_cb=self._progress_cb,
                            log_cb=self._enqueue_log,
                            threads=threads,
                            run_event=self._run_event,
                            stop_event=self._stop_event,
                        )
                        if rep.get("stopped"):
                            self._enqueue_log("[STOPPED] Extraction halted by user.")
                        else:
                            self._enqueue_log(
                                f"[DONE] entries={rep['entries']} ok={rep['ok']} failed={rep['failed']}"
                            )
                            self._enqueue_log(f"       output: {rep['output']}")
                        if rep.get("stopped"):
                            break
                if self._stop_event.is_set():
                    self._work_queue.put(("stopped",))
                else:
                    self._work_queue.put(("done",))
            except Exception as e:
                self._work_queue.put(("error", f"{type(e).__name__}: {e}"))

        self._worker_thread = threading.Thread(target=worker, daemon=True)
        self._worker_thread.start()
