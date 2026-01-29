import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from pak_modules.pak_extract import extract_pak


# =========================
# GUI
# =========================


def script_output_dir() -> str:
    base = os.path.dirname(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
    return os.path.join(base, "Output")


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Angels Online PAK Extractor (PK/OD CFT)")
        self.geometry("900x560")

        self.mode = tk.StringVar(value="file")
        self._build_ui()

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
        ttk.Button(mid, text="Extract", command=self.run_extract).pack(side="left", padx=(8, 0))

        prog = ttk.Frame(self)
        prog.pack(fill="x", padx=pad, pady=(pad, 0))
        self.progress = ttk.Progressbar(prog, mode="determinate")
        self.progress.pack(side="left", fill="x", expand=True)
        self.prog_label = ttk.Label(prog, text="")
        self.prog_label.pack(side="left", padx=(10, 0))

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
        self.progress["maximum"] = max(1, total)
        self.progress["value"] = done
        short_inner = inner_name if len(inner_name) <= 60 else ("..." + inner_name[-57:])
        self.prog_label.config(text=f"{pak_name}: {done}/{total}  {short_inner}")
        self.update_idletasks()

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

        self._append_log("========================================")
        self._append_log(f"Output: {out_base}")

        try:
            if self.mode.get() == "file":
                self._append_log(f"[START] {path}")
                rep = extract_pak(path, out_base, progress_cb=self._progress_cb, log_cb=self._append_log)
                self._append_log(f"[DONE] entries={rep['entries']} ok={rep['ok']} failed={rep['failed']}")
                self._append_log(f"       output: {rep['output']}")
                self.prog_label.config(text="Done")
            else:
                pak_files = [
                    os.path.join(path, n) for n in sorted(os.listdir(path))
                    if n.lower().endswith(".pak")
                ]
                if not pak_files:
                    messagebox.showinfo("No PAKs", "No .pak files found in that folder.")
                    return

                self._append_log(f"[START] Folder: {path}")
                self._append_log(f"[INFO] Found {len(pak_files)} PAK(s).")

                for idx, pak in enumerate(pak_files, start=1):
                    self._append_log("")
                    self._append_log(f"[PAK {idx}/{len(pak_files)}] {pak}")
                    rep = extract_pak(pak, out_base, progress_cb=self._progress_cb, log_cb=self._append_log)
                    self._append_log(f"[DONE] entries={rep['entries']} ok={rep['ok']} failed={rep['failed']}")
                    self._append_log(f"       output: {rep['output']}")

                self.prog_label.config(text="Done")

        except Exception as e:
            messagebox.showerror("Error", f"{type(e).__name__}: {e}")
