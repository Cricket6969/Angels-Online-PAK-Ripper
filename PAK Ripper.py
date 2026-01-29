import os
import struct
import zlib
import tkinter as tk
from tkinter import filedialog, messagebox, ttk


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
        "tail_gap_to_eof": gap
    }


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
        if cft[off:off+4] != sig:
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

        name_bytes = cft[off+46:off+46+nlen]
        name = guess_text(name_bytes).replace("\\", "/")

        entries.append({
            "name": name,
            "gp_flag": gp_flag,
            "method": method,
            "crc32": crc32,
            "csize": csize,
            "usize": usize,
            "local_off": lhoff
        })

        off += total

    return {
        "sig": sig,
        "entries": entries,
        "parsed_entries": len(entries),
        "ended_at": off,
        "cft_size": len(cft)
    }


# =========================
# Local entry extraction
# =========================

def safe_join(base: str, rel: str) -> str:
    rel = rel.lstrip("/").replace("..", "")
    full = os.path.normpath(os.path.join(base, rel))
    base_norm = os.path.normpath(base)
    if not full.startswith(base_norm):
        raise ValueError("Path traversal attempt detected.")
    return full

def try_decompress_payload(comp: bytes, usize: int) -> tuple[bool, bytes, str]:
    """
    Try several common variants:
    - raw deflate (wbits=-15)
    - zlib-wrapped (wbits=+15)
    - with small header skips (0,2,4,6,8,10,12,16)
    If usize is known (>0), prefer outputs that match it.
    """
    skips = [0, 2, 4, 6, 8, 10, 12, 16]
    modes = [("raw_deflate", -15), ("zlib_wrapped", 15)]

    best = (False, b"", "no_success")

    for sk in skips:
        if sk >= len(comp):
            continue
        chunk = comp[sk:]

        for name, wbits in modes:
            try:
                out = zlib.decompress(chunk, wbits=wbits)
                if usize > 0 and len(out) == usize:
                    return True, out, f"{name}+skip{sk} (size match)"
                # keep a non-empty fallback
                if out and (not best[0] or len(out) > len(best[1])):
                    best = (True, out, f"{name}+skip{sk}")
            except Exception:
                pass

    return best


def extract_one_entry(f, entry: dict, cft_sig: bytes, out_root: str) -> tuple[bool, str]:
    """
    NEW behavior:
    - Do NOT require ZIP local header signatures.
    - Treat entry['local_off'] as the start of the compressed payload.
    - Read entry['csize'] bytes and decompress based on entry['method'].
    """
    name = entry["name"]

    # Directory?
    if name.endswith("/"):
        os.makedirs(safe_join(out_root, name), exist_ok=True)
        return True, "dir"

    out_path = safe_join(out_root, name)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    # Seek directly to payload offset (no local header assumption)
    f.seek(entry["local_off"], os.SEEK_SET)

    csize = entry["csize"]
    method = entry["method"]
    usize = entry["usize"]

    # Sanity
    if csize < 0 or csize > 2_000_000_000:
        return False, f"implausible csize={csize}"
    if entry["local_off"] < 0:
        return False, "negative local_off"

    # Read compressed payload
    comp_data = f.read(csize)
    if len(comp_data) != csize:
        return False, "short compressed payload read"

    if method == 0:
        # stored
        with open(out_path, "wb") as out:
            out.write(comp_data)
        return True, "stored(no-localhdr)"

    if method == 8:
        ok, dec, how = try_decompress_payload(comp_data, usize)
        if not ok or not dec:
            # write raw for inspection
            with open(out_path + ".raw", "wb") as out:
                out.write(comp_data)
            return False, "deflate failed (wrote .raw)"
        with open(out_path, "wb") as out:
            out.write(dec)
        return True, f"deflated({how})"

    # Unknown compression: dump raw
    with open(out_path + ".raw", "wb") as out:
        out.write(comp_data)
    return False, f"unknown method {method} (wrote .raw)"



def extract_pak(pak_path: str, output_base: str, progress_cb=None, log_cb=None) -> dict:
    pak_name = os.path.splitext(os.path.basename(pak_path))[0]
    out_root = os.path.join(output_base, pak_name)
    os.makedirs(out_root, exist_ok=True)

    file_size = os.path.getsize(pak_path)

    raw22 = read_last_22_bytes(pak_path)
    decoded22 = decipher_footer_bytes(raw22)
    footer = parse_footer(decoded22, file_size)

    if footer["signature_hex"] != "4F440506":
        # Not necessarily fatal, but unexpected
        if log_cb:
            log_cb(f"[WARN] {pak_name}: unexpected footer signature {footer['signature_hex']}")

    cft = decompress_cft(pak_path, footer)
    cft_info = parse_central_directory(cft)

    entries = cft_info["entries"]
    total = len(entries)

    ok_count = 0
    fail_count = 0

    if log_cb:
        sig_txt = "PK0102" if cft_info["sig"] == SIG_CEN_PK else "OD0102"
        log_cb(f"[INFO] {pak_name}: CFT entries={total}, sig={sig_txt}, BeginCFT={footer['begin_cft']}")

    with open(pak_path, "rb") as f:
        for i, e in enumerate(entries, start=1):
            if progress_cb:
                progress_cb(i, total, pak_name, e["name"])

            ok, msg = extract_one_entry(f, e, cft_info["sig"], out_root)
            if ok:
                ok_count += 1
            else:
                fail_count += 1
                if log_cb:
                    log_cb(f"[FAIL] {pak_name}: {e['name']} -> {msg}")

    return {
        "pak": pak_path,
        "output": out_root,
        "entries": total,
        "ok": ok_count,
        "failed": fail_count,
        "footer": footer
    }


# =========================
# GUI
# =========================

def script_output_dir() -> str:
    base = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, "extracted")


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


def main():
    App().mainloop()


if __name__ == "__main__":
    main()
