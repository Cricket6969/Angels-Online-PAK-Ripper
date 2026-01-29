import os
import threading
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed

from pak_modules.pak_cft import SIG_CEN_OD, SIG_CEN_PK, decompress_cft, parse_central_directory
from pak_modules.pak_footer import decipher_footer_bytes, parse_footer, read_last_22_bytes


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


def _wait_if_paused(run_event: threading.Event | None, stop_event: threading.Event | None) -> bool:
    if not run_event:
        return False
    while not run_event.is_set():
        if stop_event and stop_event.is_set():
            return True
        run_event.wait(0.1)
    return False


def _extract_entry_worker(
    pak_path: str,
    entry: dict,
    cft_sig: bytes,
    out_root: str,
    run_event: threading.Event | None,
    stop_event: threading.Event | None,
) -> tuple[str, bool, str]:
    if stop_event and stop_event.is_set():
        return entry["name"], False, "stopped"
    if _wait_if_paused(run_event, stop_event):
        return entry["name"], False, "stopped"
    with open(pak_path, "rb") as f:
        ok, msg = extract_one_entry(f, entry, cft_sig, out_root)
    return entry["name"], ok, msg


def extract_pak(
    pak_path: str,
    output_base: str,
    progress_cb=None,
    log_cb=None,
    threads: int = 1,
    run_event: threading.Event | None = None,
    stop_event: threading.Event | None = None,
) -> dict:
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
    stopped = False

    if log_cb:
        sig_txt = "PK0102" if cft_info["sig"] == SIG_CEN_PK else "OD0102"
        log_cb(f"[INFO] {pak_name}: CFT entries={total}, sig={sig_txt}, BeginCFT={footer['begin_cft']}")

    threads = max(1, int(threads or 1))

    if threads == 1 or total <= 1:
        with open(pak_path, "rb") as f:
            for i, e in enumerate(entries, start=1):
                if stop_event and stop_event.is_set():
                    stopped = True
                    break
                if _wait_if_paused(run_event, stop_event):
                    stopped = True
                    break
                if progress_cb:
                    progress_cb(i, total, pak_name, e["name"])

                ok, msg = extract_one_entry(f, e, cft_info["sig"], out_root)
                if ok:
                    ok_count += 1
                else:
                    fail_count += 1
                    if log_cb:
                        log_cb(f"[FAIL] {pak_name}: {e['name']} -> {msg}")
    else:
        completed = 0
        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = [
                executor.submit(
                    _extract_entry_worker,
                    pak_path,
                    e,
                    cft_info["sig"],
                    out_root,
                    run_event,
                    stop_event,
                )
                for e in entries
            ]
            for future in as_completed(futures):
                name, ok, msg = future.result()
                completed += 1
                if stop_event and stop_event.is_set():
                    stopped = True
                    for pending in futures:
                        pending.cancel()
                    break
                if progress_cb:
                    progress_cb(completed, total, pak_name, name)
                if ok:
                    ok_count += 1
                else:
                    fail_count += 1
                    if log_cb and msg != "stopped":
                        log_cb(f"[FAIL] {pak_name}: {name} -> {msg}")

    return {
        "pak": pak_path,
        "output": out_root,
        "entries": total,
        "ok": ok_count,
        "failed": fail_count,
        "footer": footer,
        "stopped": stopped,
    }
