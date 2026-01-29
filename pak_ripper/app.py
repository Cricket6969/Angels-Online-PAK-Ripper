from __future__ import annotations

from pathlib import Path
import sys
import traceback
from tkinter import messagebox

from .gui import PakRipperGUI


def _fatal_dialog(title: str, err: BaseException):
    msg = "".join(traceback.format_exception(type(err), err, err.__traceback__))
    try:
        # write crash log next to script
        script_dir = Path(__file__).resolve().parent.parent
        log_path = script_dir / "pak_ripper_crash.log"
        log_path.write_text(msg, encoding="utf-8", errors="replace")
    except Exception:
        pass
    try:
        messagebox.showerror(title, msg)
    except Exception:
        # fallback to console
        print(msg, file=sys.stderr)


def main() -> None:
    try:
        PakRipperGUI().mainloop()
    except Exception as e:
        _fatal_dialog("PakRipper crash", e)
        raise
