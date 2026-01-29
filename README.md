# Angels-Online-PAK-Ripper

## Overview
This project provides a Tkinter GUI for extracting files from `.pak` archives. The codebase
is split into focused modules to make editing and development easier.

## Module layout
- `pak_ripper/app.py`: Application entrypoint and fatal error handling.
- `pak_ripper/gui.py`: Tkinter GUI and extraction workflow.
- `pak_ripper/cft.py`: Footer/CFT parsing and ZIP-like entry parsing.
- `pak_ripper/extract.py`: Deflate extraction helpers and recovery heuristics.
- `pak_ripper/debug_utils.py`: Debug dumping utilities.
- `pak_ripper/types.py`: Shared dataclasses.
- `pak_ripper_gui.py`: Thin compatibility entrypoint that launches the GUI.

## Running the GUI
Use either entrypoint:

```bash
python pak_ripper_gui.py
```

or

```bash
python -m pak_ripper
```
