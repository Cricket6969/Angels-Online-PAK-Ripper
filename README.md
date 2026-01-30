# Angels Online PAK Ripper

A small GUI tool for extracting **Angels Online** `.pak` archives that use PK/OD CFT footers. It reads the footer, parses the central directory table, and extracts entries to disk with optional multithreaded processing.

## Features
- Extract a single `.pak` file or a folder of `.pak` files.
- Auto-creates an `Output/` directory at the project root.
- Progress tracking, logs, and pause/resume/stop controls.
- Optional multithreading to speed up extraction.

## Requirements
- Python 3.10+ (tested with standard library only).
- Tkinter (usually included with Python on Windows/macOS; on Linux you may need a `python3-tk` package).

## Quick start
```bash
python "PAK Ripper.py"
```

## Output location
Extracted files are written to:
```
<repo-root>/Output/<pak-name>/
```

## Project layout
```
.
├── PAK Ripper.py          # App entry point
├── pak_modules/           # Core extraction modules and GUI
└── Output/                # Created at runtime
```

## Notes
- If a file fails to decompress, a `.raw` file is written for inspection.
- Folder mode processes all `.pak` files in the selected directory.

For step-by-step usage, see [USER_INSTRUCTIONS.md](USER_INSTRUCTIONS.md).
