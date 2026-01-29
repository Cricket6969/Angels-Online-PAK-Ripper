# Angels Online PAK Ripper

A Tkinter-based tool for extracting Angels Online `.pak` archives (PK/OD CFT).

## Features
- Extract a single `.pak` file or an entire folder of `.pak` files.
- Optional multithreaded extraction for faster processing.
- Progress and log output for each extracted entry.
- Pause, resume, or stop long-running extractions from the UI.

## Requirements
- Python 3.10+ (Tkinter included with standard Python installs).

## Quick Start
```bash
python "PAK Ripper.py"
```

For detailed usage steps, see [USAGE.md](USAGE.md).

## Build a Windows .exe
```bash
python -m pip install -r requirements-build.txt
pyinstaller --noconsole --onefile --name "PAK-Ripper" --collect-submodules pak_modules "PAK Ripper.py"
```

The executable will be created at `dist/PAK-Ripper.exe`.

## Release
Tag a release with `v*` (for example, `v1.0.0`). The GitHub Actions workflow will build the Windows executable and attach `PAK-Ripper-windows.zip` to the release.
