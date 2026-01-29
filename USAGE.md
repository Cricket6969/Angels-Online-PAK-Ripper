# Usage Guide

## Launch the App
```bash
python "PAK Ripper.py"
```

### Windows executable
If you downloaded a release asset, unzip `PAK-Ripper-windows.zip` and run `PAK-Ripper.exe`.

## Extract a Single PAK
1. Select **Single PAK**.
2. Click **Select…** and choose a `.pak` file.
3. Click **Extract**.

## Extract a Folder of PAKs
1. Select **Folder of PAKs**.
2. Click **Select…** and choose a folder containing `.pak` files.
3. Click **Extract**.

## Multithreading
- Toggle **Enable multithreading** to use multiple threads.
- Adjust the **Threads** value to control concurrency.

## Pause, Resume, and Stop
- **Pause** halts the extraction between entries.
- **Resume** continues after a pause.
- **Stop** ends the extraction early. The log will report that extraction was stopped.

## Output Location
- Output is written to an `Output/` folder in the project root.
