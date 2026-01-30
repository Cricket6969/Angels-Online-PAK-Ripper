# User Instructions

## Launching the app
1. Install Python 3.10+.
2. Open a terminal in the project folder.
3. Run:
   ```bash
   python "PAK Ripper.py"
   ```

## Extract a single PAK
1. Select **Single PAK**.
2. Click **Select…** and choose a `.pak` file.
3. Click **Extract**.
4. Watch the progress bar and log output.

## Extract a folder of PAKs
1. Select **Folder of PAKs**.
2. Click **Select…** and choose a folder containing `.pak` files.
3. Click **Extract** to process the folder sequentially.

## Output location
Extracted files are written to:
```
<repo-root>/Output/<pak-name>/
```
The app displays the output path at the bottom of the window and also prints it in the log.

## Multithreading controls
- **Enable multithreading**: Speeds up extraction by running entry processing in parallel.
- **Threads**: The number of worker threads (defaults to CPU count minus 4, minimum 1).

## Pause, resume, and stop
- **Pause**: Temporarily halts extraction. The current worker threads pause between entries.
- **Resume**: Continues extraction after a pause.
- **Stop**: Stops the current extraction. Partial output remains on disk.

## Troubleshooting
- **Tkinter missing** (Linux): Install the `python3-tk` package for your distribution.
- **No .pak files found**: Ensure the selected folder contains `.pak` files and the extension is correct.
- **Failed decompression**: The tool writes a `.raw` file next to the intended output for inspection.
