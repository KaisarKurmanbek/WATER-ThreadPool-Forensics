# WATER 1.0.0

WATER stands for Windows Asynchronous Thread-Pool Evidence Reconstruction. It
is a read-only Volatility 3 extension that
reconstructs user-mode Windows Thread Pool objects from RAM and correlates
their callbacks, integrity observations, relationships, and bounded callback
entry flow.

The technical command namespace remains `threadpool.*`. The internal Python
package names `threadpool_inspector` and `threadpool_inspector_v09` are retained
for compatibility with the frozen validation corpus; they are implementation
identifiers, not the public project name.

## Requirements

- Python 3.9 or newer (tested on 3.9.6 and 3.12.3)
- Volatility 3 2.28.2 (also tested against the 2.28.3 development framework)
- Capstone 5 is recommended for richer callback decoding

Start in the directory containing `WATER-1.0.0.zip`. Keep the verified copy
untouched: pip may add build metadata. Use separate installation and verification
copies, with the virtual environment and outputs outside the release.

```bash
export PYTHONDONTWRITEBYTECODE=1
ZIP="$(pwd)/WATER-1.0.0.zip"
RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/water-review.XXXXXX")"
unzip -q "$ZIP" -d "$RUN_DIR/install"
unzip -q "$ZIP" -d "$RUN_DIR/verified"
RELEASE_DIR="$RUN_DIR/verified/WATER-1.0.0"
python3 -m venv "$RUN_DIR/venv"
. "$RUN_DIR/venv/bin/activate"
python -m pip install -U pip
python -m pip install -r "$RUN_DIR/install/WATER-1.0.0/requirements.txt"
python -m pip install --no-deps "$RUN_DIR/install/WATER-1.0.0[callback]"
PLUGIN_DIR="$RELEASE_DIR/volatility3_plugins"
DUMP=/absolute/path/to/memory.raw
vol -p "$PLUGIN_DIR" -f "$DUMP" threadpool.ProfileInfo
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" threadpool.Summary
```

After `ProfileInfo` reports `Supported`, the detailed commands are:

- `threadpool.Objects`
- `threadpool.Integrity`
- `threadpool.Graph`
- `threadpool.CallbackFlow`

`Summary` is triage, not a malware verdict. `Graph` is a memory-snapshot
relationship graph, not a historical timeline. CallbackFlow decodes bounded
bytes and never executes captured code.

See `docs/QUICKSTART.md`, `docs/USER_GUIDE.md`, `docs/COMPATIBILITY.md`, and
`docs/LIMITATIONS.md` before using findings in a forensic conclusion.

## Reproduce the controlled contest demo

The archive includes `demo/run_demo.sh`, frozen expected outputs, a
hash-bound manifest and `demo/prepare_symbols.py`. Microsoft symbols are
obtained separately from the official symbol server using the installed
Volatility converter; an Internet connection is needed on the first run.
The resulting ISF is validated against its exact identity and full canonical
content digest, then cached outside the release. Converter producer metadata
is the only excluded field. See `THIRD_PARTY_NOTICES.md` for applicable terms.
For offline use, set `WATER_KERNEL_ISF` to a lawfully obtained matching
`.json` or `.json.xz`; the same content verification applies.

With the separately supplied, decompressed RAM sample, run:

```bash
export VOL_CMD="$RUN_DIR/venv/bin/vol"
export PYTHON_CMD="$RUN_DIR/venv/bin/python"
bash "$RELEASE_DIR/demo/run_demo.sh" \
  "$RELEASE_DIR" \
  /absolute/path/to/win10-19045-6456-demo-isolated-f-20261119T154412Z.raw \
  "$RUN_DIR/demo-output"
```

The runner first verifies the complete release checksum closure and the
6.1-GiB sample SHA-256. It then generates the sample-specific Volatility layer
configuration, runs all six WATER commands, and accepts the result only when
all eight outputs match the frozen evidence, including 12 objects and four
Critical controls.

## License and contribution

WATER-authored material is licensed under the Volatility Software License 1.0;
see `LICENSE`, `NOTICE` and `THIRD_PARTY_NOTICES.md`. Copyright (c) 2026
Kurmanbek Kaisar Asyluly. Dependencies retain their upstream licenses.
Microsoft symbols and the RAM sample are not part of this source ZIP.

Source availability under VSL and the Foundation ICLA are separate obligations.
Publish the complete corresponding source before or together with external
release. An ICLA signature or receipt is not asserted by technical test results.
