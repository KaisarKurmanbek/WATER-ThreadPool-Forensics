# WATER — Judge Start Here

Documentation revision: 24 December 2026. This same guide accompanies both the
source submission and the RAM kit.

WATER is a read-only Volatility 3 extension that reconstructs Windows
user-mode Thread Pool Work, Timer, Wait and I/O objects from RAM, preserves
their recovery provenance, correlates callbacks with memory and modules,
checks structural integrity, exports an evidence graph and performs bounded
non-executing callback-flow analysis.

## What the controlled demo proves

```text
Exact Windows identity selected
        ↓
12 Thread Pool objects reconstructed
        ↓
4 controlled Critical rows: Work + Timer + Wait + I/O
        ↓
all four converge on one private dirty RWX callback page
        ↓
8/8 frozen outputs match their SHA-256 values
```

The four Critical rows share one callback; they are not four attacks.
The score is investigation triage, not a malware verdict. Callback bytes are
read but never executed.

## Required inputs

1. Extracted `WATER-1.0.0.zip`.
2. Python `3.9+` and Volatility 3 `2.28.2` (also tested on the referenced
   `2.28.3` development framework).
3. The separately supplied controlled RAM image:

```text
win10-19045-6456-demo-isolated-f-20261119T154412Z.raw
bytes:   6576668672
sha256:  92145a6efafa15081e2b82c5d86af0ec3e211942f2147089759f6d6b0189825f
```

If the sample is supplied as `.raw.zst`, decompress it first:

```bash
zstd -d win10-19045-6456-demo-isolated-f-20261119T154412Z.raw.zst
```

## Install (Linux/macOS, bash)

Start in the directory containing the ZIP. Keep the verified release untouched:
pip may add build metadata to its source directory. Use a separate installation
copy, environment and output directory. The README inside the final archive uses the same installation procedure.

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
```

## Symbol preparation

The first demo run downloads the exact kernel PDB from Microsoft over HTTPS and
converts it using installed Volatility. It verifies the PDB identity and full
canonical ISF content (excluding only converter producer metadata), then caches
it outside the release. Microsoft symbols are not included in the source ZIP.
See THIRD_PARTY_NOTICES.md. For offline use, set `WATER_KERNEL_ISF` to a lawfully
obtained matching `.json` or `.json.xz`; the same verification applies.

## Run the complete verified demo

```bash
export VOL_CMD="$RUN_DIR/venv/bin/vol"
export PYTHON_CMD="$RUN_DIR/venv/bin/python"
bash "$RELEASE_DIR/demo/run_demo.sh" \
  "$RELEASE_DIR" \
  /absolute/path/to/win10-19045-6456-demo-isolated-f-20261119T154412Z.raw \
  "$RUN_DIR/demo-output"
```

Expected final status:

```text
ProfileInfo: exact registered identity
Objects: 12
Critical: 4
Critical types: Work, Timer, Wait, Io
Expected outputs: 8/8 verified
demo-output/demo-result.json: PASS
```

## Six public commands

```bash
PLUGIN_DIR="$RELEASE_DIR/volatility3_plugins"
DUMP=/absolute/path/to/memory.raw

vol -p "$PLUGIN_DIR" -f "$DUMP" threadpool.ProfileInfo
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" threadpool.Summary
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" threadpool.Objects
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" threadpool.Integrity
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" threadpool.Graph
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" threadpool.CallbackFlow
```

Run `ProfileInfo` first. Unknown, mixed or ambiguous native identities stop
before private Thread Pool structures are parsed. A registered profile whose
ID begins with `adaptive-` has already completed WATER's evidence-gated
candidate → dump-scoped → registered workflow; it is not an unsafe fallback.

## Read next

The separately supplied WATER-Reviewer-Materials-2026.zip contains the current
white paper, analyst guides, compatibility matrix, adaptive workflow and
controlled case study. Start with its START-HERE.md. It is a documentation
companion; use WATER-1.0.0.zip for the verified demonstration above.

The same documentation is available in the private reviewer repository after
an invitation is accepted:
https://github.com/KaisarKurmanbek/WATER-ThreadPool-Forensics

No GitHub access is needed to run the demo using the supplied ZIPs.
