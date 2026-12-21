# WATER 1.0 Quick Start

This guide runs the current source-tree implementation against an acquired
Windows memory image. It is intentionally strict: an unregistered Windows
identity is rejected before Thread Pool objects are parsed.

The public `threadpool.*` commands are thin, version-free entry points over the
evidence-backed v0.11 analysis runtime. They add no parsing or scoring logic.

## What you get

The tool provides four complementary analysis views, one compact summary, and
one read-only identity diagnostic:

| View | Primary question |
|---|---|
| `Objects` | Which `TP_WORK`, `TP_TIMER`, `TP_WAIT`, and `TP_IO` objects are present, and where do their callbacks point? |
| `Integrity` | Are object ownership, discovery roots, and completion chains structurally consistent? |
| `Graph` | Which process, pool, object, file, completion port, packet, and callback relationships are visible in RAM? |
| `CallbackFlow` | What instructions are visible in the bounded callback prefix, and where do unambiguous entry transfers lead? |
| `Summary` | How many objects and prioritized findings were recovered, and what should be reviewed first? |

Run `threadpool.ProfileInfo` before the four views. It reports the exact
registered profile selected from the image, the observed native `ntdll.dll`
identity, and the process source used for selection. It deliberately performs
no Thread Pool object parsing.

`RiskLevel` is a triage aid, not a malware verdict.

## Supported scope

The ordinary runtime accepts nine registered Windows x64 identities:

- Windows 10 Pro 22H2 `19045.2965` and `19045.6456`;
- Windows 11 client `26100.9711`;
- Windows 11 Enterprise LTSC 2024 build `26100`, exact retained identity;
- Windows 11 Pro `26200.9974` and `26300.9974`;
- Windows Server 2022 build `20348`, exact retained identity;
- Windows Server 2025 release build `26100`, exact retained identity;
- Windows Server 2025 `26100.33822`, separate no-public-PDB identity.

Compatibility requires the registered kernel build/product scope and complete
native `ntdll.dll` PE/RSDS identity. A marketing name or build number alone is
not sufficient.

## 1. Prepare an isolated environment

Complete [Getting started](../GETTING_STARTED.md) first. The release README
defines `RUN_DIR` and `RELEASE_DIR`; continue in that shell using the tested framework:

```bash
# First follow the repository GETTING_STARTED.md / release README.
# Use the prepared environment and preserve the verified extraction.
. "$RUN_DIR/venv/bin/activate"
```

`capstone` is recommended for richer callback decoding. If it is unavailable,
`CallbackFlow` falls back to a conservative bounded x64 entry decoder.

Define paths without modifying the evidence image:

```bash
PROJECT="$RELEASE_DIR"
DUMP="/cases/case-001/memory.raw"
RESULTS="/cases/case-001/threadpool-results"
PLUGIN_DIR="$PROJECT/volatility3_plugins"

mkdir -p "$RESULTS"
export PYTHONDONTWRITEBYTECODE=1
```

Record the image and tool identity:

```bash
sha256sum "$DUMP" > "$RESULTS/memory.sha256"
python -c 'from volatility3.framework import constants; print(constants.PACKAGE_VERSION)' \
  > "$RESULTS/volatility-version.txt"
```

On macOS, use `shasum -a 256` instead of `sha256sum`.

## 2. Verify that Volatility can model the image

```bash
vol -f "$DUMP" windows.info
vol -f "$DUMP" windows.pslist
vol -f "$DUMP" windows.psscan
```

Resolve kernel-layer or symbol failures before running WATER.
The plugin does not replace Volatility's Windows layer construction.

### Verify the exact WATER identity

```bash
vol \
  -r json \
  -p "$PLUGIN_DIR" \
  -f "$DUMP" \
  threadpool.ProfileInfo \
  > "$RESULTS/profile-info.json"
```

Continue only when the single row reports `Status: Supported` and a concrete
`ProfileID`. `Explanation` describes the decision in plain language and
`RecommendedAction` states the safe next step. `ProfileInfo` is diagnostic
only: it does not enumerate, score, or decode any Thread Pool object.

For a one-row first-pass summary after `ProfileInfo` succeeds:

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Summary --min-risk info \
  > "$RESULTS/summary.json"
```

`Summary` parses the same exact object stream as `Objects` and only aggregates
its counts. `RiskFloor` and `LowConfidenceIncluded` make the active filters
explicit. It does not replace the detailed evidence rows.

## 3. Run the full object inventory

```bash
vol \
  -r json \
  -p "$PLUGIN_DIR" \
  -f "$DUMP" \
  threadpool.Objects \
  --min-risk info \
  > "$RESULTS/objects-all.json"
```

This is the authoritative first pass. It retains benign and low-risk context
needed to understand the suspicious rows.

For a rapid High/Critical triage pass:

```bash
vol \
  -r json \
  -p "$PLUGIN_DIR" \
  -f "$DUMP" \
  threadpool.Objects \
  --min-risk high \
  > "$RESULTS/objects-high-critical.json"
```

Risk thresholds are deterministic:

| Score | Level |
|---:|---|
| 0 | Info |
| 1–29 | Low |
| 30–59 | Medium |
| 60–84 | High |
| 85–100 | Critical |

Prioritize combinations such as:

- private executable callback memory;
- writable and executable callback memory;
- dirty executable callback pages;
- callbacks outside loaded modules;
- alternate-root objects absent from `PoolObjectList`;
- incomplete or contradictory completion chains;
- an entry trampoline into another private executable region.

## 4. Investigate one process

After identifying a process of interest, set its PID:

```bash
PID=4240
```

### Objects

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Objects \
  --pid "$PID" --min-risk info \
  > "$RESULTS/$PID-objects.json"
```

### Integrity

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Integrity \
  --pid "$PID" --min-risk info \
  > "$RESULTS/$PID-integrity.json"
```

Use `--min-risk info` for Integrity. A structurally important finding can be
attached to an object whose callback risk alone is not High.

### Graph

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Graph \
  --pid "$PID" --min-risk info \
  > "$RESULTS/$PID-graph.json"
```

The graph describes relationships visible in the snapshot. It does not claim
historical creator attribution, exact creation time, callback intent, or a
specific future worker thread.

### CallbackFlow

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.CallbackFlow \
  --pid "$PID" --min-risk info \
  > "$RESULTS/$PID-callback-flow.json"
```

`CallbackFlow` never executes the captured callback. It decodes a bounded
prefix and follows at most two unambiguous entry transfers while reporting the
target module, VAD, backing file, and leaf-PTE NX evidence.

## 5. Export a visual evidence graph

Convert the detailed Objects JSON to GraphML:

```bash
python -m threadpool_inspector_v09.tools.export_threadpool_graph \
  "$RESULTS/$PID-objects.json" \
  --format graphml \
  --output "$RESULTS/$PID-threadpool.graphml"
```

Or produce Mermaid text:

```bash
python -m threadpool_inspector_v09.tools.export_threadpool_graph \
  "$RESULTS/$PID-objects.json" \
  --format mermaid \
  --output "$RESULTS/$PID-threadpool.mmd"
```

## 6. Correlate the finding

WATER should be combined with standard evidence sources:

```bash
vol -f "$DUMP" windows.malfind --pid "$PID"
vol -f "$DUMP" windows.vadinfo --pid "$PID"
vol -f "$DUMP" windows.dlllist --pid "$PID"
vol -f "$DUMP" windows.handles --pid "$PID"
vol -f "$DUMP" windows.threads --pid "$PID"
vol -f "$DUMP" windows.netscan
```

The defensible conclusion is a description of observed structures and memory
properties, not an automatic malware attribution.

## Unsupported identities

The ordinary entry point does not silently switch to an inferred layout:

```text
registered identity → normal analysis
unknown identity    → fail closed before object parsing
```

Adaptive analysis is a separate research workflow requiring a candidate
profile, RAM consensus, and an exact capture hash. A successful dump-scoped
adaptive run does not authorize an entire Windows build family.

Do not force a neighboring profile or copy offsets from a similar build.

## Low-confidence recovery

For a separate secondary pass over a damaged or incomplete image:

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Objects \
  --pid "$PID" --min-risk info --include-low-confidence \
  > "$RESULTS/$PID-objects-low-confidence.json"
```

Keep this output separate and label it explicitly as low-confidence in the
case report.

## Minimum case output

Preserve at least:

```text
memory.sha256
volatility-version.txt
objects-all.json
objects-high-critical.json
PID-objects.json
PID-integrity.json
PID-graph.json
PID-callback-flow.json
PID-threadpool.graphml
commands.txt
analyst-report.md
```

Record the exact command line, plugin version, image SHA-256, PID, object
address, discovery provenance, callback address, VAD properties, risk reasons,
integrity findings, flow targets, and limitations.

## Verification authority

The current technical authority is retained under:

```text
threadpool_inspector_v09/evidence/global-v0110-nine-profile-registration/
```

Final gate:

```text
registration-gate-v19-pathfix2.json
SHA-256 740db0cb070f6bb28579ff4026cf6f4422c72bdb23d57f5444ca786b1cddd852
```

Bound evidence manifest:

```text
evidence-manifest-v19-pathfix2.json
SHA-256 a8e6a5f51219516c07c6888e8706974eb700244cd1560d510a0c59005536e456
```


## Current evidence access

Development-relative evidence paths above identify retained historical records;
the complete corpus is not bundled. Use the [evidence companion](../../evidence-companion/README.md)
and [release verification](../../verification/README.md) for accessible summaries
and the current archive identity.
