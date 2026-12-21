# WATER 1.0 Analyst Guide

WATER, short for Windows Asynchronous Thread-Pool Evidence Reconstruction,
reconstructs Windows user-mode Thread Pool objects
from a RAM image, validates their relationships, builds an evidence graph, and
performs bounded non-executing callback triage.

This guide describes the public `threadpool.*` commands. See
[`OUTPUT_REFERENCE.md`](OUTPUT_REFERENCE.md) for every output field and
[`LIMITATIONS.md`](LIMITATIONS.md) before writing conclusions.

## Questions the tool answers

| Command | Primary question |
|---|---|
| `threadpool.Objects` | Which Work, Timer, Wait, and IO objects survive in RAM, and where do their callbacks point? |
| `threadpool.Integrity` | Are ownership, discovery roots, and completion chains structurally consistent? |
| `threadpool.Graph` | How are processes, pools, objects, files, completion resources, and callbacks related? |
| `threadpool.CallbackFlow` | What does the bounded callback entry contain, and where do unambiguous entry transfers lead? |
| `threadpool.ProfileInfo` | Which exact registered identity was selected, and which native evidence justified it? |
| `threadpool.Summary` | How many objects and prioritized findings exist, and which detailed view should be opened next? |

The tool does not execute callback bytes and does not issue a malware verdict.

## Supported scope

The ordinary runtime accepts nine registered Windows x64 identities spanning
Windows 10, Windows 11, Windows Server 2022, and Windows Server 2025. Exact
identity details are in [`COMPATIBILITY.md`](COMPATIBILITY.md).

Compatibility is stricter than a build number. Selection correlates kernel
build/product scope with native module PE and RSDS identity evidence. Unknown,
mixed, duplicate, or ambiguous identities are rejected before object parsing.

## Prepare the case

Complete [Getting started](../GETTING_STARTED.md) first. The release README
defines `RUN_DIR` and `RELEASE_DIR` using separate installation and verified
extractions. Continue in that shell:

```bash
# First follow the repository GETTING_STARTED.md / release README.
# Use the prepared environment and preserve the verified extraction.
. "$RUN_DIR/venv/bin/activate"
```

Define paths and preserve the image:

```bash
PROJECT="$RELEASE_DIR"
DUMP="/cases/case-001/memory.raw"
RESULTS="/cases/case-001/threadpool-results"
PLUGIN_DIR="$PROJECT/volatility3_plugins"

mkdir -p "$RESULTS"
export PYTHONDONTWRITEBYTECODE=1

sha256sum "$DUMP" > "$RESULTS/memory.sha256"
python -c 'from volatility3.framework import constants; print(constants.PACKAGE_VERSION)' \
  > "$RESULTS/volatility-version.txt"
```

On macOS use `shasum -a 256` instead of `sha256sum`.

Verify plugin discovery:

```bash
vol -p "$PLUGIN_DIR" threadpool.Objects --help
vol -p "$PLUGIN_DIR" threadpool.Integrity --help
vol -p "$PLUGIN_DIR" threadpool.Graph --help
vol -p "$PLUGIN_DIR" threadpool.CallbackFlow --help
vol -p "$PLUGIN_DIR" threadpool.ProfileInfo --help
vol -p "$PLUGIN_DIR" threadpool.Summary --help
```

## Verify the base Windows model

```bash
vol -f "$DUMP" windows.info
vol -f "$DUMP" windows.pslist
vol -f "$DUMP" windows.psscan
```

Resolve kernel-layer or symbol failures before continuing. The plugin relies on
Volatility's valid Windows layer.

Before object analysis, record the exact selector result:

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.ProfileInfo \
  > "$RESULTS/profile-info.json" 2> "$RESULTS/profile-info.stderr"
```

The command emits exactly one diagnostic row. `Status`, `Reason`,
`Explanation`, `RecommendedAction`, `ProfileID`, `ProcessSource`, kernel
build/product, and native `ntdll.dll` PE/RSDS fields explain the decision.
`SafetyBoundary` confirms that no Thread Pool object was parsed. Continue with
the analysis views only when the result is supported.

## Compact first-pass summary

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Summary --min-risk info \
  > "$RESULTS/summary.json" 2> "$RESULTS/summary.stderr"
```

The single row counts analyzed processes, recovered object types and risk
levels, records the maximum score and its PIDs, lists up to five most frequent
risk reasons, and records the active risk/low-confidence filters. It aggregates
the same exact object stream as
`Objects`; it is a triage index, not a malware verdict or a substitute for
the detailed rows.

## First pass: complete object inventory

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Objects --min-risk info \
  > "$RESULTS/objects-all.json" 2> "$RESULTS/objects-all.stderr"
```

Keep the complete result. It provides benign context and recovery provenance
for suspicious rows. `Objects` reports:

- object type and address;
- process, pool, and WorkerFactory ownership;
- independent recovery roots;
- callback and context addresses;
- module, VAD protection, backing file, private, and dirty-page evidence;
- Wait, file-completion, and IOCP relationships;
- deterministic risk reasons, score, and level.

For a quick High/Critical review:

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Objects --min-risk high \
  > "$RESULTS/objects-high-critical.json" \
  2> "$RESULTS/objects-high-critical.stderr"
```

Prioritize combinations rather than isolated properties: private RWX memory,
dirty executable pages, callbacks outside loaded modules, alternate-root-only
objects, incomplete completion chains, and entry trampolines into another
private executable region.

## Focus on a process

After choosing a process of interest:

```bash
PID=4240
```

Run all four views with `--min-risk info` so structural context is not hidden:

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Objects --pid "$PID" --min-risk info \
  > "$RESULTS/$PID-objects.json" 2> "$RESULTS/$PID-objects.stderr"

vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Integrity --pid "$PID" --min-risk info \
  > "$RESULTS/$PID-integrity.json" 2> "$RESULTS/$PID-integrity.stderr"

vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Graph --pid "$PID" --min-risk info \
  > "$RESULTS/$PID-graph.json" 2> "$RESULTS/$PID-graph.stderr"

vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.CallbackFlow --pid "$PID" --min-risk info \
  > "$RESULTS/$PID-callback-flow.json" \
  2> "$RESULTS/$PID-callback-flow.stderr"
```

Validate every JSON file and preserve exit statuses. A partial or malformed
file is not a completed result.

## Interpret `Integrity`

Integrity findings describe structure, not intent. Examples include:

- object absent from the main pool object list;
- the same object independently recovered through multiple roots;
- owning-pool mismatch or unavailable ownership;
- unavailable type identity or callback;
- incomplete Wait, file-completion, or IOCP chain.

A Critical callback can belong to a structurally coherent object. Conversely,
an integrity anomaly can result from damaged acquisition. Report both axes.

## Interpret `Graph`

Graph output contains normalized `Node` and `Edge` records. It can show paths
such as:

```text
Process → WorkerFactory → ThreadPool → ThreadPoolObject → Callback
Source Process → FileObject → IoCompletionPort → TP_IO
WaitCompletionPacket → TP_WAIT
```

An edge states that specified fields support a relationship in the snapshot.
It does not prove historical order or creator attribution.

Export an analyst-facing graph from Objects JSON:

```bash
python -m threadpool_inspector_v09.tools.export_threadpool_graph \
  "$RESULTS/$PID-objects.json" --format graphml \
  --output "$RESULTS/$PID-threadpool.graphml"

python -m threadpool_inspector_v09.tools.export_threadpool_graph \
  "$RESULTS/$PID-objects.json" --format mermaid \
  --output "$RESULTS/$PID-threadpool.mmd"
```

## Interpret `CallbackFlow`

CallbackFlow captures and decodes a bounded prefix. It reports the decoder,
instruction summary, direct targets, VAD/module/file evidence, and leaf-PTE NX
state for up to two unambiguous entry transfers.

It does not emulate arbitrary code, resolve every indirect branch, or replace
reverse engineering. `Unknown` PTE evidence must remain unknown.

## Correlate with standard evidence

```bash
vol -f "$DUMP" windows.malfind --pid "$PID"
vol -f "$DUMP" windows.vadinfo --pid "$PID"
vol -f "$DUMP" windows.dlllist --pid "$PID"
vol -f "$DUMP" windows.handles --pid "$PID"
vol -f "$DUMP" windows.threads --pid "$PID"
vol -f "$DUMP" windows.netscan
```

WATER contributes object-to-callback and completion-resource
relationships that these general-purpose views do not reconstruct alone.

## Low-confidence secondary pass

Use only when the image is damaged or the primary pass is incomplete:

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Objects --pid "$PID" --min-risk info \
  --include-low-confidence \
  > "$RESULTS/$PID-objects-low-confidence.json" \
  2> "$RESULTS/$PID-objects-low-confidence.stderr"
```

Keep this output separate and label it low confidence in the report.

## Unsupported identity

Do not force a neighboring profile. Preserve the error and image identity for
the separate process in [`ADAPTIVE_WORKFLOW.md`](ADAPTIVE_WORKFLOW.md). A
dump-scoped adaptive success does not establish support for an entire build.

## Minimum case record

Preserve at least:

```text
memory.sha256
volatility-version.txt
exact commands and exit statuses
stdout JSON and stderr for all four views
selected PID and process-source mode
graph export
analyst report and limitations
plugin archive/source SHA-256
```

The report should distinguish observed facts, tool-derived triage, analyst
inference, and conclusions requiring external corroboration.

For a complete controlled example, see [`CASE_STUDY.md`](CASE_STUDY.md). For
common failures, see [`TROUBLESHOOTING.md`](TROUBLESHOOTING.md).
