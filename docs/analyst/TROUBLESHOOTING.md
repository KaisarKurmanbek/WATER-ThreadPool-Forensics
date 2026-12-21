# WATER 1.0 Troubleshooting

Start every investigation by preserving the memory-image SHA-256 and keeping
stderr separate from JSON stdout.

## `invalid choice: threadpool.Objects`

Volatility did not discover the public plugin directory or could not import the
project package. After following [Getting started](../GETTING_STARTED.md),
use the prepared environment and verified extraction:

```bash
PROJECT="$RELEASE_DIR"
. "$RUN_DIR/venv/bin/activate"
export PYTHONDONTWRITEBYTECODE=1
vol -p "$PROJECT/volatility3_plugins" threadpool.Objects --help
```

The global Volatility options, including `-p`, `-f`, `-r`, and `-s`, must
appear before the plugin name. Plugin options such as `--pid` and `--min-risk`
appear after it.

## `windows.info` or `windows.pslist` fails

Resolve the base Volatility layer or symbol problem first:

```bash
vol -f memory.raw windows.info
vol -f memory.raw windows.pslist
vol -f memory.raw windows.psscan
```

WATER depends on Volatility's valid Windows kernel layer. It
does not replace layer stacking or kernel symbol resolution.

## `Unsupported identity`

This is a deliberate fail-closed result. The image's native identity does not
match a registered profile closely enough for safe object parsing.

Collect a read-only selector report first:

```bash
vol -r json -p "$PROJECT/volatility3_plugins" -f "$DUMP" \
  threadpool.ProfileInfo > profile-info.json 2> profile-info.stderr
```

Review `Reason`, `Explanation`, `RecommendedAction`, `ProfileID`,
`ProcessSource`, and the `Ntdll*` fields. This command does not parse Thread
Pool objects, so it is safe to use specifically to explain a supported or
rejected identity decision.

Do not force a neighboring build, edit the profile selector, or copy offsets
from another machine. Preserve the error, image hash, `windows.info` output,
and relevant PE/RSDS identity for a separate adaptive research workflow.

## Ambiguous, duplicate, or mixed identity

The selector rejects evidence that could choose more than one profile or mixes
inconsistent module identities. Treat this as an acquisition or evidence-
quality problem until resolved. Do not select whichever profile produces the
most plausible-looking rows.

## Empty result

Check these causes in order:

1. the selected `--pid` is present in `windows.pslist` or `windows.psscan`;
2. rerun with `--min-risk info`;
3. confirm the process actually initialized a Windows Thread Pool;
4. inspect stderr for rejected structures or unreadable pages;
5. if the active list is damaged, review `--process-source` help and document
   any scan-based pass separately.

An empty result is not proof that no Thread Pool activity ever occurred.

## Missing candidates in a damaged image

The ordinary pass excludes structurally inconsistent candidates. A clearly
labelled secondary pass can include them:

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Objects --pid "$PID" --min-risk info \
  --include-low-confidence \
  > low-confidence.json 2> low-confidence.stderr
```

Do not merge low-confidence rows into the primary result without preserving
their confidence and provenance.

## `CallbackFlow` uses a fallback decoder

Install Capstone in the same environment as Volatility:

```bash
python -m pip install capstone
```

Without Capstone, the plugin remains fail-safe and uses a conservative bounded
x64 entry decoder. Check the `Decoder` field before interpreting instruction
coverage.

## JSON file contains an error or is empty

Keep stdout and stderr separate and check the process status:

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Objects --min-risk info \
  > objects.json 2> objects.stderr
status=$?
printf 'exit_status=%s\n' "$status"
python -m json.tool objects.json >/dev/null
```

Do not treat malformed or partial JSON as a completed analysis.

## Graph export fails

The exporter consumes `Objects` JSON, not the normalized `Graph` view:

```bash
python -m threadpool_inspector_v09.tools.export_threadpool_graph \
  objects.json --format graphml --output threadpool.graphml
```

Confirm that the input is valid JSON and was produced with `-r json`.

## Analysis is slow

- narrow the ordinary follow-up pass with `--pid`;
- retain the full inventory as the first evidentiary pass;
- place Volatility's cache on a filesystem with sufficient free space;
- avoid launching multiple full scans of the same large image on a memory-
  constrained host;
- record whether process discovery used the active list or scan fallback.

Do not delete a running cache or replace the source image during analysis.

## Minimum diagnostic bundle

When reporting a reproducible problem, include:

```text
memory image SHA-256
Volatility version
Python version
exact command
exit status
stdout JSON, if valid
stderr
windows.info output
selected PID and process-source mode
plugin source/archive SHA-256
```

Do not send the RAM image itself unless its transfer is explicitly authorized
and sensitive-data handling has been agreed.
