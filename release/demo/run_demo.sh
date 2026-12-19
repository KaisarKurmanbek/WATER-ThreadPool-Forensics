#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "Usage: $0 RELEASE_DIRECTORY MEMORY_IMAGE [OUTPUT_DIRECTORY]" >&2
  exit 2
fi

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RELEASE_DIR="$1"
MEMORY_IMAGE="$2"
OUTPUT_DIR="${3:-$PWD/threadpool-demo-output}"
VOL_CMD="${VOL_CMD:-vol}"
PYTHON_CMD="${PYTHON_CMD:-python3}"
PID=4692

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
SYMBOLS="$OUTPUT_DIR/symbols"
KERNEL_SYMBOL="$SYMBOLS/windows/ntkrnlmp.pdb/F57E740B088E5056E8AF0772F1CC5BEB-1.json"
if [[ -n "${WATER_KERNEL_ISF:-}" ]]; then
  "$PYTHON_CMD" "$DEMO_DIR/prepare_symbols.py" \
    --manifest "$DEMO_DIR/demo-manifest.json" \
    --output "$KERNEL_SYMBOL" --source "$WATER_KERNEL_ISF"
else
  "$PYTHON_CMD" "$DEMO_DIR/prepare_symbols.py" \
    --manifest "$DEMO_DIR/demo-manifest.json" --output "$KERNEL_SYMBOL"
fi

echo "[1/8] Verifying the release, expected assets, and the 6.1 GiB RAM sample..."
"$PYTHON_CMD" "$DEMO_DIR/verify_demo.py" prepare \
  --manifest "$DEMO_DIR/demo-manifest.json" \
  --release "$RELEASE_DIR" \
  --memory "$MEMORY_IMAGE" \
  --output "$OUTPUT_DIR" --kernel-symbol "$KERNEL_SYMBOL"

VERSION_OUTPUT="$($VOL_CMD -h 2>&1)"
case "$VERSION_OUTPUT" in
  *"2.28.2"*|*"2.28.3"*) ;;
  *)
    echo "Unsupported Volatility version: $VERSION_OUTPUT" >&2
    exit 1
    ;;
esac

CONFIG="$OUTPUT_DIR/demo-config.json"
PLUGINS="$RELEASE_DIR/volatility3_plugins"

run_json() {
  local output_name="$1"
  local plugin_name="$2"
  shift 2
  "$VOL_CMD" -q -r json -s "$SYMBOLS" -c "$CONFIG" -p "$PLUGINS" \
    "$plugin_name" "$@" \
    >"$OUTPUT_DIR/$output_name.json" \
    2>"$OUTPUT_DIR/$output_name.stderr"
}

echo "[2/8] Confirming the exact system identity (no object parsing yet)..."
run_json ProfileInfo threadpool.ProfileInfo
"$PYTHON_CMD" "$DEMO_DIR/verify_demo.py" check-profile \
  --profile "$OUTPUT_DIR/ProfileInfo.json"

echo "[3/8] Building the bounded triage summary..."
run_json Summary threadpool.Summary --pid "$PID" --min-risk info

echo "[4/8] Recovering Objects and Integrity in parallel..."
run_json Objects threadpool.Objects --pid "$PID" --min-risk info & objects_job=$!
run_json Integrity threadpool.Integrity --pid "$PID" --min-risk info & integrity_job=$!
wait "$objects_job"
wait "$integrity_job"

echo "[5/8] Building Graph and CallbackFlow in parallel..."
run_json Graph threadpool.Graph --pid "$PID" --min-risk info & graph_job=$!
run_json CallbackFlow threadpool.CallbackFlow --pid "$PID" --min-risk info & flow_job=$!
wait "$graph_job"
wait "$flow_job"

echo "[6/8] Exporting portable GraphML and Mermaid views..."
PYTHONPATH="$RELEASE_DIR${PYTHONPATH:+:$PYTHONPATH}" \
  "$PYTHON_CMD" "$RELEASE_DIR/threadpool_inspector_v09/tools/export_threadpool_graph.py" \
  "$OUTPUT_DIR/Objects.json" --format graphml --output "$OUTPUT_DIR/Graph.graphml"
PYTHONPATH="$RELEASE_DIR${PYTHONPATH:+:$PYTHONPATH}" \
  "$PYTHON_CMD" "$RELEASE_DIR/threadpool_inspector_v09/tools/export_threadpool_graph.py" \
  "$OUTPUT_DIR/Objects.json" --format mermaid --output "$OUTPUT_DIR/Graph.mmd"

echo "[7/8] Comparing every output with the frozen expected evidence..."
"$PYTHON_CMD" "$DEMO_DIR/verify_demo.py" verify \
  --manifest "$DEMO_DIR/demo-manifest.json" \
  --output "$OUTPUT_DIR"

echo "[8/8] PASS — exact profile, four views, summary, GraphML, and Mermaid verified."
echo "Result: $OUTPUT_DIR/demo-result.json"
