# Hash-bound controlled demo

This controlled demo reproduces the public WATER output
for one purpose-built Windows 10 laboratory image. It verifies every input
before analysis and every output afterward.

The manifest selects the cold-booted, network-isolated replacement image `f`.
It passed the documented privacy review and is approved for the public demo.
The earlier image remains rejected and is identified only by the historical
records under `evidence/`; it must not be distributed by mistake.

## What it proves

- the clean `1.0.0` release selects the exact registered system identity;
- the controlled PID contains recovered Work, Timer, Wait, and Io objects;
- one object of each type points to the same private writable executable
  callback page;
- `Summary` reports four Critical rows with a maximum score of 100;
- Objects, Integrity, Graph, CallbackFlow, GraphML, and Mermaid are
  byte-identical to the frozen expected evidence.

This does **not** prove that a real-world sample is malware. The fixture uses a
one-byte `RET` callback and the callback is never invoked during acquisition.
The plugin and demo are read-only and never execute captured bytes.

## Required files

1. The extracted `WATER-1.0.0` release directory. The complete demo runner,
   symbol-preparation helper, expected outputs, and this manifest are bundled under
   its `demo/` directory.
2. Volatility 3 `2.28.2` or the tested `2.28.3` development framework.
3. The exact controlled RAM image named in `demo-manifest.json`.

The RAM image is deliberately not stored in the source repository. Its
SHA-256 is checked before any Volatility command starts. A different or
modified image fails closed. The sample is a disposable fixture-VM artifact,
not a workstation image.

## Symbol preparation

The first run obtains the exact Microsoft PDB over HTTPS and converts it using
installed Volatility. No PDB or converted ISF is redistributed in the source ZIP.
The full canonical JSON digest must match the recorded value; only producer
metadata (converter timestamp/version) is ignored. Modified type layouts fail.
Symbols are stored in the output directory, outside the verified release.
For offline use, set `WATER_KERNEL_ISF=/path/to/matching.json.xz` before running.
The same validation applies. See THIRD_PARTY_NOTICES.md for Microsoft terms.

## Run

```bash
cd /path/to/WATER-1.0.0
export VOL_CMD=/path/to/venv/bin/vol
bash demo/run_demo.sh \
  /path/to/WATER-1.0.0 \
  /path/to/win10-19045-6456-demo-isolated-f-20261119T154412Z.raw \
  /path/outside/release/demo-output
```

The run takes several minutes because it reads the memory image repeatedly.
On success, `demo-output/demo-result.json` reports `PASS`. Diagnostic stderr
from each Volatility command is kept separately from the JSON evidence.

## Why the generated config exists

Volatility's generic layer scanner does not automatically recover the DTB from
this go-winpmem image. The demo therefore uses the page-map and kernel offsets
that were bound during acquisition. `verify_demo.py` generates a portable
config using the analyst's actual file paths and the separately obtained, content-verified kernel ISF.
It does not relax system-identity selection: `ProfileInfo` must still select
the exact registered ntdll identity before object parsing continues.

## Privacy boundary

The byte-level v2 scan found no operator identifier and no private operator
path. Its only hard address match was independently mapped with Volatility to
an `MsMpEng.exe` page and verified as Microsoft Defender IOC signature data;
the marker was absent from the guest registry, files, and DNS configuration.
Token-like advisory hits are retained in the scan report rather than silently
discarded. Finally, the disposable VM password that existed during acquisition
was rotated and independently re-authenticated after capture, invalidating the
captured credential.

The scanner source contains only generic advisory signatures. The real
operator/path/infrastructure markers used for the internal review were supplied
through its bounded `--hard-markers` JSON input and are intentionally not
published. The public evidence records category counts and the contextual
decision without redistributing those private values.

The decision chain is stored in:

- `evidence/privacy-scan-public-f-v2.json`;
- `evidence/privacy-context-public-f-v1.json`;
- `evidence/public-sample-credential-invalidation-v1.json`;
- `evidence/privacy-decision-public-f-v1.json`.

The clean Linux execution record, including the exact profile and all eight
output hashes, is stored in `evidence/final-demo-run-v1.json`.

The older rejected scan remains at `evidence/privacy-scan-original-v1.json`.
Expected JSON and fixture source contain no credentials or private laboratory
paths.
