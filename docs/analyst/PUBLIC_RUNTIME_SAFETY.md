# Public Runtime Safety Boundary

Review date: 2026-11-23.

This document describes the safety properties of the six public
`threadpool.*` commands. The original internal pre-audit has now been followed
by a separately conducted review of a predecessor archive. Its results are
historical; external third-party independence is not established.

## Read-only execution model

The public plugin treats the memory image as evidence:

- it reads through Volatility translation layers;
- it never attaches to or modifies the captured host;
- it never executes a recovered callback;
- it never allocates memory in a captured process;
- it never invokes an injection or trigger API;
- it emits rows through the Volatility renderer.

`Summary` emits a compact aggregation row. Its helper processes rows in one pass,
but the current command wrapper first materializes the rows in a list.
Compact output is not a constant-memory execution guarantee.

The public commands do not accept a candidate profile, consensus document,
capture path, output path, executable path, URL, or shell command. Their
plugin-specific inputs are limited to PID selection, risk floor,
low-confidence inclusion, and the bounded process-discovery choice. The RAM
image and renderer destination are managed by the Volatility framework, not by
plugin-specific path handling.

## Static runtime closure review

The V19 replay plan binds 123 runtime dependencies: 101 Python files and 22
JSON documents. An AST/source review of that exact closure found:

| Capability | Result |
|---|---|
| `eval`, `exec`, dynamic `compile` | absent |
| subprocess or shell execution | absent |
| `ctypes`, `WinDLL`, or other FFI used to call Windows APIs | absent |
| socket, HTTP client, or remote request | absent |
| code that triggers a callback | absent |

Three bound research CLI helpers can write a newly generated consensus JSON
when invoked directly. They are not public Volatility entrypoints, and their
write functions are not called by `threadpool.Objects`, `Integrity`, `Graph`,
`CallbackFlow`, `ProfileInfo`, or `Summary`. They remain in the historical
source closure for provenance. The final packaging review confirmed that they
are not exposed by the public facade and that none of the six commands accepts
their output-path controls.

## Explicit traversal bounds

The underlying analyzer refuses unbounded pointer walks. Important fixed
limits include:

| Operation | Bound |
|---|---:|
| Pools per process walk | 256 |
| Timers per heap | 65,536 |
| Children per pairing-heap node | 65,536 |
| Objects per pool list | 65,536 |
| Work items per queue | 65,536 |
| I/O completion packets per queue | 65,536 |
| Pool-scanned `_EPROCESS` candidates | 4,096 |
| PE debug-directory entries | 64 |
| CodeView record | 4,096 bytes |

Each linked traversal also tracks visited addresses and stops on a cycle,
invalid pointer, unreadable memory, or its fixed count limit. These are safety
ceilings rather than performance promises; a corrupted dump can still be slow
before a high ceiling is reached.

## CallbackFlow boundary

`threadpool.CallbackFlow` is a decoder, not an emulator:

1. It captures at most 96 bytes at an object callback. If that read crosses
   unavailable memory, it retries with 16 bytes.
2. The decoder accepts no more than 4,096 bytes and 128 instructions even when
   called internally with non-default limits. The public path uses 96 bytes
   and 16 instructions.
3. It recognizes or disassembles the bounded bytes but does not map or execute
   them.
4. It follows only an unambiguous entry jump. Calls and RIP-relative pointer
   slots are deliberately not treated as proven code targets.
5. It records at most two target hops. It does not recursively walk arbitrary
   control flow.
6. A zero, invalid, unreadable, or ambiguous address is retained as
   unavailable rather than guessed.

Capstone, when installed, decodes untrusted captured bytes and therefore
remains a parser dependency with its own implementation risk. The conservative
fallback recognizes only a small set of x64 entry forms. Neither engine runs
the decoded instructions.

## Bound resource integrity

The exact runtime layout, dispatcher registry, and nine profile documents are
loaded from package-relative locations. The global router rejects a missing or
symlinked bound file and verifies the expected SHA-256 before using its private
layout data. Unknown, mixed, duplicate, or mismatched identities fail before
Thread Pool object parsing.

## Determinism evidence

The public surface has already demonstrated:

- `54/54` byte-identical facade/reference outputs across the nine registered
  identities and Volatility 2.28.2/2.28.3;
- `72/72` deterministic JSON, GraphML, and Mermaid graph exports;
- stable/develop parity for the Summary and ProfileInfo controls;
- schema validation over 54 retained public outputs and 10,098 rows.

Determinism means equal inputs and the attested runtime produce equal rows. It
does not mean every future Volatility, Python, or Capstone version is already
covered.

The earlier internal source-suite checkpoint ran 1,027 tests in 261.152
seconds: 958 passed, 69 were expected skips in the Python environment without
Volatility, and there were zero failures or errors. The final release authority
then passed 129/129 release-unit, tamper, core-helper, and packaged-smoke checks.
The hash-bound public extension verifier also passed with the same manifest on
macOS/Python 3.9.6 and Linux/Python 3.12.3.

## Independent release closure and remaining boundary

The clean-archive builder, symlink and path handling, fresh installation,
blind-review workflow, and release consistency were independently checked. The
final records report:

- 17/17 builder and verifier regression checks passed;
- 1,000 rejected archive opens with file-descriptor count unchanged at 5;
- no dangerous runtime primitives, secrets, or private laboratory paths;
- six public commands reproduced from a clean archive in 137 seconds;
- 12 objects and four Critical-priority findings reproduced by the blind reviewer.

This review is not a substitute for the following external or open-ended work:

- final third-party dependency and license approval;
- exhaustive adversarial fuzzing of every binary parser;
- security claims about Volatility or Capstone themselves.


## Current evidence access

Development-relative evidence paths above identify retained historical records;
the complete corpus is not bundled. Use the [evidence companion](../../evidence-companion/README.md)
and [release verification](../../verification/README.md) for accessible summaries
and the current archive identity.
