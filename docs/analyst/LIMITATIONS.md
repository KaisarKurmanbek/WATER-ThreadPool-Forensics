# WATER 1.0 Limitations

This document defines what the tool does not prove. These boundaries define how to interpret recovered evidence.

## Platform boundary

- The release analyzes supported **Windows x64 user-mode Thread Pools**.
- It does not analyze Linux thread pools, Windows kernel worker queues, or
  32-bit-only Windows layouts.
- Ordinary analysis is limited to the exact identities listed in
  [`COMPATIBILITY.md`](COMPATIBILITY.md).
- A matching marketing name or Windows build number alone is insufficient.
  Unknown or ambiguous native `ntdll.dll` identity fails closed.

## Snapshot boundary

A RAM image captures system state, potentially over a nonzero acquisition interval. The tool can report structures and
relationships still represented in captured memory, but it cannot by itself
prove:

- who originally created an object;
- the exact creation or execution time;
- which worker thread executed or would execute a callback;
- how many times a callback ran;
- attacker intent or malware family attribution;
- a complete historical sequence before acquisition.

Paged-out, overwritten, torn, or corrupted memory can make an otherwise real
object unavailable or incomplete.

## Recovery boundary

The detector uses bounded, validated recovery roots. An object absent from all
supported roots may remain invisible. Alternate-root recovery improves
coverage, but it is not an unlimited heap scan.

Structurally inconsistent candidates are excluded from the ordinary result by
default. `--include-low-confidence` is a separate secondary pass and its rows
must be reported as low-confidence evidence.

## Risk boundary

`RiskScore` and `RiskLevel` prioritize analyst attention. They do not declare a
row malicious. Legitimate runtimes, JIT engines, security software, debuggers,
and damaged captures can exhibit unusual memory properties.

Likewise, a low score is not proof that a callback is benign. Correlate with
Volatility process, VAD, module, handle, thread, network, and timeline evidence.

## Integrity boundary

Integrity findings describe observed structural consistency. For example,
`absent_from_pool_object_list` can support a tampering hypothesis, but it does
not alone prove deliberate unlinking. A partially captured list or object may
produce a similar observation.

## Graph boundary

The graph normalizes relationships visible in the snapshot. An edge means that
specified fields support that relationship; it does not automatically mean
causation, historical creator attribution, or chronological order.

## CallbackFlow boundary

`CallbackFlow`:

- never executes callback bytes;
- decodes only a bounded prefix;
- follows at most two unambiguous entry transfers;
- does not emulate the callback;
- does not resolve every indirect branch, ROP chain, exception path, or
  obfuscated control-flow construct;
- does not replace full reverse engineering in Ghidra or IDA.

Leaf-PTE evidence and VAD protection answer related but different questions.
An unavailable leaf PTE must remain `Unknown`, not be inferred from the VAD.

## Adaptive boundary

The public commands do not silently infer a neighboring layout after an
unsupported identity. Adaptive research requires a separate candidate profile,
RAM consensus, and exact capture hash. A successful dump-scoped result does
not establish support for a complete Windows build family.

## Operational boundary

The tool is read-only with respect to the memory image. It does not remediate a
host, terminate a process, execute a callback, or generate a malware verdict.
Preserve the source image hash, exact command, tool versions, JSON output, and
analyst interpretation in the case record.

## Field and aggregation semantics

`CallbackDirty` reports the process-layer dirty state, not comparison to a disk
file. Summary emits one row but materializes recovered rows before aggregation.
Recovery-root completion is not fully exposed as a per-root coverage report;
zero rows cannot certify exhaustive coverage.
