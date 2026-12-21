# Case Study: One RWX Callback Across Four Thread Pool Object Types

This controlled case demonstrates how the four views turn a RAM snapshot into
an explainable finding. It is a detector-validation fixture, not a claim about
a real malware family.

## Case question

An analyst has a Windows 10 22H2 memory image and needs to answer:

1. Which Thread Pool objects exist in the selected process?
2. Do any callbacks point outside normal image-backed executable memory?
3. Is the observation repeated across independent object types or recovery
   roots?
4. Are the object relationships structurally coherent?
5. What do the first callback bytes do?

## Evidence scope

| Property | Value |
|---|---|
| Registered profile | `adaptive-exact-19045-180bf1b9-115dd453a072` |
| Platform | Windows 10 Pro 22H2 x64, build `19045.6456` |
| Positive process | PID `5012`, `threadpool_obj` |
| Views | `Objects`, `Integrity`, `Graph`, `CallbackFlow` |
| Framework validation | Volatility `2.28.2` and `2.28.3` |
| Public-facade equivalence | `10/10` byte-identical smoke executions |

The final authority retains the commands, expected output hashes, source
closure, and replay attestations under
`evidence/global-v0110-nine-profile-registration/`.

## Step 1: Inventory all objects

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Objects --pid 5012 --min-risk info \
  > 5012-objects.json
```

The positive image produced 12 object rows:

| Risk | Rows |
|---|---:|
| Critical | 4 |
| Low | 2 |
| Info | 6 |

The four Critical rows represented four different Thread Pool object types:

| Type | Provenance | Completion relationship |
|---|---|---|
| Work | `PoolObjectList` | none required |
| Timer | `PoolObjectList` | none required |
| Wait | `PoolObjectList,WaitCompletionPacket` | embedded wait completion relation |
| Io | `FileCompletionContext,PoolObjectList` | same-process file completion relation |

All four pointed to the same callback page. The decisive observed properties
were:

```text
CallbackModule:     <unmapped>
CallbackProtection: PAGE_EXECUTE_READWRITE
CallbackPrivate:    Yes
CallbackDirty:      Yes
RiskScore:          100
RiskLevel:          Critical
```

The common `RiskReasons` were:

```text
callback_writable_executable
callback_private_executable
callback_executable_without_file
callback_dirty_executable_page
callback_outside_loaded_module
```

This is stronger than merely finding an executable private page: the plugin
connected the same suspicious destination to Work, Timer, Wait, and IO objects.

## Step 2: Check structural integrity

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Integrity --pid 5012 --min-risk info \
  > 5012-integrity.json
```

The result did **not** invent unlinking where none was observed:

- Work and Timer reported `no_structural_integrity_anomaly`;
- Wait reported `multi_root_observation` because both `PoolObjectList` and
  `WaitCompletionPacket` reached it;
- IO reported `multi_root_observation` because both `PoolObjectList` and
  `FileCompletionContext` reached it.

This distinction matters. A callback can be highly suspicious while its object
remains structurally well formed. Integrity and callback risk answer different
questions.

## Step 3: Build the evidence graph

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Graph --pid 5012 --min-risk info \
  > 5012-graph.json
```

The normalized graph lets the analyst pivot from process and pool to four
objects and then to their shared callback. Wait and IO also retain their
completion-resource paths. The important story is a convergence:

```text
TP_WORK  ─┐
TP_TIMER ─┼──> same private, dirty, RWX, unmapped callback page
TP_WAIT  ─┤
TP_IO    ─┘
```

This graph is snapshot evidence. It does not claim which object was created
first or which worker thread executed it.

## Step 4: Triage the callback bytes

```bash
vol -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.CallbackFlow --pid 5012 --min-risk info \
  > 5012-callback-flow.json
```

For each Critical object, the bounded decoder reported:

```text
Decoder:            capstone
CapturedBytes:      96
AnalyzedBytes:      1
InstructionSummary: ret
FlowStatus:         decoded
FollowedHops:       0
```

The controlled fixture deliberately used a minimal `ret` callback. Therefore
there was no direct transfer to follow. The suspicious conclusion comes from
the callback's memory placement and four object relationships, not from
claiming that one harmless-looking instruction is malware.

## Benign control

The independent benign capture produced 13 rows:

| Risk | Rows |
|---|---:|
| Info | 11 |
| Low | 2 |
| High or Critical | 0 |

Its application callbacks were image backed by
`benign_threadpool_workload.exe`, non-private, clean, and
`PAGE_EXECUTE_WRITECOPY`. Normal `ntdll.dll` and `KERNELBASE.dll` callbacks
were also retained, demonstrating that the inventory does not hide benign
context to make the positive result look cleaner.

## Defensible analyst conclusion

> The captured process contains validly recoverable Work, Timer, Wait, and IO
> Thread Pool objects that converge on the same private, dirty, writable-and-
> executable callback page outside loaded modules. Wait and IO are each
> supported by two recovery roots. The bounded callback prefix decodes to a
> single return instruction and is never executed by the tool. The combination
> warrants Critical-priority investigation and correlation; it does not by
> itself identify a malware family or prove historical execution.

## Why the four-view design helps

- `Objects` finds and scores the four concrete resources.
- `Integrity` separates suspicious code placement from structural tampering.
- `Graph` shows convergence on one callback and preserves completion paths.
- `CallbackFlow` safely reports what the captured entry bytes actually contain.

Standard `pslist`, `malfind`, or `vadinfo` can contribute process and memory
context, but they do not by themselves reconstruct these four Thread Pool
object-to-callback relationships.

## Current evidence access

Development-relative evidence paths above identify retained historical records;
the complete corpus is not bundled. Use the [evidence companion](../../evidence-companion/README.md)
and [release verification](../../verification/README.md) for accessible summaries
and the current archive identity.
