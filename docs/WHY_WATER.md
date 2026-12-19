# Why WATER matters

## A new analytical layer for an existing problem

Windows thread-pool abuse is already known. The forensic challenge is making
its surviving scheduling relationships visible after memory acquisition.
WATER contributes a repeatable way to examine those relationships in supported
Windows x64 images using Volatility 3.

**The useful advance is the transition from an isolated address to an inspectable
object relationship, with the evidence needed to evaluate it.**

This can make previously manual, specialist reconstruction accessible through
six coordinated views. The project does not claim a measured time saving:
that would require a separate analyst study.

## What changes for an analyst

### 1. A suspicious page becomes a focused investigation

Suppose ordinary memory analysis identifies a private executable region. The
analyst still needs to understand its role. WATER can report recovered Work,
Timer, Wait or I/O objects whose callback fields point into that region and show
the applicable recovery evidence.

That gives the analyst concrete objects and addresses to correlate with module,
VAD, handle and thread evidence. It does not prove that the callback ran.

### 2. Relationships can be reviewed independently

An analyst should be able to explain why an edge exists. WATER retains recovery
provenance rather than presenting a graph as an unexplained conclusion. Multiple
supported roots can provide additional observations of the same object.

This supports review: another investigator can inspect the captured fields,
repeat the commands and compare structured outputs.

### 3. Structural integrity and suspicious memory become separate questions

An object can be structurally coherent while its callback points into unusual
memory. Conversely, an inconsistent object may reflect capture damage rather
than tampering. Separate integrity and callback-property views keep those
possibilities visible instead of collapsing them into a single accusation.

### 4. An unsupported update becomes an explicit research decision

Private layouts change. WATER rejects an unregistered identity before ordinary
parsing. Its separate adaptive workflow offers a controlled route to candidate
layout derivation, bound to exact identities, RAM evidence and the image hash.
Reusable support requires further validation and registration.

That distinction matters when a plausible-looking result could otherwise be
mistaken for evidence.

## The controlled demonstration

The shipped public sample uses process **4692** on Windows 10 x64 `19045.6456`.
The frozen results contain **12 objects**, including four Critical controls:
Work, Timer, Wait and I/O all reference the same private writable executable
callback. That callback contains a one-byte return instruction and is not invoked.

The result demonstrates object-to-callback reconstruction. It is not a malware
campaign, an execution trace, or proof of coverage for every attack variant.

The [older comparative case study](../release/docs/CASE_STUDY.md) uses a different
retained capture and PID **5012**. It compares WATER with standard process,
thread, module, handle and memory views. Keep the two captures distinct.

## What is distinctive

The project's recorded review found no equivalent workflow combining:

1. Offline recovery of all four user-mode scheduling classes.
2. Multiple supported recovery roots with preserved provenance.
3. Callback correlation with memory placement, protection and backing.
4. Separate inventory, integrity, graph and bounded callback-flow views.
5. Exact-identity rejection before interpreting private layouts.
6. Reproducible controls and hash-bound expected output.

The [novelty review](../release/docs/NOVELTY_REVIEW.md) records exact source
snapshots and review boundaries. Its original review date is 19 November 2026.
A focused public search repeated on 19 December 2026 did not identify a closer
equivalent; search-index absence is not proof of universal novelty and does not
replace a new full source-tree audit.

## Where it sits beside existing work

| Existing capability | Relationship to WATER |
| :--- | :--- |
| Process, thread, VAD, module and handle analysis | Supplies essential surrounding evidence. WATER adds the recovered thread-pool object relationships. |
| Kernel callback enumeration | Covers a different artifact class from user-mode thread-pool scheduling objects. |
| TLS callback analysis | Inspects a distinct PE mechanism; callback inspection itself is established prior work. |
| APC-focused investigation | Examines per-thread APC state rather than the Work/Timer/Wait/I/O object model. |

The official [2024 contest results](https://volatilityfoundation.org/the-2024-volatility-plugin-contest-results-are-in/)
and [2025 contest results](https://volatilityfoundation.org/the-2025-volatility-plugin-contest-results-are-in/)
provide context for adjacent callback and injection research. The project also
builds on established Windows thread-pool research acknowledged in the paper.

## A contribution that can be tested

WATER makes a previously unexposed relationship layer inspectable in the project's
reviewed baseline workflow. Its strongest claim is therefore concrete: analysts
can reproduce the recovery, inspect the supporting relationships and challenge
the interpretation on the same memory sample.

It does not claim worldwide priority, discovery of thread-pool injection,
universal Windows support, or an automatic malware verdict. Its research value
rests on the reconstruction method and its evidence, not on those labels.
