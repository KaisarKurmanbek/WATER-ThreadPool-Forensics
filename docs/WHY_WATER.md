# Why WATER matters

## From a memory region to an inspectable relationship

WATER addresses a specific gap in memory investigations: identifying the
Windows user-mode scheduling objects that reference a callback. It reconstructs
Work, Timer, Wait and I/O objects from supported RAM images and connects them
to their callback memory, with the provenance needed to evaluate the result.

This matters because memory placement and scheduling context answer different
questions. A private executable page may warrant review. An object whose
callback field points into that page provides an additional, concrete fact
about its association with process infrastructure.

## What changes for the examiner

Consider an analyst investigating an unfamiliar executable region in a process.
The following examples describe how WATER's observations guide review; they
are investigative scenarios, not additional validated incident case studies.

| Situation | What WATER can expose | What the examiner gains |
| :--- | :--- | :--- |
| Several scheduling objects reference one unusual region. | Object types, callback addresses and their shared relationships. | A connected set of objects to inspect instead of unrelated addresses. |
| A supported alternate recovery path reaches an object. | The root and supporting recovery observations. | A way to assess the finding beyond membership in one pool list, where those structures survive. |
| A structurally coherent object points to private executable memory. | Integrity and callback properties in separate views. | Evidence that the structure and the referenced memory need separate explanations. |
| An object or part of its memory is unreadable. | Available observations and unknown values, subject to the documented output limits. | A basis for qualified interpretation; missing evidence cannot be treated as proof of absence. |

The examiner can then correlate object and callback addresses with VADs,
modules, handles, threads, disk artifacts and available telemetry. WATER
supplies a focused relationship layer within that larger investigation.

## A demonstrated difference in output

The recorded comparative case is concrete: ordinary commands found the
process, two threads, a private RWX region, modules and completion handles.
WATER recovered four scheduling classes referencing the same callback and
reported their recovery provenance.

For that case, Wait had observations from `PoolObjectList` and
`WaitCompletionPacket`; I/O had observations from `PoolObjectList` and
`FileCompletionContext`. These are distinct recovery paths, not a claim of
statistically independent evidence or universal availability across Windows.

[Inspect the comparative record](../evidence-companion/reports/baseline-comparison.json).
The value shown here is additional interpretable output. Analyst time savings
and population-wide detection performance have not been measured.

## Why the combination is distinctive

The project's [recorded prior-work review](../release/docs/NOVELTY_REVIEW.md)
examined named snapshots of Volatility core, community plugins and related
research, alongside the listed 2024/2025 contest entries. It found no equivalent
offline workflow combining all of the following:

- Recovery of Work, Timer, Wait and I/O user-mode thread-pool objects.
- Multiple supported recovery roots with retained provenance.
- Correlation with callback memory placement, protection and module ownership.
- Separate object, integrity, graph and bounded callback-flow views.
- Exact identity checks before private-layout parsing.
- Controlled samples and reproducible expected outputs.

Thread-pool abuse and callback analysis are established research areas. WATER's
contribution is the implemented forensic reconstruction workflow. The review
supports a scoped distinction from the examined tools; it cannot establish
worldwide priority or rule out unpublished work.

## Reliability is part of the analytical value

An attractive graph is useful only if the examiner can explain its edges.
WATER retains recovery context and separates observed relationships from risk
priorities. A graph edge can be inspected without accepting a malware verdict.

Private Windows layouts also require careful version selection. The public
runtime registers nine exact x64 identities and rejects an unregistered
identity before object parsing. A separate adaptive research workflow derives
and validates candidates for additional inputs. This makes expansion an
explicit evidence task instead of an assumption about neighboring updates.

## A demonstration reviewers can reproduce

The public demo uses process **4692** on Windows 10 x64 **19045.6456**.
It produces **12 objects** and **four Critical object rows** referencing one
shared private writable executable callback. The callback contains a return
instruction and is not invoked during acquisition. Eight frozen outputs provide
a direct comparison target.

This demonstrates recovery and correlation in a controlled snapshot. It does
not prove four attacks, callback execution or detection of every thread-pool
abuse technique. The comparative case above uses a different retained capture,
with PID **5012**.

[Run the demo](GETTING_STARTED.md) · [Review the evidence](../evidence-companion/README.md) ·
[Read the reviewer brief](REVIEWER_BRIEF.md)
