# WATER — reviewer brief

**Windows Asynchronous Thread-Pool Evidence Reconstruction**  
**Author:** Kurmanbek Kaisar Asyluly  
**Scope:** offline Windows x64 user-mode thread-pool analysis in Volatility 3

## The contribution in one sentence

WATER reconstructs the relationship between recovered Work, Timer, Wait and
I/O objects and their callback memory, preserving how each object was found
so an examiner can review the basis of the result.

## Why this matters in an investigation

A suspicious executable region is an important lead. The next question is
what references it. A callback address stored in a recovered scheduling object
adds a specific association between that region and application infrastructure.
That gives an analyst concrete object addresses, memory properties and recovery
paths to investigate alongside threads, modules, handles and other evidence.

WATER brings these observations into one workflow: check support, triage,
inspect objects, examine integrity, follow relationships and inspect bounded
callback-entry flow. The graph describes the acquired snapshot; it does not
supply a historical attack timeline.

## The clearest demonstration of added value

In the retained comparative case, the ordinary Volatility workflow found the
process, its threads, a private RWX region, loaded modules and completion
handles. WATER additionally recovered Work, Timer, Wait and I/O objects
referencing the same callback, with the provenance of their recovery.

The additional object addresses, shared callback and recovery paths are visible
in the output fields and available for further correlation.
[Inspect the comparative record](../evidence-companion/reports/baseline-comparison.json).
That case uses PID 5012; the separately supplied public demo uses PID 4692.

## What you can verify

| Question | Material to inspect | Scope of the evidence |
| :--- | :--- | :--- |
| Does the distributed demonstration reproduce? | [Installation guide](GETTING_STARTED.md) and [frozen outputs](../release/demo/expected/) | Public controlled sample: 12 objects, four Critical rows, eight expected outputs. |
| What does WATER add to ordinary commands? | [Recorded comparison](../evidence-companion/reports/baseline-comparison.json) | One controlled case, with command results and output hashes. |
| What Windows support is actually registered? | [Compatibility](analyst/COMPATIBILITY.md) and [registration summary](../evidence-companion/reports/registration-summary.json) | Nine exact identities; coverage varies by case and view. |
| Is the package reproducible? | [Release verification](../verification/README.md) | Recorded identical builds, 134 scoped checks and fresh installation of the identified ZIP. |
| What is distinctive relative to prior work? | [Recorded novelty review](../release/docs/NOVELTY_REVIEW.md) | Named source snapshots and contest entries, with an explicit review boundary. |

## Three points to inspect in the demo

1. **Four object classes, one callback.** Find the Work, Timer, Wait and I/O
   rows that share a callback. Four Critical rows are four relationships,
   not four independently demonstrated attacks.
2. **Provenance and memory properties.** Inspect how each object was reached
   and the callback's mapping and protection. Follow the corresponding
   graph relationships back to those observations.
3. **Reproducibility and limits.** Compare all eight expected outputs.
   Confirm that risk is a review priority and that an unsupported identity
   is rejected before private structures are interpreted.

## How to judge the contribution

The practical contribution is access to a previously unrepresented relationship
in the recorded baseline workflow. The engineering contribution is the
combination of bounded reconstruction, provenance, separate analytical views,
exact identity selection and reproducible controls.

Adaptation is a separate research workflow for deriving and validating a
candidate layout. It does not automatically turn an unknown Windows update
into supported input. No field in this snapshot proves who created an object,
when a callback executed or whether an anomaly is malicious.

[Technical narrative](CONTEST_NARRATIVE.md) · [Evidence index](../evidence-companion/README.md) ·
[Semantic clarifications](errata/1.0.0.md)
