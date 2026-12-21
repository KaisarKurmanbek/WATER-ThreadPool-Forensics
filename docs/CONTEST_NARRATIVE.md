# WATER — contest narrative

**Author:** Kurmanbek Kaisar Asyluly  
**Entry:** Individual contribution  
**Project:** WATER — Windows Asynchronous Thread-Pool Evidence Reconstruction  
**Research title:** *Provenance-Aware Reconstruction of Windows User-Mode Thread-Pool Topologies from Volatile Memory*

## Abstract

Memory investigations can identify suspicious executable regions without
recovering the scheduling objects that reference them. WATER addresses this
gap for Windows user-mode thread pools. It is a read-only Volatility 3 extension
that reconstructs Work, Timer, Wait and I/O objects from supported memory
images, preserves their recovery provenance and correlates their callbacks
with memory and module evidence. Six coordinated views support identity
checking, triage, object inspection, structural review, relationship graphs
and bounded callback-entry analysis.

In a recorded controlled comparison, ordinary Volatility commands exposed the
process, threads, a private RWX region and completion resources. WATER added
four concrete scheduling objects referencing the same callback, together with
the paths through which they were recovered. A separately supplied public
sample reproduces 12 objects, four Critical rows and eight frozen outputs.
The contribution is an inspectable reconstruction workflow that helps an
examiner move from a suspicious address to a documented object relationship.

## Motivation: recover the context that makes a finding useful

Windows thread pools support ordinary asynchronous application work. A callback
may be associated with submitted work, a timer, a wait or I/O completion.
Forensic analysis benefits from recovering the surviving objects behind those
associations: the address of a suspicious page alone does not identify which
thread-pool objects reference it.

WATER makes that connection available for investigation. An examiner can ask
which objects reference a callback, which supported roots reached those
objects, what memory contains the callback and which structural observations
need explanation. Those answers provide concrete pivots for further analysis
with process, thread, handle, module, VAD, disk and telemetry evidence.

## Contribution: reconstruct, preserve and explain

WATER brings four scheduling classes into one object model. Supported recovery
paths include pool lists, timer structures, wait-completion evidence, file
completion context and I/O completion resources, where available for the
selected identity and captured state. Recovery retains provenance so a result
can be assessed through the fields and paths that support it.

Callback correlation adds memory placement, protection, backing and module
context when available. Integrity observations remain separate from the risk
priority of the callback. An inconsistent structure and an unusual executable
region are therefore distinguishable investigative observations.

The Graph view presents recovered relationships; CallbackFlow adds bounded,
non-executing inspection of callback entry bytes. Neither view establishes a
historical execution chain. ProfileInfo checks exact support before parsing,
and Summary provides a starting point for the detailed views.

The practical advance is a repeatable route from a captured structure to an
explainable finding. The six commands are different views of that evidence,
rather than six unrelated detectors.

## Demonstrated value and evaluation

The retained comparative case shows the incremental result directly. Standard
commands found the target process, two threads, a private RWX region, modules
and completion handles. WATER recovered Work, Timer, Wait and I/O objects
referencing the same callback. Some objects were observed through more than
one supported root. The comparison is available as a structured record with
output hashes; it is one controlled case, not a universal performance claim.

The public demonstration is a separate, purpose-built sample on Windows 10
x64 19045.6456. It contains ordinary objects and controlled unusual callback
relationships. The expected result is **12 objects, four Critical rows and
8/8 matching outputs**. All four Critical rows reference one shared callback;
they do not represent four demonstrated attacks. The callback is not invoked
during acquisition.

The identified December release records **134 passing scoped checks**, all
six command help checks, a fresh installation and a complete demo replay.
Two clean builds produced identical archive bytes. These checks establish
reproducibility within their recorded scope. They do not establish an analyst
time-saving estimate, a malware-detection rate or a population-wide
false-positive rate. Historical reviews are identified separately from the
current package validation.

## Support and adaptation

The runtime registers **nine exact Windows x64 identities** covering specific
Windows 10, Windows 11, Server 2022 and Server 2025 captures. These are exact
records, not support for every update within those product families.

An unregistered identity is rejected before private-layout object parsing.
Adaptation is a separate workflow: derive a candidate layout, bind it to the
relevant identity and memory evidence, validate it and require additional
validation before reusable registration. Ordinary commands do not silently
fall back to a nearby layout. Coverage remains dependent on the registered
identity, recovery path and memory that survived acquisition.

## Position relative to prior work

Thread-pool abuse, process injection and callback analysis are established
areas. The project's recorded review of named Volatility core and community
snapshots, related research and the listed 2024/2025 contest entries found no
equivalent offline workflow combining the four object classes, multiple
recovery roots, callback-memory correlation, integrity and relationship views,
bounded entry-flow analysis and exact identity selection.

This is a scoped novelty finding. WATER's contribution is the implemented
forensic reconstruction method and its reviewable evidence. Its value does
not depend on a worldwide-first claim.

## Why this contribution deserves consideration

**Investigative usefulness.** WATER answers an actionable question: which
recovered scheduling objects reference this callback, and what supports each
connection? The answer directs review toward concrete objects and memory
regions and provides material another examiner can inspect.

**Technical depth.** Private-layout handling, bounded recovery, multiple
recovery paths, normalization, callback correlation and deterministic graph
exports work together as a forensic method. Exact identity checks and explicit
unknowns support disciplined interpretation.

**Demonstrability.** Reviewers can install the released extension, acquire the
separately supplied permitted sample, reproduce the frozen outputs and inspect
the relationships themselves. The case comparison shows the additional output
in the context of familiar Volatility commands.

**Transferable value.** Structured outputs and documented provenance make the
results usable beyond one console session: for analyst handover, case notes,
peer review and further correlation. These are enabled uses, not measured
claims about adoption or analyst productivity.

WATER gives analysts a concrete way to investigate the scheduling context of
callback memory and to explain the evidence behind that context.

## Verification references

- [Recorded command comparison](../evidence-companion/reports/baseline-comparison.json).
- [Installation and public demonstration](GETTING_STARTED.md).
- [Release validation](../verification/README.md).
- [Exact compatibility](../release/docs/COMPATIBILITY.md) and [adaptive workflow](../release/docs/ADAPTIVE_WORKFLOW.md).
- [Prior-work review](../release/docs/NOVELTY_REVIEW.md).
- [Evidence index](../evidence-companion/README.md) and [1.0.0 clarifications](errata/1.0.0.md).
