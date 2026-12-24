<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/cover-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/cover-light.svg">
  <img src="assets/cover-light.svg" alt="WATER — Windows Asynchronous Thread-Pool Evidence Reconstruction" width="100%">
</picture>

<p align="center">
  <a href="docs/GETTING_STARTED.md"><strong>Get started</strong></a> &nbsp; / &nbsp;
  <a href="docs/WHY_WATER.md">Why WATER</a> &nbsp; / &nbsp;
  <a href="papers/WATER-Research-Paper-2026.pdf">Research paper</a> &nbsp; / &nbsp;
  <a href="docs/README.md">Documentation</a> &nbsp; / &nbsp;
  <a href="https://github.com/KaisarKurmanbek/WATER-ThreadPool-Forensics/releases/tag/v1.0.0">Download</a>
</p>

# Reconstruct the scheduling context behind suspicious memory.

**WATER connects recovered Windows thread-pool objects to the callback memory they reference.**
For an analyst examining an offline RAM image, it answers a concrete question:
**which Work, Timer, Wait or I/O objects point to this callback, and what evidence supports each connection?**

WATER — **Windows Asynchronous Thread-Pool Evidence Reconstruction** — is a
read-only extension for **Volatility 3**, targeting registered **Windows x64**
identities. Six coordinated views expose objects, recovery provenance,
structural observations, callback memory and relationships.

[Read the two-minute reviewer brief →](docs/REVIEWER_BRIEF.md)

## The investigative gap WATER addresses

A private executable page tells an examiner where to look. Its scheduling
context helps explain the role that page may have inside a process.
WATER reconstructs that context from surviving thread-pool structures and
retains the evidence needed to inspect each result.

In the recorded controlled comparison, `malfind` identified a private RWX
region; thread and handle commands exposed surrounding process resources.
WATER added **four concrete scheduling objects referencing the same callback**,
including their object types and recovery paths. That is the contribution:
a relationship the examiner can inspect, correlate and reproduce.
[Inspect the comparison](evidence-companion/reports/baseline-comparison.json).

| Analyst question | Evidence WATER contributes | Practical next step |
| :--- | :--- | :--- |
| What references this callback? | Recovered Work, Timer, Wait and I/O object addresses. | Focus review on the objects associated with the memory region. |
| How was this object found? | Recovery roots and supporting fields. | Evaluate the basis of the finding and compare surviving paths. |
| Is the object inconsistent, or is its callback memory unusual? | Separate integrity observations and callback risk reasons. | Investigate structural and memory evidence on their own terms. |
| Can another examiner check my conclusion? | Structured output, relationship graphs and frozen demo results. | Reproduce the result and inspect the evidence behind it. |

The recorded prior-work review found no equivalent combination in its specified
Volatility core, community and contest sources. The contribution is a unified
offline reconstruction workflow with inspectable provenance.
[Contribution, prior work and scope →](docs/WHY_WATER.md)

## See the difference in one case

<img src="assets/evidence-map.svg" alt="Controlled demo: Work, Timer, Wait and I/O objects connect a recovered pool to one private writable executable callback. The callback is never invoked." width="100%">

The public controlled sample contains four scheduling classes pointing at one
private writable executable callback. WATER reconstructs those relationships
without running the callback. The full output contains ordinary objects as well
as the four controls shown above.

| Controlled demo | December release validation |
| :--- | :--- |
| **12** recovered objects | **134 / 134** scoped checks passed |
| **4** Critical object rows | **6 / 6** command help checks passed |
| **8 / 8** frozen outputs matched | Fresh installation and full demo from the final ZIP |

The four Critical rows reference **one shared callback**. Critical means
**review priority**; the snapshot does not establish execution, creator identity
or attacker intent. These results demonstrate reproducibility of controlled
relationships, not a measured malware-detection rate.

[Inspect the frozen outputs](release/demo/expected/) · [Validation scope](verification/README.md)

## One object model. Six analytical views.

| Command | Analyst question |
| :--- | :--- |
| `threadpool.ProfileInfo` | Can this exact identity be parsed safely? |
| `threadpool.Summary` | Where should I focus first? |
| `threadpool.Objects` | Which objects and callbacks are present? |
| `threadpool.Integrity` | Which structural observations need explanation? |
| `threadpool.Graph` | How do recovered objects relate? |
| `threadpool.CallbackFlow` | What bounded entry flow is visible at the callback? |

[Full analyst guide](docs/analyst/USER_GUIDE.md) · [Руководство на русском](docs/analyst/USER_GUIDE_RU.md)

## Reproduce it

1. Download `WATER-1.0.0.zip` and its checksum from the [release](https://github.com/KaisarKurmanbek/WATER-ThreadPool-Forensics/releases/tag/v1.0.0).
2. Follow the [installation and demo guide](docs/GETTING_STARTED.md).
3. Obtain the separate RAM kit, run the demo and compare all eight outputs.

**Validated framework:** Volatility 3 `2.28.2`. **Python:** ≥3.9.
Microsoft symbols are downloaded and validated separately on the first demo run;
a matching offline-symbol option is available.

The `release/` tree is an exact extraction of the verified ZIP. Presentation files
are separate. Use the attached WATER ZIP for the attested demo, rather than
GitHub's automatic source archive.

## Exact support. Deliberate adaptation.

The current runtime registers **nine exact Windows x64 identities**, covering
specific Windows 10, Windows 11, Server 2022 and Server 2025 captures.
It validates native module identity and kernel scope before interpreting private
structures. Unknown identities stop before object parsing.

Adaptation happens in a **separate, evidence-bound research workflow**: derive a
candidate layout, test it against the exact image, and require independent
validation before reusable registration. It is a route to expanding support,
not an assumption that neighboring Windows updates share the same layout.

[Exact compatibility matrix](docs/analyst/COMPATIBILITY.md) ·
[Adaptive workflow](docs/analyst/ADAPTIVE_WORKFLOW.md) ·
[Limits of interpretation](docs/analyst/LIMITATIONS.md)

## Research & documentation

- **[Reviewer brief](papers/WATER-Reviewer-Brief.pdf)** — investigative value, evidence and a short evaluation route.
- **[Contest narrative](docs/CONTEST_NARRATIVE.md)** — motivation, contribution and practical significance.
- **[Research edition](papers/WATER-Research-Paper-2026.pdf)** — method, evidence model and evaluation.
- **[White paper](papers/WATER-White-Paper-2026.pdf)** — the complete technical narrative.
- **[Judge quickstart](papers/WATER-Judge-Start-Here-2026.pdf)** — a one-page entry point.
- **[Documentation index](docs/README.md)** — installation, output schema, compatibility and troubleshooting.

The current papers and [analyst guides](docs/README.md) incorporate the
[1.0.0 clarifications](docs/errata/1.0.0.md). Read those clarifications alongside
the original documentation preserved inside the verified ZIP.

Maintained by **Kurmanbek Kaisar Asyluly**. [Citation](CITATION.cff).
Licensed under [VSL 1.0](LICENSE); see [NOTICE](NOTICE) and [third-party notices](THIRD_PARTY_NOTICES.md).
Source code, documentation and release downloads are publicly available.
ICLA confirmation and contest acceptance are separate from technical validation.
