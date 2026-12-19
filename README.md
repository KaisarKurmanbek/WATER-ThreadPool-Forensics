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
  <a href="https://github.com/KaisarKurmanbek/WATER-Research/releases/tag/v1.0.0">Download</a>
</p>

# Investigate the connections behind a callback.

**WATER makes Windows thread-pool relationships inspectable in an offline RAM image.**
It recovers Work, Timer, Wait and I/O objects, connects them to callback memory,
and preserves the evidence supporting each relationship.

For analysts, this opens a deeper question than where suspicious bytes reside:
**which recovered scheduling objects reference those bytes, and what supports that conclusion?**

Built for **Volatility 3** · Supported **Windows x64** identities · **Read-only** analysis

## Why this matters

A private executable page is a lead. Connecting it to concrete scheduling objects
adds context that can change the direction of an investigation. WATER exposes
that context as reproducible evidence: object types, recovery paths, callback
properties, structural observations and relationships.

| Investigation need | What WATER contributes |
| :--- | :--- |
| Explain a suspicious callback | Identify the recovered Work, Timer, Wait or I/O objects that reference it. |
| Assess the strength of a finding | Inspect recovery provenance and separate structural consistency from callback risk. |
| Investigate beyond a single object list | Correlate supported alternate recovery roots where their structures survive. |
| Share an auditable conclusion | Export structured findings and relationship graphs with explicit boundaries. |

The research contribution is **a unified offline reconstruction workflow**.
Within the project's recorded review of Volatility core, community plugins and
2024/2025 contest entries, no equivalent combination was identified. That is a
bounded novelty finding, not a claim of worldwide priority.
[Read the contribution and prior-work analysis →](docs/WHY_WATER.md)

## See the difference in one case

<img src="assets/evidence-map.svg" alt="Controlled demo: Work, Timer, Wait and I/O objects connect a recovered pool to one private writable executable callback. The callback is never invoked." width="100%">

The public controlled sample contains four scheduling classes pointing at one
private writable executable callback. WATER reconstructs those relationships
without running the callback. The full output contains ordinary objects as well
as the four controls shown above.

| Controlled demo | December release validation |
| :--- | :--- |
| **12** recovered objects | **134 / 134** scoped checks passed |
| **4** Critical controls | **6 / 6** command help checks passed |
| **8 / 8** frozen outputs matched | Fresh installation and full demo from the final ZIP |

These are reproducibility results for retained controls, not estimates of detection
rate. Critical means **review priority**. A snapshot does not establish execution,
creator identity or attacker intent.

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

[Full analyst guide](release/docs/USER_GUIDE.md) · [Руководство на русском](release/docs/USER_GUIDE_RU.md)

## Reproduce it

1. Download `WATER-1.0.0.zip` and its checksum from the [release](https://github.com/KaisarKurmanbek/WATER-Research/releases/tag/v1.0.0).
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

[Exact compatibility matrix](release/docs/COMPATIBILITY.md) ·
[Adaptive workflow](release/docs/ADAPTIVE_WORKFLOW.md) ·
[Limits of interpretation](release/docs/LIMITATIONS.md)

## Research & documentation

- **[Research edition](papers/WATER-Research-Paper-2026.pdf)** — method, evidence model and evaluation.
- **[White paper](papers/WATER-White-Paper-2026.pdf)** — the complete technical narrative.
- **[Judge quickstart](papers/WATER-Judge-Start-Here-2026.pdf)** — a one-page entry point.
- **[Documentation index](docs/README.md)** — installation, output schema, compatibility and troubleshooting.

Maintained by **Kurmanbek Kaisar Asyluly**. [Citation](CITATION.cff).
Licensed under [VSL 1.0](LICENSE); see [NOTICE](NOTICE) and [third-party notices](THIRD_PARTY_NOTICES.md).
This repository is private. Reviewer access, public source availability and ICLA
confirmation are separate from technical validation.
