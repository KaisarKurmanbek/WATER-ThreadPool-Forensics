# Evidence companion

Documentation revision: 20 December 2026. Applies to the unchanged WATER 1.0.0
archive identified in [release identity](reports/release-identity.json).

This companion makes selected retained results inspectable without exposing
the development environment. It is not the complete primary evidence corpus
and does not claim a new independent audit or RAM replay.

| Question | Inspectable evidence | Boundary |
| :--- | :--- | :--- |
| Which exact profiles are registered? | [Registration summary](reports/registration-summary.json) | Nine exact identities, not Windows-family-wide support. |
| Which cases and views appear directly in the aggregate gate? | [Direct evidence matrix](compatibility-direct-evidence.csv) | 27 entries; predecessor gates may add cases. Missing cells are not automatically PASS. |
| What does WATER add to standard commands? | [Baseline comparison](reports/baseline-comparison.json) | One controlled case; malfind already observes its suspicious region. |
| What resources did that comparison use? | [Performance observations](reports/performance-observations.json) | Single runs; concurrent framework sequences; not a statistical benchmark. |
| Was installation reproduced? | [Historical installation review](reports/installation-review.json) | Earlier ZIP; external reviewer independence is not established by the record. |
| Are all predecessor records accessible? | [Predecessor availability](reports/predecessor-availability.json) | Eight of eight unique direct authorities located; full transitive traversal remains outstanding. |
| What source records were used? | [Source digests and derivation](source-records.json) | Digests do not make unavailable primary records independently reproducible. |

The public sample workflow remains in the
[getting-started guide](../docs/GETTING_STARTED.md); its
[frozen outputs](../release/demo/expected/) are provided with the source.
Read the [semantic clarifications](../docs/errata/1.0.0.md), especially the
meaning of `CallbackDirty` and Summary memory use.

## Evidence levels

- **Reproducible public sample:** source, permitted sample, commands and
  expected outputs are available for the designated demonstration.
- **Inspectable result:** this companion exposes results and their scope,
  while some underlying inputs or reports remain retained internally.
- **Historical unchanged runtime:** a result applies to a recorded predecessor;
  current packaging review is a distinct claim.
- **Not established:** a relevant source or test has not been located or run.

Derived reports use an allowlist of fields from the original records. They
retain outcomes and limitations and omit internal environment paths. Their
own hashes are recorded separately. They must not be represented as unchanged
copies of the originals.

## Interpretation

Agreement across framework versions establishes output parity under the
recorded conditions. It does not independently establish that a recovered
object is correct. Four correlated memory properties do not constitute four
independent proofs, and several objects sharing a callback do not establish
several attacks. A count of benign object rows is not a count of independent
systems.

This revision makes evidence more accessible. Full per-root evaluation,
additional holdout captures and new observation-completeness reporting remain
separate planned work.
