# Runtime implementation map

Checked against the unchanged 1.0.0 source closure on 20 December 2026.

The public `volatility3_plugins/threadpool.py` facade exposes six commands.
Objects routes through `ThreadPoolObjectsGlobalV0110`. Summary consumes the
same object extraction path; analysis views normalize its output rather than
introducing another object-discovery algorithm.

| Layer | Responsibility |
| :--- | :--- |
| `threadpool_global_v0110` | Exact profile, layout and dispatcher authority. |
| `threadpool_adaptive_v099` / `process_source_v099` | Process source and the public object output shape. |
| `threadpool_adaptive_v098` / `timer_heap_orphan_v095` | Timer-heap provenance normalization and alternate-root recovery. |
| `threadpool_adaptive_v097` / `risk_scoring_v097` | Effective callback scoring, including file-backed VAD handling. |
| v096/v093/v092 adaptive and classification mixins | Dispatcher resolution, exact RVA classification and bound profile adapters. |
| `threadpool_v091` / `_ExternalProfileMixin` | Layout adaptation into the underlying parser. |
| `threadpool_inspector…ThreadPoolObjects` / `ThreadPoolTimers` | Memory reads, bounded walks and base object extraction. |

Version suffixes are implementation identifiers. A module with an older
suffix can still be on the active method-resolution path. Removing such
modules by filename age would risk changing the tested runtime.

The effective scoring method is the v097 mixin, which distinguishes
file-backed VAD evidence from private executable memory. Reviewing only the
base class does not describe all runtime behavior.

The Summary helper is single-pass, but the 1.0.0 command wrapper first collects
rows in a list. See the [errata](errata/1.0.0.md). New observability hooks must
account for post-processing of provenance and score and for early exits in
base walkers; they cannot infer completeness from emitted rows alone.
