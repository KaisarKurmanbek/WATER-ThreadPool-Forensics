"""Adaptive v0.9.2 Graph, Integrity and CallbackFlow analysis views.

All three commands inherit the same exact-dump candidate, RAM-consensus and
active-layer verification performed by ``ThreadPoolObjectsAdaptiveV092``.
They only transform the already verified object rows; no analysis view can
bypass or weaken the adaptive promotion gate.
"""

from threadpool_inspector_v09.volatility3_plugins import threadpool_analysis_v09 as v09

try:
    # Volatility loads a -p directory as top-level modules.  Prefer that name
    # so importing this analysis module does not register a second package-
    # qualified copy of the adaptive objects plugin.
    from threadpool_adaptive_v092 import ThreadPoolObjectsAdaptiveV092
except ImportError:  # package import used by tests and normal Python callers
    from threadpool_inspector_v09.volatility3_plugins.threadpool_adaptive_v092 import (
        ThreadPoolObjectsAdaptiveV092,
    )


class ThreadPoolIntegrityAdaptiveV092(
    v09._ObjectRowsMixin, ThreadPoolObjectsAdaptiveV092
):
    _version = (0, 9, 2)
    _integrity_generator = v09.ThreadPoolIntegrityV09._integrity_generator
    run = v09.ThreadPoolIntegrityV09.run


class ThreadPoolGraphAdaptiveV092(v09._ObjectRowsMixin, ThreadPoolObjectsAdaptiveV092):
    _version = (0, 9, 2)
    _graph_generator = v09.ThreadPoolGraphV09._graph_generator
    run = v09.ThreadPoolGraphV09.run


class ThreadPoolCallbackFlowAdaptiveV092(
    v09._ObjectRowsMixin, ThreadPoolObjectsAdaptiveV092
):
    _version = (0, 9, 2)
    _captured_bytes = staticmethod(v09.ThreadPoolCallbackFlowV09._captured_bytes)
    _callback_flow_generator = v09.ThreadPoolCallbackFlowV09._callback_flow_generator
    _target_region = v09.ThreadPoolCallbackFlowV09._target_region
    _leaf_pte_evidence = staticmethod(
        v09.ThreadPoolCallbackFlowV09._leaf_pte_evidence
    )
    _target_evidence = v09.ThreadPoolCallbackFlowV09._target_evidence
    run = v09.ThreadPoolCallbackFlowV09.run
