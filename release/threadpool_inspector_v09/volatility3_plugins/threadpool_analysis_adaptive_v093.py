"""v0.9.3 expert views over the exact-RVA-first adaptive object stream."""

from threadpool_inspector_v09.volatility3_plugins import threadpool_analysis_v09 as v09

try:
    from threadpool_adaptive_v093 import ThreadPoolObjectsAdaptiveV093
except ImportError:
    from threadpool_inspector_v09.volatility3_plugins.threadpool_adaptive_v093 import (
        ThreadPoolObjectsAdaptiveV093,
    )


class ThreadPoolIntegrityAdaptiveV093(
    v09._ObjectRowsMixin, ThreadPoolObjectsAdaptiveV093
):
    _version = (0, 9, 3)
    _integrity_generator = v09.ThreadPoolIntegrityV09._integrity_generator
    run = v09.ThreadPoolIntegrityV09.run


class ThreadPoolGraphAdaptiveV093(v09._ObjectRowsMixin, ThreadPoolObjectsAdaptiveV093):
    _version = (0, 9, 3)
    _graph_generator = v09.ThreadPoolGraphV09._graph_generator
    run = v09.ThreadPoolGraphV09.run


class ThreadPoolCallbackFlowAdaptiveV093(
    v09._ObjectRowsMixin, ThreadPoolObjectsAdaptiveV093
):
    _version = (0, 9, 3)
    _captured_bytes = staticmethod(v09.ThreadPoolCallbackFlowV09._captured_bytes)
    _callback_flow_generator = v09.ThreadPoolCallbackFlowV09._callback_flow_generator
    _target_region = v09.ThreadPoolCallbackFlowV09._target_region
    _leaf_pte_evidence = staticmethod(
        v09.ThreadPoolCallbackFlowV09._leaf_pte_evidence
    )
    _target_evidence = v09.ThreadPoolCallbackFlowV09._target_evidence
    run = v09.ThreadPoolCallbackFlowV09.run
