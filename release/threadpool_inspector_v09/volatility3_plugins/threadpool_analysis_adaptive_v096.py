"""v0.9.6 expert views over the corrected adaptive object stream."""

from threadpool_inspector_v09.volatility3_plugins import threadpool_analysis_v09 as v09
from threadpool_inspector_v09.volatility3_plugins.threadpool_adaptive_v096 import (
    ThreadPoolObjectsAdaptiveV096,
)


class ThreadPoolIntegrityAdaptiveV096(
    v09._ObjectRowsMixin, ThreadPoolObjectsAdaptiveV096
):
    _version = (0, 9, 6)
    _integrity_generator = v09.ThreadPoolIntegrityV09._integrity_generator
    run = v09.ThreadPoolIntegrityV09.run


class ThreadPoolGraphAdaptiveV096(v09._ObjectRowsMixin, ThreadPoolObjectsAdaptiveV096):
    _version = (0, 9, 6)
    _graph_generator = v09.ThreadPoolGraphV09._graph_generator
    run = v09.ThreadPoolGraphV09.run


class ThreadPoolCallbackFlowAdaptiveV096(
    v09._ObjectRowsMixin, ThreadPoolObjectsAdaptiveV096
):
    _version = (0, 9, 6)
    _captured_bytes = staticmethod(v09.ThreadPoolCallbackFlowV09._captured_bytes)
    _callback_flow_generator = v09.ThreadPoolCallbackFlowV09._callback_flow_generator
    _target_region = v09.ThreadPoolCallbackFlowV09._target_region
    _leaf_pte_evidence = staticmethod(
        v09.ThreadPoolCallbackFlowV09._leaf_pte_evidence
    )
    _target_evidence = v09.ThreadPoolCallbackFlowV09._target_evidence
    run = v09.ThreadPoolCallbackFlowV09.run
