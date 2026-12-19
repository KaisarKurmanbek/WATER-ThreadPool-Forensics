"""Expert views over the candidate-v3 adaptive object stream."""

from threadpool_inspector_v09.volatility3_plugins import threadpool_analysis_v09 as v09
from threadpool_inspector_v09.volatility3_plugins.threadpool_adaptive_v098 import (
    ThreadPoolObjectsAdaptiveV098,
)


class ThreadPoolIntegrityAdaptiveV098(v09._ObjectRowsMixin, ThreadPoolObjectsAdaptiveV098):
    _version = (0, 9, 8)
    _integrity_generator = v09.ThreadPoolIntegrityV09._integrity_generator
    run = v09.ThreadPoolIntegrityV09.run


class ThreadPoolGraphAdaptiveV098(v09._ObjectRowsMixin, ThreadPoolObjectsAdaptiveV098):
    _version = (0, 9, 8)
    _graph_generator = v09.ThreadPoolGraphV09._graph_generator
    run = v09.ThreadPoolGraphV09.run


class ThreadPoolCallbackFlowAdaptiveV098(
    v09._ObjectRowsMixin, ThreadPoolObjectsAdaptiveV098
):
    _version = (0, 9, 8)
    _captured_bytes = staticmethod(v09.ThreadPoolCallbackFlowV09._captured_bytes)
    _callback_flow_generator = v09.ThreadPoolCallbackFlowV09._callback_flow_generator
    _target_region = v09.ThreadPoolCallbackFlowV09._target_region
    _leaf_pte_evidence = staticmethod(v09.ThreadPoolCallbackFlowV09._leaf_pte_evidence)
    _target_evidence = v09.ThreadPoolCallbackFlowV09._target_evidence
    run = v09.ThreadPoolCallbackFlowV09.run
