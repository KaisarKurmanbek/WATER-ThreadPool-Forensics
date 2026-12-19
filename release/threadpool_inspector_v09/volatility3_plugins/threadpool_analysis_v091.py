"""v0.9.1 analysis views using wrapper/direct-aware TP_IO extraction."""

from threadpool_inspector_v09.volatility3_plugins import threadpool_analysis_v09 as v09
from threadpool_inspector_v09.volatility3_plugins.threadpool_v091 import (
    ThreadPoolObjectsV091,
)


class ThreadPoolIntegrityV091(v09._ObjectRowsMixin, ThreadPoolObjectsV091):
    _version = (0, 9, 1)
    _integrity_generator = v09.ThreadPoolIntegrityV09._integrity_generator
    run = v09.ThreadPoolIntegrityV09.run


class ThreadPoolGraphV091(v09._ObjectRowsMixin, ThreadPoolObjectsV091):
    _version = (0, 9, 1)
    _graph_generator = v09.ThreadPoolGraphV09._graph_generator
    run = v09.ThreadPoolGraphV09.run


class ThreadPoolCallbackFlowV091(v09._ObjectRowsMixin, ThreadPoolObjectsV091):
    _version = (0, 9, 1)
    _captured_bytes = staticmethod(v09.ThreadPoolCallbackFlowV09._captured_bytes)
    _callback_flow_generator = v09.ThreadPoolCallbackFlowV09._callback_flow_generator
    _target_region = v09.ThreadPoolCallbackFlowV09._target_region
    _leaf_pte_evidence = staticmethod(
        v09.ThreadPoolCallbackFlowV09._leaf_pte_evidence
    )
    _target_evidence = v09.ThreadPoolCallbackFlowV09._target_evidence
    run = v09.ThreadPoolCallbackFlowV09.run
