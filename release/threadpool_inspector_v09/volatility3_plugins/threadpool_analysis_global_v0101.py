"""Expert views over the ordinary two-identity v0.10.1 object stream."""

from threadpool_inspector_v09.row_adapter import object_row
from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.volatility3_plugins import threadpool_analysis_v09 as v09

try:
    from volatility3.plugins.threadpool_global_v0101 import (
        ThreadPoolObjectsGlobalV0101,
    )
except ImportError as error:
    if error.name != "volatility3.plugins.threadpool_global_v0101":
        raise
    from threadpool_inspector_v09.volatility3_plugins.threadpool_global_v0101 import (
        ThreadPoolObjectsGlobalV0101,
    )


class _GlobalV0101ObjectRowsMixin:
    def _v09_object_rows(self):
        filter_func = release.pslist.PsList.create_pid_filter(
            self.config.get("pid", None)
        )
        all_procs = self._processes_v099()
        target_procs = [proc for proc in all_procs if not filter_func(proc)]
        self._v09_processes = {}
        for proc in target_procs:
            try:
                self._v09_processes[int(proc.UniqueProcessId)] = proc
            except (
                TypeError,
                ValueError,
                release.exceptions.InvalidAddressException,
            ):
                continue
        for _level, values in self._objects_generator(
            target_procs,
            completion_source_procs=all_procs,
        ):
            yield object_row(values)


class ThreadPoolIntegrityGlobalV0101(
    _GlobalV0101ObjectRowsMixin,
    v09._ObjectRowsMixin,
    ThreadPoolObjectsGlobalV0101,
):
    _version = (0, 10, 1)
    _integrity_generator = v09.ThreadPoolIntegrityV09._integrity_generator
    run = v09.ThreadPoolIntegrityV09.run


class ThreadPoolGraphGlobalV0101(
    _GlobalV0101ObjectRowsMixin,
    v09._ObjectRowsMixin,
    ThreadPoolObjectsGlobalV0101,
):
    _version = (0, 10, 1)
    _graph_generator = v09.ThreadPoolGraphV09._graph_generator
    run = v09.ThreadPoolGraphV09.run


class ThreadPoolCallbackFlowGlobalV0101(
    _GlobalV0101ObjectRowsMixin,
    v09._ObjectRowsMixin,
    ThreadPoolObjectsGlobalV0101,
):
    _version = (0, 10, 1)
    _captured_bytes = staticmethod(v09.ThreadPoolCallbackFlowV09._captured_bytes)
    _callback_flow_generator = v09.ThreadPoolCallbackFlowV09._callback_flow_generator
    _target_region = v09.ThreadPoolCallbackFlowV09._target_region
    _leaf_pte_evidence = staticmethod(v09.ThreadPoolCallbackFlowV09._leaf_pte_evidence)
    _target_evidence = v09.ThreadPoolCallbackFlowV09._target_evidence
    run = v09.ThreadPoolCallbackFlowV09.run
