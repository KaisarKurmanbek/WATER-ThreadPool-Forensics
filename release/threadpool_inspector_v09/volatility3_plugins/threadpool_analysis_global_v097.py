"""Expert views over the ordinary exact no-PDB v0.9.7 object stream.

The promoted v0.9.7 profile carries object offsets outside the frozen release
module.  Analysis views therefore have to apply those offsets while the base
object rows are materialized.  The mutation is deliberately bounded and is
always undone before a view starts consuming the normalized rows.
"""

from __future__ import annotations

from typing import ContextManager, Iterable, Mapping

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.temporary_attributes import temporary_attributes
from threadpool_inspector_v09.volatility3_plugins import threadpool_analysis_v09 as v09
try:
    # Volatility mounts every explicit ``-p`` directory below its canonical
    # ``volatility3.plugins`` namespace.  Import the sibling through that same
    # namespace so the Objects class is registered exactly once and retains
    # the three-part module name required by the OS stacker.
    from volatility3.plugins.threadpool_global_v097 import (
        ThreadPoolObjectsGlobalV097,
    )
except ImportError as error:  # Package import used by unit tests/source tooling.
    if error.name != "volatility3.plugins.threadpool_global_v097":
        raise
    from threadpool_inspector_v09.volatility3_plugins.threadpool_global_v097 import (
        ThreadPoolObjectsGlobalV097,
    )


class _GlobalV097ObjectRowsMixin(v09._ObjectRowsMixin):
    """Adapts exact no-PDB rows without weakening its runtime identity gate."""

    def _temporary_object_offsets(self) -> ContextManager[None]:
        self._load_candidate_profile()
        layout = self._candidate_object_layout
        if layout is None:
            raise ValueError("v0.9.7 exact object layout is unavailable")

        updates = {}
        for field, constant in self._offset_names().items():
            if field not in layout:
                raise ValueError(
                    f"v0.9.7 exact object layout is missing {field}"
                )
            updates[constant] = int(layout[field])

        return temporary_attributes(release, updates)

    def _v09_object_rows(self) -> Iterable[Mapping[str, object]]:
        filter_func = release.pslist.PsList.create_pid_filter(
            self.config.get("pid", None)
        )
        all_procs = list(self._pool_scanned_processes())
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

        # Materialize while the promoted offsets are active.  In particular,
        # never suspend this generator at a public yield with release globals
        # temporarily changed.
        with self._temporary_object_offsets():
            rows = list(
                self._objects_generator(
                    target_procs,
                    completion_source_procs=all_procs,
                )
            )
        for _level, values in rows:
            yield v09.object_row(values)


class ThreadPoolIntegrityGlobalV097(
    _GlobalV097ObjectRowsMixin,
    ThreadPoolObjectsGlobalV097,
):
    _version = (0, 9, 7)
    _integrity_generator = v09.ThreadPoolIntegrityV09._integrity_generator
    run = v09.ThreadPoolIntegrityV09.run


class ThreadPoolGraphGlobalV097(
    _GlobalV097ObjectRowsMixin,
    ThreadPoolObjectsGlobalV097,
):
    _version = (0, 9, 7)
    _graph_generator = v09.ThreadPoolGraphV09._graph_generator
    run = v09.ThreadPoolGraphV09.run


class ThreadPoolCallbackFlowGlobalV097(
    _GlobalV097ObjectRowsMixin,
    ThreadPoolObjectsGlobalV097,
):
    _version = (0, 9, 7)
    _captured_bytes = staticmethod(v09.ThreadPoolCallbackFlowV09._captured_bytes)
    _callback_flow_generator = v09.ThreadPoolCallbackFlowV09._callback_flow_generator
    _target_region = v09.ThreadPoolCallbackFlowV09._target_region
    _leaf_pte_evidence = staticmethod(
        v09.ThreadPoolCallbackFlowV09._leaf_pte_evidence
    )
    _target_evidence = v09.ThreadPoolCallbackFlowV09._target_evidence
    run = v09.ThreadPoolCallbackFlowV09.run
