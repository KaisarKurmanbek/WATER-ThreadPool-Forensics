"""Candidate-v3 probe with safe PsScan fallback for damaged active lists."""

from volatility3.framework import renderers
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist

from threadpool_inspector_v09.volatility3_plugins.adaptive_probe_v098 import (
    ThreadPoolAdaptiveProbeV098,
)
from threadpool_inspector_v09.volatility3_plugins.process_source_v099 import (
    SafeProcessSourceV099Mixin,
)


class ThreadPoolAdaptiveProbeV099(
    SafeProcessSourceV099Mixin,
    ThreadPoolAdaptiveProbeV098,
):
    """V3-only probe with an authenticated, bounded process-scan fallback."""

    _version = (0, 9, 9)

    def run(self) -> renderers.TreeGrid:
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        all_procs = self._processes_v099()
        procs = [proc for proc in all_procs if not filter_func(proc)]
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("NtdllBase", format_hints.Hex),
                ("WorkerFactory", format_hints.Hex),
                ("StartRoutine", format_hints.Hex),
                ("StartRoutineModule", str),
                ("StartParameter", format_hints.Hex),
                ("Pool", format_hints.Hex),
                ("PoolFlinkBack", format_hints.Hex),
                ("PoolBlinkForward", format_hints.Hex),
                ("CompletionPortCorrelated", bool),
                ("Object", format_hints.Hex),
                ("ExpectedType", str),
                ("VFuncs", format_hints.Hex),
                ("RawPool", format_hints.Hex),
                ("Roots", str),
                ("Callback", format_hints.Hex),
                ("CallbackModule", str),
                ("CallbackExecutable", bool),
                ("ObjectFlinkBack", format_hints.Hex),
                ("ObjectBlinkForward", format_hints.Hex),
            ],
            self._probe_generator(procs, all_procs),
        )

