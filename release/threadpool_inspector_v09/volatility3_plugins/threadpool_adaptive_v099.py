"""Normal adaptive v3 view with safe PsScan fallback."""

from volatility3.framework import renderers
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist

from threadpool_inspector_v09.volatility3_plugins.process_source_v099 import (
    SafeProcessSourceV099Mixin,
)
from threadpool_inspector_v09.volatility3_plugins.threadpool_adaptive_v098 import (
    ThreadPoolObjectsAdaptiveV098,
)


class ThreadPoolObjectsAdaptiveV099(
    SafeProcessSourceV099Mixin,
    ThreadPoolObjectsAdaptiveV098,
):
    """Authenticated dump-scoped objects view resilient to an empty PsList."""

    _version = (0, 9, 9)

    def run(self) -> renderers.TreeGrid:
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        all_procs = self._processes_v099()
        procs = [proc for proc in all_procs if not filter_func(proc)]
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Build", int),
                ("WorkerFactory", format_hints.Hex),
                ("Handle", format_hints.Hex),
                ("Pool", format_hints.Hex),
                ("Object", format_hints.Hex),
                ("ObjectType", str),
                ("Provenance", str),
                ("TypeSource", str),
                ("VFuncs", format_hints.Hex),
                ("VFuncsRVA", format_hints.Hex),
                ("ObjectPool", format_hints.Hex),
                ("RawCallback", format_hints.Hex),
                ("RawContext", format_hints.Hex),
                ("CallbackSource", str),
                ("Callback", format_hints.Hex),
                ("CallbackModule", str),
                ("CallbackProtection", str),
                ("CallbackPrivate", str),
                ("CallbackFile", str),
                ("CallbackDirty", str),
                ("CallbackBytes", str),
                ("CallbackPageSHA256", str),
                ("Context", format_hints.Hex),
                ("ContextProtection", str),
                ("WaitHandle", format_hints.Hex),
                ("WaitPacket", format_hints.Hex),
                ("CompletionPacketHandle", format_hints.Hex),
                ("CompletionPacketBody", format_hints.Hex),
                ("CompletionKeyContext", format_hints.Hex),
                ("CompletionDirectRelation", str),
                ("IoFileHandle", format_hints.Hex),
                ("FileCompletionSourcePID", int),
                ("FileCompletionSourceProcess", str),
                ("FileCompletionSourceHandle", format_hints.Hex),
                ("FileObject", format_hints.Hex),
                ("FileCompletionContext", format_hints.Hex),
                ("FileCompletionPort", format_hints.Hex),
                ("FileCompletionKey", format_hints.Hex),
                ("FileCompletionRelation", str),
                ("TargetCompletionPortHandle", format_hints.Hex),
                ("IocpPort", format_hints.Hex),
                ("IocpPortHandle", format_hints.Hex),
                ("IocpPacket", format_hints.Hex),
                ("IocpPacketType", int),
                ("IocpKeyContext", format_hints.Hex),
                ("IocpApcContext", format_hints.Hex),
                ("IocpIoStatus", format_hints.Hex),
                ("IocpIoStatusInformation", format_hints.Hex),
                ("IocpDirectRelation", str),
                ("Confidence", str),
                ("RiskScore", int),
                ("RiskLevel", str),
                ("RiskReasons", str),
            ],
            self._objects_generator(
                procs,
                completion_source_procs=all_procs,
            ),
        )

