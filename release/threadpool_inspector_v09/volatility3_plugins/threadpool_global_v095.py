"""Automatic exact-profile runtime with TimerHeap orphan recovery."""

from threadpool_inspector_v09.volatility3_plugins.threadpool_global_v094 import (
    ThreadPoolObjectsGlobalV094,
)
from threadpool_inspector_v09.volatility3_plugins.timer_heap_orphan_v095 import (
    TimerHeapOrphanRootV095Mixin,
)


class ThreadPoolObjectsGlobalV095(
    TimerHeapOrphanRootV095Mixin,
    ThreadPoolObjectsGlobalV094,
):
    """v0.9.4 exact gate plus heap-only TP_TIMER recovery."""

    _version = (0, 9, 5)
