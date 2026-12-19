"""v0.9.6 dump-scoped objects with exact wrapper VAD validation."""

from threadpool_inspector_v09.volatility3_plugins.adaptive_dispatcher_runtime_v096 import (
    AdaptiveDispatcherRuntimeV096Mixin,
)
from threadpool_inspector_v09.volatility3_plugins.threadpool_adaptive_v093 import (
    ThreadPoolObjectsAdaptiveV093,
)


class ThreadPoolObjectsAdaptiveV096(
    AdaptiveDispatcherRuntimeV096Mixin,
    ThreadPoolObjectsAdaptiveV093,
):
    _version = (0, 9, 6)
