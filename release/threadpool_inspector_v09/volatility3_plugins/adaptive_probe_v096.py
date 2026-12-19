"""v0.9.6 promotion probe with exact wrapper VAD validation."""

from threadpool_inspector_v09.volatility3_plugins.adaptive_dispatcher_runtime_v096 import (
    AdaptiveDispatcherRuntimeV096Mixin,
)
from threadpool_inspector_v09.volatility3_plugins.adaptive_probe_v094 import (
    ThreadPoolAdaptiveProbeV094,
)


class ThreadPoolAdaptiveProbeV096(
    AdaptiveDispatcherRuntimeV096Mixin,
    ThreadPoolAdaptiveProbeV094,
):
    _version = (0, 9, 6)
