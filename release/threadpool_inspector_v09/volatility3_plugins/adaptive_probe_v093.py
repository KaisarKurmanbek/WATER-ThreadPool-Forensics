"""v0.9.3 RAM-consensus probe with exact-RVA-first classification."""

from threadpool_inspector_v09.volatility3_plugins.adaptive_probe_v092 import (
    ThreadPoolAdaptiveProbeV092,
)
from threadpool_inspector_v09.volatility3_plugins.exact_rva_classification_v093 import (
    ExactRvaClassificationV093Mixin,
)


class ThreadPoolAdaptiveProbeV093(
    ExactRvaClassificationV093Mixin, ThreadPoolAdaptiveProbeV092
):
    """Collects promotion evidence without trusting noisy TimerHeap anchors."""

    _version = (0, 9, 3)
