"""v0.9.3 dump-scoped objects view with exact-RVA-first classification."""

from threadpool_inspector_v09.volatility3_plugins.exact_rva_classification_v093 import (
    ExactRvaClassificationV093Mixin,
)
from threadpool_inspector_v09.volatility3_plugins.threadpool_adaptive_v092 import (
    ThreadPoolObjectsAdaptiveV092,
)


class ThreadPoolObjectsAdaptiveV093(
    ExactRvaClassificationV093Mixin, ThreadPoolObjectsAdaptiveV092
):
    _version = (0, 9, 3)
