"""v0.9.7 adaptive ThreadPool objects with evidence-aware VAD scoring."""

from threadpool_inspector_v09.volatility3_plugins.risk_scoring_v097 import (
    RiskScoringV097Mixin,
)
from threadpool_inspector_v09.volatility3_plugins.threadpool_adaptive_v096 import (
    ThreadPoolObjectsAdaptiveV096,
)


class ThreadPoolObjectsAdaptiveV097(
    RiskScoringV097Mixin,
    ThreadPoolObjectsAdaptiveV096,
):
    _version = (0, 9, 7)
