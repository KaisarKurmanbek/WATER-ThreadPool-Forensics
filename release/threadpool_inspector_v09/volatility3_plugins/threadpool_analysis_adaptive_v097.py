"""v0.9.7 analysis views over evidence-aware adaptive object rows."""

from threadpool_inspector_v09.volatility3_plugins import threadpool_analysis_v09 as v09
from threadpool_inspector_v09.volatility3_plugins.threadpool_adaptive_v097 import (
    ThreadPoolObjectsAdaptiveV097,
)


class ThreadPoolIntegrityAdaptiveV097(
    v09._ObjectRowsMixin,
    ThreadPoolObjectsAdaptiveV097,
):
    _version = (0, 9, 7)


class ThreadPoolGraphAdaptiveV097(
    v09._ObjectRowsMixin,
    ThreadPoolObjectsAdaptiveV097,
):
    _version = (0, 9, 7)


class ThreadPoolCallbackFlowAdaptiveV097(
    v09._ObjectRowsMixin,
    ThreadPoolObjectsAdaptiveV097,
):
    _version = (0, 9, 7)
