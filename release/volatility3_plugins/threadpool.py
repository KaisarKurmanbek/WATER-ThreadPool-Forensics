"""Stable public entry points for Windows ThreadPool Inspector 1.0.

The implementation remains the evidence-backed v0.11 exact runtime.  These
classes intentionally add no parsing, selection, scoring, or rendering logic;
they provide short, version-free Volatility command names for analysts.
"""

from threadpool_inspector_v09.volatility3_plugins import (
    threadpool_analysis_global_v0110 as _analysis,
)
from threadpool_inspector_v09.volatility3_plugins import (
    threadpool_global_v0110 as _objects,
)
from threadpool_inspector_v09 import profile_info_v1 as _profile_info
from threadpool_inspector_v09 import summary_v1 as _summary


class Objects(_objects.ThreadPoolObjectsGlobalV0110):
    """Enumerate evidence-backed Windows Thread Pool objects and callbacks."""

    _version = (1, 0, 0)


class Integrity(_analysis.ThreadPoolIntegrityGlobalV0110):
    """Report structural integrity observations for recovered pool objects."""

    _version = (1, 0, 0)


class Graph(_analysis.ThreadPoolGraphGlobalV0110):
    """Emit deterministic evidence-graph nodes and relationships."""

    _version = (1, 0, 0)


class CallbackFlow(_analysis.ThreadPoolCallbackFlowGlobalV0110):
    """Perform bounded, non-executing callback control-flow triage."""

    _version = (1, 0, 0)


class ProfileInfo(_profile_info.ThreadPoolProfileInfoV1):
    """Explain exact profile selection without parsing Thread Pool objects."""

    _version = (1, 0, 0)


class Summary(_summary.ThreadPoolSummaryV1):
    """Summarize object counts and review priorities in one bounded row."""

    _version = (1, 0, 0)


__all__ = [
    "Objects",
    "Integrity",
    "Graph",
    "CallbackFlow",
    "ProfileInfo",
    "Summary",
]

