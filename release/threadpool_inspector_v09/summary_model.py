"""Deterministic aggregation for the public Thread Pool summary view."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Mapping


OBJECT_TYPES = ("Work", "Timer", "Wait", "Io", "Unknown")
RISK_LEVELS = ("Critical", "High", "Medium", "Low", "Info", "Unscored")


@dataclass(frozen=True)
class SummaryResult:
    status: str
    processes_analyzed: int
    processes_with_objects: int
    objects: int
    object_types: Mapping[str, int]
    risk_levels: Mapping[str, int]
    max_risk_score: int
    highest_risk_pids: str
    top_risk_reasons: str
    recommended_action: str


def _strict_integer(value: object, label: str) -> int:
    """Accept only an actual integer, never a coercible look-alike."""

    if type(value) is not int:
        raise ValueError(f"object stream contains an invalid {label}")
    return value


def summarize_object_rows(
    rows: Iterable[Mapping[str, object]], processes_analyzed: int
) -> SummaryResult:
    """Aggregate exact object rows without changing their forensic meaning."""

    if type(processes_analyzed) is not int or processes_analyzed < 0:
        raise ValueError("processes_analyzed must be a non-negative integer")
    object_types = Counter({name: 0 for name in OBJECT_TYPES})
    risk_levels = Counter({name: 0 for name in RISK_LEVELS})
    reasons = Counter()
    pids = set()
    max_score = 0
    max_score_pids = set()
    object_count = 0

    for row in rows:
        object_count += 1
        object_type = str(row.get("ObjectType", "Unknown"))
        object_types[object_type if object_type in OBJECT_TYPES else "Unknown"] += 1

        level = str(row.get("RiskLevel", ""))
        if level not in RISK_LEVELS:
            raise ValueError(f"unsupported RiskLevel in object stream: {level!r}")
        risk_levels[level] += 1

        pid = _strict_integer(row.get("PID"), "PID")
        if pid < 0:
            raise ValueError("object stream contains an invalid PID")
        pids.add(pid)

        score = _strict_integer(row.get("RiskScore"), "RiskScore")
        if not 0 <= score <= 100:
            raise ValueError("object stream contains an invalid RiskScore")
        if score > max_score:
            max_score = score
            max_score_pids = {pid}
        elif score == max_score and score > 0:
            max_score_pids.add(pid)

        for reason in str(row.get("RiskReasons", "")).split(";"):
            reason = reason.strip()
            if reason and reason.lower() != "none":
                reasons[reason] += 1

    if risk_levels["Critical"]:
        status = "PriorityCritical"
        action = (
            "Review Critical rows with threadpool.Objects, Integrity, Graph, "
            "and CallbackFlow."
        )
    elif risk_levels["High"]:
        status = "PriorityHigh"
        action = (
            "Review High rows with threadpool.Objects, Integrity, Graph, and "
            "CallbackFlow."
        )
    elif object_count:
        status = "ObjectsObserved"
        action = (
            "Review threadpool.Objects; use Integrity, Graph, and CallbackFlow "
            "for prioritized objects."
        )
    else:
        status = "NoRowsAtRiskFloor"
        action = (
            "No rows met the active filters; rerun Summary or Objects with "
            "--min-risk info before concluding that objects are absent."
        )

    top_reasons = sorted(reasons.items(), key=lambda item: (-item[1], item[0]))
    return SummaryResult(
        status=status,
        processes_analyzed=processes_analyzed,
        processes_with_objects=len(pids),
        objects=object_count,
        object_types={name: object_types[name] for name in OBJECT_TYPES},
        risk_levels={name: risk_levels[name] for name in RISK_LEVELS},
        max_risk_score=max_score,
        highest_risk_pids=",".join(str(pid) for pid in sorted(max_score_pids)),
        top_risk_reasons=";".join(
            f"{reason}={count}" for reason, count in top_reasons[:5]
        ),
        recommended_action=action,
    )
