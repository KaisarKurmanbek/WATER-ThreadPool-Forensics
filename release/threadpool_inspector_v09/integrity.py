"""Explainable integrity findings derived from ThreadPoolObjects rows."""

from __future__ import annotations

import dataclasses
from typing import Iterable, Mapping, Tuple


SUPPORTED_ROOTS = frozenset(
    {
        "PoolObjectList",
        "TaskQueueHigh",
        "TaskQueueNormal",
        "TaskQueueLow",
        "WaitCompletionPacket",
        "FileCompletionContext",
        "IoCompletionQueue",
        "TimerHeap",
    }
)


def _integer(value: object) -> int:
    if value is None or value == "" or isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    text = str(value).strip()
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return 0


def _sources(value: object) -> Tuple[str, ...]:
    text = "" if value is None else str(value)
    return tuple(sorted({item.strip() for item in text.split(",") if item.strip()}))


@dataclasses.dataclass(frozen=True)
class IntegrityFinding:
    finding_id: str
    state: str
    severity: str
    summary: str
    evidence_fields: Tuple[str, ...]


def _finding(
    finding_id: str,
    state: str,
    severity: str,
    summary: str,
    *fields: str,
) -> IntegrityFinding:
    return IntegrityFinding(finding_id, state, severity, summary, tuple(fields))


def inspect_row(row: Mapping[str, object]) -> Tuple[IntegrityFinding, ...]:
    """Returns structural findings without converting them into a malware verdict."""

    findings = []
    sources = _sources(row.get("Provenance"))
    unknown_sources = sorted(set(sources) - SUPPORTED_ROOTS)
    if unknown_sources:
        findings.append(
            _finding(
                "unknown_discovery_root",
                "incomplete",
                "medium",
                "Object contains discovery roots unknown to this integrity model: "
                + ", ".join(unknown_sources),
                "Provenance",
            )
        )
    if sources and "PoolObjectList" not in sources:
        findings.append(
            _finding(
                "absent_from_pool_object_list",
                "observed",
                "info",
                "Object is reachable through a supported alternate root but is not present in PoolObjectList.",
                "Provenance",
                "Object",
                "Pool",
            )
        )
    if len(sources) > 1:
        findings.append(
            _finding(
                "multi_root_observation",
                "observed",
                "info",
                "The same object is independently reachable through multiple supported roots.",
                "Provenance",
                "Object",
            )
        )

    pool = _integer(row.get("Pool"))
    object_pool = _integer(row.get("ObjectPool"))
    if pool and object_pool and pool != object_pool:
        findings.append(
            _finding(
                "owning_pool_mismatch",
                "anomaly",
                "high",
                "ObjectPool does not match the pool through which the object was recovered.",
                "Pool",
                "ObjectPool",
                "Object",
            )
        )
    elif not object_pool:
        findings.append(
            _finding(
                "owning_pool_unavailable",
                "incomplete",
                "low",
                "The embedded owning-pool pointer is unavailable.",
                "ObjectPool",
                "Object",
            )
        )

    if not _integer(row.get("VFuncs")):
        findings.append(
            _finding(
                "vfuncs_unavailable",
                "incomplete",
                "medium",
                "The object VFuncs pointer is unavailable.",
                "VFuncs",
                "Object",
            )
        )
    type_source = str(row.get("TypeSource") or "")
    if type_source not in {"TimerHeap", "VFuncsDelta", "VFuncsRva"}:
        findings.append(
            _finding(
                "type_identity_unverified",
                "incomplete",
                "medium",
                "Object type is not backed by a recognized exact-profile classification source.",
                "TypeSource",
                "VFuncs",
                "VFuncsRVA",
            )
        )

    if not _integer(row.get("Callback")):
        findings.append(
            _finding(
                "callback_unavailable",
                "incomplete",
                "medium",
                "Resolved callback pointer is unavailable.",
                "Callback",
                "CallbackSource",
                "Object",
            )
        )

    if "IoCompletionQueue" in sources:
        required = ("IocpPort", "IocpPacket", "IocpKeyContext")
        missing = tuple(name for name in required if not _integer(row.get(name)))
        if missing:
            findings.append(
                _finding(
                    "iocp_chain_incomplete",
                    "incomplete",
                    "high",
                    "IoCompletionQueue provenance is missing required packet-chain fields.",
                    *missing,
                )
            )
    if "FileCompletionContext" in sources:
        required = (
            "FileCompletionSourcePID",
            "FileObject",
            "FileCompletionContext",
            "FileCompletionPort",
            "FileCompletionKey",
        )
        missing = tuple(name for name in required if not _integer(row.get(name)))
        if missing:
            findings.append(
                _finding(
                    "file_completion_chain_incomplete",
                    "incomplete",
                    "high",
                    "FileCompletionContext provenance is missing required cross-process fields.",
                    *missing,
                )
            )
    if "WaitCompletionPacket" in sources:
        packet = _integer(row.get("CompletionPacketBody")) or _integer(
            row.get("WaitPacket")
        )
        key = _integer(row.get("CompletionKeyContext"))
        if not packet or not key:
            findings.append(
                _finding(
                    "wait_completion_chain_incomplete",
                    "incomplete",
                    "high",
                    "WaitCompletionPacket provenance is missing a packet body or key context.",
                    "CompletionPacketBody",
                    "WaitPacket",
                    "CompletionKeyContext",
                )
            )
        if str(row.get("CompletionDirectRelation") or "") == "External":
            findings.append(
                _finding(
                    "external_wait_direct",
                    "anomaly",
                    "medium",
                    "Wait completion key points to a separate TP_DIRECT allocation instead of the expected embedded Direct.",
                    "CompletionDirectRelation",
                    "CompletionKeyContext",
                    "Object",
                )
            )

    if not findings:
        findings.append(
            _finding(
                "no_structural_integrity_anomaly",
                "observed",
                "info",
                "No structural integrity anomaly is visible in the exported row.",
                "Object",
                "Provenance",
                "VFuncs",
                "ObjectPool",
            )
        )
    return tuple(findings)


def inspect_rows(rows: Iterable[Mapping[str, object]]) -> Tuple[Tuple[IntegrityFinding, ...], ...]:
    return tuple(inspect_row(row) for row in rows)
