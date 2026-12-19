"""Stable adapter between the v0.8.2 tuple contract and v0.9 analysis layers."""

from __future__ import annotations

from typing import Mapping, Sequence


OBJECT_COLUMNS = (
    "PID",
    "Process",
    "Build",
    "WorkerFactory",
    "Handle",
    "Pool",
    "Object",
    "ObjectType",
    "Provenance",
    "TypeSource",
    "VFuncs",
    "VFuncsRVA",
    "ObjectPool",
    "RawCallback",
    "RawContext",
    "CallbackSource",
    "Callback",
    "CallbackModule",
    "CallbackProtection",
    "CallbackPrivate",
    "CallbackFile",
    "CallbackDirty",
    "CallbackBytes",
    "CallbackPageSHA256",
    "Context",
    "ContextProtection",
    "WaitHandle",
    "WaitPacket",
    "CompletionPacketHandle",
    "CompletionPacketBody",
    "CompletionKeyContext",
    "CompletionDirectRelation",
    "IoFileHandle",
    "FileCompletionSourcePID",
    "FileCompletionSourceProcess",
    "FileCompletionSourceHandle",
    "FileObject",
    "FileCompletionContext",
    "FileCompletionPort",
    "FileCompletionKey",
    "FileCompletionRelation",
    "TargetCompletionPortHandle",
    "IocpPort",
    "IocpPortHandle",
    "IocpPacket",
    "IocpPacketType",
    "IocpKeyContext",
    "IocpApcContext",
    "IocpIoStatus",
    "IocpIoStatusInformation",
    "IocpDirectRelation",
    "Confidence",
    "RiskScore",
    "RiskLevel",
    "RiskReasons",
)


def object_row(values: Sequence[object]) -> Mapping[str, object]:
    if len(values) != len(OBJECT_COLUMNS):
        raise ValueError(
            f"ThreadPoolObjects row contract changed: expected "
            f"{len(OBJECT_COLUMNS)} values, received {len(values)}"
        )
    return dict(zip(OBJECT_COLUMNS, values))
