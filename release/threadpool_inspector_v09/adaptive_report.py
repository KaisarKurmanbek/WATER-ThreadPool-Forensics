"""Builds raw RAM-consensus reports from the v0.9.2 Volatility probe."""

from __future__ import annotations

import hashlib
import json
from typing import Dict, Iterable, Mapping, MutableMapping, Set

from threadpool_inspector_v09.adaptive_promotion import (
    AdaptivePromotionError,
    INDEPENDENT_OBJECT_ROOTS,
)


ROOT_ALLOWED_TYPES = {
    "TimerHeap": frozenset({"Timer"}),
    "TaskQueueHigh": frozenset({"Work"}),
    "TaskQueueNormal": frozenset({"Work"}),
    "TaskQueueLow": frozenset({"Work"}),
    # Recent Windows builds use WaitCompletionPacket for both TP_WAIT and
    # TP_TIMER scheduling.  The exact vfunc RVA disambiguates those types.
    "WaitCompletionPacket": frozenset({"Timer", "Wait"}),
    "FileCompletionContext": frozenset({"Io"}),
    "IoCompletionQueue": frozenset({"Io"}),
}


def _same_or_fail(existing: Mapping[str, object], incoming: Mapping[str, object], label: str) -> None:
    if dict(existing) != dict(incoming):
        raise AdaptivePromotionError(f"contradictory duplicate probe record: {label}")


def build_ram_consensus_report(
    candidate_raw: bytes,
    rows: Iterable[Mapping[str, object]],
    *,
    capture_sha256: str,
    capture_size: int,
) -> dict:
    candidate = json.loads(candidate_raw.decode("utf-8"))
    processes: Dict[int, MutableMapping[str, object]] = {}

    for row_index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            raise AdaptivePromotionError(f"probe row {row_index} is not an object")
        pid = int(row["PID"])
        ntdll_base = int(row["NtdllBase"])
        process = processes.setdefault(
            pid,
            {
                "pid": pid,
                "ntdll_base": ntdll_base,
                "worker_factories": {},
                "pools": {},
                "objects": {},
            },
        )
        if int(process["ntdll_base"]) != ntdll_base:
            raise AdaptivePromotionError(f"PID {pid} has conflicting ntdll bases")

        factory = {
            "address": int(row["WorkerFactory"]),
            "start_routine": int(row["StartRoutine"]),
            "start_routine_module": str(row["StartRoutineModule"]),
            "start_parameter": int(row["StartParameter"]),
        }
        factory_map = process["worker_factories"]
        prior = factory_map.get(factory["address"])
        if prior is not None:
            _same_or_fail(prior, factory, f"PID {pid} WorkerFactory {factory['address']:#x}")
        factory_map[factory["address"]] = factory

        pool_address = int(row["Pool"])
        pool = {
            "address": pool_address,
            "flink_back": int(row["PoolFlinkBack"]),
            "blink_forward": int(row["PoolBlinkForward"]),
            "completion_port_correlated": bool(row["CompletionPortCorrelated"]),
        }
        pool_map = process["pools"]
        prior_pool = pool_map.get(pool_address)
        if prior_pool is not None:
            fixed = dict(prior_pool)
            fixed["completion_port_correlated"] = bool(
                prior_pool["completion_port_correlated"]
                or pool["completion_port_correlated"]
            )
            compare = dict(pool)
            compare["completion_port_correlated"] = fixed[
                "completion_port_correlated"
            ]
            _same_or_fail(fixed, compare, f"PID {pid} pool {pool_address:#x}")
            pool = fixed
        pool_map[pool_address] = pool

        roots = {part for part in str(row["Roots"]).split(",") if part}
        independent = roots & INDEPENDENT_OBJECT_ROOTS
        if not independent:
            continue
        allowed_types: Set[str] = set().union(*ROOT_ALLOWED_TYPES.values())
        for root in independent:
            allowed_types.intersection_update(ROOT_ALLOWED_TYPES[root])
        if not allowed_types:
            raise AdaptivePromotionError(
                f"probe object {int(row['Object']):#x} has conflicting semantic roots"
            )
        expected_type = str(row["ExpectedType"])
        if expected_type not in allowed_types:
            # A standalone WaitCompletionPacket may carry a non-thread-pool
            # APC context.  Without another TP root or a recognized exact
            # vfunc RVA it is not evidence for or against the candidate.
            if (
                independent == {"WaitCompletionPacket"}
                and expected_type == "Unknown"
            ):
                continue
            raise AdaptivePromotionError(
                f"probe classification contradicts independent root for {int(row['Object']):#x}"
            )
        obj = {
            "address": int(row["Object"]),
            "expected_type": expected_type,
            "pool": pool_address,
            "raw_pool": int(row["RawPool"]),
            "vfuncs": int(row["VFuncs"]),
            "roots": sorted(roots),
            "callback": int(row["Callback"]),
            "callback_module": str(row["CallbackModule"]),
            "callback_executable": bool(row["CallbackExecutable"]),
            "flink_back": int(row["ObjectFlinkBack"]),
            "blink_forward": int(row["ObjectBlinkForward"]),
        }
        object_map = process["objects"]
        prior_obj = object_map.get(obj["address"])
        if prior_obj is not None:
            combined = dict(prior_obj)
            combined["roots"] = sorted(set(prior_obj["roots"]) | roots)
            compare = dict(obj)
            compare["roots"] = combined["roots"]
            _same_or_fail(combined, compare, f"PID {pid} object {obj['address']:#x}")
            obj = combined
        object_map[obj["address"]] = obj

    rendered_processes = []
    for pid in sorted(processes):
        process = processes[pid]
        used_pools = {
            int(obj["pool"]) for obj in process["objects"].values()
        }
        if not used_pools:
            continue
        rendered_processes.append(
            {
                "pid": pid,
                "ntdll_base": process["ntdll_base"],
                "worker_factories": [
                    process["worker_factories"][key]
                    for key in sorted(process["worker_factories"])
                    if int(process["worker_factories"][key]["start_parameter"])
                    in used_pools
                ],
                "pools": [
                    process["pools"][key]
                    for key in sorted(process["pools"])
                    if key in used_pools
                ],
                "objects": [
                    process["objects"][key]
                    for key in sorted(process["objects"])
                ],
            }
        )
    return {
        "schema": "threadpool-ram-consensus/v1",
        "candidate_sha256": hashlib.sha256(candidate_raw).hexdigest(),
        "capture": {
            "sha256": str(capture_sha256).lower(),
            "size": int(capture_size),
            "ntdll_identity": candidate["identity"],
        },
        "processes": rendered_processes,
    }
