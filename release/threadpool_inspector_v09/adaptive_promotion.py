"""Fail-closed, dump-scoped promotion for symbol-derived profiles.

The evaluator consumes raw observations rather than trusting a scanner's
classification verdict.  A successful result is loadable only for the exact
RAM image bound by SHA-256 and size; it is never a reusable release profile.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Dict, Iterable, Mapping, MutableMapping, Set, Tuple

from threadpool_inspector_v09.adaptive_dispatchers import (
    registry_for_candidate,
)
from threadpool_inspector_v09.io_callback_resolution import DispatcherProfileError
from threadpool_inspector_v09.profile_registry import (
    LAYOUT_FIELDS,
    OBJECT_LAYOUT_FIELDS,
    PROFILE_TYPES,
    ProfileIdentity,
)
from threadpool_inspector_v09.release_profile_bridge import (
    FROZEN_PLUGIN_SHA256,
    RELEASE_MANIFEST_SHA256,
    SOURCE_PROFILE_SHA256,
    ReleaseProfileBridgeError,
    validate_release_profile_bridge,
)


class AdaptivePromotionError(ValueError):
    """Candidate or RAM evidence failed a mandatory promotion invariant."""


INDEPENDENT_OBJECT_ROOTS = frozenset(
    {
        "TimerHeap",
        "TaskQueueHigh",
        "TaskQueueNormal",
        "TaskQueueLow",
        "WaitCompletionPacket",
        "FileCompletionContext",
        "IoCompletionQueue",
    }
)
KERNEL_CROSS_ROOTS = frozenset(
    {"WaitCompletionPacket", "FileCompletionContext", "IoCompletionQueue"}
)
ALLOWED_ROOTS = INDEPENDENT_OBJECT_ROOTS | {"PoolObjectList"}
_BRIDGE_TRUST_ROOTS = {
    "source_profile": SOURCE_PROFILE_SHA256,
    "frozen_plugin": FROZEN_PLUGIN_SHA256,
    "release_manifest": RELEASE_MANIFEST_SHA256,
}


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AdaptivePromotionError(message)


def _integer(
    value: object,
    label: str,
    *,
    positive: bool = False,
    allow_negative: bool = False,
) -> int:
    _require(not isinstance(value, bool) and isinstance(value, int), f"{label} must be an integer")
    number = int(value)
    if positive:
        _require(number > 0, f"{label} must be positive")
    elif not allow_negative:
        _require(number >= 0, f"{label} must be non-negative")
    return number


def _sha256(value: object, label: str) -> str:
    _require(isinstance(value, str) and len(value) == 64, f"{label} must be SHA-256 hex")
    try:
        int(value, 16)
    except ValueError as exc:
        raise AdaptivePromotionError(f"{label} must be SHA-256 hex") from exc
    return value.lower()


def _identity(value: object, label: str) -> ProfileIdentity:
    _require(isinstance(value, Mapping), f"{label} must be an object")
    required = {"machine", "pe_timestamp", "size_of_image", "pdb_guid", "pdb_age", "pdb_name"}
    _require(set(value) == required, f"{label} identity keys are incomplete or unexpected")
    result = ProfileIdentity(
        machine=_integer(value["machine"], f"{label}.machine", positive=True),
        pe_timestamp=_integer(value["pe_timestamp"], f"{label}.pe_timestamp"),
        size_of_image=_integer(value["size_of_image"], f"{label}.size_of_image", positive=True),
        pdb_guid=str(value["pdb_guid"]),
        pdb_age=_integer(value["pdb_age"], f"{label}.pdb_age", positive=True),
        pdb_name=str(value["pdb_name"]),
    ).normalized()
    _require(result.machine == 0x8664, "adaptive promotion currently requires Windows x64")
    _require(bool(result.pdb_guid and result.pdb_name), f"{label} CodeView identity is incomplete")
    return result


def _release_bridge_facts(candidate: Mapping[str, object]) -> Mapping[str, Mapping[str, int]]:
    evidence = candidate.get("release_profile_bridge_evidence")
    roots = candidate.get("release_profile_bridge_trust_roots")
    if evidence is None and roots is None:
        return {}
    _require(
        candidate.get("schema") == "threadpool-profile-candidate/v2",
        "release-profile bridge requires candidate schema v2",
    )
    _require(
        isinstance(evidence, Mapping) and isinstance(roots, Mapping),
        "release-profile bridge evidence and retained trust roots are both required",
    )
    _require(
        set(roots) == set(_BRIDGE_TRUST_ROOTS),
        "release-profile bridge trust-root set is incomplete or unexpected",
    )
    paths = {}
    for name, expected_sha in _BRIDGE_TRUST_ROOTS.items():
        record = roots[name]
        _require(
            isinstance(record, Mapping) and set(record) == {"path", "sha256"},
            f"release-profile bridge trust root {name} is malformed",
        )
        path_value = record["path"]
        _require(
            isinstance(path_value, str) and path_value,
            f"release-profile bridge trust root {name} path is invalid",
        )
        path = Path(path_value)
        _require(
            path.is_absolute(),
            f"release-profile bridge trust root {name} path must be absolute",
        )
        _require(
            record["sha256"] == expected_sha,
            f"release-profile bridge trust root {name} SHA-256 is not trusted",
        )
        paths[name] = path
    try:
        return validate_release_profile_bridge(
            evidence,
            source_profile_path=paths["source_profile"],
            frozen_plugin_path=paths["frozen_plugin"],
            release_manifest_path=paths["release_manifest"],
        )
    except ReleaseProfileBridgeError as error:
        raise AdaptivePromotionError(
            f"release-profile bridge validation failed: {error}"
        ) from error


def _merge_candidate_facts(candidate: Mapping[str, object]) -> Dict[str, Dict[str, int]]:
    groups: Dict[str, Dict[str, int]] = {
        "layout": {},
        "object_layout": {},
        "vfunc_rvas": {},
        "vfunc_deltas": {},
    }
    for evidence_name in ("pdb_isf_evidence", "semantic_profile_evidence"):
        evidence = candidate.get(evidence_name)
        _require(isinstance(evidence, Mapping), f"candidate lacks {evidence_name}")
        derived = evidence.get("derived_values")
        _require(isinstance(derived, Mapping), f"{evidence_name}.derived_values must be an object")
        for group, values in derived.items():
            _require(group in groups, f"unsupported derived fact group: {group}")
            _require(isinstance(values, Mapping), f"derived {group} must be an object")
            for name, value in values.items():
                number = _integer(
                    value,
                    f"{evidence_name}.{group}.{name}",
                    allow_negative=group == "vfunc_deltas",
                )
                previous = groups[group].get(str(name))
                _require(previous in (None, number), f"conflicting candidate fact {group}.{name}")
                groups[group][str(name)] = number

    bridge_facts = _release_bridge_facts(candidate)
    for group, values in bridge_facts.items():
        _require(
            group in {"layout", "object_layout"},
            f"release-profile bridge supplied unsupported group: {group}",
        )
        for name, value in values.items():
            _require(
                name not in groups[group],
                f"release-profile bridge overlaps existing fact {group}.{name}",
            )
            groups[group][str(name)] = _integer(
                value, f"release_profile_bridge_evidence.{group}.{name}"
            )

    expected = {
        "layout": set(LAYOUT_FIELDS),
        "object_layout": set(OBJECT_LAYOUT_FIELDS),
        "vfunc_rvas": set(PROFILE_TYPES),
        "vfunc_deltas": set(PROFILE_TYPES),
    }
    for group, names in expected.items():
        _require(set(groups[group]) == names, f"candidate {group} is not complete")
    timer_rva = groups["vfunc_rvas"]["Timer"]
    expected_deltas = {
        object_type: rva - timer_rva
        for object_type, rva in groups["vfunc_rvas"].items()
    }
    _require(groups["vfunc_deltas"] == expected_deltas, "candidate vfunc deltas contradict RVAs")
    return groups


def _validate_candidate(candidate_raw: bytes) -> Tuple[Mapping[str, object], Dict[str, Dict[str, int]], ProfileIdentity]:
    try:
        candidate = json.loads(candidate_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AdaptivePromotionError(f"candidate is not valid UTF-8 JSON: {exc}") from exc
    _require(isinstance(candidate, Mapping), "candidate must be a JSON object")
    schema = candidate.get("schema")
    _require(
        schema in {
            "threadpool-profile-candidate/v1",
            "threadpool-profile-candidate/v2",
        },
        "unsupported candidate schema",
    )
    if schema == "threadpool-profile-candidate/v2":
        try:
            registry_for_candidate(candidate)
        except DispatcherProfileError as error:
            raise AdaptivePromotionError(
                f"candidate dispatcher evidence is invalid: {error}"
            ) from error
    _require(candidate.get("status") == "research_only_not_loadable", "candidate must enter through the research-only state")
    _require(candidate.get("architecture") == "x64", "candidate architecture must be x64")
    remaining = candidate.get("remaining_profile_facts")
    _require(isinstance(remaining, Mapping), "candidate remaining_profile_facts is missing")
    _require(
        set(remaining) == {"layout", "object_layout", "vfunc_rvas", "vfunc_deltas"}
        and all(isinstance(value, list) and not value for value in remaining.values()),
        "candidate still has unresolved profile facts",
    )
    return candidate, _merge_candidate_facts(candidate), _identity(candidate.get("identity"), "candidate")


def load_research_candidate(
    candidate_raw: bytes,
) -> Tuple[Mapping[str, object], Dict[str, Dict[str, int]], ProfileIdentity]:
    """Validates a complete candidate without granting it loadable status."""

    return _validate_candidate(candidate_raw)


def evaluate_ram_consensus(candidate_raw: bytes, report: Mapping[str, object]) -> dict:
    """Returns a profile loadable only for the exact bound RAM capture."""

    candidate, facts, candidate_identity = _validate_candidate(candidate_raw)
    _require(isinstance(report, Mapping), "RAM consensus report must be an object")
    _require(report.get("schema") == "threadpool-ram-consensus/v1", "unsupported RAM consensus schema")
    candidate_sha = hashlib.sha256(candidate_raw).hexdigest()
    _require(
        _sha256(report.get("candidate_sha256"), "report.candidate_sha256") == candidate_sha,
        "RAM report is bound to a different candidate",
    )
    capture = report.get("capture")
    _require(isinstance(capture, Mapping), "report.capture must be an object")
    capture_sha = _sha256(capture.get("sha256"), "capture.sha256")
    capture_size = _integer(capture.get("size"), "capture.size", positive=True)
    _require(_identity(capture.get("ntdll_identity"), "capture") == candidate_identity, "capture ntdll identity does not match candidate")

    processes = report.get("processes")
    _require(isinstance(processes, list) and processes, "RAM consensus requires process observations")
    seen_pids: Set[int] = set()
    observed_types: Set[str] = set()
    observed_roots: Set[str] = set()
    kernel_cross_roots: Set[str] = set()
    object_count = 0
    pool_count = 0
    factory_count = 0

    for process_index, process in enumerate(processes):
        label = f"processes[{process_index}]"
        _require(isinstance(process, Mapping), f"{label} must be an object")
        pid = _integer(process.get("pid"), f"{label}.pid", positive=True)
        _require(pid not in seen_pids, f"duplicate PID {pid} in RAM consensus")
        seen_pids.add(pid)
        ntdll_base = _integer(process.get("ntdll_base"), f"{label}.ntdll_base", positive=True)

        factories = process.get("worker_factories")
        pools = process.get("pools")
        objects = process.get("objects")
        _require(isinstance(factories, list), f"{label}.worker_factories must be an array")
        _require(isinstance(pools, list), f"{label}.pools must be an array")
        _require(isinstance(objects, list), f"{label}.objects must be an array")

        factories_by_pool: Dict[int, int] = {}
        for index, factory in enumerate(factories):
            item = f"{label}.worker_factories[{index}]"
            _require(isinstance(factory, Mapping), f"{item} must be an object")
            address = _integer(factory.get("address"), f"{item}.address", positive=True)
            pool = _integer(factory.get("start_parameter"), f"{item}.start_parameter", positive=True)
            routine = _integer(factory.get("start_routine"), f"{item}.start_routine", positive=True)
            _require(str(factory.get("start_routine_module", "")).lower() == "ntdll.dll", f"{item} start routine is not ntdll-backed")
            _require(ntdll_base <= routine < ntdll_base + candidate_identity.size_of_image, f"{item} start routine is outside exact ntdll image")
            _require(pool not in factories_by_pool, f"multiple factories claim the same pool {pool:#x}")
            factories_by_pool[pool] = address
            factory_count += 1

        pools_by_address: Dict[int, Mapping[str, object]] = {}
        list_head_offset = facts["layout"]["pool_links"]
        for index, pool in enumerate(pools):
            item = f"{label}.pools[{index}]"
            _require(isinstance(pool, Mapping), f"{item} must be an object")
            address = _integer(pool.get("address"), f"{item}.address", positive=True)
            _require(address not in pools_by_address, f"duplicate pool {address:#x}")
            _require(address in factories_by_pool, f"{item} lacks an independent WorkerFactory root")
            expected_head = address + list_head_offset
            _require(_integer(pool.get("flink_back"), f"{item}.flink_back", positive=True) == expected_head, f"{item} forward link is not reciprocal")
            _require(_integer(pool.get("blink_forward"), f"{item}.blink_forward", positive=True) == expected_head, f"{item} backward link is not reciprocal")
            _require(pool.get("completion_port_correlated") is True, f"{item} completion-port handle is not kernel-correlated")
            pools_by_address[address] = pool
            pool_count += 1

        for index, obj in enumerate(objects):
            item = f"{label}.objects[{index}]"
            _require(isinstance(obj, Mapping), f"{item} must be an object")
            address = _integer(obj.get("address"), f"{item}.address", positive=True)
            object_type = str(obj.get("expected_type", ""))
            _require(object_type in PROFILE_TYPES, f"{item} has unsupported expected_type")
            pool = _integer(obj.get("pool"), f"{item}.pool", positive=True)
            raw_pool = _integer(obj.get("raw_pool"), f"{item}.raw_pool", positive=True)
            _require(pool in pools_by_address and raw_pool == pool, f"{item} pool pointer contradicts rooted pool")
            vfuncs = _integer(obj.get("vfuncs"), f"{item}.vfuncs", positive=True)
            observed_rva = vfuncs - ntdll_base
            _require(observed_rva == facts["vfunc_rvas"][object_type], f"{item} vfunc RVA contradicts candidate type")
            roots = obj.get("roots")
            _require(isinstance(roots, list) and roots, f"{item}.roots must be a non-empty array")
            root_set = {str(root) for root in roots}
            _require(root_set <= ALLOWED_ROOTS, f"{item} contains an unsupported discovery root")
            _require(root_set & INDEPENDENT_OBJECT_ROOTS, f"{item} is visible only through the candidate-dependent pool list")
            callback = _integer(obj.get("callback"), f"{item}.callback", positive=True)
            _require(str(obj.get("callback_module", "")), f"{item} callback is not module-backed")
            _require(obj.get("callback_executable") is True, f"{item} callback is not executable")
            _require(callback > 0, f"{item} callback is null")
            if "PoolObjectList" in root_set:
                expected_links = address + facts["object_layout"]["object_pool_links"]
                _require(_integer(obj.get("flink_back"), f"{item}.flink_back", positive=True) == expected_links, f"{item} object forward link is not reciprocal")
                _require(_integer(obj.get("blink_forward"), f"{item}.blink_forward", positive=True) == expected_links, f"{item} object backward link is not reciprocal")
            observed_types.add(object_type)
            observed_roots.update(root_set)
            kernel_cross_roots.update(root_set & KERNEL_CROSS_ROOTS)
            object_count += 1

    _require(factory_count >= 1 and pool_count >= 1, "RAM consensus lacks a WorkerFactory-to-pool chain")
    _require(object_count >= 3, "RAM consensus requires at least three independently rooted objects")
    _require("Timer" in observed_types, "RAM consensus requires a TimerHeap-backed Timer")
    _require(len(observed_types) >= 3, "RAM consensus requires at least three object types")
    _require(len(observed_roots & INDEPENDENT_OBJECT_ROOTS) >= 3, "RAM consensus lacks root diversity")
    _require(kernel_cross_roots, "RAM consensus lacks a kernel-to-user object correlation")

    build = _integer(candidate.get("build_claim"), "candidate.build_claim", positive=True)
    product_type = candidate.get("product_type_claim")
    _require(isinstance(product_type, str) and product_type, "candidate product_type_claim is required")
    guid_prefix = candidate_identity.pdb_guid.replace("-", "")[:8].lower()
    result = {
        "schema_version": (
            2
            if candidate.get("schema") == "threadpool-profile-candidate/v2"
            else 1
        ),
        "profile_id": f"adaptive-{build}-{guid_prefix}-{capture_sha[:12]}",
        "status": "dump_scoped_loadable",
        "global_reusable": False,
        "build": build,
        "product_types": [product_type],
        "identity": {
            "machine": candidate_identity.machine,
            "pe_timestamp": candidate_identity.pe_timestamp,
            "size_of_image": candidate_identity.size_of_image,
            "pdb_guid": candidate_identity.pdb_guid,
            "pdb_age": candidate_identity.pdb_age,
            "pdb_name": candidate_identity.pdb_name,
        },
        "layout": facts["layout"],
        "object_layout": facts["object_layout"],
        "vfunc_rvas": facts["vfunc_rvas"],
        "vfunc_deltas": facts["vfunc_deltas"],
        "scope": {
            "capture_sha256": capture_sha,
            "capture_size": capture_size,
            "candidate_sha256": candidate_sha,
        },
        "ram_consensus": {
            "processes": len(seen_pids),
            "worker_factories": factory_count,
            "pools": pool_count,
            "objects": object_count,
            "object_types": sorted(observed_types),
            "independent_roots": sorted(observed_roots & INDEPENDENT_OBJECT_ROOTS),
            "kernel_cross_roots": sorted(kernel_cross_roots),
        },
    }
    if result["schema_version"] == 2:
        dispatcher_registry = registry_for_candidate(candidate)
        result["io_wrapper_dispatchers"] = [
            {
                "module_name": profile.module_name,
                "identity": {
                    "machine": profile.identity.machine,
                    "pe_timestamp": profile.identity.pe_timestamp,
                    "size_of_image": profile.identity.size_of_image,
                    "pdb_guid": profile.identity.pdb_guid,
                    "pdb_age": profile.identity.pdb_age,
                    "pdb_name": profile.identity.pdb_name,
                },
                "basep_tp_io_callback_rva": profile.basep_tp_io_callback_rva,
            }
            for profile in dispatcher_registry.profiles
        ]
    return result


def validate_dump_scope(
    profile: Mapping[str, object], *, capture_sha256: str, capture_size: int
) -> None:
    """Rejects reuse of an adaptive profile on any other capture."""

    _require(profile.get("status") == "dump_scoped_loadable", "profile is not dump-scoped loadable")
    _require(profile.get("global_reusable") is False, "adaptive profile unexpectedly claims global reuse")
    scope = profile.get("scope")
    _require(isinstance(scope, Mapping), "adaptive profile scope is missing")
    _require(_sha256(capture_sha256, "capture_sha256") == scope.get("capture_sha256"), "adaptive profile belongs to a different RAM SHA-256")
    _require(_integer(capture_size, "capture_size", positive=True) == scope.get("capture_size"), "adaptive profile belongs to a different RAM size")
