#!/usr/bin/env python3
"""Fail-closed authentication for candidate-v3 RAM-consensus v2.

The v1 authenticator is frozen evidence.  This entry point projects a validated
v2 report through that established filtering policy, then restores and
revalidates the candidate-v3 pairing-heap attestation.  It never rewrites a raw
report in place.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
from typing import Mapping

from threadpool_inspector_v09.adaptive_candidate_v3 import (
    evaluate_ram_consensus_v3,
    load_research_candidate_v3,
)
from threadpool_inspector_v09.tools.authenticate_ram_consensus import (
    ConsensusAuthenticationError,
    authenticate,
)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ConsensusAuthenticationError(message)


def _timer_heap_count(report: Mapping[str, object]) -> int:
    processes = report.get("processes")
    _require(isinstance(processes, list), "RAM consensus lacks processes")
    count = 0
    for process in processes:
        _require(isinstance(process, Mapping), "RAM consensus process is malformed")
        objects = process.get("objects")
        _require(isinstance(objects, list), "RAM consensus objects are malformed")
        for obj in objects:
            _require(isinstance(obj, Mapping), "RAM consensus object is malformed")
            roots = obj.get("roots")
            _require(isinstance(roots, list), "RAM consensus roots are malformed")
            if "TimerHeap" in roots:
                count += 1
    return count


def _nonnegative_int(value: object, label: str) -> int:
    _require(
        isinstance(value, int) and not isinstance(value, bool) and value >= 0,
        f"{label} is not a non-negative integer",
    )
    return int(value)


def validate_authenticated_v3(
    report: Mapping[str, object], candidate_raw: bytes
) -> None:
    """Validates every structural and runtime-layout authentication marker."""

    candidate, facts, _identity = load_research_candidate_v3(candidate_raw)
    candidate_sha = hashlib.sha256(candidate_raw).hexdigest()
    _require(
        report.get("candidate_sha256") == candidate_sha,
        "authenticated consensus/candidate-v3 binding mismatch",
    )
    _require(
        report.get("authentication")
        == {
            "policy": "worker_factory_and_kernel_completion_port_intersection",
            "raw_report_preserved_separately": True,
            "version": 1,
        },
        "structural authentication contract differs",
    )
    processes = report.get("processes")
    _require(isinstance(processes, list), "authenticated consensus lacks processes")

    filtering = report.get("filtering")
    _require(
        isinstance(filtering, Mapping)
        and set(filtering)
        == {
            "policy",
            "dropped_pools",
            "dropped_uncorrelated_pools",
            "dropped_pools_without_worker_factory",
            "dropped_objects",
            "removed_unproven_pool_list_roots",
            "retained_processes",
        }
        and filtering.get("policy")
        == "retain_completion_port_correlated_worker_factory_rooted_pools",
        "correlated-pool filtering contract differs",
    )
    for field in (
        "dropped_pools",
        "dropped_uncorrelated_pools",
        "dropped_pools_without_worker_factory",
        "dropped_objects",
        "removed_unproven_pool_list_roots",
    ):
        _nonnegative_int(filtering.get(field), f"filtering.{field}")
    _require(
        filtering.get("retained_processes") == len(processes),
        "correlated-pool retained process count differs",
    )

    object_auth = report.get("object_list_authentication")
    _require(
        isinstance(object_auth, Mapping)
        and set(object_auth)
        == {"policy", "object_pool_links", "removed_unproved_pool_list_roots"}
        and object_auth.get("policy") == "exact_embedded_list_entry_reciprocity"
        and object_auth.get("object_pool_links")
        == facts["object_layout"]["object_pool_links"],
        "object-list authentication contract differs",
    )
    _nonnegative_int(
        object_auth.get("removed_unproved_pool_list_roots"),
        "removed unproved PoolObjectList roots",
    )

    pool_filter = report.get("pool_list_filtering")
    _require(
        isinstance(pool_filter, Mapping)
        and set(pool_filter)
        == {
            "policy",
            "pool_object_list",
            "dropped_pools",
            "dropped_objects",
            "retained_processes",
        }
        and pool_filter.get("policy")
        == "retain_bidirectionally_reciprocal_pool_list_heads"
        and pool_filter.get("pool_object_list") == facts["layout"]["pool_links"],
        "pool-list authentication contract differs",
    )
    _nonnegative_int(pool_filter.get("dropped_pools"), "dropped pools")
    _nonnegative_int(pool_filter.get("dropped_objects"), "dropped pool objects")
    _require(
        pool_filter.get("retained_processes") == len(processes),
        "retained process count differs",
    )

    callback_filter = report.get("callback_filtering")
    _require(
        isinstance(callback_filter, Mapping)
        and set(callback_filter)
        == {"policy", "dropped_objects", "retained_processes"}
        and callback_filter.get("policy")
        == "retain_nonzero_executable_callback_observations"
        and callback_filter.get("retained_processes") == len(processes),
        "callback authentication contract differs",
    )
    _nonnegative_int(callback_filter.get("dropped_objects"), "dropped callbacks")

    runtime = report.get("runtime_layout")
    runtime_auth = report.get("runtime_layout_authentication")
    retained_timer_count = _timer_heap_count(report)
    _require(
        isinstance(runtime, Mapping)
        and runtime.get("ph_children") == facts["layout"]["ph_children"]
        and runtime.get("timer_heap_objects") == retained_timer_count,
        "authenticated runtime-layout values differ",
    )
    _require(
        isinstance(runtime_auth, Mapping)
        and set(runtime_auth)
        == {
            "policy",
            "candidate_schema",
            "candidate_sha256",
            "ph_children",
            "raw_timer_heap_objects",
            "retained_timer_heap_objects",
            "raw_runtime_layout_preserved_separately",
            "version",
        }
        and runtime_auth.get("policy")
        == "preserve_exact_pdb_offset_and_recount_retained_timer_heap_objects"
        and runtime_auth.get("candidate_schema") == candidate.get("schema")
        and runtime_auth.get("candidate_sha256") == candidate_sha
        and runtime_auth.get("ph_children") == facts["layout"]["ph_children"]
        and runtime_auth.get("retained_timer_heap_objects") == retained_timer_count
        and runtime_auth.get("raw_runtime_layout_preserved_separately") is True
        and runtime_auth.get("version") == 1,
        "runtime-layout authentication contract differs",
    )
    raw_timer_count = _nonnegative_int(
        runtime_auth.get("raw_timer_heap_objects"), "raw TimerHeap objects"
    )
    _require(
        raw_timer_count >= retained_timer_count > 0,
        "runtime-layout authentication counts are invalid",
    )
    evaluate_ram_consensus_v3(candidate_raw, report)


def authenticate_v3(
    report: Mapping[str, object], candidate_raw: bytes
) -> dict:
    """Authenticates a v2 report and proves the result is still v3-loadable."""

    candidate, facts, _identity = load_research_candidate_v3(candidate_raw)
    expected_sha = hashlib.sha256(candidate_raw).hexdigest()
    _require(
        report.get("schema") == "threadpool-ram-consensus/v2",
        "candidate v3 requires RAM-consensus v2",
    )
    _require(
        report.get("candidate_sha256") == expected_sha,
        "raw consensus/candidate-v3 binding mismatch",
    )

    raw_runtime = report.get("runtime_layout")
    raw_timer_count = _timer_heap_count(report)
    _require(
        isinstance(raw_runtime, Mapping)
        and set(raw_runtime)
        == {"ph_children", "timer_heap_objects", "attestation"}
        and raw_runtime.get("ph_children") == facts["layout"]["ph_children"]
        and raw_runtime.get("timer_heap_objects") == raw_timer_count
        and raw_runtime.get("attestation")
        == "exact_pdb_offset_plus_observed_timer_heap_traversal"
        and raw_timer_count > 0,
        "raw consensus runtime-layout attestation differs",
    )

    projected = copy.deepcopy(dict(report))
    projected["schema"] = "threadpool-ram-consensus/v1"
    projected.pop("runtime_layout", None)
    authenticated = authenticate(projected, facts)

    retained_timer_count = _timer_heap_count(authenticated)
    _require(
        retained_timer_count > 0,
        "authentication removed every exact TimerHeap observation",
    )
    authenticated["schema"] = "threadpool-ram-consensus/v2"
    authenticated["candidate_sha256"] = expected_sha
    authenticated["runtime_layout"] = {
        "ph_children": int(facts["layout"]["ph_children"]),
        "timer_heap_objects": retained_timer_count,
        "attestation": "exact_pdb_offset_plus_observed_timer_heap_traversal",
    }
    authenticated["runtime_layout_authentication"] = {
        "policy": "preserve_exact_pdb_offset_and_recount_retained_timer_heap_objects",
        "candidate_schema": str(candidate["schema"]),
        "candidate_sha256": expected_sha,
        "ph_children": int(facts["layout"]["ph_children"]),
        "raw_timer_heap_objects": raw_timer_count,
        "retained_timer_heap_objects": retained_timer_count,
        "raw_runtime_layout_preserved_separately": True,
        "version": 1,
    }

    # Authentication is authoritative only if the filtered report passes the
    # complete candidate-v3 evaluator again.
    validate_authenticated_v3(authenticated, candidate_raw)
    return authenticated


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("raw_consensus", type=Path)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    for path, label in (
        (arguments.raw_consensus, "raw consensus"),
        (arguments.candidate, "candidate"),
    ):
        if path.is_symlink() or not path.is_file():
            raise ConsensusAuthenticationError(f"{label} is not a regular file")
    if arguments.output.exists() or arguments.output.is_symlink():
        raise ConsensusAuthenticationError(
            "refusing to overwrite authenticated v3 output"
        )
    report = json.loads(arguments.raw_consensus.read_text(encoding="utf-8"))
    if not isinstance(report, Mapping):
        raise ConsensusAuthenticationError("raw consensus must be a JSON object")
    authenticated = authenticate_v3(report, arguments.candidate.read_bytes())
    arguments.output.write_text(
        json.dumps(authenticated, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
