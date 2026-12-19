#!/usr/bin/env python3
"""Builds a promotion view from a complete raw RAM-consensus report.

The raw report is immutable evidence and may contain best-effort chains.  The
promotion view retains only pools independently rooted by both a WorkerFactory
and a kernel-correlated completion-port handle.  Dropped counts remain in the
output so the reduction is explicit and auditable.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Mapping

from threadpool_inspector_v09.adaptive_promotion import load_research_candidate
from threadpool_inspector_v09.tools.build_finalized_benign_consensus import (
    retain_correlated_pools,
)


class ConsensusAuthenticationError(ValueError):
    pass


def normalize_object_pool_list_roots(
    report: Mapping[str, object], object_pool_links: int
) -> dict:
    """Removes list provenance unless it points to the exact embedded entry."""

    processes = report.get("processes")
    if not isinstance(processes, list):
        raise ConsensusAuthenticationError("RAM consensus lacks processes")
    normalized_processes = []
    removed = 0
    for process in processes:
        if not isinstance(process, Mapping) or not isinstance(process.get("objects"), list):
            raise ConsensusAuthenticationError("RAM consensus process is malformed")
        normalized_objects = []
        for obj in process["objects"]:
            if not isinstance(obj, Mapping) or not isinstance(obj.get("roots"), list):
                raise ConsensusAuthenticationError("RAM consensus object is malformed")
            normalized = dict(obj)
            roots = list(normalized["roots"])
            expected = int(normalized["address"]) + object_pool_links
            if "PoolObjectList" in roots and (
                int(normalized.get("flink_back", 0)) != expected
                or int(normalized.get("blink_forward", 0)) != expected
            ):
                normalized["roots"] = [root for root in roots if root != "PoolObjectList"]
                removed += 1
            normalized_objects.append(normalized)
        kept = dict(process)
        kept["objects"] = normalized_objects
        normalized_processes.append(kept)
    result = dict(report)
    result["processes"] = normalized_processes
    result["object_list_authentication"] = {
        "policy": "exact_embedded_list_entry_reciprocity",
        "object_pool_links": object_pool_links,
        "removed_unproved_pool_list_roots": removed,
    }
    return result


def retain_reciprocal_pool_heads(
    report: Mapping[str, object], pool_object_list: int
) -> dict:
    """Retains only pools whose embedded list head is bidirectionally proven."""

    processes = report.get("processes")
    if not isinstance(processes, list):
        raise ConsensusAuthenticationError("RAM consensus lacks processes")
    retained = []
    dropped_pools = 0
    dropped_objects = 0
    for process in processes:
        if not isinstance(process, Mapping):
            raise ConsensusAuthenticationError("RAM consensus process is malformed")
        pools = process.get("pools")
        objects = process.get("objects")
        factories = process.get("worker_factories")
        if not isinstance(pools, list) or not isinstance(objects, list) or not isinstance(factories, list):
            raise ConsensusAuthenticationError("RAM consensus process arrays are malformed")
        proved = {
            address
            for pool in pools
            if isinstance(pool, Mapping)
            for address in (int(pool["address"]),)
            if int(pool.get("flink_back", 0)) == address + pool_object_list
            and int(pool.get("blink_forward", 0)) == address + pool_object_list
        }
        dropped_pools += len(pools) - len(proved)
        kept_objects = [
            obj
            for obj in objects
            if isinstance(obj, Mapping) and int(obj.get("pool", 0)) in proved
        ]
        dropped_objects += len(objects) - len(kept_objects)
        if not kept_objects:
            continue
        kept = dict(process)
        kept["pools"] = [pool for pool in pools if int(pool["address"]) in proved]
        kept["objects"] = kept_objects
        kept["worker_factories"] = [
            factory
            for factory in factories
            if isinstance(factory, Mapping)
            and int(factory.get("start_parameter", 0)) in proved
        ]
        retained.append(kept)
    filtered = dict(report)
    filtered["processes"] = retained
    filtered["pool_list_filtering"] = {
        "policy": "retain_bidirectionally_reciprocal_pool_list_heads",
        "pool_object_list": pool_object_list,
        "dropped_pools": dropped_pools,
        "dropped_objects": dropped_objects,
        "retained_processes": len(retained),
    }
    return filtered


def retain_executable_callback_objects(report: Mapping[str, object]) -> dict:
    """Retains callback observations suitable for semantic promotion."""

    processes = report.get("processes")
    if not isinstance(processes, list):
        raise ConsensusAuthenticationError("RAM consensus lacks processes")
    retained = []
    dropped_objects = 0
    for process in processes:
        if not isinstance(process, Mapping):
            raise ConsensusAuthenticationError("RAM consensus process is malformed")
        pools = process.get("pools")
        objects = process.get("objects")
        factories = process.get("worker_factories")
        if not isinstance(pools, list) or not isinstance(objects, list) or not isinstance(factories, list):
            raise ConsensusAuthenticationError("RAM consensus process arrays are malformed")
        kept_objects = [
            obj
            for obj in objects
            if isinstance(obj, Mapping)
            and int(obj.get("callback", 0)) > 0
            and obj.get("callback_executable") is True
            and isinstance(obj.get("callback_module"), str)
            and bool(obj["callback_module"])
        ]
        dropped_objects += len(objects) - len(kept_objects)
        used_pools = {int(obj["pool"]) for obj in kept_objects}
        if not used_pools:
            continue
        kept = dict(process)
        kept["objects"] = kept_objects
        kept["pools"] = [pool for pool in pools if int(pool["address"]) in used_pools]
        kept["worker_factories"] = [
            factory
            for factory in factories
            if isinstance(factory, Mapping)
            and int(factory.get("start_parameter", 0)) in used_pools
        ]
        retained.append(kept)
    filtered = dict(report)
    filtered["processes"] = retained
    filtered["callback_filtering"] = {
        "policy": "retain_nonzero_executable_callback_observations",
        "dropped_objects": dropped_objects,
        "retained_processes": len(retained),
    }
    return filtered


def authenticate(report: Mapping[str, object], facts: Mapping[str, object]) -> dict:
    if report.get("schema") != "threadpool-ram-consensus/v1":
        raise ConsensusAuthenticationError("unsupported RAM-consensus schema")
    layout = facts.get("layout")
    object_layout = facts.get("object_layout")
    if not isinstance(layout, Mapping) or not isinstance(object_layout, Mapping):
        raise ConsensusAuthenticationError("candidate facts lack layouts")
    authenticated = retain_executable_callback_objects(
        retain_reciprocal_pool_heads(
            retain_correlated_pools(
                normalize_object_pool_list_roots(
                    report, int(object_layout["object_pool_links"])
                )
            ),
            int(layout["pool_links"]),
        )
    )
    authenticated["authentication"] = {
        "policy": "worker_factory_and_kernel_completion_port_intersection",
        "raw_report_preserved_separately": True,
        "version": 1,
    }
    return authenticated


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("raw_consensus", type=Path)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    if arguments.raw_consensus.is_symlink() or not arguments.raw_consensus.is_file():
        raise ConsensusAuthenticationError("raw consensus is not a regular file")
    if arguments.candidate.is_symlink() or not arguments.candidate.is_file():
        raise ConsensusAuthenticationError("candidate is not a regular file")
    if arguments.output.exists() or arguments.output.is_symlink():
        raise ConsensusAuthenticationError("refusing to overwrite authenticated output")
    document = json.loads(arguments.raw_consensus.read_text(encoding="utf-8"))
    if not isinstance(document, Mapping):
        raise ConsensusAuthenticationError("raw consensus must be a JSON object")
    candidate_raw = arguments.candidate.read_bytes()
    _candidate, facts, _identity = load_research_candidate(candidate_raw)
    if document.get("candidate_sha256") != hashlib.sha256(candidate_raw).hexdigest():
        raise ConsensusAuthenticationError("raw consensus/candidate binding mismatch")
    rendered = json.dumps(authenticate(document, facts), indent=2, sort_keys=True) + "\n"
    arguments.output.write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
