#!/usr/bin/env python3
"""Build RAM consensus from a finalized benign chain-of-custody manifest."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Mapping, Tuple

from threadpool_inspector_v09.adaptive_report import build_ram_consensus_report


class FinalizedBenignManifestError(ValueError):
    pass


def capture_binding(document: Mapping[str, object]) -> Tuple[str, int]:
    schema = document.get("schema")
    if schema not in {
        "threadpool-benign-capture-final/v1",
        "threadpool-benign-capture-final/v2",
        "threadpool-benign-capture-final/v3",
    }:
        raise FinalizedBenignManifestError("unsupported finalized benign manifest schema")
    allowed_kinds = (
        {"benign_control"}
        if schema == "threadpool-benign-capture-final/v1"
        else {"benign_exercised_control"}
        if schema == "threadpool-benign-capture-final/v2"
        else {"benign_control", "benign_exercised_control"}
    )
    if document.get("evidence_kind") not in allowed_kinds:
        raise FinalizedBenignManifestError("manifest is not a benign control")
    if document.get("positive_control_present") is not False:
        raise FinalizedBenignManifestError("positive control was present")
    capture = document.get("capture")
    if not isinstance(capture, Mapping):
        raise FinalizedBenignManifestError("manifest lacks capture binding")
    sha256 = capture.get("sha256")
    size = capture.get("size")
    if not isinstance(sha256, str) or len(sha256) != 64:
        raise FinalizedBenignManifestError("capture SHA-256 is malformed")
    try:
        int(sha256, 16)
    except ValueError as error:
        raise FinalizedBenignManifestError("capture SHA-256 is malformed") from error
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        raise FinalizedBenignManifestError("capture size is malformed")
    if schema == "threadpool-benign-capture-final/v3":
        if (
            capture.get("transfer_validation")
            != "independent_host_sha256_after_read_only_transfer"
        ):
            raise FinalizedBenignManifestError(
                "capture lacks independent transfer validation"
            )
        premanifest_sha = document.get("premanifest_sha256")
        if not isinstance(premanifest_sha, str) or len(premanifest_sha) != 64:
            raise FinalizedBenignManifestError("premanifest SHA-256 is malformed")
        try:
            int(premanifest_sha, 16)
        except ValueError as error:
            raise FinalizedBenignManifestError(
                "premanifest SHA-256 is malformed"
            ) from error
        windows = document.get("windows")
        if not isinstance(windows, Mapping):
            raise FinalizedBenignManifestError("exact Windows identity is missing")
        for field in (
            "computer_name",
            "build_lab_ex",
            "edition_id",
            "display_version",
        ):
            if not isinstance(windows.get(field), str) or not windows[field]:
                raise FinalizedBenignManifestError(
                    f"exact Windows {field} is missing"
                )
        ubr = windows.get("ubr")
        if isinstance(ubr, bool) or not isinstance(ubr, int) or ubr <= 0:
            raise FinalizedBenignManifestError("exact Windows UBR is malformed")
        identity_export = document.get("identity_export")
        identity_files = (
            identity_export.get("files")
            if isinstance(identity_export, Mapping)
            else None
        )
        if not isinstance(identity_files, Mapping) or set(identity_files) != {
            "ntdll",
            "kernelbase",
            "kernel32",
            "ntoskrnl",
        }:
            raise FinalizedBenignManifestError("exact identity file set is incomplete")
        expected_names = {
            "ntdll": "ntdll.dll",
            "kernelbase": "kernelbase.dll",
            "kernel32": "kernel32.dll",
            "ntoskrnl": "ntoskrnl.exe",
        }
        observed_names = set()
        for name, record in identity_files.items():
            if not isinstance(record, Mapping):
                raise FinalizedBenignManifestError(
                    f"exact identity file {name} is malformed"
                )
            signer = record.get("signer_subject")
            filename = record.get("name")
            if (
                not isinstance(filename, str)
                or filename.casefold() != expected_names[name]
                or filename.casefold() in observed_names
            ):
                raise FinalizedBenignManifestError(
                    f"exact identity file {name} has an unexpected name"
                )
            observed_names.add(filename.casefold())
            if (
                record.get("signature_status") != "Valid"
                or not isinstance(signer, str)
                or "Microsoft Windows" not in signer
            ):
                raise FinalizedBenignManifestError(
                    f"exact identity file {name} is not trusted"
                )
    return sha256.lower(), int(size)


def scope_exercised_workload(
    report: Mapping[str, object], manifest: Mapping[str, object]
) -> dict:
    """Scopes v2 evidence to the workload identity fixed before analysis."""

    if not (
        manifest.get("schema") == "threadpool-benign-capture-final/v2"
        or (
            manifest.get("schema") == "threadpool-benign-capture-final/v3"
            and manifest.get("evidence_kind") == "benign_exercised_control"
        )
    ):
        return dict(report)
    workload = manifest.get("workload")
    processes = report.get("processes")
    if not isinstance(workload, Mapping) or not isinstance(processes, list):
        raise FinalizedBenignManifestError("exercised workload scope is malformed")
    pid = workload.get("pid")
    executable_name = workload.get("executable_name")
    if (
        isinstance(pid, bool)
        or not isinstance(pid, int)
        or pid <= 0
        or not isinstance(executable_name, str)
        or not executable_name
    ):
        raise FinalizedBenignManifestError("exercised workload identity is malformed")
    matches = [
        process
        for process in processes
        if isinstance(process, Mapping) and process.get("pid") == pid
    ]
    if len(matches) != 1:
        raise FinalizedBenignManifestError(
            "RAM report does not contain exactly one exercised workload PID"
        )
    process = matches[0]
    objects = process.get("objects")
    if not isinstance(objects, list):
        raise FinalizedBenignManifestError("exercised workload objects are malformed")
    expected_module = executable_name.casefold()
    observed_types = {
        obj.get("expected_type")
        for obj in objects
        if isinstance(obj, Mapping)
        and isinstance(obj.get("callback_module"), str)
        and obj["callback_module"].casefold() == expected_module
    }
    required_types = {"Io", "Timer", "Wait", "Work"}
    if not required_types.issubset(observed_types):
        raise FinalizedBenignManifestError(
            "exercised workload lacks callback-bound Io/Timer/Wait/Work evidence"
        )
    scoped = dict(report)
    scoped["processes"] = [process]
    scoped["scope"] = {
        "policy": "finalized_exercised_workload_pid_and_callback_module",
        "pid": pid,
        "executable_name": executable_name,
        "required_types": sorted(required_types),
    }
    return scoped


def retain_correlated_pools(report: Mapping[str, object]) -> dict:
    """Retains only pools authenticated by both independent pool roots.

    Missing kernel IOCP correlation or a matching WorkerFactory is
    insufficient evidence, not contradictory evidence.  The dump-scoped
    promotion gate still re-validates every retained pool and the runtime
    scan remains full-distribution.
    """

    processes = report.get("processes")
    if not isinstance(processes, list):
        raise FinalizedBenignManifestError("RAM report lacks process observations")
    retained_processes = []
    dropped_pools = 0
    dropped_uncorrelated_pools = 0
    dropped_pools_without_worker_factory = 0
    dropped_objects = 0
    removed_unproven_pool_list_roots = 0
    for process in processes:
        if not isinstance(process, Mapping):
            raise FinalizedBenignManifestError("RAM report process is malformed")
        pools = process.get("pools")
        objects = process.get("objects")
        factories = process.get("worker_factories")
        if not isinstance(pools, list) or not isinstance(objects, list) or not isinstance(factories, list):
            raise FinalizedBenignManifestError("RAM report process arrays are malformed")
        correlated = {
            int(pool["address"])
            for pool in pools
            if isinstance(pool, Mapping)
            and pool.get("completion_port_correlated") is True
        }
        factory_rooted = {
            int(factory["start_parameter"])
            for factory in factories
            if isinstance(factory, Mapping)
            and isinstance(factory.get("start_parameter"), int)
            and not isinstance(factory.get("start_parameter"), bool)
        }
        authenticated = correlated & factory_rooted
        dropped_uncorrelated_pools += len(pools) - len(correlated)
        dropped_pools_without_worker_factory += len(correlated - factory_rooted)
        dropped_pools += len(pools) - len(authenticated)
        kept_objects = []
        for obj in objects:
            if not isinstance(obj, Mapping) or int(obj.get("pool", 0)) not in authenticated:
                continue
            normalized = dict(obj)
            roots = normalized.get("roots")
            if not isinstance(roots, list):
                raise FinalizedBenignManifestError("RAM report object roots are malformed")
            if (
                "PoolObjectList" in roots
                and (
                    int(normalized.get("flink_back", 0)) == 0
                    or int(normalized.get("blink_forward", 0)) == 0
                )
            ):
                normalized["roots"] = [root for root in roots if root != "PoolObjectList"]
                removed_unproven_pool_list_roots += 1
            kept_objects.append(normalized)
        dropped_objects += len(objects) - len(kept_objects)
        if not kept_objects:
            continue
        kept = dict(process)
        kept["pools"] = [
            pool for pool in pools if int(pool["address"]) in authenticated
        ]
        kept["objects"] = kept_objects
        kept["worker_factories"] = [
            factory
            for factory in factories
            if isinstance(factory, Mapping)
            and int(factory.get("start_parameter", 0)) in authenticated
        ]
        retained_processes.append(kept)
    filtered = dict(report)
    filtered["processes"] = retained_processes
    filtered["filtering"] = {
        "policy": "retain_completion_port_correlated_worker_factory_rooted_pools",
        "dropped_pools": dropped_pools,
        "dropped_uncorrelated_pools": dropped_uncorrelated_pools,
        "dropped_pools_without_worker_factory": dropped_pools_without_worker_factory,
        "dropped_objects": dropped_objects,
        "removed_unproven_pool_list_roots": removed_unproven_pool_list_roots,
        "retained_processes": len(retained_processes),
    }
    return filtered


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("candidate", type=Path)
    parser.add_argument("probe_json", type=Path)
    parser.add_argument("final_manifest", type=Path)
    parser.add_argument("--output", type=Path)
    arguments = parser.parse_args()

    candidate_raw = arguments.candidate.read_bytes()
    rows = json.loads(arguments.probe_json.read_text(encoding="utf-8"))
    manifest = json.loads(arguments.final_manifest.read_text(encoding="utf-8"))
    if not isinstance(manifest, Mapping):
        raise FinalizedBenignManifestError("finalized benign manifest must be an object")
    capture_sha256, capture_size = capture_binding(manifest)
    report = retain_correlated_pools(
        scope_exercised_workload(
            build_ram_consensus_report(
                candidate_raw,
                rows,
                capture_sha256=capture_sha256,
                capture_size=capture_size,
            ),
            manifest,
        )
    )
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if arguments.output:
        if arguments.output.exists() or arguments.output.is_symlink():
            raise FinalizedBenignManifestError("refusing to overwrite consensus output")
        arguments.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
