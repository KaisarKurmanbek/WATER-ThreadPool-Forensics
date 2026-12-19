"""Fail-closed authorization for a research-only full benign inventory.

The authorization binds one finalized benign capture to the explicit
cross-build hypothesis/profile pair.  It is not a profile and grants no
compatibility or promotion authority; the external runner must still hash the
RAW before and after the Volatility invocation.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Mapping

from threadpool_inspector_v09.cross_build_probe_contract import (
    read_stable_regular,
)
from threadpool_inspector_v09.cross_build_ram_probe_evidence import (
    load_cross_build_probe_profile,
)
from threadpool_inspector_v09.cross_build_dispatcher_evidence import (
    load_cross_build_dispatcher_profile,
)


SCHEMA = "threadpool-cross-build-benign-full-authorization/v1"
STATUS = "RESEARCH_BENIGN_FULL_INVENTORY_ONLY_NOT_PROFILE_AUTHORITY"
DISPATCHER_SCHEMA = "threadpool-cross-build-benign-full-authorization/v2"
DISPATCHER_STATUS = (
    "RESEARCH_BENIGN_FULL_EXACT_DISPATCHER_INVENTORY_ONLY_NOT_PROFILE_AUTHORITY"
)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class CrossBuildBenignInventoryError(ValueError):
    pass


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CrossBuildBenignInventoryError(message)


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _json(raw: bytes, label: str) -> Mapping[str, object]:
    try:
        value = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CrossBuildBenignInventoryError(f"{label} is not JSON") from error
    _require(isinstance(value, Mapping), f"{label} is not an object")
    return value


def _mapping(value: object, label: str) -> Mapping[str, object]:
    _require(isinstance(value, Mapping), f"{label} is not an object")
    return value


def build_benign_full_authorization(
    *,
    hypothesis_raw: bytes,
    profile_raw: bytes,
    finalized_capture_raw: bytes,
) -> dict:
    try:
        profile = load_cross_build_probe_profile(profile_raw, hypothesis_raw)
    except ValueError as error:
        raise CrossBuildBenignInventoryError(str(error)) from error
    capture = _json(finalized_capture_raw, "finalized benign capture")
    _require(
        capture.get("schema") == "threadpool-benign-capture-final/v3",
        "capture schema is not the exercised benign contract",
    )
    _require(capture.get("evidence_kind") == "benign_exercised_control", "capture is not benign")
    _require(capture.get("positive_control_present") is False, "capture claims a positive control")
    windows = _mapping(capture.get("windows"), "Windows identity")
    _require(
        windows.get("build") == profile["build"] and windows.get("ubr") == profile["ubr"],
        "capture build differs from probe profile",
    )
    files = _mapping(_mapping(capture.get("identity_export"), "identity export").get("files"), "identity files")
    ntdll = _mapping(files.get("ntdll"), "ntdll identity")
    _require(ntdll.get("sha256") == profile["identity"]["file_sha256"], "capture ntdll differs")
    record = _mapping(capture.get("capture"), "capture record")
    raw_sha = record.get("sha256")
    raw_size = record.get("size")
    _require(isinstance(raw_sha, str) and _SHA256.fullmatch(raw_sha) is not None, "RAW hash is invalid")
    _require(isinstance(raw_size, int) and raw_size > 0, "RAW size is invalid")
    _require(raw_size >= int(record.get("physical_memory_bytes", 0) or windows.get("physical_memory_bytes", 0) or 1), "RAW size is invalid")
    workload = _mapping(capture.get("workload"), "benign workload")
    _require(
        workload.get("mode") == "benign_only"
        and workload.get("exit_code") == 0
        and workload.get("clean_stop_marker") is True,
        "benign workload did not stop cleanly",
    )
    workload_pid = workload.get("pid")
    _require(isinstance(workload_pid, int) and workload_pid > 0, "benign workload PID is invalid")
    return {
        "schema": SCHEMA,
        "status": STATUS,
        "hypothesis_sha256": _sha(hypothesis_raw),
        "probe_profile_sha256": _sha(profile_raw),
        "probe_profile_id": profile["profile_id"],
        "finalized_capture_sha256": _sha(finalized_capture_raw),
        "evidence_id": capture.get("evidence_id"),
        "raw": {"sha256": raw_sha, "size": raw_size},
        "identity": {
            "build": windows["build"],
            "ubr": windows["ubr"],
            "ntdll_file_sha256": ntdll["sha256"],
        },
        "workload": {"pid": workload_pid, "marker": workload.get("marker")},
        "claim_boundary": [
            "one_exact_finalized_benign_capture_only",
            "external_raw_pre_post_hash_required",
            "full_inventory_research_only",
            "io_callback_remains_fail_closed",
            "profile_remains_non_loadable",
            "does_not_grant_dump_scoped_or_global_authority",
            "does_not_grant_os_compatibility",
        ],
    }


def bind_benign_full_authorization(
    authorization_path: Path,
    hypothesis_path: Path,
    profile_path: Path,
    finalized_capture_path: Path,
) -> tuple[Mapping[str, object], str]:
    authorization_raw = read_stable_regular(authorization_path, "benign full authorization")
    hypothesis_raw = read_stable_regular(hypothesis_path, "cross-build hypothesis")
    profile_raw = read_stable_regular(profile_path, "cross-build probe profile")
    finalized_raw = read_stable_regular(finalized_capture_path, "finalized benign capture")
    expected = build_benign_full_authorization(
        hypothesis_raw=hypothesis_raw,
        profile_raw=profile_raw,
        finalized_capture_raw=finalized_raw,
    )
    actual = _json(authorization_raw, "benign full authorization")
    _require(actual == expected, "benign full authorization differs from bound inputs")
    return actual, _sha(authorization_raw)


def build_benign_full_dispatcher_authorization(
    *,
    hypothesis_raw: bytes,
    profile_raw: bytes,
    finalized_capture_raw: bytes,
    dispatcher_evidence_raw: bytes,
    dispatcher_pe: Path,
) -> dict:
    """Binds one benign RAW to one exact, independently attested dispatcher.

    The v1 authorization remains available to validate the historical
    fail-closed inventory.  This v2 contract is intentionally separate: it
    cannot authorize TP_IO callback resolution unless the exact evidence and
    exact PE still validate against the same hypothesis/profile pair.
    """

    base = build_benign_full_authorization(
        hypothesis_raw=hypothesis_raw,
        profile_raw=profile_raw,
        finalized_capture_raw=finalized_capture_raw,
    )
    try:
        dispatcher, dispatcher_profile = load_cross_build_dispatcher_profile(
            evidence_raw=dispatcher_evidence_raw,
            hypothesis_raw=hypothesis_raw,
            profile_raw=profile_raw,
            dispatcher_pe=dispatcher_pe,
        )
    except ValueError as error:
        raise CrossBuildBenignInventoryError(str(error)) from error
    document = dict(base)
    document["schema"] = DISPATCHER_SCHEMA
    document["status"] = DISPATCHER_STATUS
    document["dispatcher"] = {
        "evidence_sha256": _sha(dispatcher_evidence_raw),
        "pe_sha256": dispatcher["source_pe"]["sha256"],
        "pe_size": dispatcher["source_pe"]["size"],
        "module_name": dispatcher["module_name"],
        "dispatcher_rva": dispatcher["dispatcher_rva"],
        "profile_id": dispatcher_profile.profile_id,
    }
    document["claim_boundary"] = [
        "one_exact_finalized_benign_capture_only",
        "external_raw_pre_post_hash_required",
        "full_inventory_research_only",
        "io_callback_resolution_requires_exact_bound_dispatcher_evidence_and_pe",
        "shared_ControlArea_runtime_witness_required",
        "profile_remains_non_loadable",
        "does_not_grant_dump_scoped_or_global_authority",
        "does_not_grant_os_compatibility",
    ]
    return document


def bind_benign_full_dispatcher_authorization(
    authorization_path: Path,
    hypothesis_path: Path,
    profile_path: Path,
    finalized_capture_path: Path,
    dispatcher_evidence_path: Path,
    dispatcher_pe_path: Path,
) -> tuple[Mapping[str, object], str]:
    authorization_raw = read_stable_regular(
        authorization_path, "benign full dispatcher authorization"
    )
    hypothesis_raw = read_stable_regular(hypothesis_path, "cross-build hypothesis")
    profile_raw = read_stable_regular(profile_path, "cross-build probe profile")
    finalized_raw = read_stable_regular(finalized_capture_path, "finalized benign capture")
    dispatcher_evidence_raw = read_stable_regular(
        dispatcher_evidence_path, "cross-build dispatcher evidence"
    )
    expected = build_benign_full_dispatcher_authorization(
        hypothesis_raw=hypothesis_raw,
        profile_raw=profile_raw,
        finalized_capture_raw=finalized_raw,
        dispatcher_evidence_raw=dispatcher_evidence_raw,
        dispatcher_pe=dispatcher_pe_path,
    )
    actual = _json(authorization_raw, "benign full dispatcher authorization")
    _require(
        actual == expected,
        "benign full dispatcher authorization differs from bound inputs",
    )
    return actual, _sha(authorization_raw)


def canonical_json(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
