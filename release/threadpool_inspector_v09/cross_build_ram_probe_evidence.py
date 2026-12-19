"""Fail-closed ground-truth gate for a cross-build research RAM probe.

The explicit probe profile produced here is intentionally not accepted by the
normal profile registry.  Passing evidence binds one controlled capture only
and cannot grant dump-scoped or global profile authority.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Mapping


HYPOTHESIS_SCHEMA = "threadpool-cross-build-layout-hypothesis/v1"
HYPOTHESIS_STATUS = "RESEARCH_CROSS_BUILD_LAYOUT_HYPOTHESIS_ONLY_NOT_LOADABLE"
PROFILE_SCHEMA = "threadpool-cross-build-probe-profile/v1"
PROFILE_STATUS = "RESEARCH_PROBE_ONLY_NOT_LOADABLE"
EVIDENCE_SCHEMA = "threadpool-cross-build-bounded-ram-probe-evidence/v1"


class CrossBuildRamProbeEvidenceError(ValueError):
    pass


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CrossBuildRamProbeEvidenceError(message)


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _json_raw(raw: bytes, label: str):
    try:
        value = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CrossBuildRamProbeEvidenceError(f"{label} is not JSON") from error
    _require(isinstance(value, Mapping), f"{label} must be an object")
    return value


def _read(path: Path, label: str) -> bytes:
    path = Path(path)
    _require(path.is_file() and not path.is_symlink(), f"{label} is not regular")
    return path.read_bytes()


def _json(path: Path, label: str):
    raw = _read(path, label)
    return _json_raw(raw, label), raw


def _canonical(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _source(path: Path, raw: bytes) -> dict:
    return {"path": str(path), "size": len(raw), "sha256": _sha(raw)}


def build_cross_build_probe_profile(hypothesis_raw: bytes) -> dict:
    hypothesis = _json_raw(hypothesis_raw, "hypothesis")
    _require(hypothesis.get("schema") == HYPOTHESIS_SCHEMA, "hypothesis schema differs")
    _require(hypothesis.get("status") == HYPOTHESIS_STATUS, "hypothesis status grants authority")
    boundary = hypothesis.get("claim_boundary", [])
    _require("not_loadable" in boundary and "not_a_profile" in boundary, "hypothesis boundary is incomplete")
    target = hypothesis.get("target")
    source = hypothesis.get("source_consensus")
    live = hypothesis.get("live_consensus")
    _require(isinstance(target, Mapping), "hypothesis target is missing")
    _require(isinstance(source, Mapping), "hypothesis source consensus is missing")
    _require(isinstance(live, Mapping), "hypothesis live consensus is missing")
    identity = target.get("identity")
    layout = source.get("layout")
    object_layout = source.get("object_layout")
    rvas = live.get("vfunc_rvas")
    deltas = live.get("vfunc_deltas")
    _require(isinstance(identity, Mapping), "target identity is missing")
    _require(isinstance(layout, Mapping) and layout, "layout hypothesis is missing")
    _require(isinstance(object_layout, Mapping) and object_layout, "object-layout hypothesis is missing")
    _require(isinstance(rvas, Mapping) and set(rvas) == {"Work", "Timer", "Wait", "Io"}, "VFuncs RVAs are incomplete")
    _require(isinstance(deltas, Mapping) and set(deltas) == set(rvas), "VFuncs deltas are incomplete")
    timer = int(rvas["Timer"])
    _require(
        {name: int(value) - timer for name, value in rvas.items()}
        == {name: int(value) for name, value in deltas.items()},
        "VFuncs deltas do not match RVAs",
    )
    hypothesis_sha = _sha(hypothesis_raw)
    return {
        "schema": PROFILE_SCHEMA,
        "status": PROFILE_STATUS,
        "profile_id": (
            f"probe-only-{int(target['build'])}-"
            f"{str(identity['pdb_guid']).replace('-', '')[:8].lower()}-{hypothesis_sha[:12]}"
        ),
        "hypothesis_sha256": hypothesis_sha,
        "build": int(target["build"]),
        "ubr": int(target["ubr"]),
        "product_type": str(target["product_type"]),
        "identity": dict(identity),
        "layout": dict(layout),
        "object_layout": dict(object_layout),
        "vfunc_rvas": {name: int(value) for name, value in rvas.items()},
        "vfunc_deltas": {name: int(value) for name, value in deltas.items()},
        "claim_boundary": [
            "explicit_research_probe_input_only",
            "not_accepted_by_normal_profile_registry",
            "not_dump_scoped_or_global_authority",
            "must_fail_closed_on_any_ground_truth_mismatch",
        ],
    }


def load_cross_build_probe_profile(profile_raw: bytes, hypothesis_raw: bytes) -> Mapping[str, object]:
    profile = _json_raw(profile_raw, "probe profile")
    expected = build_cross_build_probe_profile(hypothesis_raw)
    _require(profile == expected, "probe profile differs from the explicit hypothesis")
    _require(profile.get("status") == PROFILE_STATUS, "probe profile grants authority")
    return profile


def _fixture_values(raw: bytes) -> dict:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise CrossBuildRamProbeEvidenceError("fixture stdout is not UTF-8") from error
    values = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        values.setdefault(key.strip(), []).append(value.strip())
    required = {"pid", "pool", "pool_object_list"}
    for kind in ("work", "timer", "wait", "io"):
        required.update(
            {
                f"{kind}.object",
                f"{kind}.vfuncs",
                f"{kind}.callback",
                f"{kind}.stored_pool",
                f"{kind}.pool_links",
            }
        )
    _require(required.issubset(values), "fixture stdout is incomplete")
    _require(all(len(values[name]) == 1 for name in required), "fixture key is duplicated")
    objects = {}
    for kind in ("work", "timer", "wait", "io"):
        objects[kind.title()] = {
            "object": int(values[f"{kind}.object"][0], 16),
            "vfuncs": int(values[f"{kind}.vfuncs"][0], 16),
            "callback": int(values[f"{kind}.callback"][0], 16),
            "pool": int(values[f"{kind}.stored_pool"][0], 16),
            "pool_links": int(values[f"{kind}.pool_links"][0], 16),
        }
    return {
        "pid": int(values["pid"][0]),
        "pool": int(values["pool"][0], 16),
        "pool_object_list": int(values["pool_object_list"][0], 16),
        "objects": objects,
    }


def build_cross_build_ram_probe_evidence(
    *,
    hypothesis_path: Path,
    probe_profile_path: Path,
    finalized_capture_path: Path,
    fixture_stdout_path: Path,
    kernel_handle_gate_path: Path,
    probe_output_path: Path,
    probe_stderr_path: Path,
) -> dict:
    hypothesis, hypothesis_raw = _json(hypothesis_path, "hypothesis")
    profile_raw = _read(probe_profile_path, "probe profile")
    profile = load_cross_build_probe_profile(profile_raw, hypothesis_raw)
    capture, capture_raw = _json(finalized_capture_path, "finalized capture")
    fixture_raw = _read(fixture_stdout_path, "fixture stdout")
    kernel_gate, kernel_raw = _json(kernel_handle_gate_path, "kernel handle gate")
    rows_raw = _read(probe_output_path, "probe output")
    try:
        rows = json.loads(rows_raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CrossBuildRamProbeEvidenceError("probe output is not JSON") from error
    stderr_raw = _read(probe_stderr_path, "probe stderr")
    _require(isinstance(rows, list) and rows, "probe output must be a non-empty list")
    hypothesis_sha256 = _sha(hypothesis_raw)
    profile_sha256 = _sha(profile_raw)
    for index, row in enumerate(rows):
        _require(isinstance(row, Mapping), f"probe row[{index}] is not an object")
        _require(
            row.get("HypothesisSHA256") == hypothesis_sha256
            and row.get("ProbeProfileSHA256") == profile_sha256
            and row.get("ProbeProfileId") == profile["profile_id"]
            and row.get("ResearchOnly") is True,
            f"probe row[{index}] source attestation differs",
        )
    fixture = _fixture_values(fixture_raw)
    fixture_record = capture.get("fixture", {})
    capture_record = capture.get("capture", {})
    windows = capture.get("windows", {})
    _require(capture.get("schema") == "threadpool-positive-capture-final/v1", "capture schema differs")
    _require(capture.get("positive_control_present") is True, "capture is not a positive control")
    _require(_sha(fixture_raw) == fixture_record.get("stdout_sha256"), "fixture stdout hash differs")
    _require(fixture["pid"] == fixture_record.get("pid"), "fixture PID differs")
    _require(windows.get("build") == profile["build"] and windows.get("ubr") == profile["ubr"], "capture build differs")
    ntdll_export = capture.get("identity_export", {}).get("files", {}).get("ntdll", {})
    _require(ntdll_export.get("sha256") == profile["identity"]["file_sha256"], "capture ntdll differs")
    _require(
        kernel_gate.get("status") == "RESEARCH_BOOTSTRAP_HANDLE_GATE_PASS_NOT_PROFILE_AUTHORITY",
        "kernel handle gate did not pass",
    )
    gate_capture = kernel_gate.get("capture", {})
    _require(
        gate_capture.get("raw_sha256") == capture_record.get("sha256")
        and gate_capture.get("raw_size") == capture_record.get("size")
        and gate_capture.get("fixture_pid") == fixture["pid"],
        "kernel handle gate belongs to another capture",
    )
    _require(
        stderr_raw in {b"Volatility 3 Framework 2.28.2\n", b"Volatility 3 Framework 2.28.3\n"},
        "probe stderr contains warnings or errors",
    )
    _require(
        fixture["pool_object_list"] - fixture["pool"]
        == int(profile["object_layout"]["pool_object_list"]),
        "fixture pool-object-list offset differs from hypothesis",
    )

    required_roots = {
        "Work": {"PoolObjectList"},
        "Timer": {"PoolObjectList", "TimerHeap"},
        "Wait": {"PoolObjectList", "WaitCompletionPacket"},
        "Io": {"PoolObjectList", "FileCompletionContext"},
    }
    selected = {}
    for object_type, expected in fixture["objects"].items():
        matches = [
            row
            for row in rows
            if row.get("PID") == fixture["pid"] and row.get("Object") == expected["object"]
        ]
        _require(len(matches) == 1, f"{object_type} ground-truth object is not unique")
        row = matches[0]
        _require(row.get("ExpectedType") == object_type, f"{object_type} classification differs")
        _require(row.get("Pool") == fixture["pool"] == expected["pool"], f"{object_type} pool differs")
        _require(row.get("RawPool") == fixture["pool"], f"{object_type} raw pool differs")
        _require(row.get("VFuncs") == expected["vfuncs"], f"{object_type} VFuncs differs")
        _require(
            row.get("VFuncs") == row.get("NtdllBase") + int(profile["vfunc_rvas"][object_type]),
            f"{object_type} exact RVA binding differs",
        )
        roots = {part for part in str(row.get("Roots", "")).split(",") if part}
        _require(required_roots[object_type].issubset(roots), f"{object_type} independent roots are missing")
        _require(row.get("CompletionPortCorrelated") is True, f"{object_type} pool lacks IOCP correlation")
        _require(
            expected["pool_links"] - expected["object"]
            == int(profile["object_layout"]["object_pool_links"]),
            f"{object_type} fixture pool-links offset differs",
        )
        _require(
            row.get("ObjectFlinkBack") == expected["pool_links"]
            and row.get("ObjectBlinkForward") == expected["pool_links"],
            f"{object_type} object list is not reciprocal",
        )
        if object_type == "Io":
            _require(
                row.get("Callback") == 0
                and row.get("CallbackModule") == "<unmapped>"
                and row.get("CallbackExecutable") is False,
                "unproven IO callback did not fail closed",
            )
        else:
            _require(row.get("Callback") == expected["callback"], f"{object_type} callback differs")
        selected[object_type] = row

    return {
        "schema": EVIDENCE_SCHEMA,
        "status": (
            "RESEARCH_CROSS_BUILD_ROWSET_MATCH_ONLY_"
            "NOT_EXECUTION_ATTESTATION_OR_PROFILE_AUTHORITY"
        ),
        "profile_id": profile["profile_id"],
        "capture": {
            "evidence_id": capture.get("evidence_id"),
            "raw_sha256": capture_record.get("sha256"),
            "raw_size": capture_record.get("size"),
            "fixture_pid": fixture["pid"],
        },
        "ground_truth_rows": selected,
        "probe_row_count": len(rows),
        "sources": {
            "hypothesis": _source(hypothesis_path, hypothesis_raw),
            "probe_profile": _source(probe_profile_path, profile_raw),
            "finalized_capture": _source(finalized_capture_path, capture_raw),
            "fixture_stdout": _source(fixture_stdout_path, fixture_raw),
            "kernel_handle_gate": _source(kernel_handle_gate_path, kernel_raw),
            "probe_output": _source(probe_output_path, rows_raw),
            "probe_stderr": _source(probe_stderr_path, stderr_raw),
        },
        "claim_boundary": [
            "rowset_and_ground_truth_consistency_only",
            "does_not_attest_probe_execution_or_raw_read",
            "cross_build_profile_remains_non_loadable",
            "io_callback_remains_fail_closed",
            "does_not_grant_dump_scoped_or_global_authority",
            "second_positive_and_exercised_benign_replay_are_mandatory",
        ],
    }


def canonical_json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
