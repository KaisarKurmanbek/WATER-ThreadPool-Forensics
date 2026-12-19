"""Strict research evidence for exact profiles when public PDBs are absent.

This module deliberately grants no runtime or promotion authority.  It can
only establish two bounded facts:

* several already validated profiles in one Windows build family agree on
  every user-mode layout offset; and
* independent, cleanly stopped fixture processes using one exact ``ntdll``
  identity report the same four Thread Pool VFuncs RVAs.

The resulting document is an input to later RAM validation.  It is not a
replacement for the dump-scoped or global promotion gates.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from threadpool_inspector_v09.ntdll_identity import parse_ntdll_file
from threadpool_inspector_v09.profile_registry import load_profile
from threadpool_inspector_v09.profile_registry import (
    LAYOUT_FIELDS,
    OBJECT_LAYOUT_FIELDS,
    ProfileIdentity,
)


SCHEMA = "threadpool-no-pdb-profile-evidence/v1"
OBSERVATION_SCHEMA = "threadpool-live-vfunc-observation/v1"
OBSERVATION_STATUS = "LIVE_OBSERVATION_ONLY_NOT_PROFILE_AUTHORITY"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
PROFILE_TYPES = ("Work", "Timer", "Wait", "Io")


class NoPdbEvidenceError(ValueError):
    """An input is incomplete, contradictory, or not bound to exact bytes."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise NoPdbEvidenceError(message)


def _read_regular(path: Path, label: str) -> bytes:
    path = Path(path)
    _require(path.is_file() and not path.is_symlink(), f"{label} is not a regular file")
    with path.open("rb") as stream:
        before = stream.fileno()
        stat_before = path.stat()
        raw = stream.read()
        stat_open = __import__("os").fstat(before)
    stat_after = path.stat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    _require(
        all(getattr(stat_before, name) == getattr(stat_open, name) for name in fields)
        and all(getattr(stat_open, name) == getattr(stat_after, name) for name in fields),
        f"{label} changed while being read",
    )
    return raw


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _json(path: Path, label: str) -> tuple[Mapping[str, object], bytes]:
    raw = _read_regular(path, label)
    try:
        value = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise NoPdbEvidenceError(f"{label} is not valid JSON") from error
    _require(isinstance(value, Mapping), f"{label} must be a JSON object")
    return value, raw


def _hex(value: object, label: str) -> int:
    _require(isinstance(value, str) and value.startswith("0x"), f"{label} is not hexadecimal")
    try:
        number = int(value, 16)
    except ValueError as error:
        raise NoPdbEvidenceError(f"{label} is not hexadecimal") from error
    _require(number >= 0, f"{label} is negative")
    return number


def _identity_record(identity) -> dict:
    return {
        "machine": identity.machine,
        "pe_timestamp": identity.pe_timestamp,
        "size_of_image": identity.size_of_image,
        "pdb_guid": identity.pdb_guid,
        "pdb_age": identity.pdb_age,
        "pdb_name": identity.pdb_name,
        "file_size": identity.file_size,
        "file_sha256": identity.file_sha256,
    }


def _layout_consensus(profile_paths: Sequence[Path], expected_build: int) -> dict:
    _require(len(profile_paths) >= 3, "layout consensus requires at least three profiles")
    records = []
    layouts = []
    object_layouts = []
    identities = set()
    product_types = set()
    for index, path in enumerate(profile_paths):
        path = Path(path)
        raw = _read_regular(path, f"profile[{index}]")
        profile = load_profile(path)
        _require(profile.build == expected_build, f"profile[{index}] has another build")
        identity_key = (
            profile.identity.pdb_guid.upper(),
            profile.identity.pdb_age,
            profile.identity.pe_timestamp,
            profile.identity.size_of_image,
        )
        _require(identity_key not in identities, "layout consensus repeats an identity")
        identities.add(identity_key)
        product_types.update(profile.product_types)
        document = json.loads(raw.decode("utf-8"))
        layouts.append(document["layout"])
        object_layouts.append(document["object_layout"])
        records.append(
            {
                "profile_id": profile.profile_id,
                "path": str(path),
                "sha256": _sha256(raw),
                "product_types": list(profile.product_types),
                "identity": {
                    "pdb_guid": profile.identity.pdb_guid,
                    "pdb_age": profile.identity.pdb_age,
                    "pe_timestamp": profile.identity.pe_timestamp,
                    "size_of_image": profile.identity.size_of_image,
                },
            }
        )
    _require(all(value == layouts[0] for value in layouts[1:]), "layout profiles disagree")
    _require(
        all(value == object_layouts[0] for value in object_layouts[1:]),
        "object-layout profiles disagree",
    )
    _require(
        "NtProductWinNt" in product_types and "NtProductServer" in product_types,
        "layout consensus must cross client and server product types",
    )
    return {
        "status": "FAMILY_CONSENSUS_ONLY_NOT_PROFILE_AUTHORITY",
        "build": expected_build,
        "profiles": records,
        "distinct_identities": len(identities),
        "product_types": sorted(product_types),
        "layout": layouts[0],
        "object_layout": object_layouts[0],
    }


def _vfunc_consensus(ntdll_path: Path, observation_paths: Sequence[Path]) -> dict:
    _require(len(observation_paths) >= 2, "VFuncs consensus requires two observations")
    ntdll_path = Path(ntdll_path)
    ntdll_raw = _read_regular(ntdll_path, "target ntdll")
    identity = parse_ntdll_file(ntdll_path)
    observations = []
    rva_sets = []
    dispatcher_sets = []
    pids = set()
    timestamps = set()
    for index, path in enumerate(observation_paths):
        path = Path(path)
        document, raw = _json(path, f"observation[{index}]")
        _require(document.get("schema") == OBSERVATION_SCHEMA, "unsupported observation schema")
        _require(document.get("status") == OBSERVATION_STATUS, "observation status is not research-only")
        _require(document.get("clean_stop") is True, "observation lacks a clean stop")
        _require(document.get("forced_stop") is False, "observation used a forced stop")
        _require(
            document.get("fixture_stderr_sha256") == EMPTY_SHA256,
            "observation fixture stderr is not empty",
        )
        fixture = document.get("fixture")
        module = document.get("ntdll")
        objects = document.get("objects")
        dispatcher = document.get("io_wrapper_dispatcher")
        _require(isinstance(fixture, Mapping), "observation fixture record is missing")
        _require(isinstance(module, Mapping), "observation ntdll record is missing")
        _require(isinstance(objects, Mapping), "observation object record is missing")
        _require(isinstance(dispatcher, Mapping), "observation dispatcher record is missing")
        pid = fixture.get("pid")
        timestamp = document.get("collected_utc")
        _require(isinstance(pid, int) and pid > 0 and pid not in pids, "observation PID is invalid or repeated")
        _require(isinstance(timestamp, str) and timestamp and timestamp not in timestamps, "observation time is invalid or repeated")
        pids.add(pid)
        timestamps.add(timestamp)
        _require(module.get("file_sha256") == identity.file_sha256, "observation belongs to another ntdll")
        _require(module.get("file_size") == identity.file_size, "observation ntdll file size differs")
        _require(module.get("mapped_size") == identity.size_of_image, "observation ntdll image size differs")
        rvas = {}
        for object_type in PROFILE_TYPES:
            item = objects.get(object_type.lower())
            _require(isinstance(item, Mapping), f"observation lacks {object_type}")
            rva = _hex(item.get("vfuncs_rva"), f"{object_type}.vfuncs_rva")
            _require(0 < rva < identity.size_of_image and rva % 8 == 0, f"{object_type} RVA is outside ntdll")
            rvas[object_type] = rva
        _require(len(set(rvas.values())) == len(PROFILE_TYPES), "VFuncs RVAs are not distinct")
        rva_sets.append(rvas)
        dispatcher_name = str(dispatcher.get("module_name", ""))
        dispatcher_path = str(dispatcher.get("path", "")).replace("/", "\\").lower()
        _require(
            dispatcher_name.lower() in {"kernel32.dll", "kernelbase.dll"},
            "I/O wrapper dispatcher belongs to an unsupported module",
        )
        _require(
            dispatcher_path.endswith(f"\\windows\\system32\\{dispatcher_name.lower()}"),
            "I/O wrapper dispatcher path is not canonical System32",
        )
        dispatcher_rva = _hex(dispatcher.get("callback_rva"), "dispatcher.callback_rva")
        dispatcher_size = dispatcher.get("mapped_size")
        _require(
            isinstance(dispatcher_size, int)
            and 0 < dispatcher_rva < dispatcher_size,
            "I/O wrapper dispatcher RVA is outside its module",
        )
        dispatcher_record = {
            "module_name": dispatcher_name,
            "file_sha256": dispatcher.get("file_sha256"),
            "file_size": dispatcher.get("file_size"),
            "mapped_size": dispatcher_size,
            "callback_rva": dispatcher_rva,
            "file_version": dispatcher.get("file_version"),
            "product_version": dispatcher.get("product_version"),
        }
        _require(
            isinstance(dispatcher_record["file_sha256"], str)
            and len(dispatcher_record["file_sha256"]) == 64,
            "I/O wrapper dispatcher file hash is invalid",
        )
        dispatcher_sets.append(dispatcher_record)
        observations.append(
            {
                "path": str(path),
                "sha256": _sha256(raw),
                "collected_utc": timestamp,
                "computer_name": document.get("computer_name"),
                "fixture_pid": pid,
                "fixture_executable_sha256": fixture.get("executable_sha256"),
                "ntdll_base": module.get("base"),
            }
        )
    _require(all(value == rva_sets[0] for value in rva_sets[1:]), "VFuncs observations disagree")
    _require(
        all(value == dispatcher_sets[0] for value in dispatcher_sets[1:]),
        "I/O wrapper dispatcher observations disagree",
    )
    timer = rva_sets[0]["Timer"]
    return {
        "status": "LIVE_CONSENSUS_ONLY_NOT_PROFILE_AUTHORITY",
        "ntdll": {
            **_identity_record(identity),
            "path": str(ntdll_path),
            "source_sha256": _sha256(ntdll_raw),
        },
        "observations": observations,
        "vfunc_rvas": rva_sets[0],
        "vfunc_deltas": {
            object_type: rva_sets[0][object_type] - timer
            for object_type in PROFILE_TYPES
        },
        "io_wrapper_dispatcher": dispatcher_sets[0],
    }


def build_no_pdb_profile_evidence(
    *,
    target_ntdll: Path,
    profile_paths: Iterable[Path],
    observation_paths: Iterable[Path],
    build: int,
    product_type: str,
) -> dict:
    """Builds a non-loadable, exact-identity no-PDB evidence document."""

    _require(product_type in {"NtProductWinNt", "NtProductServer"}, "unsupported product type")
    layout = _layout_consensus(tuple(profile_paths), int(build))
    vfuncs = _vfunc_consensus(Path(target_ntdll), tuple(observation_paths))
    return {
        "schema": SCHEMA,
        "status": "RESEARCH_ONLY_NOT_LOADABLE",
        "claim_boundary": [
            "does_not_require_or_claim_a_public_pdb",
            "does_not_grant_dump_scoped_or_global_loadability",
            "requires_independent_ram_consensus_and_positive_benign_replay",
            "is_bound_to_one_exact_ntdll_pe_rsds_identity",
        ],
        "build_claim": int(build),
        "product_type_claim": product_type,
        "target_identity": vfuncs["ntdll"],
        "family_layout_consensus": layout,
        "live_vfunc_consensus": vfuncs,
        "derived_values": {
            "layout": layout["layout"],
            "object_layout": layout["object_layout"],
            "vfunc_rvas": vfuncs["vfunc_rvas"],
            "vfunc_deltas": vfuncs["vfunc_deltas"],
        },
    }


def load_no_pdb_runtime_facts(raw: bytes) -> tuple[Mapping[str, object], dict, ProfileIdentity]:
    """Validates research evidence for a probe without granting promotion.

    The returned values may be used only by a research entry point.  Global or
    dump-scoped promotion must still pass the independent RAM gates.
    """

    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise NoPdbEvidenceError("no-PDB evidence is not UTF-8 JSON") from error
    _require(isinstance(document, Mapping), "no-PDB evidence must be an object")
    _require(document.get("schema") == SCHEMA, "unsupported no-PDB evidence schema")
    _require(document.get("status") == "RESEARCH_ONLY_NOT_LOADABLE", "no-PDB evidence has runtime authority")
    _require(
        set(document)
        == {
            "schema",
            "status",
            "claim_boundary",
            "build_claim",
            "product_type_claim",
            "target_identity",
            "family_layout_consensus",
            "live_vfunc_consensus",
            "derived_values",
        },
        "no-PDB evidence keys are incomplete or unexpected",
    )
    build = document.get("build_claim")
    product = document.get("product_type_claim")
    _require(isinstance(build, int) and not isinstance(build, bool) and build > 0, "invalid build claim")
    _require(product in {"NtProductWinNt", "NtProductServer"}, "invalid product claim")
    target = document.get("target_identity")
    _require(isinstance(target, Mapping), "target identity is missing")
    identity = ProfileIdentity(
        machine=int(target.get("machine", 0)),
        pe_timestamp=int(target.get("pe_timestamp", -1)),
        size_of_image=int(target.get("size_of_image", 0)),
        pdb_guid=str(target.get("pdb_guid", "")),
        pdb_age=int(target.get("pdb_age", 0)),
        pdb_name=str(target.get("pdb_name", "")),
    ).normalized()
    _require(
        identity.machine == 0x8664
        and identity.size_of_image > 0
        and identity.pdb_age > 0
        and identity.pdb_name == "ntdll.pdb",
        "target identity is incomplete",
    )
    family = document.get("family_layout_consensus")
    live = document.get("live_vfunc_consensus")
    derived = document.get("derived_values")
    _require(isinstance(family, Mapping) and family.get("status") == "FAMILY_CONSENSUS_ONLY_NOT_PROFILE_AUTHORITY", "family consensus is invalid")
    _require(family.get("build") == build, "family consensus belongs to another build")
    _require(isinstance(live, Mapping) and live.get("status") == "LIVE_CONSENSUS_ONLY_NOT_PROFILE_AUTHORITY", "live consensus is invalid")
    _require(isinstance(derived, Mapping), "derived values are missing")
    _require(set(derived) == {"layout", "object_layout", "vfunc_rvas", "vfunc_deltas"}, "derived groups are incomplete")
    layout = derived["layout"]
    object_layout = derived["object_layout"]
    rvas = derived["vfunc_rvas"]
    deltas = derived["vfunc_deltas"]
    _require(isinstance(layout, Mapping) and set(layout) == set(LAYOUT_FIELDS), "layout is incomplete")
    _require(isinstance(object_layout, Mapping) and set(object_layout) == set(OBJECT_LAYOUT_FIELDS), "object layout is incomplete")
    _require(isinstance(rvas, Mapping) and set(rvas) == set(PROFILE_TYPES), "VFuncs RVAs are incomplete")
    _require(isinstance(deltas, Mapping) and set(deltas) == set(PROFILE_TYPES), "VFuncs deltas are incomplete")
    _require(layout == family.get("layout") and object_layout == family.get("object_layout"), "derived layout differs from family consensus")
    _require(rvas == live.get("vfunc_rvas") and deltas == live.get("vfunc_deltas"), "derived VFuncs differ from live consensus")
    timer = int(rvas["Timer"])
    _require(
        {name: int(value) - timer for name, value in rvas.items()}
        == {name: int(value) for name, value in deltas.items()},
        "VFuncs deltas contradict RVAs",
    )
    return document, {
        "build": build,
        "product_type": product,
        "layout": {name: int(value) for name, value in layout.items()},
        "object_layout": {name: int(value) for name, value in object_layout.items()},
        "vfunc_rvas": {name: int(value) for name, value in rvas.items()},
        "vfunc_deltas": {name: int(value) for name, value in deltas.items()},
    }, identity
