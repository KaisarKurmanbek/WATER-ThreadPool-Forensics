"""Fail-closed provenance validation for the Server 2022 profile bridge.

The public Server 2022 ``ntdll.pdb`` does not expose 25 private Thread Pool
layout fields.  This module validates a deliberately narrow evidence record
that may carry only those missing fields from the byte-frozen v0.8.2 profile.

Nothing in this module grants a candidate loadable status.  Adaptive and
global promotion integration is intentionally kept separate.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Dict, Iterable, Mapping, Tuple

from threadpool_inspector_v09.profile_registry import ProfileError, load_profile


SCHEMA = "threadpool-release-profile-bridge/v1"
SOURCE_PROFILE_ID = "server2022-20348-x64-a2f0e94c"
SOURCE_PROFILE_PATH = (
    "threadpool_inspector_v09/profiles/server2022-20348-x64-a2f0e94c.json"
)
SOURCE_PROFILE_SHA256 = (
    "3fa6931d2bd8e6c93065b4107cac920900450137cfd85c105d748ecbd7b79ffc"
)
SOURCE_MATERIAL_SHA256 = (
    "250db0f05142903f227edca7f120f0d9fb68cd75f925833fe4c2d15a878b123c"
)
FROZEN_RELEASE_VERSION = "0.8.2"
FROZEN_PLUGIN_PATH = "threadpool_inspector/volatility3_plugins/threadpool.py"
FROZEN_PLUGIN_SHA256 = (
    "6e9287a2949714091bfec584b5f0f5e3ae470c551381eb8d84afe2d912ab8afb"
)
RELEASE_MANIFEST_LOGICAL_PATH = (
    "threadpool_inspector_v09/evidence/release-profile-bridge/"
    "v082-release-manifest.json"
)
RELEASE_MANIFEST_SHA256 = (
    "c76aac5d375e01e6e86c64f1e98e3af59fbc08b2c98441b022c60aff577dc788"
)
RELEASE_MANIFEST_PAYLOAD_SHA256 = (
    "29538008218e1e1415d19d8f70dc341fcb95be5f8b0b96ee2cea96889535cfa4"
)
BRIDGE_FACTS_SHA256 = (
    "7639bd831627611cd932532267f52620fb1e92d3f5c8406560e8e6e48ee95753"
)

EXPECTED_BUILD = 20348
EXPECTED_PRODUCT_TYPES = ("NtProductServer",)
EXPECTED_IDENTITY = {
    "machine": 0x8664,
    "pe_timestamp": 0x07C75917,
    "size_of_image": 0x200000,
    "pdb_guid": "A2F0E94C-4497-9616-AA63-B8D27E4E0545",
    "pdb_age": 1,
    "pdb_name": "ntdll.pdb",
}
REQUIRED_SCOPE = frozenset({"IoCompletionQueue", "benign_full_distribution"})

BRIDGE_LAYOUT_FIELDS = frozenset(
    {
        "pool_absolute_window_start_root",
        "pool_links",
        "pool_relative_window_start_root",
        "timer_callback",
        "timer_context",
        "timer_due_time",
        "timer_period",
        "timer_pool",
        "timer_state_bytes",
        "timer_window",
        "timer_window_start_links",
    }
)
BRIDGE_OBJECT_LAYOUT_FIELDS = frozenset(
    {
        "io_direct",
        "io_file_handle",
        "object_callback",
        "object_context",
        "object_pool",
        "object_pool_links",
        "object_vfuncs",
        "pool_completion_port_handle",
        "pool_object_list",
        "pool_task_queues",
        "wait_direct",
        "wait_handle",
        "wait_packet",
        "work_task_list",
    }
)
CLAIM_BOUNDARY = (
    "supplies_only_private_layout_facts_absent_from_the_public_pdb",
    "does_not_supply_identity_vfunc_or_semantic_abi_facts",
    "does_not_grant_dump_scoped_or_global_loadability",
    "requires_independent_ram_and_multi_capture_promotion",
)

_PROFILE_MATERIAL_FIELDS = (
    "schema_version",
    "build",
    "product_types",
    "identity",
    "layout",
    "object_layout",
    "vfunc_rvas",
    "vfunc_deltas",
)
_REQUIRED_RELEASE_CASES = {
    "win2022-threadpool-iocp-orphan-rwx-20261104T193225Z": (
        "OBJECTS_KILL_TEST=PASS"
    ),
    "win2022-20348-20261103T095630Z": "BENIGN_ZERO_TEST=PASS",
}


class ReleaseProfileBridgeError(ValueError):
    """The bridge or one of its byte-frozen trust roots is invalid."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ReleaseProfileBridgeError(message)


def _exact_keys(value: object, required: Iterable[str], label: str) -> Mapping[str, object]:
    _require(isinstance(value, Mapping), f"{label} must be an object")
    expected = frozenset(required)
    actual = frozenset(value)
    _require(
        actual == expected,
        f"{label} key mismatch: missing={sorted(expected - actual)!r}, "
        f"extra={sorted(actual - expected)!r}",
    )
    return value


def _canonical_sha256(value: object) -> str:
    rendered = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(rendered).hexdigest()


def _read_regular_bytes(path: Path, label: str) -> bytes:
    path = Path(path)
    _require(not path.is_symlink() and path.is_file(), f"{label} is not a regular non-symlink file")
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        raw = stream.read()
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    _require(
        all(getattr(before, name) == getattr(after, name) for name in fields),
        f"{label} changed while being read",
    )
    current = path.stat()
    _require(
        all(getattr(after, name) == getattr(current, name) for name in fields),
        f"{label} was replaced while being read",
    )
    return raw


def _json_object(raw: bytes, label: str) -> Mapping[str, object]:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ReleaseProfileBridgeError(f"{label} is not UTF-8 JSON") from error
    _require(isinstance(value, Mapping), f"{label} must be a JSON object")
    return value


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _validate_source_profile(path: Path) -> Tuple[Mapping[str, object], Mapping[str, object]]:
    raw = _read_regular_bytes(path, "source profile")
    _require(_sha256(raw) == SOURCE_PROFILE_SHA256, "source profile SHA-256 is not trusted")
    document = _json_object(raw, "source profile")
    try:
        profile = load_profile(path)
    except ProfileError as error:
        raise ReleaseProfileBridgeError(f"source profile is invalid: {error}") from error
    _require(
        profile.source_sha256 == SOURCE_PROFILE_SHA256,
        "source profile changed between provenance reads",
    )
    _require(profile.profile_id == SOURCE_PROFILE_ID, "source profile_id is not trusted")
    _require(profile.build == EXPECTED_BUILD, "source profile build is not trusted")
    _require(profile.product_types == EXPECTED_PRODUCT_TYPES, "source profile product type is not trusted")
    _require(profile.evidence_status == "release_attested", "source profile is not release-attested")
    identity = profile.identity.normalized()
    expected_identity = dict(EXPECTED_IDENTITY)
    expected_identity["pdb_guid"] = expected_identity["pdb_guid"].upper()
    expected_identity["pdb_name"] = expected_identity["pdb_name"].lower()
    _require(
        {
            "machine": identity.machine,
            "pe_timestamp": identity.pe_timestamp,
            "size_of_image": identity.size_of_image,
            "pdb_guid": identity.pdb_guid,
            "pdb_age": identity.pdb_age,
            "pdb_name": identity.pdb_name,
        }
        == expected_identity,
        "source profile identity is not trusted",
    )
    evidence = document.get("evidence")
    _require(isinstance(evidence, Mapping), "source profile evidence is missing")
    scope = evidence.get("scope")
    _require(
        isinstance(scope, list)
        and all(isinstance(item, str) for item in scope)
        and REQUIRED_SCOPE <= set(scope),
        "source profile lacks required release scope",
    )
    material = {name: document[name] for name in _PROFILE_MATERIAL_FIELDS}
    _require(
        _canonical_sha256(material) == SOURCE_MATERIAL_SHA256,
        "source profile reusable material is not trusted",
    )
    return document, material


def _validate_frozen_plugin(path: Path) -> None:
    raw = _read_regular_bytes(path, "frozen plugin")
    _require(_sha256(raw) == FROZEN_PLUGIN_SHA256, "frozen plugin SHA-256 is not trusted")


def _validate_release_manifest(path: Path) -> None:
    raw = _read_regular_bytes(path, "release manifest")
    _require(
        _sha256(raw) == RELEASE_MANIFEST_SHA256,
        "release manifest SHA-256 is not trusted",
    )
    document = _json_object(raw, "release manifest")
    _require(document.get("schema_version") == 1, "release manifest schema is not trusted")
    _require(
        document.get("manifest_type") == "threadpool-inspector-release-evidence",
        "release manifest type is not trusted",
    )
    _require(
        document.get("manifest_payload_sha256") == RELEASE_MANIFEST_PAYLOAD_SHA256,
        "release manifest payload SHA-256 is not trusted",
    )
    release = document.get("release")
    _require(isinstance(release, Mapping), "release manifest release record is missing")
    _require(release.get("version") == FROZEN_RELEASE_VERSION, "release version is not trusted")
    plugin = release.get("plugin")
    _require(isinstance(plugin, Mapping), "release plugin record is missing")
    _require(plugin.get("sha256") == FROZEN_PLUGIN_SHA256, "release manifest binds another plugin")
    required_ids = release.get("required_evidence_ids")
    _require(
        isinstance(required_ids, list) and set(_REQUIRED_RELEASE_CASES) <= set(required_ids),
        "release manifest lacks required Server 2022 cases",
    )
    cases = document.get("evidence_cases")
    _require(isinstance(cases, list), "release manifest evidence_cases is missing")
    by_id = {
        item.get("evidence_id"): item
        for item in cases
        if isinstance(item, Mapping) and isinstance(item.get("evidence_id"), str)
    }
    for evidence_id, marker in _REQUIRED_RELEASE_CASES.items():
        case = by_id.get(evidence_id)
        _require(isinstance(case, Mapping), f"release manifest lacks {evidence_id}")
        validation = case.get("validation")
        _require(isinstance(validation, Mapping), f"{evidence_id} validation is missing")
        _require(validation.get("exit_status") == 0, f"{evidence_id} validation did not pass")
        markers = validation.get("required_markers")
        _require(
            isinstance(markers, list) and marker in markers,
            f"{evidence_id} lacks required PASS marker",
        )


def _offsets(value: object, fields: frozenset[str], label: str) -> Dict[str, int]:
    mapping = _exact_keys(value, fields, label)
    result: Dict[str, int] = {}
    for name, number in mapping.items():
        _require(
            not isinstance(number, bool) and isinstance(number, int) and number >= 0,
            f"{label}.{name} must be a non-negative integer",
        )
        result[str(name)] = int(number)
    return result


def validate_release_profile_bridge(
    document: object,
    *,
    source_profile_path: Path,
    frozen_plugin_path: Path,
    release_manifest_path: Path,
) -> Dict[str, Dict[str, int]]:
    """Validates one exact Server 2022 bridge and returns its 25 facts."""

    bridge = _exact_keys(
        document,
        {
            "schema",
            "status",
            "policy",
            "source_profile",
            "frozen_release",
            "coverage",
            "derived_values",
            "claim_boundary",
        },
        "bridge",
    )
    _require(bridge["schema"] == SCHEMA, "unsupported bridge schema")
    _require(
        bridge["status"] == "research_only_not_loadable",
        "bridge must remain research-only",
    )
    _require(
        bridge["policy"] == "missing_private_layout_facts_only",
        "unsupported bridge policy",
    )

    source_document, _material = _validate_source_profile(source_profile_path)
    _validate_frozen_plugin(frozen_plugin_path)
    _validate_release_manifest(release_manifest_path)

    source = _exact_keys(
        bridge["source_profile"],
        {
            "profile_id",
            "path",
            "file_sha256",
            "material_sha256",
            "schema_version",
            "evidence_status",
            "required_scope",
            "build",
            "product_types",
            "identity",
        },
        "bridge.source_profile",
    )
    expected_source = {
        "profile_id": SOURCE_PROFILE_ID,
        "path": SOURCE_PROFILE_PATH,
        "file_sha256": SOURCE_PROFILE_SHA256,
        "material_sha256": SOURCE_MATERIAL_SHA256,
        "schema_version": 1,
        "evidence_status": "release_attested",
        "required_scope": sorted(REQUIRED_SCOPE),
        "build": EXPECTED_BUILD,
        "product_types": list(EXPECTED_PRODUCT_TYPES),
        "identity": EXPECTED_IDENTITY,
    }
    _require(dict(source) == expected_source, "bridge source-profile provenance is not trusted")

    frozen = _exact_keys(
        bridge["frozen_release"],
        {
            "version",
            "plugin_path",
            "plugin_sha256",
            "release_manifest_path",
            "release_manifest_sha256",
            "release_manifest_payload_sha256",
        },
        "bridge.frozen_release",
    )
    _require(
        dict(frozen)
        == {
            "version": FROZEN_RELEASE_VERSION,
            "plugin_path": FROZEN_PLUGIN_PATH,
            "plugin_sha256": FROZEN_PLUGIN_SHA256,
            "release_manifest_path": RELEASE_MANIFEST_LOGICAL_PATH,
            "release_manifest_sha256": RELEASE_MANIFEST_SHA256,
            "release_manifest_payload_sha256": RELEASE_MANIFEST_PAYLOAD_SHA256,
        },
        "bridge frozen-release provenance is not trusted",
    )

    coverage = _exact_keys(
        bridge["coverage"],
        {
            "derived_fact_count",
            "layout_fact_count",
            "object_layout_fact_count",
            "facts_sha256",
        },
        "bridge.coverage",
    )
    _require(
        dict(coverage)
        == {
            "derived_fact_count": 25,
            "layout_fact_count": 11,
            "object_layout_fact_count": 14,
            "facts_sha256": BRIDGE_FACTS_SHA256,
        },
        "bridge coverage is not trusted",
    )
    derived = _exact_keys(
        bridge["derived_values"],
        {"layout", "object_layout"},
        "bridge.derived_values",
    )
    facts = {
        "layout": _offsets(
            derived["layout"], BRIDGE_LAYOUT_FIELDS, "bridge.derived_values.layout"
        ),
        "object_layout": _offsets(
            derived["object_layout"],
            BRIDGE_OBJECT_LAYOUT_FIELDS,
            "bridge.derived_values.object_layout",
        ),
    }
    expected_facts = {
        "layout": {
            name: int(source_document["layout"][name])
            for name in BRIDGE_LAYOUT_FIELDS
        },
        "object_layout": {
            name: int(source_document["object_layout"][name])
            for name in BRIDGE_OBJECT_LAYOUT_FIELDS
        },
    }
    _require(facts == expected_facts, "bridge facts differ from the trusted source profile")
    _require(_canonical_sha256(facts) == BRIDGE_FACTS_SHA256, "bridge facts SHA-256 is not trusted")

    boundary = bridge["claim_boundary"]
    _require(
        isinstance(boundary, list) and tuple(boundary) == CLAIM_BOUNDARY,
        "bridge claim boundary is incomplete or reordered",
    )
    return facts


def load_release_profile_bridge(
    bridge_path: Path,
    *,
    source_profile_path: Path,
    frozen_plugin_path: Path,
    release_manifest_path: Path,
) -> Dict[str, Dict[str, int]]:
    """Reads and validates a bridge from a regular, non-symlink JSON file."""

    raw = _read_regular_bytes(bridge_path, "bridge")
    document = _json_object(raw, "bridge")
    return validate_release_profile_bridge(
        document,
        source_profile_path=source_profile_path,
        frozen_plugin_path=frozen_plugin_path,
        release_manifest_path=release_manifest_path,
    )
