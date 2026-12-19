"""Strict external profile registry for ThreadPool Inspector v0.9.

Profiles describe private user-mode Thread Pool layouts that Microsoft does
not expose as a stable API.  Matching is deliberately exact: build number
alone is never enough to select a profile.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Dict, Iterable, Mapping, Optional, Tuple


PROFILE_TYPES = frozenset({"Work", "Timer", "Wait", "Io"})
LAYOUT_FIELDS = frozenset(
    {
        "worker_factory_start_routine",
        "worker_factory_start_parameter",
        "pool_links",
        "pool_absolute_window_start_root",
        "pool_relative_window_start_root",
        "timer_window_start_links",
        "timer_callback",
        "timer_context",
        "timer_pool",
        "timer_due_time",
        "timer_window",
        "timer_period",
        "timer_state_bytes",
    }
)
OBJECT_LAYOUT_FIELDS = frozenset(
    {
        "pool_object_list",
        "pool_task_queues",
        "pool_completion_port_handle",
        "object_vfuncs",
        "object_callback",
        "object_context",
        "object_pool",
        "object_pool_links",
        "wait_handle",
        "wait_packet",
        "wait_direct",
        "wait_completion_key_context",
        "wait_completion_apc_context",
        "io_file_handle",
        "io_direct",
        "io_wrapper_callback",
        "io_wrapper_context",
        "work_task_list",
    }
)


class ProfileError(ValueError):
    """Base class for registry validation and selection failures."""


class UnsupportedProfileError(ProfileError):
    """No exact authenticated identity exists in the registry."""


class AmbiguousProfileError(ProfileError):
    """More than one profile matched an identity; fail closed."""


@dataclasses.dataclass(frozen=True)
class ProfileIdentity:
    machine: int
    pe_timestamp: int
    size_of_image: int
    pdb_guid: str
    pdb_age: int
    pdb_name: str

    def normalized(self) -> "ProfileIdentity":
        return ProfileIdentity(
            machine=int(self.machine),
            pe_timestamp=int(self.pe_timestamp),
            size_of_image=int(self.size_of_image),
            pdb_guid=str(self.pdb_guid).upper(),
            pdb_age=int(self.pdb_age),
            pdb_name=str(self.pdb_name).lower(),
        )


@dataclasses.dataclass(frozen=True)
class ThreadPoolProfileRecord:
    profile_id: str
    build: int
    product_types: Tuple[str, ...]
    identity: ProfileIdentity
    layout: Mapping[str, int]
    object_layout: Mapping[str, int]
    vfunc_rvas: Mapping[str, int]
    vfunc_deltas: Mapping[str, int]
    evidence_status: str
    source_path: Path
    source_sha256: str

    def matches(
        self,
        *,
        build: int,
        product_type: str,
        identity: ProfileIdentity,
    ) -> bool:
        return (
            self.build == int(build)
            and product_type in self.product_types
            and self.identity.normalized() == identity.normalized()
        )


def _require_exact_keys(
    mapping: Mapping[str, object], required: Iterable[str], label: str
) -> None:
    required_set = frozenset(required)
    actual = frozenset(mapping)
    missing = sorted(required_set - actual)
    extra = sorted(actual - required_set)
    if missing or extra:
        raise ProfileError(
            f"{label} key mismatch: missing={missing!r}, extra={extra!r}"
        )


def _offset_mapping(
    value: object, required: Iterable[str], label: str
) -> Dict[str, int]:
    if not isinstance(value, dict):
        raise ProfileError(f"{label} must be an object")
    _require_exact_keys(value, required, label)
    result = {}
    for name, offset in value.items():
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ProfileError(f"{label}.{name} must be a non-negative integer")
        result[str(name)] = int(offset)
    return result


def _vfunc_mapping(value: object, label: str, *, allow_negative: bool) -> Dict[str, int]:
    if not isinstance(value, dict):
        raise ProfileError(f"{label} must be an object")
    _require_exact_keys(value, PROFILE_TYPES, label)
    result = {}
    for object_type, number in value.items():
        if isinstance(number, bool) or not isinstance(number, int):
            raise ProfileError(f"{label}.{object_type} must be an integer")
        if not allow_negative and number <= 0:
            raise ProfileError(f"{label}.{object_type} must be positive")
        result[str(object_type)] = int(number)
    return result


def load_profile(path: Path) -> ThreadPoolProfileRecord:
    raw = path.read_bytes()
    source_sha256 = hashlib.sha256(raw).hexdigest()
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProfileError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(document, dict):
        raise ProfileError(f"profile {path} must be a JSON object")

    _require_exact_keys(
        document,
        {
            "schema_version",
            "profile_id",
            "build",
            "product_types",
            "identity",
            "layout",
            "object_layout",
            "vfunc_rvas",
            "vfunc_deltas",
            "evidence",
        },
        "profile",
    )
    if document["schema_version"] != 1:
        raise ProfileError("unsupported profile schema_version")
    if not isinstance(document["profile_id"], str) or not document["profile_id"]:
        raise ProfileError("profile_id must be a non-empty string")
    if isinstance(document["build"], bool) or not isinstance(document["build"], int):
        raise ProfileError("build must be an integer")
    product_types = document["product_types"]
    if (
        not isinstance(product_types, list)
        or not product_types
        or any(not isinstance(item, str) or not item for item in product_types)
    ):
        raise ProfileError("product_types must be a non-empty string array")

    identity_doc = document["identity"]
    if not isinstance(identity_doc, dict):
        raise ProfileError("identity must be an object")
    _require_exact_keys(
        identity_doc,
        {"machine", "pe_timestamp", "size_of_image", "pdb_guid", "pdb_age", "pdb_name"},
        "identity",
    )
    for name in ("machine", "pe_timestamp", "size_of_image", "pdb_age"):
        value = identity_doc[name]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ProfileError(f"identity.{name} must be an integer")
    for name in ("pdb_guid", "pdb_name"):
        if not isinstance(identity_doc[name], str):
            raise ProfileError(f"identity.{name} must be a string")
    identity = ProfileIdentity(
        machine=identity_doc["machine"],
        pe_timestamp=identity_doc["pe_timestamp"],
        size_of_image=identity_doc["size_of_image"],
        pdb_guid=identity_doc["pdb_guid"],
        pdb_age=identity_doc["pdb_age"],
        pdb_name=identity_doc["pdb_name"],
    )
    normalized = identity.normalized()
    if normalized.machine not in (0x8664, 0xAA64):
        raise ProfileError("identity.machine must be x64 or arm64")
    if normalized.pe_timestamp < 0 or normalized.size_of_image <= 0:
        raise ProfileError("identity PE fields are invalid")
    if normalized.pdb_age <= 0 or not normalized.pdb_guid or not normalized.pdb_name:
        raise ProfileError("identity CodeView fields are invalid")

    evidence = document["evidence"]
    if not isinstance(evidence, dict):
        raise ProfileError("evidence must be an object")
    _require_exact_keys(evidence, {"status", "scope", "notes"}, "evidence")
    if evidence["status"] not in {"release_attested", "supplemental", "research"}:
        raise ProfileError("unsupported evidence.status")
    if not isinstance(evidence["scope"], list) or not all(
        isinstance(item, str) for item in evidence["scope"]
    ):
        raise ProfileError("evidence.scope must be a string array")
    if not isinstance(evidence["notes"], str):
        raise ProfileError("evidence.notes must be a string")

    vfunc_rvas = _vfunc_mapping(
        document["vfunc_rvas"], "vfunc_rvas", allow_negative=False
    )
    vfunc_deltas = _vfunc_mapping(
        document["vfunc_deltas"], "vfunc_deltas", allow_negative=True
    )
    expected_deltas = {
        object_type: rva - vfunc_rvas["Timer"]
        for object_type, rva in vfunc_rvas.items()
    }
    if vfunc_deltas != expected_deltas:
        raise ProfileError(
            "vfunc_deltas must equal each vfunc RVA minus the Timer RVA: "
            f"expected={expected_deltas!r}, observed={vfunc_deltas!r}"
        )

    return ThreadPoolProfileRecord(
        profile_id=document["profile_id"],
        build=int(document["build"]),
        product_types=tuple(product_types),
        identity=normalized,
        layout=_offset_mapping(document["layout"], LAYOUT_FIELDS, "layout"),
        object_layout=_offset_mapping(
            document["object_layout"], OBJECT_LAYOUT_FIELDS, "object_layout"
        ),
        vfunc_rvas=vfunc_rvas,
        vfunc_deltas=vfunc_deltas,
        evidence_status=evidence["status"],
        source_path=path,
        source_sha256=source_sha256,
    )


class ProfileRegistry:
    """A validated, duplicate-free collection of exact profiles."""

    def __init__(self, profiles: Iterable[ThreadPoolProfileRecord]):
        self.profiles = tuple(profiles)
        if not self.profiles:
            raise ProfileError("profile registry is empty")
        ids = [profile.profile_id for profile in self.profiles]
        if len(ids) != len(set(ids)):
            raise ProfileError("duplicate profile_id in registry")
        selectors = [
            (
                profile.build,
                profile.product_types,
                profile.identity.normalized(),
            )
            for profile in self.profiles
        ]
        if len(selectors) != len(set(selectors)):
            raise ProfileError("duplicate exact selector in registry")

    @classmethod
    def from_directory(cls, directory: Path) -> "ProfileRegistry":
        paths = sorted(directory.glob("*.json"))
        return cls(load_profile(path) for path in paths)

    def match_exact(
        self,
        *,
        build: int,
        product_type: str,
        identity: ProfileIdentity,
    ) -> ThreadPoolProfileRecord:
        matches = [
            profile
            for profile in self.profiles
            if profile.matches(
                build=build, product_type=product_type, identity=identity
            )
        ]
        if not matches:
            raise UnsupportedProfileError("no exact authenticated ntdll profile")
        if len(matches) != 1:
            raise AmbiguousProfileError("ambiguous exact ntdll profile")
        return matches[0]


def default_registry() -> ProfileRegistry:
    return ProfileRegistry.from_directory(Path(__file__).with_name("profiles"))
