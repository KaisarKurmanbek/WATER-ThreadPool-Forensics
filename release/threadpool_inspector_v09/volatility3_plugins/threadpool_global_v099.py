"""Ordinary exact-identity runtime for the attested Windows 11 26200 image.

The profile is reusable across RAM captures only when the complete native
``ntdll`` identity matches.  It is deliberately not selected by marketing
version, build number, or UBR alone.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.adaptive_dispatchers import ExactDispatcherRegistry
from threadpool_inspector_v09.io_callback_resolution import DispatcherRegistry
from threadpool_inspector_v09.profile_registry import load_profile
from threadpool_inspector_v09.volatility3_plugins.threadpool_adaptive_v099 import (
    ThreadPoolObjectsAdaptiveV099,
)


PROFILE_ID = "adaptive-exact-26200-44294cbd-168c19201f10"
EXPECTED_PROFILE_SHA256 = (
    "440cec47437f1ac6e7030c1352cad7e4e0446c9f60735b90c5b8ab00ec74213f"
)
EXPECTED_DISPATCHER_SHA256 = (
    "8e6238bdd8bd3fd490a6d86de0cc728b14a7b0d3a5572d612521ad0fd04148f7"
)
EXPECTED_RUNTIME_LAYOUT_SHA256 = (
    "e614787f22f8baa551168b27a7a0ca71765d19614788d6ba7b253dc20ceafe84"
)
EXPECTED_CANDIDATE_V3_SHA256 = (
    "13c16055c02f1f62fa96d3e504f6e0c041b145894fac5f441388d58f35cffee6"
)
EXPECTED_CANDIDATE_V2_SHA256 = (
    "168c19201f10de09a81a925d8d361909002cb0afbcbe552e543dbd177d31de63"
)
EXPECTED_MIGRATION_SHA256 = (
    "31ebe095c34d49d1104a40e9482e55114003d8f2f977b20fd74718a1da51e20f"
)

_root = Path(__file__).resolve().parents[1]
_profile_path = _root / "profiles" / f"{PROFILE_ID}.json"
_dispatcher_path = _root / "global_io_wrapper_dispatchers_v099.json"
_runtime_layout_path = _root / "global_runtime_layout_v099.json"


def _require_sha256(path: Path, expected: str, label: str) -> None:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"v0.9.9 {label} is missing or is a symlink")
    observed = hashlib.sha256(path.read_bytes()).hexdigest()
    if observed != expected:
        raise ValueError(
            f"v0.9.9 {label} SHA-256 mismatch: "
            f"expected={expected}, observed={observed}"
        )


_require_sha256(_profile_path, EXPECTED_PROFILE_SHA256, "profile")
_require_sha256(_dispatcher_path, EXPECTED_DISPATCHER_SHA256, "dispatcher registry")
_require_sha256(_runtime_layout_path, EXPECTED_RUNTIME_LAYOUT_SHA256, "runtime layout")

_record = load_profile(_profile_path)
if _record.profile_id != PROFILE_ID:
    raise ValueError("v0.9.9 exact profile ID differs")

_runtime_layout = json.loads(_runtime_layout_path.read_text(encoding="utf-8"))
if (
    _runtime_layout.get("schema") != "threadpool-global-runtime-layout/v1"
    or _runtime_layout.get("profile_id") != PROFILE_ID
    or _runtime_layout.get("layout") != {"ph_children": 16}
):
    raise ValueError("v0.9.9 exact pairing-heap layout is invalid")
_authority = _runtime_layout.get("authority", {})
if (
    _authority.get("candidate_v3_sha256") != EXPECTED_CANDIDATE_V3_SHA256
    or _authority.get("candidate_v2_sha256") != EXPECTED_CANDIDATE_V2_SHA256
    or _authority.get("migration_manifest_sha256") != EXPECTED_MIGRATION_SHA256
    or _authority.get("source_kind") != "pdb_type_path"
    or _authority.get("type") != "_TPP_PH_LINKS"
    or _authority.get("field") != "Children"
    or _authority.get("offset") != 16
):
    raise ValueError("v0.9.9 pairing-heap authority differs")

_dispatcher_document = DispatcherRegistry.from_path(_dispatcher_path)
if {profile.module_name for profile in _dispatcher_document.profiles} != {
    "kernel32.dll",
    "kernelbase.dll",
}:
    raise ValueError("v0.9.9 exact dispatcher module set differs")
GLOBAL_DISPATCHER_REGISTRY_V099 = ExactDispatcherRegistry(
    _dispatcher_document.profiles
)


def _release_profile() -> release.ThreadPoolProfile:
    return release.ThreadPoolProfile(
        profile_id=_record.profile_id,
        build=_record.build,
        product_types=_record.product_types,
        machine=_record.identity.machine,
        pe_timestamp=_record.identity.pe_timestamp,
        size_of_image=_record.identity.size_of_image,
        pdb_guid=_record.identity.pdb_guid,
        pdb_age=_record.identity.pdb_age,
        pdb_name=_record.identity.pdb_name,
        layout=release.ThreadPoolLayout(
            build=_record.build,
            ph_children=16,
            **_record.layout,
        ),
        vfunc_deltas={
            int(delta): object_type
            for object_type, delta in _record.vfunc_deltas.items()
        },
        vfunc_rvas={
            int(rva): object_type
            for object_type, rva in _record.vfunc_rvas.items()
        },
    )


class ThreadPoolObjectsGlobalV099(ThreadPoolObjectsAdaptiveV099):
    """No research paths required; full native identity still fails closed."""

    _version = (0, 9, 9)

    @classmethod
    def get_requirements(cls):
        return [
            item
            for item in super().get_requirements()
            if item.name
            not in {"candidate-profile", "ram-consensus", "capture-path"}
        ]

    def _load_runtime_profile(self):
        self._adaptive_dispatcher_registry = GLOBAL_DISPATCHER_REGISTRY_V099
        self._adaptive_dispatcher_v2 = True
        self._adaptive_dispatcher_witnesses = None
        self._runtime_profile = _release_profile()
        self._runtime_object_layout = dict(_record.object_layout)

