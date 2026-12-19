"""Ordinary exact-identity runtime for Windows 11 Pro 26300.9974.

The runtime accepts only the registered build/product/native ``ntdll``
identity.  The selected profile is statically paired with the two exact
KERNEL32/KernelBase dispatcher identities attested on the three-capture
26300.9974 set; research candidate and per-dump consensus paths are absent.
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


PROFILE_ID = "adaptive-exact-26300-44294cbd-3ce880a6a46e"
EXPECTED_PROFILE_SHA256 = (
    "fdbf65bf15c2553d05ece2bfd4f6cd8fe3606ff457e597ab5603c460c8228dbb"
)
EXPECTED_DISPATCHER_SHA256 = (
    "eb254d73795a2320f97f81353fcf7a7cf95a02954012673549a323484271f4f9"
)
EXPECTED_RUNTIME_LAYOUT_SHA256 = (
    "d90d8da9d6ce3bdf891cbdd9c03e285a3e5ae0be11a3d6114a73af2055538514"
)
EXPECTED_CANDIDATE_V3_SHA256 = (
    "e31922c0c0ce1999537a0c3e7b337570a85486be50ad836113ba8c1c8376f17a"
)
EXPECTED_CANDIDATE_V2_SHA256 = (
    "3ce880a6a46e2589fe88c9756c90062eae2a7ae73398e8e5d67e2c4cf1d98478"
)
EXPECTED_MIGRATION_SHA256 = (
    "f0d4fb332f8c33e1cb0bac843d12201a409806759f95b61f122875e42c4a3217"
)
EXPECTED_NTDLL_ISF_SHA256 = (
    "2d4f9ae3929faef1a264dbc144690c49e45c24bbaa91294f1450f7816b8c04fe"
)

_root = Path(__file__).resolve().parents[1]
_profile_path = _root / "profiles" / f"{PROFILE_ID}.json"
_dispatcher_path = _root / "global_io_wrapper_dispatchers_v0102_26300.json"
_runtime_layout_path = _root / "global_runtime_layout_v0102_26300.json"


def _require_sha256(path: Path, expected: str, label: str) -> None:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"v0.10.2/26300 {label} is missing or is a symlink")
    observed = hashlib.sha256(path.read_bytes()).hexdigest()
    if observed != expected:
        raise ValueError(
            f"v0.10.2/26300 {label} SHA-256 mismatch: "
            f"expected={expected}, observed={observed}"
        )


_require_sha256(_profile_path, EXPECTED_PROFILE_SHA256, "profile")
_require_sha256(_dispatcher_path, EXPECTED_DISPATCHER_SHA256, "dispatcher registry")
_require_sha256(_runtime_layout_path, EXPECTED_RUNTIME_LAYOUT_SHA256, "runtime layout")

_record = load_profile(_profile_path)
if _record.profile_id != PROFILE_ID or _record.build != 26300:
    raise ValueError("v0.10.2/26300 exact profile identity differs")

_runtime_layout = json.loads(_runtime_layout_path.read_text(encoding="utf-8"))
if (
    _runtime_layout.get("schema") != "threadpool-global-runtime-layout/v1"
    or _runtime_layout.get("profile_id") != PROFILE_ID
    or _runtime_layout.get("layout") != {"ph_children": 16}
):
    raise ValueError("v0.10.2/26300 exact pairing-heap layout is invalid")
_authority = _runtime_layout.get("authority", {})
if (
    _authority.get("candidate_v3_sha256") != EXPECTED_CANDIDATE_V3_SHA256
    or _authority.get("candidate_v2_sha256") != EXPECTED_CANDIDATE_V2_SHA256
    or _authority.get("migration_manifest_sha256") != EXPECTED_MIGRATION_SHA256
    or _authority.get("exact_ntdll_isf_sha256") != EXPECTED_NTDLL_ISF_SHA256
    or _authority.get("source_kind") != "pdb_type_path"
    or _authority.get("type") != "_TPP_PH_LINKS"
    or _authority.get("field") != "Children"
    or _authority.get("offset") != 16
):
    raise ValueError("v0.10.2/26300 pairing-heap authority differs")

_dispatcher_document = DispatcherRegistry.from_path(_dispatcher_path)
_expected_dispatchers = {
    ("kernel32.dll", "E7D59A8480CEC3B15C62A36AD505637E", 163264),
    ("kernelbase.dll", "4957D45FC8F739B95DE0ABE1EAE2BC1C", 914336),
}
if {
    (
        profile.module_name,
        profile.identity.pdb_guid,
        profile.basep_tp_io_callback_rva,
    )
    for profile in _dispatcher_document.profiles
} != _expected_dispatchers:
    raise ValueError("v0.10.2/26300 exact dispatcher identity set differs")

# This is the complete and only dispatcher set exposed after selecting the
# exact 26300 native ntdll profile.  No other-build dispatcher can participate.
NTDLL_TO_DISPATCHER_BINDING_V0102_26300 = {
    PROFILE_ID: tuple(sorted(_expected_dispatchers))
}
GLOBAL_DISPATCHER_REGISTRY_V0102_26300 = ExactDispatcherRegistry(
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
            int(rva): object_type for object_type, rva in _record.vfunc_rvas.items()
        },
    )


GLOBAL_RELEASE_PROFILE_V0102_26300 = _release_profile()


class ThreadPoolObjectsGlobalV0102_26300(ThreadPoolObjectsAdaptiveV099):
    """Ordinary object view with no research-time configuration paths."""

    _version = (0, 10, 2)

    @classmethod
    def get_requirements(cls):
        return [
            item
            for item in super().get_requirements()
            if item.name not in {"candidate-profile", "ram-consensus", "capture-path"}
        ]

    def _load_runtime_profile(self):
        self._adaptive_dispatcher_registry = GLOBAL_DISPATCHER_REGISTRY_V0102_26300
        self._adaptive_dispatcher_v2 = True
        self._adaptive_dispatcher_witnesses = None
        self._runtime_profile = GLOBAL_RELEASE_PROFILE_V0102_26300
        self._runtime_object_layout = dict(_record.object_layout)

