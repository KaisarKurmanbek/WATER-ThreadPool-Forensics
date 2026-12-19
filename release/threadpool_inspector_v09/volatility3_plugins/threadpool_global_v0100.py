"""Ordinary exact-identity runtime for Windows 10 22H2 build 19045.2965.

The private layout is selected only by the complete native ntdll PE/RSDS
identity.  Build number, edition name and UBR are never sufficient.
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


PROFILE_ID = "adaptive-exact-19045-76c7bbfd-c37fa3467ec4"
EXPECTED_PROFILE_SHA256 = (
    "cde24ed635ef204ff9b891973509208f45710bc5ccc2ee4be2a68ca358b8d552"
)
EXPECTED_DISPATCHER_SHA256 = (
    "6687c41fbad21bb2fa651b5ec69e06ecfce064cdc5bca07082948cc5d8b3fe9a"
)
EXPECTED_RUNTIME_LAYOUT_SHA256 = (
    "17a3e22762c3d277e22922d10ede18bdaa850c38d10ef86fe000b8cc5380acd4"
)
EXPECTED_HYPOTHESIS_SHA256 = (
    "75f1eb225587a88f7b649979d1ef464cc2c762a7b8e4e179d62abbb62ac357e2"
)
EXPECTED_THREE_CAPTURE_GATE_SHA256 = (
    "b0b3251d9c99237e6272a9576e747839a88b85884cfb7a4200c5c24571b4cef1"
)
EXPECTED_DISPATCHER_GATE_SHA256 = (
    "c37fa3467ec4823d6caddaa93e5914d6b2f241d506b567fad914b89c2346ac93"
)

_root = Path(__file__).resolve().parents[1]
_profile_path = _root / "profiles" / f"{PROFILE_ID}.json"
_dispatcher_path = _root / "global_io_wrapper_dispatchers_v0100.json"
_runtime_layout_path = _root / "global_runtime_layout_v0100.json"


def _require_sha256(path: Path, expected: str, label: str) -> None:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"v0.10.0 {label} is missing or is a symlink")
    observed = hashlib.sha256(path.read_bytes()).hexdigest()
    if observed != expected:
        raise ValueError(
            f"v0.10.0 {label} SHA-256 mismatch: "
            f"expected={expected}, observed={observed}"
        )


_require_sha256(_profile_path, EXPECTED_PROFILE_SHA256, "profile")
_require_sha256(_dispatcher_path, EXPECTED_DISPATCHER_SHA256, "dispatcher registry")
_require_sha256(_runtime_layout_path, EXPECTED_RUNTIME_LAYOUT_SHA256, "runtime layout")

_record = load_profile(_profile_path)
if _record.profile_id != PROFILE_ID:
    raise ValueError("v0.10.0 exact profile ID differs")

_runtime_layout = json.loads(_runtime_layout_path.read_text(encoding="utf-8"))
_authority = _runtime_layout.get("authority", {})
if (
    _runtime_layout.get("schema") != "threadpool-global-runtime-layout/v1"
    or _runtime_layout.get("profile_id") != PROFILE_ID
    or _runtime_layout.get("layout") != {"ph_children": 16}
    or _authority.get("source_kind")
    != "cross_build_consensus_plus_three_capture_ram_ground_truth"
    or _authority.get("hypothesis_sha256") != EXPECTED_HYPOTHESIS_SHA256
    or _authority.get("three_capture_parity_gate_sha256")
    != EXPECTED_THREE_CAPTURE_GATE_SHA256
    or _authority.get("dispatcher_parity_gate_sha256")
    != EXPECTED_DISPATCHER_GATE_SHA256
    or _authority.get("offset") != 16
):
    raise ValueError("v0.10.0 empirical runtime-layout authority differs")

_dispatcher_document = DispatcherRegistry.from_path(_dispatcher_path)
if (
    len(_dispatcher_document.profiles) != 1
    or _dispatcher_document.profiles[0].module_name != "kernel32.dll"
):
    raise ValueError("v0.10.0 exact dispatcher identity differs")
GLOBAL_DISPATCHER_REGISTRY_V0100 = ExactDispatcherRegistry(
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


class ThreadPoolObjectsGlobalV0100(ThreadPoolObjectsAdaptiveV099):
    """No research paths required; full native identity still fails closed."""

    _version = (0, 10, 0)

    @classmethod
    def get_requirements(cls):
        return [
            item
            for item in super().get_requirements()
            if item.name
            not in {"candidate-profile", "ram-consensus", "capture-path"}
        ]

    def _load_runtime_profile(self):
        self._adaptive_dispatcher_registry = GLOBAL_DISPATCHER_REGISTRY_V0100
        self._adaptive_dispatcher_v2 = True
        self._adaptive_dispatcher_witnesses = None
        self._runtime_profile = _release_profile()
        self._runtime_object_layout = dict(_record.object_layout)
