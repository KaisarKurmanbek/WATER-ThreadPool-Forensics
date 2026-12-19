"""Ordinary exact-identity v0.9.7 entrypoint for promoted no-PDB evidence."""

import hashlib
from pathlib import Path

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.adaptive_dispatchers import ExactDispatcherRegistry
from threadpool_inspector_v09.io_callback_resolution import DispatcherRegistry
from threadpool_inspector_v09.profile_registry import load_profile
from threadpool_inspector_v09.volatility3_plugins.adaptive_probe_no_pdb_v097 import (
    ThreadPoolNoPdbDetailsV097,
)


PROFILE_ID = "adaptive-global-no-pdb-26100-bb58288f-9887d80a9d5b"
EXPECTED_PROFILE_SHA256 = (
    "4e6c679d6f433a80dff8147b0477898e98d24445c1c68d53403a4842916dcaa9"
)
EXPECTED_DISPATCHER_REGISTRY_SHA256 = (
    "dfc417f69d3e8198643346988963260f0a75c3c88319f8ef8c4c286d8265c4c0"
)
_root = Path(__file__).resolve().parents[1]
_profile_path = _root / "profiles" / f"{PROFILE_ID}.json"
_dispatcher_path = _root / "global_io_wrapper_dispatchers_v097.json"


def _require_sha256(path: Path, expected: str, label: str) -> None:
    observed = hashlib.sha256(path.read_bytes()).hexdigest()
    if observed != expected:
        raise ValueError(
            f"v0.9.7 {label} SHA-256 mismatch: "
            f"expected={expected}, observed={observed}"
        )


_require_sha256(_profile_path, EXPECTED_PROFILE_SHA256, "profile")
_require_sha256(
    _dispatcher_path,
    EXPECTED_DISPATCHER_REGISTRY_SHA256,
    "dispatcher registry",
)
_record = load_profile(_profile_path)
_dispatchers = DispatcherRegistry.from_path(
    _dispatcher_path
)
DISPATCHER_PROFILE_ID = "adaptive-global-no-pdb-kernel32-9887d80a9d5b"
_target_dispatchers = tuple(
    profile
    for profile in _dispatchers.profiles
    if profile.profile_id == DISPATCHER_PROFILE_ID
)
if len(_target_dispatchers) != 1:
    raise ValueError("v0.9.7 exact dispatcher registration is missing or ambiguous")
GLOBAL_DISPATCHER_REGISTRY_V097 = ExactDispatcherRegistry(_target_dispatchers)


def _release_profile():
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
        layout=release.ThreadPoolLayout(build=_record.build, **_record.layout),
        vfunc_deltas={
            int(delta): object_type
            for object_type, delta in _record.vfunc_deltas.items()
        },
        vfunc_rvas={
            int(rva): object_type
            for object_type, rva in _record.vfunc_rvas.items()
        },
    )


class ThreadPoolObjectsGlobalV097(ThreadPoolNoPdbDetailsV097):
    """No custom evidence arguments; exact identity still fails closed."""

    _version = (0, 9, 7)

    @classmethod
    def get_requirements(cls):
        return [
            item
            for item in super().get_requirements()
            if item.name not in {"no-pdb-evidence", "live-dispatcher-evidence"}
        ]

    def _load_candidate_profile(self) -> None:
        self._candidate_profile = _release_profile()
        self._candidate_object_layout = dict(_record.object_layout)
        self._adaptive_dispatcher_registry = GLOBAL_DISPATCHER_REGISTRY_V097
        self._adaptive_dispatcher_v2 = True
        self._adaptive_dispatcher_witnesses = None
