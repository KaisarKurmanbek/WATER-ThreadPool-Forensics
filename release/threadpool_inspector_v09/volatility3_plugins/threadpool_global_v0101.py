"""Ordinary exact-identity runtime for two attested Windows 10 identities.

The two registered images share one independently attested private Thread Pool
layout, but they retain separate native ntdll and KERNEL32 identities.  Runtime
selection therefore still requires exactly one complete mapped ntdll PE/RSDS
identity.  Build number, UBR, and marketing version are never selectors.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from pathlib import Path

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.adaptive_dispatchers import ExactDispatcherRegistry
from threadpool_inspector_v09.io_callback_resolution import DispatcherRegistry
from threadpool_inspector_v09.profile_registry import load_profile
from threadpool_inspector_v09.volatility3_plugins.threadpool_adaptive_v099 import (
    ThreadPoolObjectsAdaptiveV099,
)


PROFILE_IDS = (
    "adaptive-exact-19045-76c7bbfd-c37fa3467ec4",
    "adaptive-exact-19045-180bf1b9-115dd453a072",
)
EXPECTED_PROFILE_SHA256 = {
    PROFILE_IDS[0]: "cde24ed635ef204ff9b891973509208f45710bc5ccc2ee4be2a68ca358b8d552",
    PROFILE_IDS[1]: "d97a69b66e5fb529bcae5baa86e3b47955bbe2a1018a253e8853200cc0653f58",
}
EXPECTED_DISPATCHER_SHA256 = (
    "fa1a89eb9caf1983b8cd39263f957d0ded7fa8760b75b24652e8ac23eb61d2f6"
)
EXPECTED_RUNTIME_LAYOUT_SHA256 = (
    "2fd160434a3393472101240938951efaf200f8f628db4a52191d01d95d15516b"
)
EXPECTED_HYPOTHESIS_SHA256 = {
    PROFILE_IDS[0]: "75f1eb225587a88f7b649979d1ef464cc2c762a7b8e4e179d62abbb62ac357e2",
    PROFILE_IDS[1]: "6316e2c2dbdf58d6c49ef049b1521458b5efc0f12b777b5ae2bb7f79a728824b",
}
EXPECTED_NEW_GATES = {
    "three_capture_dispatcher_gate_sha256": (
        "3ff662e05407ebbe6fdbfaaa1c62e432985b3bb3ba7ea2ea06cbc78becc84bd0"
    ),
    "analysis_dispatcher_gate_sha256": (
        "1dc54649983f9e97cd8d22e524f355c31d5ca3383bb6d7156739992030c2b171"
    ),
    "full_benign_dispatcher_gate_sha256": (
        "115dd453a0726154e4c402cfbcacdebbdcbd95738423ae6a0fedace1220617af"
    ),
}

_root = Path(__file__).resolve().parents[1]
_profile_paths = {
    profile_id: _root / "profiles" / f"{profile_id}.json"
    for profile_id in PROFILE_IDS
}
_dispatcher_path = _root / "global_io_wrapper_dispatchers_v0101.json"
_runtime_layout_path = _root / "global_runtime_layout_v0101.json"


def _sha256(path: Path) -> str:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"v0.10.1 bound file is missing or is a symlink: {path.name}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


for _profile_id, _profile_path in _profile_paths.items():
    if _sha256(_profile_path) != EXPECTED_PROFILE_SHA256[_profile_id]:
        raise ValueError(f"v0.10.1 profile SHA-256 mismatch: {_profile_id}")
if _sha256(_dispatcher_path) != EXPECTED_DISPATCHER_SHA256:
    raise ValueError("v0.10.1 dispatcher registry SHA-256 mismatch")
if _sha256(_runtime_layout_path) != EXPECTED_RUNTIME_LAYOUT_SHA256:
    raise ValueError("v0.10.1 runtime layout SHA-256 mismatch")

_records = tuple(load_profile(_profile_paths[profile_id]) for profile_id in PROFILE_IDS)
if tuple(record.profile_id for record in _records) != PROFILE_IDS:
    raise ValueError("v0.10.1 exact profile IDs differ")


def _common_material(record):
    return (
        record.build,
        record.product_types,
        dict(record.layout),
        dict(record.object_layout),
        dict(record.vfunc_rvas),
        dict(record.vfunc_deltas),
    )


if _common_material(_records[0]) != _common_material(_records[1]):
    raise ValueError("v0.10.1 profiles do not share the attested private layout")

_runtime_layout = json.loads(_runtime_layout_path.read_text(encoding="utf-8"))
_runtime_profiles = _runtime_layout.get("profiles")
if (
    _runtime_layout.get("schema") != "threadpool-global-runtime-layout/v2"
    or not isinstance(_runtime_profiles, list)
    or len(_runtime_profiles) != 2
):
    raise ValueError("v0.10.1 runtime-layout document differs")
_runtime_by_id = {
    item.get("profile_id"): item
    for item in _runtime_profiles
    if isinstance(item, dict)
}
if set(_runtime_by_id) != set(PROFILE_IDS):
    raise ValueError("v0.10.1 runtime-layout profile set differs")
for _profile_id in PROFILE_IDS:
    _item = _runtime_by_id[_profile_id]
    _authority = _item.get("authority", {})
    if (
        _item.get("profile_sha256") != EXPECTED_PROFILE_SHA256[_profile_id]
        or _item.get("layout") != {"ph_children": 16}
        or _authority.get("hypothesis_sha256")
        != EXPECTED_HYPOTHESIS_SHA256[_profile_id]
        or _authority.get("offset") != 16
    ):
        raise ValueError(f"v0.10.1 runtime authority differs: {_profile_id}")
for _name, _expected in EXPECTED_NEW_GATES.items():
    if _runtime_by_id[PROFILE_IDS[1]]["authority"].get(_name) != _expected:
        raise ValueError(f"v0.10.1 new-identity gate differs: {_name}")

_dispatcher_document = DispatcherRegistry.from_path(_dispatcher_path)
if (
    len(_dispatcher_document.profiles) != 2
    or {profile.module_name for profile in _dispatcher_document.profiles}
    != {"kernel32.dll"}
    or {
        profile.identity.pdb_guid for profile in _dispatcher_document.profiles
    }
    != {
        "19A7404A0CDC8CE47A320A55FB46DB39",
        "E02F64ED8DA50EC6E7691C0AC0BC2578",
    }
):
    raise ValueError("v0.10.1 exact dispatcher identities differ")
GLOBAL_DISPATCHER_REGISTRY_V0101 = ExactDispatcherRegistry(
    _dispatcher_document.profiles
)

DISPATCHER_GUID_BY_PROFILE_ID = {
    PROFILE_IDS[0]: "19A7404A0CDC8CE47A320A55FB46DB39",
    PROFILE_IDS[1]: "E02F64ED8DA50EC6E7691C0AC0BC2578",
}
_dispatcher_by_guid = {
    profile.identity.pdb_guid: profile
    for profile in GLOBAL_DISPATCHER_REGISTRY_V0101.profiles
}
if set(_dispatcher_by_guid) != set(DISPATCHER_GUID_BY_PROFILE_ID.values()):
    raise ValueError("v0.10.1 ntdll-to-dispatcher identity map differs")


def _release_profile(record) -> release.ThreadPoolProfile:
    return release.ThreadPoolProfile(
        profile_id=record.profile_id,
        build=record.build,
        product_types=record.product_types,
        machine=record.identity.machine,
        pe_timestamp=record.identity.pe_timestamp,
        size_of_image=record.identity.size_of_image,
        pdb_guid=record.identity.pdb_guid,
        pdb_age=record.identity.pdb_age,
        pdb_name=record.identity.pdb_name,
        layout=release.ThreadPoolLayout(
            build=record.build,
            ph_children=16,
            **record.layout,
        ),
        vfunc_deltas={
            int(delta): object_type
            for object_type, delta in record.vfunc_deltas.items()
        },
        vfunc_rvas={
            int(rva): object_type
            for object_type, rva in record.vfunc_rvas.items()
        },
    )


GLOBAL_RELEASE_PROFILES_V0101 = tuple(_release_profile(record) for record in _records)
_COMMON_OBJECT_LAYOUT_V0101 = dict(_records[0].object_layout)


class ThreadPoolObjectsGlobalV0101(ThreadPoolObjectsAdaptiveV099):
    """Ordinary view selected by one of two complete exact ntdll identities."""

    _version = (0, 10, 1)

    @classmethod
    def get_requirements(cls):
        return [
            item
            for item in super().get_requirements()
            if item.name not in {"candidate-profile", "ram-consensus", "capture-path"}
        ]

    def _select_system_ntdll_profile(
        self, context, kernel_name: str, procs, profiles=None
    ):
        del profiles
        selection = release.ThreadPoolTimers._select_system_ntdll_profile(
            context,
            kernel_name,
            procs,
            profiles=GLOBAL_RELEASE_PROFILES_V0101,
        )
        if selection.profile is not None:
            dispatcher_guid = DISPATCHER_GUID_BY_PROFILE_ID.get(
                selection.profile.profile_id
            )
            dispatcher = _dispatcher_by_guid.get(dispatcher_guid)
            if dispatcher is None:
                raise ValueError(
                    "v0.10.1 selected ntdll has no exact dispatcher binding"
                )
            # Never expose both cross-build dispatcher identities to one
            # selected dump.  The native ntdll identity chooses exactly one
            # independently attested KERNEL32 identity before TP_IO parsing.
            self._adaptive_dispatcher_registry = ExactDispatcherRegistry(
                [dispatcher]
            )
            self._adaptive_dispatcher_witnesses = None
        return selection

    def _exact_shared_image_witnesses(self, registry):
        """Allows a paged-out RSDS only after two shared-image witnesses.

        A target process can retain the KERNEL32 PE header while the page that
        contains its RSDS record is absent from the RAM image.  In that case
        exact matching in the target process cannot succeed.  We accept the
        PE selector only when at least two active processes map the same
        non-private System32 image through the same kernel ControlArea.  The
        registry has already been narrowed to the dispatcher paired with the
        exact selected ntdll identity, so a different Windows build cannot
        satisfy this fallback.
        """

        if self._adaptive_dispatcher_witnesses is not None:
            return self._adaptive_dispatcher_witnesses
        mappings = defaultdict(set)
        required_modules = set(registry.module_names)
        try:
            processes = release.pslist.PsList.list_processes(
                context=self.context,
                kernel_module_name=self.config["kernel"],
            )
            for process in processes:
                try:
                    pid = int(process.UniqueProcessId)
                    layer = self.context.layers[process.add_process_layer()]
                    for entry in process.load_order_modules():
                        name = entry.BaseDllName.get_string().lower()
                        if name not in registry.module_names:
                            continue
                        base = int(entry.DllBase)
                        size = int(entry.SizeOfImage)
                        parsed, _reason = self._parse_ntdll_identity(
                            layer, base, size
                        )
                        identity = self._image_identity(parsed)
                        if identity is None:
                            continue
                        normalized = identity.normalized()
                        candidates = [
                            profile
                            for profile in registry.profiles
                            if (
                                profile.module_name,
                                profile.identity.machine,
                                profile.identity.pe_timestamp,
                                profile.identity.size_of_image,
                            )
                            == (
                                name,
                                normalized.machine,
                                normalized.pe_timestamp,
                                normalized.size_of_image,
                            )
                        ]
                        if len(candidates) != 1:
                            continue
                        mapping = self._wrapper_mapping_record(
                            process,
                            base + candidates[0].basep_tp_io_callback_rva,
                            registry,
                        )
                        if mapping:
                            mappings[mapping].add(pid)
                except (
                    AttributeError,
                    TypeError,
                    ValueError,
                    release.exceptions.InvalidAddressException,
                ):
                    continue
        except (
            AttributeError,
            TypeError,
            ValueError,
            release.exceptions.InvalidAddressException,
        ):
            mappings = {}
        witnesses = {
            mapping for mapping, pids in mappings.items() if len(pids) >= 2
        }
        if {record[0] for record in witnesses} != required_modules:
            witnesses = set()
        self._adaptive_dispatcher_witnesses = frozenset(witnesses)
        return self._adaptive_dispatcher_witnesses

    def _load_runtime_profile(self):
        self._adaptive_dispatcher_registry = GLOBAL_DISPATCHER_REGISTRY_V0101
        self._adaptive_dispatcher_v2 = True
        self._adaptive_dispatcher_witnesses = None
        # The base adaptive wrapper requires a non-null runtime profile before
        # it applies the common offsets.  Exact profile selection is performed
        # by the override above and never relies on this placeholder record.
        self._runtime_profile = GLOBAL_RELEASE_PROFILES_V0101[0]
        self._runtime_object_layout = dict(_COMMON_OBJECT_LAYOUT_V0101)
