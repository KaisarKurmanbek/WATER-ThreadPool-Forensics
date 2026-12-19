"""Unified ordinary runtime for every registered exact profile.

This module is an exact router, not a Windows-family heuristic.  The kernel
build/product tuple first limits the candidates and one complete authenticated
native ntdll PE/RSDS identity then selects exactly one profile.  Only the
dispatcher identities explicitly bound to that profile are exposed to TP_IO
resolution.  Unknown, mixed, duplicated, or partially registered identities
therefore fail closed before private offsets are used.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from pathlib import Path

from volatility3.framework import exceptions
from volatility3.plugins.windows import pslist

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
    "adaptive-global-26100-c031d45b-d804386bb6c8",
    "adaptive-global-no-pdb-26100-bb58288f-9887d80a9d5b",
    "adaptive-exact-26200-44294cbd-168c19201f10",
    "adaptive-exact-26300-44294cbd-3ce880a6a46e",
    "server2022-20348-x64-a2f0e94c",
    "server2025-26100-x64-9c2df547",
    "win11-ltsc-26100-x64-219d0663",
)
NO_PDB_SERVER_PROFILE_ID = (
    "adaptive-global-no-pdb-26100-bb58288f-9887d80a9d5b"
)
SHARED_DISPATCHER_NTDLL_PAIR = (
    "adaptive-exact-26200-44294cbd-168c19201f10",
    "adaptive-exact-26300-44294cbd-3ce880a6a46e",
)
SHARED_DISPATCHER_PROFILE_IDS = frozenset(
    {
        "adaptive-exact-26200-kernel32-e7d59a84",
        "adaptive-exact-26200-kernelbase-4957d45f",
    }
)
EXPECTED_DISPATCHER_BINDINGS_SHA256 = (
    "6060631d90ee309eaf4576a5c368c37ab74c24e07fb4057fb538c6250966e50e"
)
EXPECTED_RUNTIME_LAYOUT_SHA256 = (
    "25d0aa673ebc0d906f8405c9a9b090506ad52a2d09b9b1c2d2bb8d70e499fb9e"
)

_root = Path(__file__).resolve().parents[1]
_profile_paths = {
    profile_id: _root / "profiles" / f"{profile_id}.json"
    for profile_id in PROFILE_IDS
}
_dispatcher_bindings_path = _root / "global_io_wrapper_dispatchers_v0110.json"
_runtime_layout_path = _root / "global_runtime_layout_v0110.json"


def _sha256(path: Path) -> str:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"v0.11.0 bound file is missing or is a symlink: {path.name}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


if _sha256(_dispatcher_bindings_path) != EXPECTED_DISPATCHER_BINDINGS_SHA256:
    raise ValueError("v0.11.0 dispatcher bindings SHA-256 mismatch")
if _sha256(_runtime_layout_path) != EXPECTED_RUNTIME_LAYOUT_SHA256:
    raise ValueError("v0.11.0 runtime layout SHA-256 mismatch")

_runtime_document = json.loads(_runtime_layout_path.read_text(encoding="utf-8"))
if set(_runtime_document) != {
    "schema", "common_layout", "profiles", "claim_boundary"
} or _runtime_document["schema"] != "threadpool-global-runtime-layout/v3":
    raise ValueError("v0.11.0 runtime-layout document differs")
if _runtime_document["common_layout"] != {"ph_children": 16}:
    raise ValueError("v0.11.0 pairing-heap layout authority differs")
_runtime_entries = _runtime_document["profiles"]
if not isinstance(_runtime_entries, list) or len(_runtime_entries) != len(PROFILE_IDS):
    raise ValueError("v0.11.0 runtime profile count differs")
_runtime_by_id = {
    entry.get("profile_id"): entry
    for entry in _runtime_entries
    if isinstance(entry, dict)
}
if set(_runtime_by_id) != set(PROFILE_IDS):
    raise ValueError("v0.11.0 runtime profile set differs or is duplicated")

_records = []
for _profile_id in PROFILE_IDS:
    _entry = _runtime_by_id[_profile_id]
    if set(_entry) != {"profile_id", "profile_sha256", "process_source"}:
        raise ValueError(f"v0.11.0 runtime entry differs: {_profile_id}")
    if _entry["process_source"] not in {
        "safe-v099", "authenticated-pool-scan-v097"
    }:
        raise ValueError(f"v0.11.0 process source differs: {_profile_id}")
    if _profile_id == NO_PDB_SERVER_PROFILE_ID:
        if _entry["process_source"] != "authenticated-pool-scan-v097":
            raise ValueError("v0.11.0 no-PDB server lost its scan authority")
    elif _entry["process_source"] != "safe-v099":
        raise ValueError(f"v0.11.0 unexpected special process source: {_profile_id}")
    _path = _profile_paths[_profile_id]
    if _sha256(_path) != _entry["profile_sha256"]:
        raise ValueError(f"v0.11.0 profile SHA-256 mismatch: {_profile_id}")
    _record = load_profile(_path)
    if _record.profile_id != _profile_id:
        raise ValueError(f"v0.11.0 exact profile ID differs: {_profile_id}")
    _records.append(_record)
_records = tuple(_records)

# One private layout can be shared only because every registered record is
# byte-for-byte identical in both layout maps.  VFuncs remain per-profile.
_common_layout = dict(_records[0].layout)
_common_object_layout = dict(_records[0].object_layout)
if any(
    dict(record.layout) != _common_layout
    or dict(record.object_layout) != _common_object_layout
    for record in _records[1:]
):
    raise ValueError("v0.11.0 registered private layouts are not identical")


def _identity_key(record):
    identity = record.identity.normalized()
    return (
        record.build,
        tuple(sorted(record.product_types)),
        identity.machine,
        identity.pe_timestamp,
        identity.size_of_image,
        identity.pdb_guid,
        identity.pdb_age,
        identity.pdb_name,
    )


_identity_keys = [_identity_key(record) for record in _records]
if len(_identity_keys) != len(set(_identity_keys)):
    raise ValueError("v0.11.0 duplicate exact ntdll selector")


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


GLOBAL_RELEASE_PROFILES_V0110 = tuple(_release_profile(record) for record in _records)

# The 26200 and 26300 registrations deliberately share the same native ntdll
# and wrapper-module bits.  Their build is still part of the selector, so this
# equality does not widen either build scope.  Refuse the shared dispatcher
# authority if any identity, layout, or VFuncs material diverges.
_records_by_id = {record.profile_id: record for record in _records}
_shared_ntdll_records = tuple(
    _records_by_id[profile_id] for profile_id in SHARED_DISPATCHER_NTDLL_PAIR
)


def _shared_ntdll_material(record):
    return (
        record.product_types,
        record.identity.normalized(),
        dict(record.layout),
        dict(record.object_layout),
        dict(record.vfunc_rvas),
        dict(record.vfunc_deltas),
    )


if _shared_ntdll_material(_shared_ntdll_records[0]) != _shared_ntdll_material(
    _shared_ntdll_records[1]
):
    raise ValueError("v0.11.0 shared 26200/26300 ntdll material differs")
if {record.build for record in _shared_ntdll_records} != {26200, 26300}:
    raise ValueError("v0.11.0 shared dispatcher pair lost build separation")

_dispatcher_document = json.loads(
    _dispatcher_bindings_path.read_text(encoding="utf-8")
)
if set(_dispatcher_document) != {"schema", "sources", "bindings"} or (
    _dispatcher_document["schema"]
    != "threadpool-global-dispatcher-bindings/v1"
):
    raise ValueError("v0.11.0 dispatcher binding document differs")
_source_documents = _dispatcher_document["sources"]
_bindings = _dispatcher_document["bindings"]
if not isinstance(_source_documents, dict) or not _source_documents:
    raise ValueError("v0.11.0 dispatcher sources are empty")
if not isinstance(_bindings, dict) or set(_bindings) != set(PROFILE_IDS):
    raise ValueError("v0.11.0 dispatcher binding profile set differs")

_all_dispatchers = {}
_dispatcher_selectors = set()
for _source_name, _source in _source_documents.items():
    if not isinstance(_source, dict) or set(_source) != {"path", "sha256"}:
        raise ValueError(f"v0.11.0 dispatcher source differs: {_source_name}")
    _source_path = _root / str(_source["path"])
    if _source_path.parent != _root or _sha256(_source_path) != _source["sha256"]:
        raise ValueError(f"v0.11.0 dispatcher source SHA-256 mismatch: {_source_name}")
    for _dispatcher in DispatcherRegistry.from_path(_source_path).profiles:
        if _dispatcher.profile_id in _all_dispatchers:
            raise ValueError("v0.11.0 duplicate dispatcher profile ID")
        _selector = (_dispatcher.module_name, _dispatcher.identity.normalized())
        if _selector in _dispatcher_selectors:
            raise ValueError("v0.11.0 duplicate dispatcher exact selector")
        _dispatcher_selectors.add(_selector)
        _all_dispatchers[_dispatcher.profile_id] = _dispatcher

DISPATCHERS_BY_PROFILE_ID = {}
_dispatcher_references = defaultdict(set)
for _profile_id in PROFILE_IDS:
    _dispatcher_ids = _bindings[_profile_id]
    if not isinstance(_dispatcher_ids, list) or not _dispatcher_ids:
        raise ValueError(f"v0.11.0 empty dispatcher binding: {_profile_id}")
    if len(_dispatcher_ids) != len(set(_dispatcher_ids)):
        raise ValueError(f"v0.11.0 duplicate dispatcher binding: {_profile_id}")
    try:
        _bound = tuple(_all_dispatchers[item] for item in _dispatcher_ids)
    except (KeyError, TypeError) as error:
        raise ValueError(
            f"v0.11.0 missing dispatcher binding: {_profile_id}"
        ) from error
    if len({item.module_name for item in _bound}) != len(_bound):
        raise ValueError(f"v0.11.0 ambiguous dispatcher module: {_profile_id}")
    for _dispatcher_id in _dispatcher_ids:
        _dispatcher_references[_dispatcher_id].add(_profile_id)
    DISPATCHERS_BY_PROFILE_ID[_profile_id] = _bound
if set(_dispatcher_references) != set(_all_dispatchers):
    raise ValueError("v0.11.0 unbound dispatcher profiles exist")
for _dispatcher_id, _profile_ids in _dispatcher_references.items():
    _expected_references = (
        set(SHARED_DISPATCHER_NTDLL_PAIR)
        if _dispatcher_id in SHARED_DISPATCHER_PROFILE_IDS
        else {_profile_id for _profile_id in _profile_ids}
    )
    if (
        _dispatcher_id not in SHARED_DISPATCHER_PROFILE_IDS
        and len(_profile_ids) != 1
    ) or _profile_ids != _expected_references:
        raise ValueError("v0.11.0 unauthorized many-to-one dispatcher binding")
if (
    DISPATCHERS_BY_PROFILE_ID[SHARED_DISPATCHER_NTDLL_PAIR[0]]
    != DISPATCHERS_BY_PROFILE_ID[SHARED_DISPATCHER_NTDLL_PAIR[1]]
    or {
        dispatcher.profile_id
        for dispatcher in DISPATCHERS_BY_PROFILE_ID[
            SHARED_DISPATCHER_NTDLL_PAIR[0]
        ]
    }
    != SHARED_DISPATCHER_PROFILE_IDS
):
    raise ValueError("v0.11.0 shared dispatcher selector/RVA material differs")

GLOBAL_DISPATCHER_REGISTRY_V0110 = ExactDispatcherRegistry(
    tuple(_all_dispatchers.values())
)


class ThreadPoolObjectsGlobalV0110(ThreadPoolObjectsAdaptiveV099):
    """One ordinary exact router over all nine registered build scopes."""

    _version = (0, 11, 0)

    @classmethod
    def get_requirements(cls):
        return [
            item
            for item in super().get_requirements()
            if item.name not in {"candidate-profile", "ram-consensus", "capture-path"}
        ]

    @staticmethod
    def _normalize_system32_path(path):
        if not isinstance(path, str) or not path:
            return None
        normalized = path.replace("/", "\\").rstrip("\x00").lower()
        return normalized or None

    @classmethod
    def _canonical_system32_loader_path(cls, path, module_name: str) -> bool:
        normalized = cls._normalize_system32_path(path)
        module = str(module_name).lower()
        return normalized in {
            f"c:\\windows\\system32\\{module}",
            f"\\systemroot\\system32\\{module}",
            f"\\??\\c:\\windows\\system32\\{module}",
        }

    @classmethod
    def _canonical_system32_vad_path(cls, path, module_name: str) -> bool:
        normalized = cls._normalize_system32_path(path)
        module = str(module_name).lower()
        return normalized == f"\\windows\\system32\\{module}"

    def _wrapper_mapping_record(self, proc, raw_callback, registry):
        """Validates exact, root-anchored loader and VAD wrapper provenance."""

        candidates = []
        try:
            modules = proc.load_order_modules()
        except (
            AttributeError,
            TypeError,
            ValueError,
            exceptions.InvalidAddressException,
        ):
            return False
        for entry in modules:
            try:
                base = int(entry.DllBase)
                size = int(entry.SizeOfImage)
            except (
                AttributeError,
                TypeError,
                ValueError,
                exceptions.InvalidAddressException,
            ):
                return False
            if not (base <= raw_callback < base + size):
                continue
            try:
                name = entry.BaseDllName.get_string().lower()
                full_name = entry.FullDllName.get_string()
            except (
                AttributeError,
                TypeError,
                ValueError,
                exceptions.InvalidAddressException,
            ):
                return False
            if name in registry.module_names:
                candidates.append((base, size, name, full_name))
        if not candidates:
            return None
        if len(candidates) != 1:
            return False
        base, size, name, full_name = candidates[0]
        if size <= 0 or not self._canonical_system32_loader_path(full_name, name):
            return False

        try:
            vads = release.vadinfo.VadInfo.list_vads(proc)
        except (
            AttributeError,
            TypeError,
            ValueError,
            exceptions.InvalidAddressException,
        ):
            return False
        matches = []
        for vad in vads:
            try:
                start = int(vad.get_start())
                end = int(vad.get_end())
            except (
                AttributeError,
                IndexError,
                TypeError,
                ValueError,
                exceptions.InvalidAddressException,
            ):
                continue
            if start != base or end + 1 < base + size:
                continue
            try:
                file_name = vad.get_file_name()
                private = bool(vad.get_private_memory())
                image = int(vad.Subsection.ControlArea.u.Flags.Image)
                control_area = int(vad.Subsection.ControlArea)
            except (
                AttributeError,
                IndexError,
                TypeError,
                ValueError,
                exceptions.InvalidAddressException,
            ):
                return False
            if not self._canonical_system32_vad_path(file_name, name):
                continue
            if private or image != 1:
                continue
            matches.append((name, base, size, control_area))
        return matches[0] if len(matches) == 1 else False

    def _raw_selection_v0110(self, procs):
        return release.ThreadPoolTimers._select_system_ntdll_profile(
            self.context,
            self.config["kernel"],
            procs,
            profiles=GLOBAL_RELEASE_PROFILES_V0110,
        )

    def _processes_v099(self):
        """Retains the v0.9.7 pool-scan route for its exact server identity."""

        source = str(self.config.get("process-source", "scan-fallback"))
        if source not in self.PROCESS_SOURCE_CHOICES:
            raise ValueError(f"Unsupported process-source: {source}")
        active = list(
            pslist.PsList.list_processes(
                context=self.context,
                kernel_module_name=self.config["kernel"],
            )
        )
        active_selection = self._raw_selection_v0110(active) if active else None

        # A damaged active-list walk was the reason the 26100.33822 server
        # profile needed its v0.9.7 process route in the first place.  If the
        # active list cannot prove an identity, consult the authenticated scan
        # only for this exact build/product scope and adopt it only when it
        # proves the special profile.  Other identities retain v0.9.9 rules.
        # A scan may recover an identity that the damaged active list could
        # not expose, but it must never override contradictory evidence from
        # that list.  Strong mismatches and ambiguous matches are terminal
        # fail-closed results rather than scan-fallback cases.
        if (
            active_selection is not None
            and active_selection.profile is None
            and active_selection.reason != "ntdll_identity_unknown"
        ):
            raise ValueError(
                "v0.11.0 active process identity rejects scan fallback: "
                f"{active_selection.reason}"
            )

        special_scanned = None
        if (
            active_selection is None
            or active_selection.reason == "ntdll_identity_unknown"
        ):
            build = release.ThreadPoolTimers._windows_build(
                self.context, self.config["kernel"]
            )
            product_type = release.ThreadPoolTimers._windows_product_type(
                self.context, self.config["kernel"]
            )
            if build == 26100 and product_type == "NtProductServer":
                special_scanned = self._authenticated_scanned_processes()
                special_selection = self._raw_selection_v0110(special_scanned)
                if (
                    special_selection.profile is not None
                    and special_selection.profile.profile_id
                    == NO_PDB_SERVER_PROFILE_ID
                ):
                    self._process_source_v099 = "scanned-v097-exact-router"
                    return special_scanned

        # The promoted no-PDB Server 2025 profile was registered against a
        # pool-scanned process source and a research kernel bridge.  Never
        # silently change that authority merely because the common engine can
        # also see an active-list record.
        if (
            active_selection is not None
            and active_selection.profile is not None
            and active_selection.profile.profile_id == NO_PDB_SERVER_PROFILE_ID
        ):
            scanned = self._authenticated_scanned_processes()
            scanned_selection = self._raw_selection_v0110(scanned)
            if (
                scanned_selection.profile is None
                or scanned_selection.profile.profile_id
                != NO_PDB_SERVER_PROFILE_ID
            ):
                raise ValueError(
                    "v0.11.0 no-PDB server process-source identity mismatch: "
                    f"{scanned_selection.reason}"
                )
            self._process_source_v099 = "scanned-v097-exact-router"
            return scanned

        if source == "active":
            if not active:
                raise ValueError(
                    "The active process list is empty and process-source=active"
                )
            self._process_source_v099 = "active"
            return active
        if source == "scan-fallback" and active:
            self._process_source_v099 = "active"
            return active
        scanned = (
            special_scanned
            if special_scanned is not None
            else self._authenticated_scanned_processes()
        )
        if not scanned:
            raise ValueError(
                "No unique active pool-scanned process has an authenticated "
                "native ntdll mapping"
            )
        self._process_source_v099 = "scanned"
        return scanned

    def _select_system_ntdll_profile(
        self, context, kernel_name: str, procs, profiles=None
    ):
        del profiles
        selection = release.ThreadPoolTimers._select_system_ntdll_profile(
            context,
            kernel_name,
            procs,
            profiles=GLOBAL_RELEASE_PROFILES_V0110,
        )
        if selection.profile is None:
            return selection
        profile_id = selection.profile.profile_id
        previous = getattr(self, "_selected_profile_id_v0110", None)
        if previous is not None and previous != profile_id:
            raise ValueError("v0.11.0 mixed exact profile selections")
        dispatchers = DISPATCHERS_BY_PROFILE_ID.get(profile_id)
        if not dispatchers:
            raise ValueError("v0.11.0 selected ntdll has no dispatcher binding")
        self._selected_profile_id_v0110 = profile_id
        self._adaptive_dispatcher_registry = ExactDispatcherRegistry(dispatchers)
        self._adaptive_dispatcher_witnesses = None
        return selection

    def _exact_shared_image_witnesses(self, registry):
        """Requires two exact shared mappings when a target RSDS is paged out."""

        if self._adaptive_dispatcher_witnesses is not None:
            return self._adaptive_dispatcher_witnesses
        if getattr(self, "_selected_profile_id_v0110", None) is None:
            self._adaptive_dispatcher_witnesses = frozenset()
            return self._adaptive_dispatcher_witnesses

        mappings = defaultdict(set)
        required_modules = set(registry.module_names)
        try:
            if self._selected_profile_id_v0110 == NO_PDB_SERVER_PROFILE_ID:
                processes = self._authenticated_scanned_processes()
            else:
                processes = pslist.PsList.list_processes(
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
                        parsed, reason = self._parse_ntdll_identity(layer, base, size)
                        identity = self._image_identity(parsed)
                        if identity is None:
                            continue
                        normalized = identity.normalized()
                        if reason == "complete":
                            # A readable RSDS record is authoritative.  Never
                            # discard a contradictory GUID/age/name and fall
                            # back to the weaker PE selector.
                            exact = registry.match(name, identity)
                            if exact is None:
                                continue
                            candidates = [exact]
                        else:
                            # PE-only cross-process evidence exists solely for
                            # genuinely unavailable CodeView pages.  Malformed
                            # or ambiguous readable CodeView data is terminal.
                            if reason not in {
                                "debug_directory_unreadable",
                                "codeview_unreadable",
                            } or (
                                normalized.pdb_guid
                                or normalized.pdb_age
                                or normalized.pdb_name
                            ):
                                continue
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
                    KeyError,
                    TypeError,
                    ValueError,
                    exceptions.InvalidAddressException,
                ):
                    continue
        except (
            AttributeError,
            KeyError,
            TypeError,
            ValueError,
            exceptions.InvalidAddressException,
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
        self._adaptive_dispatcher_registry = GLOBAL_DISPATCHER_REGISTRY_V0110
        self._adaptive_dispatcher_v2 = True
        self._adaptive_dispatcher_witnesses = None
        self._selected_profile_id_v0110 = None
        # The inherited adaptive offset guard requires a non-null placeholder.
        # The override above performs the actual exact selection from all eight.
        self._runtime_profile = GLOBAL_RELEASE_PROFILES_V0110[0]
        self._runtime_object_layout = dict(_common_object_layout)

