"""Fail-closed distinction between KernelBase-wrapped and native TP_IO callbacks."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Callable, Iterable, Mapping, Optional, Tuple


class DispatcherProfileError(ValueError):
    pass


@dataclasses.dataclass(frozen=True)
class ImageIdentity:
    machine: int
    pe_timestamp: int
    size_of_image: int
    pdb_guid: str
    pdb_age: int
    pdb_name: str

    def normalized(self) -> "ImageIdentity":
        return ImageIdentity(
            machine=int(self.machine),
            pe_timestamp=int(self.pe_timestamp),
            size_of_image=int(self.size_of_image),
            pdb_guid=str(self.pdb_guid).replace("-", "").upper(),
            pdb_age=int(self.pdb_age),
            pdb_name=str(self.pdb_name).lower(),
        )


@dataclasses.dataclass(frozen=True)
class DispatcherProfile:
    profile_id: str
    module_name: str
    identity: ImageIdentity
    basep_tp_io_callback_rva: int


@dataclasses.dataclass(frozen=True)
class IoCallbackResolution:
    callback: int
    context: int
    source: str
    resolution_ok: bool
    reason: str
    dispatcher: int = 0


class DispatcherRegistry:
    def __init__(self, profiles: Iterable[DispatcherProfile]):
        self.profiles = tuple(profiles)
        if not self.profiles:
            raise DispatcherProfileError("dispatcher registry is empty")
        selectors = [
            (profile.module_name, profile.identity.normalized())
            for profile in self.profiles
        ]
        if len(selectors) != len(set(selectors)):
            raise DispatcherProfileError("duplicate wrapper-module identity")

    @classmethod
    def from_path(cls, path: Path) -> "DispatcherRegistry":
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DispatcherProfileError(f"invalid dispatcher registry: {exc}") from exc
        if not isinstance(document, dict) or set(document) != {"schema", "profiles"}:
            raise DispatcherProfileError("registry must contain only schema and profiles")
        if document["schema"] != "threadpool-io-wrapper-dispatchers/v1":
            raise DispatcherProfileError("unsupported dispatcher registry schema")
        if not isinstance(document["profiles"], list):
            raise DispatcherProfileError("profiles must be an array")
        profiles = []
        for entry in document["profiles"]:
            if not isinstance(entry, dict) or set(entry) != {
                "profile_id", "module_name", "identity", "basep_tp_io_callback_rva"
            }:
                raise DispatcherProfileError("invalid dispatcher profile keys")
            identity = entry["identity"]
            if not isinstance(identity, dict) or set(identity) != {
                "machine", "pe_timestamp", "size_of_image", "pdb_guid",
                "pdb_age", "pdb_name"
            }:
                raise DispatcherProfileError("invalid dispatcher identity keys")
            for name in ("machine", "pe_timestamp", "size_of_image", "pdb_age"):
                value = identity[name]
                if isinstance(value, bool) or not isinstance(value, int):
                    raise DispatcherProfileError(
                        f"dispatcher identity {name} must be an integer"
                    )
            for name in ("pdb_guid", "pdb_name"):
                if not isinstance(identity[name], str):
                    raise DispatcherProfileError(
                        f"dispatcher identity {name} must be a string"
                    )
            rva = entry["basep_tp_io_callback_rva"]
            if isinstance(rva, bool) or not isinstance(rva, int) or rva <= 0:
                raise DispatcherProfileError("dispatcher RVA must be positive")
            profiles.append(
                DispatcherProfile(
                    profile_id=str(entry["profile_id"]),
                    module_name=str(entry["module_name"]).lower(),
                    identity=ImageIdentity(**identity).normalized(),
                    basep_tp_io_callback_rva=rva,
                )
            )
        return cls(profiles)

    @property
    def module_names(self):
        return frozenset(profile.module_name for profile in self.profiles)

    def match(
        self, module_name: str, identity: ImageIdentity
    ) -> Optional[DispatcherProfile]:
        normalized = identity.normalized()
        candidates = [
            profile for profile in self.profiles
            if profile.module_name == module_name.lower()
        ]
        if normalized.pdb_guid and normalized.pdb_age and normalized.pdb_name:
            matches = [p for p in candidates if p.identity == normalized]
        else:
            matches = [
                p for p in candidates
                if (
                    p.identity.machine,
                    p.identity.pe_timestamp,
                    p.identity.size_of_image,
                )
                == (
                    normalized.machine,
                    normalized.pe_timestamp,
                    normalized.size_of_image,
                )
            ]
        return matches[0] if len(matches) == 1 else None


def resolve_io_callback(
    *,
    raw_callback: int,
    raw_context: int,
    module_ranges: Iterable[Tuple[int, int, str]],
    registry: DispatcherRegistry,
    identity_for_module: Callable[[int, int], Optional[ImageIdentity]],
    read_u64: Callable[[int], int],
    is_user_pointer: Callable[[int], bool],
    wrapper_callback_offset: int,
    wrapper_context_offset: int,
) -> IoCallbackResolution:
    """Resolves one TP_IO callback without treating every context as a wrapper."""

    containing = [
        (int(start), int(end), str(name))
        for start, end, name in module_ranges
        if int(start) <= raw_callback < int(end)
    ]
    if len(containing) > 1:
        return IoCallbackResolution(0, 0, "Unresolved", False, "ambiguous_callback_module")

    if containing and containing[0][2].lower() in registry.module_names:
        base, end, module_name = containing[0]
        identity = identity_for_module(base, end - base)
        if identity is None:
            return IoCallbackResolution(
                0, 0, "Unresolved", False, "wrapper_module_identity_unreadable"
            )
        profile = registry.match(module_name, identity)
        if profile is None:
            return IoCallbackResolution(
                0, 0, "Unresolved", False, "wrapper_module_identity_unsupported"
            )
        dispatcher = base + profile.basep_tp_io_callback_rva
        if raw_callback == dispatcher:
            try:
                callback = int(read_u64(raw_context + wrapper_callback_offset))
                context = int(read_u64(raw_context + wrapper_context_offset))
            except (ArithmeticError, LookupError, OSError, TypeError, ValueError):
                return IoCallbackResolution(
                    0, 0, "KernelBaseWrapper", False, "wrapper_unreadable", dispatcher
                )
            if not is_user_pointer(callback):
                return IoCallbackResolution(
                    callback,
                    context,
                    "KernelBaseWrapper",
                    False,
                    "wrapper_callback_invalid",
                    dispatcher,
                )
            return IoCallbackResolution(
                callback,
                context,
                "KernelBaseWrapper",
                True,
                (
                    "exact_dispatcher_rsds_identity"
                    if identity.pdb_guid
                    else "exact_dispatcher_pe_identity_fallback"
                ),
                dispatcher,
            )

    if not is_user_pointer(raw_callback):
        return IoCallbackResolution(
            raw_callback, raw_context, "NativeDirect", False, "direct_callback_invalid"
        )
    return IoCallbackResolution(
        raw_callback,
        raw_context,
        "NativeDirect",
        True,
        "raw_callback_is_not_exact_kernelbase_dispatcher",
    )

