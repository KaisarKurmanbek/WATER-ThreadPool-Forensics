"""Exact candidate-scoped TP_IO dispatcher profiles for adaptive v0.9.2."""

from __future__ import annotations

import re
from typing import Mapping, Optional

from threadpool_inspector_v09.io_callback_resolution import (
    DispatcherProfile,
    DispatcherProfileError,
    DispatcherRegistry,
    ImageIdentity,
)


SCHEMA = "threadpool-io-wrapper-dispatcher-evidence/v1"
ALLOWED_MODULES = frozenset({"kernel32.dll", "kernelbase.dll"})
_PDB_GUID = re.compile(
    r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$"
)


class ExactDispatcherRegistry(DispatcherRegistry):
    """Adaptive registry that never falls back to a partial PE identity."""

    def match(self, module_name: str, identity: ImageIdentity):
        normalized = identity.normalized()
        if not (
            normalized.pdb_guid
            and normalized.pdb_age > 0
            and normalized.pdb_name
        ):
            return None
        matches = [
            profile
            for profile in self.profiles
            if profile.module_name == module_name.lower()
            and profile.identity.normalized() == normalized
        ]
        return matches[0] if len(matches) == 1 else None


class RejectingDispatcherRegistry(ExactDispatcherRegistry):
    """Preserves wrapper module names while forcing fail-closed resolution."""

    def match(self, module_name: str, identity: ImageIdentity):
        del module_name, identity
        return None


class CrossProcessWitnessRegistry(ExactDispatcherRegistry):
    """Allows partial target headers only when the same shared image has RSDS proof."""

    def __init__(self, profiles, allowed_partial_selectors):
        super().__init__(profiles)
        self._allowed_partial_selectors = frozenset(allowed_partial_selectors)

    def match(self, module_name: str, identity: ImageIdentity):
        exact = super().match(module_name, identity)
        if exact is not None:
            return exact
        normalized = identity.normalized()
        selector = (
            module_name.lower(),
            normalized.machine,
            normalized.pe_timestamp,
            normalized.size_of_image,
        )
        if selector not in self._allowed_partial_selectors:
            return None
        matches = [
            profile
            for profile in self.profiles
            if (
                profile.module_name,
                profile.identity.machine,
                profile.identity.pe_timestamp,
                profile.identity.size_of_image,
            )
            == selector
        ]
        return matches[0] if len(matches) == 1 else None


def _candidate_profile(entry: object) -> DispatcherProfile:
    if not isinstance(entry, Mapping) or set(entry) != {
        "schema",
        "status",
        "module_name",
        "symbol",
        "identity",
        "basep_tp_io_callback_rva",
        "section",
        "sources",
    }:
        raise DispatcherProfileError("invalid adaptive dispatcher profile keys")
    if (
        entry["schema"] != "threadpool-exact-dispatcher-evidence/v1"
        or entry["status"] != "research_only_not_loadable"
        or entry["symbol"] != "BasepTpIoCallback"
    ):
        raise DispatcherProfileError("unsupported exact dispatcher evidence")
    module_name = str(entry["module_name"]).lower()
    if module_name not in ALLOWED_MODULES:
        raise DispatcherProfileError(
            f"unsupported adaptive dispatcher module: {module_name}"
        )
    identity_doc = entry["identity"]
    if not isinstance(identity_doc, Mapping) or set(identity_doc) != {
        "machine",
        "pe_timestamp",
        "size_of_image",
        "pdb_guid",
        "pdb_age",
        "pdb_name",
    }:
        raise DispatcherProfileError("invalid adaptive dispatcher identity keys")
    raw_guid = identity_doc["pdb_guid"]
    if not isinstance(raw_guid, str) or _PDB_GUID.fullmatch(raw_guid) is None:
        raise DispatcherProfileError("adaptive dispatcher PDB GUID is malformed")
    identity = ImageIdentity(**identity_doc).normalized()
    if (
        identity.machine != 0x8664
        or identity.pe_timestamp < 0
        or identity.size_of_image <= 0
        or not identity.pdb_guid
        or identity.pdb_age <= 0
        or identity.pdb_name not in {"kernel32.pdb", "kernelbase.pdb"}
    ):
        raise DispatcherProfileError("adaptive dispatcher identity is incomplete")
    rva = entry["basep_tp_io_callback_rva"]
    if (
        isinstance(rva, bool)
        or not isinstance(rva, int)
        or rva <= 0
        or rva >= identity.size_of_image
    ):
        raise DispatcherProfileError("adaptive dispatcher RVA is outside its image")
    section = entry["section"]
    if (
        not isinstance(section, Mapping)
        or set(section)
        != {"name", "characteristics", "executable", "file_offset"}
        or not isinstance(section["name"], str)
        or not section["name"]
        or isinstance(section["characteristics"], bool)
        or not isinstance(section["characteristics"], int)
        or not section["characteristics"] & 0x20000000
        or section["executable"] is not True
        or not isinstance(section["file_offset"], int)
        or section["file_offset"] < 0
    ):
        raise DispatcherProfileError("adaptive dispatcher lacks exact executable symbol proof")
    sources = entry["sources"]
    if not isinstance(sources, Mapping) or set(sources) != {
        "pe",
        "isf",
        "pdb_identity",
    }:
        raise DispatcherProfileError("adaptive dispatcher sources are malformed")
    for field in ("pe", "isf"):
        record = sources[field]
        if not isinstance(record, Mapping) or not {"path", "size", "sha256"} <= set(record):
            raise DispatcherProfileError(f"adaptive dispatcher {field} source is malformed")
        if not isinstance(record["path"], str) or not record["path"]:
            raise DispatcherProfileError(f"adaptive dispatcher {field} source path is empty")
        if (
            isinstance(record["size"], bool)
            or not isinstance(record["size"], int)
            or record["size"] <= 0
        ):
            raise DispatcherProfileError(f"adaptive dispatcher {field} source size is invalid")
        digest = record["sha256"]
        if not isinstance(digest, str) or len(digest) != 64:
            raise DispatcherProfileError(f"adaptive dispatcher {field} is not SHA-256")
        try:
            int(digest, 16)
        except ValueError as error:
            raise DispatcherProfileError(
                f"adaptive dispatcher {field} is not SHA-256"
            ) from error
    pdb_identity = sources["pdb_identity"]
    expected_pdb_identity = {
        "machine": identity.machine,
        "pdb_guid": identity.pdb_guid,
        "pdb_age": identity.pdb_age,
        "pdb_name": identity.pdb_name,
    }
    if not isinstance(pdb_identity, Mapping):
        raise DispatcherProfileError("adaptive dispatcher PDB source identity mismatch")
    try:
        actual_pdb_identity = {
            "machine": int(pdb_identity.get("machine", -1)),
            "pdb_guid": str(pdb_identity.get("pdb_guid", ""))
            .replace("-", "")
            .upper(),
            "pdb_age": int(pdb_identity.get("pdb_age", -1)),
            "pdb_name": str(pdb_identity.get("pdb_name", "")).lower(),
        }
    except (TypeError, ValueError) as error:
        raise DispatcherProfileError(
            "adaptive dispatcher PDB source identity mismatch"
        ) from error
    if actual_pdb_identity != expected_pdb_identity:
        raise DispatcherProfileError("adaptive dispatcher PDB source identity mismatch")
    profile_id = (
        f"adaptive-{module_name[:-4]}-"
        f"{identity.pdb_guid.replace('-', '')[:8].lower()}"
    )
    return DispatcherProfile(
        profile_id=profile_id,
        module_name=module_name,
        identity=identity,
        basep_tp_io_callback_rva=rva,
    )


def registry_for_candidate(
    candidate: Mapping[str, object],
    legacy_registry: Optional[DispatcherRegistry] = None,
) -> DispatcherRegistry:
    """Builds a v2-only exact registry; v1 may use an explicit legacy registry."""

    schema = candidate.get("schema")
    if schema == "threadpool-profile-candidate/v1":
        if legacy_registry is None:
            raise DispatcherProfileError("candidate v1 has no adaptive dispatcher authority")
        return legacy_registry
    if schema != "threadpool-profile-candidate/v2":
        raise DispatcherProfileError("unsupported adaptive candidate schema")
    document = candidate.get("io_wrapper_dispatcher_evidence")
    if not isinstance(document, Mapping) or set(document) != {"schema", "profiles"}:
        raise DispatcherProfileError(
            "adaptive dispatcher document must contain only schema and profiles"
        )
    if document["schema"] != SCHEMA:
        raise DispatcherProfileError("unsupported adaptive dispatcher schema")
    entries = document["profiles"]
    if not isinstance(entries, list) or not entries:
        raise DispatcherProfileError("adaptive dispatcher profiles must be non-empty")

    profiles = []
    selectors = set()
    for entry in entries:
        profile = _candidate_profile(entry)
        key = (profile.module_name, profile.identity.normalized())
        if key in selectors:
            raise DispatcherProfileError("duplicate adaptive dispatcher identity")
        selectors.add(key)
        profiles.append(profile)
    if {profile.module_name for profile in profiles} != ALLOWED_MODULES:
        raise DispatcherProfileError(
            "candidate v2 must prove both kernel32.dll and kernelbase.dll"
        )
    return ExactDispatcherRegistry(profiles)
