"""Exact, research-only TP_IO dispatcher evidence for a cross-build probe."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Mapping

from threadpool_inspector_v09.cross_build_ram_probe_evidence import (
    HYPOTHESIS_SCHEMA,
    HYPOTHESIS_STATUS,
    load_cross_build_probe_profile,
)
from threadpool_inspector_v09.cross_build_probe_contract import read_stable_regular
from threadpool_inspector_v09.io_callback_resolution import (
    DispatcherProfile,
    ImageIdentity,
)
from threadpool_inspector_v09.ntdll_identity import MAX_PE_SIZE, parse_ntdll_bytes
from threadpool_inspector_v09.semantic_profile_evidence import _dispatcher_section


SCHEMA = "threadpool-cross-build-live-dispatcher/v1"
STATUS = "RESEARCH_CROSS_BUILD_LIVE_DISPATCHER_NOT_PROFILE_AUTHORITY"


class CrossBuildDispatcherEvidenceError(ValueError):
    pass


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CrossBuildDispatcherEvidenceError(message)


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _document(raw: bytes, label: str) -> Mapping[str, object]:
    try:
        value = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CrossBuildDispatcherEvidenceError(f"{label} is not JSON") from error
    _require(isinstance(value, Mapping), f"{label} is not an object")
    return value


def _identity_record(identity) -> dict:
    return {
        "machine": int(identity.machine),
        "pe_timestamp": int(identity.pe_timestamp),
        "size_of_image": int(identity.size_of_image),
        "pdb_guid": str(identity.pdb_guid),
        "pdb_age": int(identity.pdb_age),
        "pdb_name": str(identity.pdb_name),
    }


def build_cross_build_dispatcher_evidence(
    *, hypothesis_raw: bytes, profile_raw: bytes, dispatcher_pe: Path
) -> dict:
    hypothesis = _document(hypothesis_raw, "hypothesis")
    _require(
        hypothesis.get("schema") == HYPOTHESIS_SCHEMA
        and hypothesis.get("status") == HYPOTHESIS_STATUS,
        "hypothesis grants authority or has another schema",
    )
    profile = load_cross_build_probe_profile(profile_raw, hypothesis_raw)
    live = hypothesis.get("live_consensus")
    _require(isinstance(live, Mapping), "live consensus is missing")
    dispatcher = live.get("io_wrapper_dispatcher")
    observations = live.get("observations")
    _require(isinstance(dispatcher, Mapping), "dispatcher consensus is missing")
    _require(
        isinstance(observations, list) and len(observations) >= 2,
        "two dispatcher observations are required",
    )
    observation_hashes = [str(item.get("sha256", "")) for item in observations]
    observation_pids = [int(item.get("pid", 0)) for item in observations]
    _require(
        len(set(observation_hashes)) == len(observation_hashes)
        and all(len(value) == 64 for value in observation_hashes),
        "dispatcher observation hashes are invalid",
    )
    _require(
        len(set(observation_pids)) == len(observation_pids)
        and all(value > 0 for value in observation_pids),
        "dispatcher observation PIDs are invalid",
    )

    pe_path = Path(dispatcher_pe)
    pe_raw = read_stable_regular(
        pe_path, "dispatcher PE", max_bytes=MAX_PE_SIZE
    )
    identity = parse_ntdll_bytes(pe_raw)
    module_name = str(dispatcher.get("module_name", "")).lower()
    _require(module_name in {"kernel32.dll", "kernelbase.dll"}, "dispatcher module is unsupported")
    _require(identity.pdb_name == module_name[:-4] + ".pdb", "dispatcher PDB name differs")
    _require(identity.file_sha256 == dispatcher.get("file_sha256"), "dispatcher PE hash differs")
    _require(identity.file_size == int(dispatcher.get("file_size", 0)), "dispatcher PE size differs")
    _require(identity.size_of_image == int(dispatcher.get("mapped_size", 0)), "dispatcher image size differs")
    rva = int(dispatcher.get("callback_rva", 0))
    _require(0 < rva < identity.size_of_image, "dispatcher RVA is invalid")
    section = dict(_dispatcher_section(pe_raw, rva, identity.size_of_image))
    _require(section.get("executable") is True, "dispatcher section is not executable")
    return {
        "schema": SCHEMA,
        "status": STATUS,
        "claim_boundary": [
            "two_live_CreateThreadpoolIo_observations",
            "exact_explicit_PE_and_RSDS_required",
            "shared_ControlArea_runtime_witness_required",
            "not_symbol_or_profile_authority",
            "does_not_grant_os_compatibility",
        ],
        "hypothesis_sha256": _sha(hypothesis_raw),
        "probe_profile_sha256": _sha(profile_raw),
        "probe_profile_id": profile["profile_id"],
        "module_name": module_name,
        "identity": _identity_record(identity),
        "dispatcher_rva": rva,
        "section": section,
        "behavioral_proof": {
            "observation_count": len(observations),
            "observation_sha256": observation_hashes,
            "fixture_pid": observation_pids,
            "consensus_field": "CreateThreadpoolIo TP_IO stored callback",
        },
        "source_pe": {
            "size": len(pe_raw),
            "sha256": _sha(pe_raw),
        },
    }


def load_cross_build_dispatcher_profile(
    *, evidence_raw: bytes, hypothesis_raw: bytes, profile_raw: bytes, dispatcher_pe: Path
) -> tuple[Mapping[str, object], DispatcherProfile]:
    evidence = _document(evidence_raw, "dispatcher evidence")
    expected = build_cross_build_dispatcher_evidence(
        hypothesis_raw=hypothesis_raw,
        profile_raw=profile_raw,
        dispatcher_pe=dispatcher_pe,
    )
    _require(evidence == expected, "dispatcher evidence differs from its bound inputs")
    identity = ImageIdentity(**evidence["identity"]).normalized()
    return evidence, DispatcherProfile(
        profile_id=(
            f"cross-build-live-{str(evidence['module_name'])[:-4]}-"
            f"{identity.pdb_guid[:8].lower()}"
        ),
        module_name=str(evidence["module_name"]),
        identity=identity,
        basep_tp_io_callback_rva=int(evidence["dispatcher_rva"]),
    )


def canonical_json(document: object) -> bytes:
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()
