"""Exact-identity dispatcher evidence from repeated live TP_IO behavior."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Mapping, Tuple

from threadpool_inspector_v09.io_callback_resolution import (
    DispatcherProfile,
    ImageIdentity,
)
from threadpool_inspector_v09.no_pdb_profile_evidence import (
    load_no_pdb_runtime_facts,
)
from threadpool_inspector_v09.ntdll_identity import parse_ntdll_file
from threadpool_inspector_v09.semantic_profile_evidence import _dispatcher_section


SCHEMA = "threadpool-live-behavioral-dispatcher/v1"
STATUS = "RESEARCH_LIVE_BEHAVIORAL_DISPATCHER_PASS_NOT_SYMBOL_AUTHORITY"


class LiveDispatcherEvidenceError(ValueError):
    pass


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise LiveDispatcherEvidenceError(message)


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _identity_record(identity) -> dict:
    return {
        "machine": int(identity.machine),
        "pe_timestamp": int(identity.pe_timestamp),
        "size_of_image": int(identity.size_of_image),
        "pdb_guid": str(identity.pdb_guid),
        "pdb_age": int(identity.pdb_age),
        "pdb_name": str(identity.pdb_name),
    }


def build_live_dispatcher_evidence(
    *, no_pdb_evidence: Path, dispatcher_pe: Path
) -> dict:
    no_pdb_raw = Path(no_pdb_evidence).read_bytes()
    document, _facts, _ntdll_identity = load_no_pdb_runtime_facts(no_pdb_raw)
    live = document["live_vfunc_consensus"]
    dispatcher = live["io_wrapper_dispatcher"]
    observations = live["observations"]
    _require(isinstance(observations, list) and len(observations) >= 2, "dispatcher requires two live observations")
    pe_path = Path(dispatcher_pe)
    pe_raw = pe_path.read_bytes()
    identity = parse_ntdll_file(pe_path)
    module_name = str(dispatcher["module_name"]).lower()
    _require(module_name in {"kernel32.dll", "kernelbase.dll"}, "unsupported dispatcher module")
    _require(identity.pdb_name == module_name[:-4] + ".pdb", "dispatcher PE PDB name mismatch")
    _require(identity.file_sha256 == dispatcher["file_sha256"], "dispatcher PE SHA-256 drift")
    _require(identity.file_size == int(dispatcher["file_size"]), "dispatcher PE size drift")
    _require(identity.size_of_image == int(dispatcher["mapped_size"]), "dispatcher image size drift")
    rva = int(dispatcher["callback_rva"])
    section = dict(_dispatcher_section(pe_raw, rva, identity.size_of_image))
    return {
        "schema": SCHEMA,
        "status": STATUS,
        "claim_boundary": [
            "repeated live CreateThreadpoolIo stored-callback behavior",
            "exact PE and RSDS identity match required at runtime",
            "does_not_claim_a_public_PDB_or_exported_symbol",
            "not_profile_promotion_authority",
        ],
        "module_name": module_name,
        "identity": _identity_record(identity),
        "dispatcher_rva": rva,
        "section": section,
        "behavioral_proof": {
            "source_no_pdb_evidence_sha256": _sha256(no_pdb_raw),
            "observation_count": len(observations),
            "observation_sha256": [str(item["sha256"]) for item in observations],
            "fixture_pid": [int(item["fixture_pid"]) for item in observations],
            "consensus_field": "CreateThreadpoolIo TP_IO stored callback",
        },
        "source_pe": {
            "path": str(pe_path),
            "size": len(pe_raw),
            "sha256": _sha256(pe_raw),
        },
    }


def load_live_dispatcher_profile(raw: bytes) -> Tuple[Mapping[str, Any], DispatcherProfile]:
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise LiveDispatcherEvidenceError(f"invalid dispatcher evidence JSON: {error}") from error
    _require(isinstance(document, Mapping), "dispatcher evidence must be an object")
    _require(
        set(document)
        == {
            "schema",
            "status",
            "claim_boundary",
            "module_name",
            "identity",
            "dispatcher_rva",
            "section",
            "behavioral_proof",
            "source_pe",
        },
        "dispatcher evidence keys are incomplete or unexpected",
    )
    _require(document["schema"] == SCHEMA and document["status"] == STATUS, "unsupported dispatcher evidence")
    module_name = str(document["module_name"]).lower()
    _require(module_name in {"kernel32.dll", "kernelbase.dll"}, "unsupported dispatcher module")
    identity_doc = document["identity"]
    _require(isinstance(identity_doc, Mapping), "dispatcher identity is missing")
    _require(
        set(identity_doc)
        == {"machine", "pe_timestamp", "size_of_image", "pdb_guid", "pdb_age", "pdb_name"},
        "dispatcher identity keys are invalid",
    )
    identity = ImageIdentity(**identity_doc).normalized()
    _require(
        identity.machine == 0x8664
        and identity.size_of_image > 0
        and identity.pdb_age > 0
        and identity.pdb_name == module_name[:-4] + ".pdb",
        "dispatcher identity is incomplete",
    )
    rva = document["dispatcher_rva"]
    _require(isinstance(rva, int) and not isinstance(rva, bool) and 0 < rva < identity.size_of_image, "dispatcher RVA is invalid")
    section = document["section"]
    _require(
        isinstance(section, Mapping)
        and section.get("executable") is True
        and isinstance(section.get("characteristics"), int)
        and int(section["characteristics"]) & 0x20000000,
        "dispatcher section is not executable",
    )
    proof = document["behavioral_proof"]
    _require(isinstance(proof, Mapping) and int(proof.get("observation_count", 0)) >= 2, "dispatcher behavioral consensus is insufficient")
    hashes = proof.get("observation_sha256")
    pids = proof.get("fixture_pid")
    _require(isinstance(hashes, list) and len(hashes) == proof["observation_count"] and len(set(hashes)) == len(hashes), "dispatcher observation hashes are invalid")
    _require(isinstance(pids, list) and len(pids) == proof["observation_count"] and len(set(pids)) == len(pids), "dispatcher observation PIDs are invalid")
    source = document["source_pe"]
    _require(
        isinstance(source, Mapping)
        and isinstance(source.get("sha256"), str)
        and len(source["sha256"]) == 64
        and int(source.get("size", 0)) > 0,
        "dispatcher PE source is invalid",
    )
    profile = DispatcherProfile(
        profile_id=f"live-{module_name[:-4]}-{identity.pdb_guid[:8].lower()}",
        module_name=module_name,
        identity=identity,
        basep_tp_io_callback_rva=int(rva),
    )
    return document, profile
