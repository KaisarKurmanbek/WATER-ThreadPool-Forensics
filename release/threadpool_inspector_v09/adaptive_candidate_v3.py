"""Explicit v2 -> v3 adaptive candidate migration for pairing-heap layout.

Candidate v1/v2 left ``_TPP_PH_LINKS.Children`` as the frozen extractor's
implicit ``0x10`` default.  V3 makes that runtime offset a normal exact-PDB
fact.  The migration is intentionally narrow: it accepts a fully validated v2
candidate and the exact ntdll ISF already named by that candidate, and emits a
new hash identity rather than rewriting old evidence in place.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Mapping

from threadpool_inspector_v09.adaptive_promotion import (
    AdaptivePromotionError,
    evaluate_ram_consensus,
    load_research_candidate,
    validate_dump_scope,
)
from threadpool_inspector_v09.adaptive_dispatchers import registry_for_candidate
from threadpool_inspector_v09.adaptive_report import build_ram_consensus_report
from threadpool_inspector_v09.adaptive_runtime import hash_capture
from threadpool_inspector_v09.isf_profile_evidence import (
    IsfEvidenceError,
    _derive_type_path,
    load_isf,
)


SCHEMA = "threadpool-candidate-runtime-layout-migration/v2"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AdaptivePromotionError(message)


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _normalized_guid(value: object) -> str:
    rendered = str(value).replace("-", "").upper()
    _require(
        len(rendered) == 32
        and all(character in "0123456789ABCDEF" for character in rendered),
        "PDB GUID is malformed",
    )
    return rendered


def migrate_candidate_v2_to_v3(candidate_raw: bytes, ntdll_isf: Path) -> dict:
    """Returns a new candidate with exact ``ph_children`` authority."""

    candidate, facts, identity = load_research_candidate(candidate_raw)
    try:
        source_document = json.loads(candidate_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AdaptivePromotionError(
            f"candidate v2 source artifact is not valid JSON: {error}"
        ) from error
    _require(
        isinstance(source_document, Mapping),
        "candidate v2 source artifact must be an object",
    )
    _require(
        candidate.get("schema") == "threadpool-profile-candidate/v2",
        "only a validated candidate v2 can be migrated",
    )
    _require(
        "ph_children" not in facts["layout"],
        "candidate already contains pairing-heap layout authority",
    )

    try:
        document, source = load_isf(Path(ntdll_isf))
    except (IsfEvidenceError, OSError) as error:
        raise AdaptivePromotionError(f"cannot validate exact ntdll ISF: {error}") from error
    evidence = candidate.get("pdb_isf_evidence")
    _require(isinstance(evidence, Mapping), "candidate PDB evidence is missing")
    evidence_source = evidence.get("source")
    _require(
        isinstance(evidence_source, Mapping)
        and evidence_source.get("sha256") == source["sha256"]
        and evidence_source.get("size") == source["size"],
        "candidate is not bound to the supplied exact ntdll ISF",
    )

    try:
        pdb = document["metadata"]["windows"]["pdb"]
    except (KeyError, TypeError) as error:
        raise AdaptivePromotionError("exact ntdll ISF PDB identity is missing") from error
    _require(isinstance(pdb, Mapping), "exact ntdll ISF PDB identity is invalid")
    observed_identity = {
        "machine": int(pdb.get("machine_type", -1)),
        "pdb_guid": _normalized_guid(pdb.get("GUID", "")),
        "pdb_age": int(pdb.get("age", -1)),
        "pdb_name": Path(str(pdb.get("database", "")).replace("\\", "/"))
        .name.lower(),
    }
    expected_identity = {
        "machine": identity.machine,
        "pdb_guid": _normalized_guid(identity.pdb_guid),
        "pdb_age": identity.pdb_age,
        "pdb_name": identity.pdb_name.lower(),
    }
    _require(
        observed_identity == expected_identity,
        "exact ntdll ISF identity differs from the candidate",
    )

    user_types = document.get("user_types")
    _require(isinstance(user_types, Mapping), "exact ntdll ISF types are missing")
    ph_fact = _derive_type_path(user_types, (("_TPP_PH_LINKS", "Children"),))
    _require(ph_fact is not None, "exact ntdll ISF lacks _TPP_PH_LINKS.Children")
    value = ph_fact.get("value")
    _require(
        isinstance(value, int)
        and not isinstance(value, bool)
        and value >= 0
        and value % 8 == 0
        and value < 0x1000,
        "_TPP_PH_LINKS.Children offset is implausible",
    )

    # Preserve every field from the validated source artifact.  The legacy
    # loader intentionally returns a reduced semantic view, which is useful
    # for runtime facts but is not an honest migration base.
    result = copy.deepcopy(dict(source_document))
    result["schema"] = "threadpool-profile-candidate/v3"
    pdb_evidence = result["pdb_isf_evidence"]
    pdb_evidence["facts"]["layout"]["ph_children"] = dict(ph_fact)
    pdb_evidence["derived_values"]["layout"]["ph_children"] = int(value)
    pdb_evidence["coverage"]["derived_fact_count"] = (
        int(pdb_evidence["coverage"]["derived_fact_count"]) + 1
    )
    result["runtime_layout_migration_evidence"] = {
        "schema": SCHEMA,
        "status": "research_only_not_loadable",
        "source_candidate_artifact": {
            "schema": "threadpool-profile-candidate/v2",
            "sha256": _sha256(candidate_raw),
            "size": len(candidate_raw),
        },
        "source_candidate_canonical_projection": {
            "schema": "threadpool-profile-candidate/v2",
            # This second binding is independently reconstructable from the
            # v3 document.  It must not be confused with the byte-exact source
            # artifact, whose whitespace and formatting cannot be recovered.
            "sha256": _sha256(canonical_candidate(source_document)),
            "size": len(canonical_candidate(source_document)),
        },
        "exact_ntdll_isf": dict(source),
        "derived_values": {"layout": {"ph_children": int(value)}},
        "fact": dict(ph_fact),
        "claim_boundary": [
            "replaces_the_frozen_pairing_heap_default_with_exact_PDB_authority",
            "does_not_reinterpret_or_overwrite_candidate_v2",
            "does_not_grant_global_profile_promotion",
            "requires_new_dump_scoped_RAM_consensus_v2",
        ],
    }

    # Re-run the complete v3 validator before the caller persists anything.
    rendered = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
    load_research_candidate_v3(rendered)
    return result


def canonical_candidate(document: Mapping[str, object]) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def _legacy_candidate_v2(candidate: Mapping[str, object]) -> bytes:
    """Returns a validation-only v2 projection without mutating old evidence."""

    projected = copy.deepcopy(dict(candidate))
    _require(
        projected.get("schema") == "threadpool-profile-candidate/v3",
        "candidate schema is not v3",
    )
    migration = projected.pop("runtime_layout_migration_evidence", None)
    _require(
        isinstance(migration, Mapping)
        and set(migration)
        == {
            "schema",
            "status",
            "source_candidate_artifact",
            "source_candidate_canonical_projection",
            "exact_ntdll_isf",
            "derived_values",
            "fact",
            "claim_boundary",
        }
        and migration.get("schema") == SCHEMA
        and migration.get("status") == "research_only_not_loadable"
        and migration.get("claim_boundary")
        == [
            "replaces_the_frozen_pairing_heap_default_with_exact_PDB_authority",
            "does_not_reinterpret_or_overwrite_candidate_v2",
            "does_not_grant_global_profile_promotion",
            "requires_new_dump_scoped_RAM_consensus_v2",
        ],
        "candidate v3 migration evidence is missing",
    )
    pdb = projected.get("pdb_isf_evidence")
    _require(isinstance(pdb, Mapping), "candidate v3 PDB evidence is missing")
    try:
        fact = pdb["facts"]["layout"].pop("ph_children")
        value = pdb["derived_values"]["layout"].pop("ph_children")
        pdb["coverage"]["derived_fact_count"] = (
            int(pdb["coverage"]["derived_fact_count"]) - 1
        )
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise AdaptivePromotionError(
            "candidate v3 pairing-heap PDB fact is malformed"
        ) from error
    _require(
        isinstance(fact, Mapping)
        and isinstance(value, int)
        and not isinstance(value, bool)
        and fact.get("value") == value
        and migration.get("fact") == fact
        and migration.get("derived_values")
        == {"layout": {"ph_children": value}},
        "candidate v3 pairing-heap fact contradicts migration evidence",
    )
    _require(
        fact
        == {
            "value": value,
            "source_kind": "pdb_type_path",
            "derivation": [
                {
                    "type": "_TPP_PH_LINKS",
                    "field": "Children",
                    "offset": value,
                }
            ],
        },
        "candidate v3 pairing-heap derivation is not exact",
    )
    _require(
        migration.get("exact_ntdll_isf") == pdb.get("source"),
        "candidate v3 exact ntdll ISF binding differs",
    )
    source_artifact = migration.get("source_candidate_artifact")
    source_projection = migration.get("source_candidate_canonical_projection")
    projected["schema"] = "threadpool-profile-candidate/v2"
    reconstructed = canonical_candidate(projected)
    _require(
        isinstance(source_artifact, Mapping)
        and set(source_artifact) == {"schema", "sha256", "size"}
        and source_artifact.get("schema") == "threadpool-profile-candidate/v2"
        and isinstance(source_artifact.get("sha256"), str)
        and len(source_artifact["sha256"]) == 64
        and all(character in "0123456789abcdef" for character in source_artifact["sha256"])
        and isinstance(source_artifact.get("size"), int)
        and not isinstance(source_artifact.get("size"), bool)
        and source_artifact["size"] > 0,
        "candidate v3 source-artifact binding is malformed",
    )
    _require(
        isinstance(source_projection, Mapping)
        and set(source_projection) == {"schema", "sha256", "size"}
        and source_projection.get("schema") == "threadpool-profile-candidate/v2"
        and source_projection.get("sha256") == _sha256(reconstructed)
        and source_projection.get("size") == len(reconstructed),
        "candidate v3 source-candidate canonical projection mismatch",
    )
    return reconstructed


def load_research_candidate_v3(candidate_raw: bytes):
    """Validates v3 plus the complete legacy v2 profile contract."""

    try:
        candidate = json.loads(candidate_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AdaptivePromotionError(f"candidate v3 is not valid JSON: {error}") from error
    _require(isinstance(candidate, Mapping), "candidate v3 must be an object")
    legacy_raw = _legacy_candidate_v2(candidate)
    _legacy, facts, identity = load_research_candidate(legacy_raw)
    ph_children = candidate["pdb_isf_evidence"]["derived_values"]["layout"][
        "ph_children"
    ]
    _require(
        isinstance(ph_children, int)
        and not isinstance(ph_children, bool)
        and ph_children >= 0
        and ph_children % 8 == 0
        and ph_children < 0x1000,
        "candidate v3 ph_children is implausible",
    )
    facts["layout"]["ph_children"] = ph_children
    return candidate, facts, identity


def dispatcher_registry_for_candidate_v3(candidate: Mapping[str, object]):
    """Reuses the exact v2 dispatcher contract through an explicit projection."""

    return registry_for_candidate(json.loads(_legacy_candidate_v2(candidate)))


def build_ram_consensus_report_v3(
    candidate_raw: bytes,
    rows,
    *,
    capture_sha256: str,
    capture_size: int,
) -> dict:
    candidate, facts, _identity = load_research_candidate_v3(candidate_raw)
    legacy_raw = _legacy_candidate_v2(candidate)
    report = build_ram_consensus_report(
        legacy_raw,
        rows,
        capture_sha256=capture_sha256,
        capture_size=capture_size,
    )
    report["schema"] = "threadpool-ram-consensus/v2"
    report["candidate_sha256"] = _sha256(candidate_raw)
    timer_heap_objects = sum(
        1
        for process in report["processes"]
        for obj in process["objects"]
        if "TimerHeap" in obj["roots"]
    )
    _require(
        timer_heap_objects > 0,
        "candidate v3 consensus requires an observed TimerHeap traversal",
    )
    report["runtime_layout"] = {
        "ph_children": facts["layout"]["ph_children"],
        "timer_heap_objects": timer_heap_objects,
        "attestation": "exact_pdb_offset_plus_observed_timer_heap_traversal",
    }
    return report


def evaluate_ram_consensus_v3(candidate_raw: bytes, report: Mapping[str, object]) -> dict:
    candidate, facts, _identity = load_research_candidate_v3(candidate_raw)
    _require(isinstance(report, Mapping), "RAM consensus v2 must be an object")
    _require(
        report.get("schema") == "threadpool-ram-consensus/v2",
        "candidate v3 requires RAM consensus v2",
    )
    _require(
        report.get("candidate_sha256") == _sha256(candidate_raw),
        "RAM consensus v2 is bound to another candidate",
    )
    runtime = report.get("runtime_layout")
    _require(
        isinstance(runtime, Mapping)
        and set(runtime) == {"ph_children", "timer_heap_objects", "attestation"}
        and runtime.get("ph_children") == facts["layout"]["ph_children"]
        and runtime.get("attestation")
        == "exact_pdb_offset_plus_observed_timer_heap_traversal",
        "RAM consensus v2 runtime-layout attestation is invalid",
    )
    observed_timer_heap = sum(
        1
        for process in report.get("processes", [])
        if isinstance(process, Mapping)
        for obj in process.get("objects", [])
        if isinstance(obj, Mapping) and "TimerHeap" in obj.get("roots", [])
    )
    _require(
        isinstance(runtime.get("timer_heap_objects"), int)
        and not isinstance(runtime.get("timer_heap_objects"), bool)
        and runtime["timer_heap_objects"] == observed_timer_heap
        and observed_timer_heap > 0,
        "RAM consensus v2 TimerHeap traversal count differs",
    )

    legacy_raw = _legacy_candidate_v2(candidate)
    legacy_report = copy.deepcopy(dict(report))
    legacy_report["schema"] = "threadpool-ram-consensus/v1"
    legacy_report["candidate_sha256"] = _sha256(legacy_raw)
    legacy_report.pop("runtime_layout", None)
    profile = evaluate_ram_consensus(legacy_raw, legacy_report)
    profile["schema_version"] = 3
    profile["layout"]["ph_children"] = facts["layout"]["ph_children"]
    profile["scope"]["candidate_sha256"] = _sha256(candidate_raw)
    profile["ram_consensus"]["runtime_layout"] = dict(runtime)
    return profile


def prepare_runtime_profile_v3(
    candidate_raw: bytes, report: Mapping[str, object], capture_path: Path
) -> dict:
    # Local import avoids a module cycle: the authenticator itself reuses the
    # raw v3 evaluator from this module.  Runtime entrypoints must never accept
    # the unauthenticated report that is valid only as an intermediate stage.
    from threadpool_inspector_v09.tools.authenticate_ram_consensus_v3 import (
        validate_authenticated_v3,
    )

    validate_authenticated_v3(report, candidate_raw)
    profile = evaluate_ram_consensus_v3(candidate_raw, report)
    capture_sha256, capture_size = hash_capture(capture_path)
    validate_dump_scope(
        profile,
        capture_sha256=capture_sha256,
        capture_size=capture_size,
    )
    return profile
