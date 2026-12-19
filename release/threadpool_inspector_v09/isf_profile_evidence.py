"""Fail-closed Thread Pool profile facts extracted from a Volatility ISF.

Microsoft public ``ntdll.pdb`` files sometimes contain private Thread Pool
types and sometimes expose only global symbols.  This module deliberately
supports both cases: every emitted value carries its exact PDB type/symbol
derivation, while absent facts remain unresolved.  Nothing in this module
promotes a candidate to a loadable profile.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import json
import lzma
from pathlib import Path
from typing import Dict, Iterable, Mapping, Optional, Sequence, Tuple

from threadpool_inspector_v09.ntdll_identity import NtdllFileIdentity


MAX_ISF_FILE_SIZE = 128 * 1024 * 1024
MAX_ISF_JSON_SIZE = 256 * 1024 * 1024

VFUNC_SYMBOLS = {
    "Work": "TppWorkpCleanupGroupMemberVFuncs",
    "Timer": "TppTimerpCleanupGroupMemberVFuncs",
    "Wait": "TppWaitpCleanupGroupMemberVFuncs",
    "Io": "TppIopCleanupGroupMemberVFuncs",
}

# Each term is (type name, field name).  Multiple terms are added to derive a
# nested field offset.  These paths describe semantics, not a build-specific
# numeric constant.
LAYOUT_PATHS: Mapping[str, Tuple[Tuple[str, str], ...]] = {
    "pool_links": (("_TP_POOL", "PoolLinks"),),
    "pool_absolute_window_start_root": (
        ("_TP_POOL", "TimerQueue"),
        ("_TPP_TIMER_QUEUE", "AbsoluteQueue"),
        ("_TPP_TIMER_SUBQUEUE", "WindowStart"),
    ),
    "pool_relative_window_start_root": (
        ("_TP_POOL", "TimerQueue"),
        ("_TPP_TIMER_QUEUE", "RelativeQueue"),
        ("_TPP_TIMER_SUBQUEUE", "WindowStart"),
    ),
    "timer_window_start_links": (("_TP_TIMER", "WindowStartLinks"),),
    "timer_callback": (
        ("_TP_TIMER", "Work"),
        ("_TP_WORK", "CleanupGroupMember"),
        ("_TPP_CLEANUP_GROUP_MEMBER", "Callback"),
    ),
    "timer_context": (
        ("_TP_TIMER", "Work"),
        ("_TP_WORK", "CleanupGroupMember"),
        ("_TPP_CLEANUP_GROUP_MEMBER", "Context"),
    ),
    "timer_pool": (
        ("_TP_TIMER", "Work"),
        ("_TP_WORK", "CleanupGroupMember"),
        ("_TPP_CLEANUP_GROUP_MEMBER", "Pool"),
    ),
    "timer_due_time": (("_TP_TIMER", "DueTime"),),
    "timer_window": (("_TP_TIMER", "Window"),),
    "timer_period": (("_TP_TIMER", "Period"),),
    "timer_state_bytes": (("_TP_TIMER", "Inserted"),),
}

OBJECT_LAYOUT_PATHS: Mapping[str, Tuple[Tuple[str, str], ...]] = {
    "pool_object_list": (("_TP_POOL", "PoolObjectList"),),
    "pool_task_queues": (("_TP_POOL", "TaskQueue"),),
    "pool_completion_port_handle": (("_TP_POOL", "CompletionPort"),),
    "object_vfuncs": (("_TPP_CLEANUP_GROUP_MEMBER", "VFuncs"),),
    "object_callback": (("_TPP_CLEANUP_GROUP_MEMBER", "Callback"),),
    "object_context": (("_TPP_CLEANUP_GROUP_MEMBER", "Context"),),
    "object_pool": (("_TPP_CLEANUP_GROUP_MEMBER", "Pool"),),
    "object_pool_links": (("_TPP_CLEANUP_GROUP_MEMBER", "PoolObjectLinks"),),
    "wait_handle": (("_TP_WAIT", "Handle"),),
    "wait_packet": (("_TP_WAIT", "WaitPkt"),),
    "wait_direct": (("_TP_WAIT", "Direct"),),
    "io_file_handle": (("_TP_IO", "File"),),
    "io_direct": (("_TP_IO", "Direct"),),
    "work_task_list": (
        ("_TP_WORK", "Task"),
        ("_TP_TASK", "ListEntry"),
    ),
}

# These fields are intentionally not guessed from similarly named public
# structures.  WorkerFactoryBasicInformation, the opaque wait-completion
# packet body, and the ntdll I/O wrapper require another proof source.
NON_PDB_LAYOUT_FIELDS = (
    "worker_factory_start_routine",
    "worker_factory_start_parameter",
)
NON_PDB_OBJECT_LAYOUT_FIELDS = (
    "wait_completion_key_context",
    "wait_completion_apc_context",
    "io_wrapper_callback",
    "io_wrapper_context",
)


class IsfEvidenceError(ValueError):
    """Malformed, excessive, or identity-mismatched ISF evidence."""


def _read_bounded(path: Path) -> bytes:
    size = path.stat().st_size
    if size > MAX_ISF_FILE_SIZE:
        raise IsfEvidenceError("ISF file exceeds the bounded input limit")
    suffix = path.suffix.lower()
    opener = {
        ".xz": lzma.open,
        ".gz": gzip.open,
        ".bz2": bz2.open,
    }.get(suffix, open)
    try:
        with opener(path, "rb") as source:
            data = source.read(MAX_ISF_JSON_SIZE + 1)
    except (OSError, EOFError, lzma.LZMAError) as exc:
        raise IsfEvidenceError(f"cannot read ISF: {exc}") from exc
    if len(data) > MAX_ISF_JSON_SIZE:
        raise IsfEvidenceError("decompressed ISF exceeds the bounded JSON limit")
    return data


def load_isf(path: Path) -> Tuple[Mapping[str, object], Mapping[str, object]]:
    """Loads a bounded JSON ISF and returns it plus source hash metadata."""

    if path.stat().st_size > MAX_ISF_FILE_SIZE:
        raise IsfEvidenceError("ISF file exceeds the bounded input limit")
    raw_file = path.read_bytes()
    decoded = _read_bounded(path)
    try:
        document = json.loads(decoded.decode("latin-1"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IsfEvidenceError(f"invalid ISF JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise IsfEvidenceError("ISF root must be an object")
    for key in ("metadata", "symbols", "user_types"):
        if not isinstance(document.get(key), dict):
            raise IsfEvidenceError(f"ISF {key} must be an object")
    return document, {
        "size": len(raw_file),
        "sha256": hashlib.sha256(raw_file).hexdigest(),
        "json_size": len(decoded),
    }


def _normalize_guid(value: object) -> str:
    rendered = str(value).replace("-", "").upper()
    if len(rendered) != 32 or any(char not in "0123456789ABCDEF" for char in rendered):
        raise IsfEvidenceError("ISF PDB GUID is malformed")
    return rendered


def _pdb_metadata(document: Mapping[str, object]) -> Mapping[str, object]:
    try:
        pdb = document["metadata"]["windows"]["pdb"]  # type: ignore[index]
    except (KeyError, TypeError) as exc:
        raise IsfEvidenceError("ISF PDB metadata is missing") from exc
    if not isinstance(pdb, dict):
        raise IsfEvidenceError("ISF PDB metadata must be an object")
    required = ("GUID", "age", "database", "machine_type")
    if any(key not in pdb for key in required):
        raise IsfEvidenceError("ISF PDB metadata is incomplete")
    return pdb


def _verify_identity(
    document: Mapping[str, object], identity: NtdllFileIdentity
) -> Mapping[str, object]:
    pdb = _pdb_metadata(document)
    observed = {
        "machine": int(pdb["machine_type"]),
        "pdb_guid": _normalize_guid(pdb["GUID"]),
        "pdb_age": int(pdb["age"]),
        "pdb_name": Path(str(pdb["database"]).replace("\\", "/")).name.lower(),
    }
    expected = {
        "machine": identity.machine,
        "pdb_guid": identity.pdb_guid.replace("-", "").upper(),
        "pdb_age": identity.pdb_age,
        "pdb_name": identity.pdb_name.lower(),
    }
    if observed != expected:
        raise IsfEvidenceError(
            f"ISF/PE identity mismatch: expected={expected!r}, observed={observed!r}"
        )
    return observed


def _derive_type_path(
    user_types: Mapping[str, object],
    terms: Sequence[Tuple[str, str]],
) -> Optional[Mapping[str, object]]:
    value = 0
    proof = []
    for type_name, field_name in terms:
        type_document = user_types.get(type_name)
        if not isinstance(type_document, dict):
            return None
        fields = type_document.get("fields")
        if not isinstance(fields, dict):
            return None
        field = fields.get(field_name)
        if not isinstance(field, dict):
            return None
        offset = field.get("offset")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise IsfEvidenceError(
                f"invalid field offset for {type_name}.{field_name}"
            )
        value += offset
        proof.append(
            {
                "type": type_name,
                "field": field_name,
                "offset": offset,
            }
        )
    return {
        "value": value,
        "source_kind": "pdb_type_path",
        "derivation": proof,
    }


def _derive_paths(
    user_types: Mapping[str, object],
    paths: Mapping[str, Sequence[Tuple[str, str]]],
) -> Tuple[Dict[str, object], Tuple[str, ...]]:
    facts: Dict[str, object] = {}
    unresolved = []
    for field_name, terms in paths.items():
        fact = _derive_type_path(user_types, terms)
        if fact is None:
            unresolved.append(field_name)
        else:
            facts[field_name] = fact
    return facts, tuple(sorted(unresolved))


def _derive_vfuncs(
    symbols: Mapping[str, object],
) -> Tuple[Dict[str, object], Tuple[str, ...]]:
    facts: Dict[str, object] = {}
    unresolved = []
    for object_type, symbol_name in VFUNC_SYMBOLS.items():
        symbol = symbols.get(symbol_name)
        address = symbol.get("address") if isinstance(symbol, dict) else None
        if isinstance(address, bool) or not isinstance(address, int) or address <= 0:
            unresolved.append(object_type)
            continue
        facts[object_type] = {
            "value": address,
            "source_kind": "pdb_global_symbol",
            "symbol": symbol_name,
        }
    return facts, tuple(sorted(unresolved))


def _values(facts: Mapping[str, object]) -> Mapping[str, int]:
    return {
        name: int(fact["value"])
        for name, fact in facts.items()
        if isinstance(fact, dict) and isinstance(fact.get("value"), int)
    }


def extract_isf_profile_evidence(
    path: Path,
    identity: NtdllFileIdentity,
) -> Mapping[str, object]:
    """Extracts exact PDB facts and an explicit unresolved-field ledger."""

    document, source = load_isf(path)
    pdb_identity = _verify_identity(document, identity)
    user_types = document["user_types"]
    symbols = document["symbols"]
    assert isinstance(user_types, dict)
    assert isinstance(symbols, dict)

    layout_facts, unresolved_layout = _derive_paths(user_types, LAYOUT_PATHS)
    object_facts, unresolved_object = _derive_paths(
        user_types, OBJECT_LAYOUT_PATHS
    )
    vfunc_facts, unresolved_vfuncs = _derive_vfuncs(symbols)
    vfunc_values = _values(vfunc_facts)
    vfunc_deltas: Dict[str, object] = {}
    if "Timer" in vfunc_values:
        timer = vfunc_values["Timer"]
        for object_type, value in sorted(vfunc_values.items()):
            vfunc_deltas[object_type] = {
                "value": value - timer,
                "source_kind": "derived_pdb_symbol_delta",
                "base_symbol": VFUNC_SYMBOLS["Timer"],
                "target_symbol": VFUNC_SYMBOLS[object_type],
            }

    unresolved = {
        "layout": sorted(set(unresolved_layout) | set(NON_PDB_LAYOUT_FIELDS)),
        "object_layout": sorted(
            set(unresolved_object) | set(NON_PDB_OBJECT_LAYOUT_FIELDS)
        ),
        "vfunc_rvas": list(unresolved_vfuncs),
        "vfunc_deltas": sorted(set(VFUNC_SYMBOLS) - set(vfunc_deltas)),
    }
    derived_count = (
        len(layout_facts)
        + len(object_facts)
        + len(vfunc_facts)
        + len(vfunc_deltas)
    )
    unresolved_count = sum(len(items) for items in unresolved.values())

    return {
        "schema": "threadpool-isf-profile-evidence/v1",
        "status": "research_only_not_loadable",
        "source": dict(source),
        "pdb_identity": dict(pdb_identity),
        "inventory": {
            "symbol_count": len(symbols),
            "user_type_count": len(user_types),
            "threadpool_type_count": sum(
                1
                for name in user_types
                if str(name).startswith(("_TP_", "_TPP_"))
            ),
        },
        "facts": {
            "layout": layout_facts,
            "object_layout": object_facts,
            "vfunc_rvas": vfunc_facts,
            "vfunc_deltas": vfunc_deltas,
        },
        "derived_values": {
            "layout": _values(layout_facts),
            "object_layout": _values(object_facts),
            "vfunc_rvas": vfunc_values,
            "vfunc_deltas": _values(vfunc_deltas),
        },
        "coverage": {
            "derived_fact_count": derived_count,
            "unresolved_fact_count": unresolved_count,
        },
        "unresolved": unresolved,
        "promotion_requirements": [
            "resolve every non-PDB field with semantic disassembly or an authenticated structure definition",
            "confirm all derived offsets with independent non-circular RAM observations",
            "pass controlled positive and benign full-distribution images",
            "pass stable/develop output parity",
            "bind the exact PE, PDB/ISF, dumps, outputs, and tool hashes in a release manifest",
        ],
    }


def enrich_research_candidate(
    candidate: Mapping[str, object], evidence: Mapping[str, object]
) -> Mapping[str, object]:
    """Attaches evidence without creating a registry-loadable profile."""

    result = dict(candidate)
    result["pdb_isf_evidence"] = evidence
    requirements = list(result.get("unresolved_requirements", []))
    requirements = [
        item
        for item in requirements
        if item not in {
            "derive layout offsets from symbols/disassembly",
            "derive Work/Timer/Wait/Io VFuncs identities",
        }
    ]
    unresolved = evidence.get("unresolved", {})
    if isinstance(unresolved, dict):
        for section in ("layout", "object_layout", "vfunc_rvas", "vfunc_deltas"):
            fields = unresolved.get(section, [])
            if fields:
                requirements.append(
                    f"resolve {section} fields: {', '.join(str(item) for item in fields)}"
                )
    result["unresolved_requirements"] = requirements
    result["status"] = "research_only_not_loadable"
    return result
