"""Deterministic evidence graph for ThreadPool Inspector rows.

The graph represents relationships visible in the memory image.  It does not
invent creator attribution, timestamps, target threads, or callback intent.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from xml.sax.saxutils import escape, quoteattr


def _integer(value: object) -> int:
    if value is None or value == "":
        return 0
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    text = str(value).strip()
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return 0


def _address(value: object) -> str:
    number = _integer(value)
    return f"0x{number:x}" if number else ""


def _text(value: object) -> str:
    return "" if value is None else str(value)


def _value_key(value: object) -> Tuple[str, str]:
    """Provides a total, JSON-oriented ordering for conflicting values."""

    return (
        type(value).__name__,
        json.dumps(value, sort_keys=True, separators=(",", ":"), default=str),
    )


def _empty_value(value: object) -> bool:
    return value is None or value == "" or value == 0


def _merge_attributes(
    current: Mapping[str, object], incoming: Mapping[str, object]
) -> Dict[str, object]:
    """Merges attributes without making the result depend on arrival order.

    The established ``conflict_<name>`` representation is retained.  A third
    distinct non-empty value cannot be represented by that format, so it is
    rejected consistently instead of silently overwriting prior evidence.
    """

    merged = dict(current)
    for key, value in incoming.items():
        if key.startswith("conflict_"):
            raise ValueError("input attributes may not use reserved conflict_ keys")
        if key not in merged:
            merged[key] = value
            continue

        existing = merged[key]
        conflict_key = f"conflict_{key}"
        observed = [existing, value]
        if conflict_key in merged:
            observed.append(merged[conflict_key])

        by_key = {_value_key(item): item for item in observed}
        non_empty = {
            item_key: item
            for item_key, item in by_key.items()
            if not _empty_value(item)
        }
        if len(non_empty) > 2:
            raise ValueError(f"more than two conflicting values for attribute {key}")
        if non_empty:
            ordered = [non_empty[item_key] for item_key in sorted(non_empty)]
        else:
            ordered = [by_key[min(by_key)]]
        merged[key] = ordered[0]
        if len(ordered) == 2:
            merged[conflict_key] = ordered[1]
        else:
            merged.pop(conflict_key, None)
    return merged


@dataclasses.dataclass(frozen=True)
class EvidenceNode:
    node_id: str
    kind: str
    label: str
    attributes: Mapping[str, object]


@dataclasses.dataclass(frozen=True)
class EvidenceEdge:
    source: str
    target: str
    relation: str
    confidence: str
    evidence_fields: Tuple[str, ...]
    attributes: Mapping[str, object]


class EvidenceGraph:
    """Deduplicated nodes and evidence-scoped directed edges."""

    schema = "threadpool-evidence-graph/v1"

    def __init__(self) -> None:
        self._nodes: Dict[str, EvidenceNode] = {}
        self._edges: Dict[Tuple[str, str, str], EvidenceEdge] = {}

    @property
    def nodes(self) -> Tuple[EvidenceNode, ...]:
        return tuple(self._nodes[key] for key in sorted(self._nodes))

    @property
    def edges(self) -> Tuple[EvidenceEdge, ...]:
        return tuple(self._edges[key] for key in sorted(self._edges))

    def add_node(
        self,
        *,
        node_id: str,
        kind: str,
        label: str,
        attributes: Optional[Mapping[str, object]] = None,
    ) -> str:
        if not node_id or not kind:
            raise ValueError("node_id and kind are required")
        incoming = EvidenceNode(node_id, kind, label, dict(attributes or {}))
        current = self._nodes.get(node_id)
        if current is not None and current != incoming:
            if current.kind != incoming.kind:
                raise ValueError(f"node {node_id} has conflicting kinds")
            labels = sorted(
                {current.label, incoming.label},
                key=_value_key,
            )
            merged = _merge_attributes(current.attributes, incoming.attributes)
            if len(labels) == 2 and labels[0] and labels[1]:
                merged = _merge_attributes(
                    merged,
                    {"label": labels[0]},
                )
                merged = _merge_attributes(
                    merged,
                    {"label": labels[1]},
                )
            incoming = EvidenceNode(
                node_id,
                current.kind,
                labels[-1] if not labels[0] else labels[0],
                merged,
            )
        self._nodes[node_id] = incoming
        return node_id

    def add_edge(
        self,
        *,
        source: str,
        target: str,
        relation: str,
        confidence: str,
        evidence_fields: Sequence[str],
        attributes: Optional[Mapping[str, object]] = None,
    ) -> None:
        if source not in self._nodes or target not in self._nodes:
            raise ValueError("edge endpoints must exist")
        if not relation or not evidence_fields:
            raise ValueError("relation and evidence_fields are required")
        key = (source, target, relation)
        incoming = EvidenceEdge(
            source,
            target,
            relation,
            confidence,
            tuple(sorted(set(evidence_fields))),
            dict(attributes or {}),
        )
        current = self._edges.get(key)
        if current is not None:
            merged_evidence = tuple(
                sorted(set(current.evidence_fields) | set(incoming.evidence_fields))
            )
            merged_attributes = _merge_attributes(
                current.attributes, incoming.attributes
            )
            incoming = EvidenceEdge(
                source,
                target,
                relation,
                current.confidence
                if current.confidence == incoming.confidence
                else "Mixed",
                merged_evidence,
                merged_attributes,
            )
        self._edges[key] = incoming

    def to_dict(self) -> Mapping[str, object]:
        return {
            "schema": self.schema,
            "limitations": [
                "snapshot relationships are not a historical timeline",
                "creator attribution is emitted only when directly evidenced",
                "a queued callback has no guaranteed target thread",
                "callback intent is not inferred",
            ],
            "nodes": [dataclasses.asdict(node) for node in self.nodes],
            "edges": [dataclasses.asdict(edge) for edge in self.edges],
        }

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True) + "\n"

    def to_graphml(self) -> str:
        lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
            '  <key id="kind" for="node" attr.name="kind" attr.type="string"/>',
            '  <key id="label" for="node" attr.name="label" attr.type="string"/>',
            '  <key id="node_attributes" for="node" attr.name="attributes" attr.type="string"/>',
            '  <key id="relation" for="edge" attr.name="relation" attr.type="string"/>',
            '  <key id="confidence" for="edge" attr.name="confidence" attr.type="string"/>',
            '  <key id="evidence" for="edge" attr.name="evidence_fields" attr.type="string"/>',
            '  <graph id="ThreadPoolEvidence" edgedefault="directed">',
        ]
        for node in self.nodes:
            attributes = json.dumps(node.attributes, sort_keys=True, separators=(",", ":"))
            lines.extend(
                [
                    f"    <node id={quoteattr(node.node_id)}>",
                    f'      <data key="kind">{escape(node.kind)}</data>',
                    f'      <data key="label">{escape(node.label)}</data>',
                    f'      <data key="node_attributes">{escape(attributes)}</data>',
                    "    </node>",
                ]
            )
        for index, edge in enumerate(self.edges):
            evidence = json.dumps(edge.evidence_fields, separators=(",", ":"))
            lines.extend(
                [
                    f"    <edge id=\"e{index}\" source={quoteattr(edge.source)} target={quoteattr(edge.target)}>",
                    f'      <data key="relation">{escape(edge.relation)}</data>',
                    f'      <data key="confidence">{escape(edge.confidence)}</data>',
                    f'      <data key="evidence">{escape(evidence)}</data>',
                    "    </edge>",
                ]
            )
        lines.extend(["  </graph>", "</graphml>"])
        return "\n".join(lines) + "\n"

    def to_mermaid(self) -> str:
        aliases = {}
        lines = ["flowchart LR"]
        for node in self.nodes:
            digest = hashlib.sha256(node.node_id.encode("utf-8")).hexdigest()[:12]
            alias = "n_" + digest
            aliases[node.node_id] = alias
            label = re.sub(r"[\[\]\"\n\r]", " ", node.label)
            lines.append(f'  {alias}["{label}"]')
        for edge in self.edges:
            relation = re.sub(r"[^A-Za-z0-9_ ./:-]", "", edge.relation)
            lines.append(
                f"  {aliases[edge.source]} -->|{relation}| {aliases[edge.target]}"
            )
        return "\n".join(lines) + "\n"


def _node_id(kind: str, identity: object) -> str:
    return f"{kind}:{identity}"


def graph_from_rows(rows: Iterable[Mapping[str, object]]) -> EvidenceGraph:
    """Builds a graph from ThreadPoolObjects JSON rows.

    Only relationships backed by explicit output fields are represented.
    """

    graph = EvidenceGraph()
    for row in rows:
        pid = _integer(row.get("PID"))
        if pid <= 0:
            continue
        process_name = _text(row.get("Process")) or "unknown"
        process = graph.add_node(
            node_id=_node_id("process", pid),
            kind="Process",
            label=f"{process_name} ({pid})",
            attributes={"pid": pid, "name": process_name, "build": _integer(row.get("Build"))},
        )

        worker_factory_address = _address(row.get("WorkerFactory"))
        pool_address = _address(row.get("Pool"))
        object_address = _address(row.get("Object"))
        callback_address = _address(row.get("Callback"))

        worker_factory = ""
        if worker_factory_address:
            worker_factory = graph.add_node(
                node_id=_node_id("worker_factory", worker_factory_address),
                kind="WorkerFactory",
                label=f"WorkerFactory {worker_factory_address}",
                attributes={"address": worker_factory_address, "handle": _address(row.get("Handle"))},
            )
            graph.add_edge(
                source=process,
                target=worker_factory,
                relation="owns_handle_to",
                confidence=_text(row.get("Confidence")) or "Observed",
                evidence_fields=("PID", "WorkerFactory", "Handle"),
            )

        pool = ""
        if pool_address:
            pool = graph.add_node(
                node_id=_node_id("pool", f"{pid}:{pool_address}"),
                kind="ThreadPool",
                label=f"ThreadPool {pool_address}",
                attributes={"address": pool_address, "pid": pid},
            )
            if worker_factory:
                graph.add_edge(
                    source=worker_factory,
                    target=pool,
                    relation="start_parameter_references",
                    confidence="Structural",
                    evidence_fields=("WorkerFactory", "Pool"),
                )

        pool_object = ""
        if object_address:
            object_type = _text(row.get("ObjectType")) or "Unknown"
            pool_object = graph.add_node(
                node_id=_node_id("thread_pool_object", f"{pid}:{object_address}"),
                kind="ThreadPoolObject",
                label=f"{object_type} {object_address}",
                attributes={
                    "address": object_address,
                    "pid": pid,
                    "object_type": object_type,
                    "provenance": _text(row.get("Provenance")),
                    "type_source": _text(row.get("TypeSource")),
                    "vfuncs": _address(row.get("VFuncs")),
                    "risk_level": _text(row.get("RiskLevel")),
                    "risk_score": _integer(row.get("RiskScore")),
                    "risk_reasons": _text(row.get("RiskReasons")),
                },
            )
            if pool:
                graph.add_edge(
                    source=pool,
                    target=pool_object,
                    relation="references_object",
                    confidence=_text(row.get("Confidence")) or "Observed",
                    evidence_fields=("Pool", "Object", "ObjectPool", "Provenance"),
                    attributes={"provenance": _text(row.get("Provenance"))},
                )

        if callback_address and pool_object:
            callback = graph.add_node(
                node_id=_node_id("callback", f"{pid}:{callback_address}"),
                kind="Callback",
                label=f"Callback {callback_address}",
                attributes={
                    "address": callback_address,
                    "pid": pid,
                    "module": _text(row.get("CallbackModule")),
                    "protection": _text(row.get("CallbackProtection")),
                    "private": _text(row.get("CallbackPrivate")),
                    "file": _text(row.get("CallbackFile")),
                    "dirty": _text(row.get("CallbackDirty")),
                    "bytes": _text(row.get("CallbackBytes")),
                    "page_sha256": _text(row.get("CallbackPageSHA256")),
                },
            )
            graph.add_edge(
                source=pool_object,
                target=callback,
                relation="references_callback",
                confidence=_text(row.get("Confidence")) or "Observed",
                evidence_fields=("Object", "Callback", "CallbackSource"),
            )

        source_pid = _integer(row.get("FileCompletionSourcePID"))
        file_address = _address(row.get("FileObject"))
        file_port_address = _address(row.get("FileCompletionPort"))
        if source_pid > 0 and file_address:
            source_name = _text(row.get("FileCompletionSourceProcess")) or "unknown"
            source_process = graph.add_node(
                node_id=_node_id("process", source_pid),
                kind="Process",
                label=f"{source_name} ({source_pid})",
                attributes={"pid": source_pid, "name": source_name},
            )
            file_object = graph.add_node(
                node_id=_node_id("file_object", file_address),
                kind="FileObject",
                label=f"FileObject {file_address}",
                attributes={
                    "address": file_address,
                    "source_handle": _address(row.get("FileCompletionSourceHandle")),
                    "completion_context": _address(row.get("FileCompletionContext")),
                },
            )
            graph.add_edge(
                source=source_process,
                target=file_object,
                relation="owns_handle_to",
                confidence="Structural",
                evidence_fields=("FileCompletionSourcePID", "FileObject", "FileCompletionSourceHandle"),
            )
            if file_port_address:
                port = graph.add_node(
                    node_id=_node_id("io_completion_port", file_port_address),
                    kind="IoCompletionPort",
                    label=f"IoCompletionPort {file_port_address}",
                    attributes={"address": file_port_address},
                )
                graph.add_edge(
                    source=file_object,
                    target=port,
                    relation="completion_context_references",
                    confidence="Structural",
                    evidence_fields=("FileObject", "FileCompletionContext", "FileCompletionPort"),
                )
                if pool_object:
                    graph.add_edge(
                        source=port,
                        target=pool_object,
                        relation="completion_key_references",
                        confidence="Validated",
                        evidence_fields=("FileCompletionPort", "FileCompletionKey", "Object"),
                    )

        iocp_port_address = _address(row.get("IocpPort"))
        iocp_packet_address = _address(row.get("IocpPacket"))
        if iocp_port_address and iocp_packet_address:
            port = graph.add_node(
                node_id=_node_id("io_completion_port", iocp_port_address),
                kind="IoCompletionPort",
                label=f"IoCompletionPort {iocp_port_address}",
                attributes={
                    "address": iocp_port_address,
                    "target_handle": _address(row.get("IocpPortHandle")),
                },
            )
            packet = graph.add_node(
                node_id=_node_id("iocp_packet", iocp_packet_address),
                kind="IoCompletionPacket",
                label=f"IOCP packet {iocp_packet_address}",
                attributes={
                    "address": iocp_packet_address,
                    "packet_type": _integer(row.get("IocpPacketType")),
                    "key_context": _address(row.get("IocpKeyContext")),
                    "apc_context": _address(row.get("IocpApcContext")),
                    "io_status": _address(row.get("IocpIoStatus")),
                },
            )
            graph.add_edge(
                source=port,
                target=packet,
                relation="queue_contains",
                confidence="Validated",
                evidence_fields=("IocpPort", "IocpPacket"),
            )
            if pool_object:
                graph.add_edge(
                    source=packet,
                    target=pool_object,
                    relation="key_context_references",
                    confidence="Validated",
                    evidence_fields=("IocpPacket", "IocpKeyContext", "Object"),
                )

        wait_packet_address = _address(row.get("CompletionPacketBody")) or _address(
            row.get("WaitPacket")
        )
        if wait_packet_address and pool_object:
            packet = graph.add_node(
                node_id=_node_id("wait_completion_packet", wait_packet_address),
                kind="WaitCompletionPacket",
                label=f"Wait packet {wait_packet_address}",
                attributes={
                    "address": wait_packet_address,
                    "key_context": _address(row.get("CompletionKeyContext")),
                    "direct_relation": _text(row.get("CompletionDirectRelation")),
                },
            )
            graph.add_edge(
                source=packet,
                target=pool_object,
                relation="key_context_references",
                confidence="Validated",
                evidence_fields=("CompletionPacketBody", "CompletionKeyContext", "Object"),
            )

    return graph
