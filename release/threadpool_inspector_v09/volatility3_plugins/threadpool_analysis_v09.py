"""Explainable graph and integrity views for ThreadPool Inspector v0.9."""

from __future__ import annotations

import json
from typing import Iterable, Mapping

from volatility3.framework import renderers
from volatility3.framework.renderers import format_hints

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.callback_flow import (
    analyze_callback,
    entry_transfer_target,
)
from threadpool_inspector_v09.evidence_graph import graph_from_rows
from threadpool_inspector_v09.integrity import inspect_row
from threadpool_inspector_v09.row_adapter import object_row
from threadpool_inspector_v09.volatility3_plugins.threadpool_v09 import (
    ThreadPoolObjectsV09,
)


class _ObjectRowsMixin:
    @staticmethod
    def _callback_bytes(process_layer, address: int, size: int = 96) -> str:
        """Captures a bounded analysis prefix without changing v0.8.2."""

        captured = release.ThreadPoolTimers._callback_bytes(
            process_layer, address, size
        )
        if captured == "<unreadable>" and size > 16:
            return release.ThreadPoolTimers._callback_bytes(
                process_layer, address, 16
            )
        return captured

    def _v09_object_rows(self) -> Iterable[Mapping[str, object]]:
        filter_func = release.pslist.PsList.create_pid_filter(
            self.config.get("pid", None)
        )
        all_procs = list(
            release.pslist.PsList.list_processes(
                context=self.context,
                kernel_module_name=self.config["kernel"],
            )
        )
        target_procs = [proc for proc in all_procs if not filter_func(proc)]
        self._v09_processes = {}
        for proc in target_procs:
            try:
                self._v09_processes[int(proc.UniqueProcessId)] = proc
            except (TypeError, ValueError, release.exceptions.InvalidAddressException):
                continue
        for _level, values in self._objects_generator(
            target_procs,
            completion_source_procs=all_procs,
        ):
            yield object_row(values)


class ThreadPoolIntegrityV09(_ObjectRowsMixin, ThreadPoolObjectsV09):
    """Emits structural integrity findings without a malware verdict."""

    _version = (0, 9, 0)

    def _integrity_generator(self):
        for row in self._v09_object_rows():
            for finding in inspect_row(row):
                yield (
                    0,
                    (
                        int(row["PID"]),
                        str(row["Process"]),
                        row["Object"],
                        str(row["ObjectType"]),
                        str(row["Provenance"]),
                        finding.finding_id,
                        finding.state,
                        finding.severity,
                        finding.summary,
                        ",".join(finding.evidence_fields),
                        str(row["RiskLevel"]),
                        int(row["RiskScore"]),
                    ),
                )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Object", format_hints.Hex),
                ("ObjectType", str),
                ("Provenance", str),
                ("FindingID", str),
                ("IntegrityState", str),
                ("IntegritySeverity", str),
                ("Summary", str),
                ("EvidenceFields", str),
                ("RiskLevel", str),
                ("RiskScore", int),
            ],
            self._integrity_generator(),
        )


class ThreadPoolGraphV09(_ObjectRowsMixin, ThreadPoolObjectsV09):
    """Emits normalized evidence-graph node and edge records."""

    _version = (0, 9, 0)

    def _graph_generator(self):
        graph = graph_from_rows(self._v09_object_rows())
        for node in graph.nodes:
            yield (
                0,
                (
                    "Node",
                    node.node_id,
                    node.kind,
                    node.label,
                    "",
                    "",
                    "",
                    "",
                    "",
                    json.dumps(
                        node.attributes,
                        sort_keys=True,
                        separators=(",", ":"),
                        default=str,
                    ),
                ),
            )
        for edge in graph.edges:
            yield (
                0,
                (
                    "Edge",
                    "",
                    "",
                    "",
                    edge.source,
                    edge.relation,
                    edge.target,
                    edge.confidence,
                    ",".join(edge.evidence_fields),
                    json.dumps(
                        edge.attributes,
                        sort_keys=True,
                        separators=(",", ":"),
                        default=str,
                    ),
                ),
            )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("RecordType", str),
                ("NodeID", str),
                ("NodeKind", str),
                ("NodeLabel", str),
                ("Source", str),
                ("Relation", str),
                ("Target", str),
                ("Confidence", str),
                ("EvidenceFields", str),
                ("AttributesJSON", str),
            ],
            self._graph_generator(),
        )


class ThreadPoolCallbackFlowV09(_ObjectRowsMixin, ThreadPoolObjectsV09):
    """Performs bounded, non-executing triage of captured callback bytes."""

    _version = (0, 9, 0)

    @staticmethod
    def _captured_bytes(value: object) -> bytes:
        text = str(value).strip()
        if not text:
            return b""
        if len(text) > 8192 or len(text) % 2:
            return b""
        try:
            return bytes.fromhex(text)
        except ValueError:
            return b""

    @staticmethod
    def _bounded_analysis(captured: bytes, callback: int):
        """Keeps unresolved callback rows without decoding address zero.

        ``analyze_callback`` intentionally rejects non-positive addresses.
        Object inventory can nevertheless contain a fail-closed unresolved
        TP_IO row whose callback is zero.  Preserve that row as unavailable,
        discard any untrusted byte string associated with address zero, and
        use a private positive sentinel only inside the empty-byte analyzer;
        the emitted Callback column remains the original zero value.
        """

        if callback <= 0:
            captured = b""
            return captured, analyze_callback(captured, 1)
        return captured, analyze_callback(captured, callback)

    def _callback_flow_generator(self):
        for row in self._v09_object_rows():
            callback = int(row["Callback"])
            captured = self._captured_bytes(row["CallbackBytes"])
            captured, result = ThreadPoolCallbackFlowV09._bounded_analysis(
                captured, callback
            )
            instructions = "; ".join(
                f"0x{instruction.address:x}: {instruction.mnemonic} {instruction.operands}".rstrip()
                for instruction in result.instructions
            )
            targets = ",".join(
                f"0x{instruction.direct_target:x}"
                for instruction in result.instructions
                if instruction.direct_target is not None
            )
            first_transfer, first_target = entry_transfer_target(result)
            target_evidence = self._target_evidence(
                int(row["PID"]), first_target
            )
            yield (
                0,
                (
                    int(row["PID"]),
                    str(row["Process"]),
                    row["Object"],
                    str(row["ObjectType"]),
                    row["Callback"],
                    str(row["CallbackModule"]),
                    str(row["CallbackProtection"]),
                    str(row["CallbackPrivate"]),
                    str(row["CallbackDirty"]),
                    len(captured),
                    result.bytes_sha256,
                    result.status,
                    result.engine,
                    result.analyzed_bytes,
                    instructions,
                    targets,
                    ",".join(result.signals),
                    result.truncated,
                    first_transfer,
                    format_hints.Hex(first_target or 0),
                    target_evidence["first_module"],
                    target_evidence["first_protection"],
                    target_evidence["first_private"],
                    target_evidence["first_file"],
                    target_evidence["first_leaf_pte"],
                    target_evidence["first_leaf_pte_nx"],
                    target_evidence["first_leaf_pte_executable"],
                    target_evidence["first_flow_status"],
                    target_evidence["first_instructions"],
                    target_evidence["second_transfer"],
                    format_hints.Hex(target_evidence["second_target"]),
                    target_evidence["second_module"],
                    target_evidence["second_protection"],
                    target_evidence["second_private"],
                    target_evidence["second_file"],
                    target_evidence["second_leaf_pte"],
                    target_evidence["second_leaf_pte_nx"],
                    target_evidence["second_leaf_pte_executable"],
                    target_evidence["followed_hops"],
                    str(row["RiskLevel"]),
                    int(row["RiskScore"]),
                ),
            )

    def _target_region(self, process_layer, module_ranges, vad_regions, address):
        if not address or not self._is_user_pointer(process_layer, address):
            return {
                "module": "<invalid-or-unavailable>",
                "vad_protection": "<unavailable>",
                "private": "Unknown",
                "file": "<unavailable>",
                **self._leaf_pte_evidence(process_layer, address),
            }
        module = self._address_module(address, module_ranges)
        vad = self._vad_for_address(address, vad_regions)
        return {
            "module": module or "<unmapped>",
            "vad_protection": vad.protection if vad else "<unavailable>",
            "private": "Yes" if vad and vad.private_memory else (
                "No" if vad else "Unknown"
            ),
            "file": vad.file_name if vad and vad.file_name else "<anonymous>",
            **self._leaf_pte_evidence(process_layer, address),
        }

    @staticmethod
    def _leaf_pte_evidence(process_layer, address):
        """Reports leaf-PTE NX separately from allocation-level VAD flags."""

        unknown = {
            "leaf_pte": "",
            "leaf_pte_nx": "Unknown",
            "leaf_pte_executable": "Unknown",
        }
        if not address:
            return unknown
        try:
            page = int(address) & int(process_layer.page_mask)
            translated = process_layer._translate_entry(page)
            entry = int(translated[0] if isinstance(translated, tuple) else translated)
            if not process_layer._page_is_valid(entry):
                return unknown
        except (
            AttributeError,
            TypeError,
            ValueError,
            release.exceptions.InvalidAddressException,
        ):
            return unknown
        nx = bool(entry & (1 << 63))
        return {
            "leaf_pte": f"0x{entry:016x}",
            "leaf_pte_nx": "Yes" if nx else "No",
            "leaf_pte_executable": "No" if nx else "Yes",
        }

    def _target_evidence(self, pid: int, first_target):
        empty = {
            "first_module": "",
            "first_protection": "",
            "first_private": "",
            "first_file": "",
            "first_leaf_pte": "",
            "first_leaf_pte_nx": "",
            "first_leaf_pte_executable": "",
            "first_flow_status": "not_followed",
            "first_instructions": "",
            "second_transfer": "",
            "second_target": 0,
            "second_module": "",
            "second_protection": "",
            "second_private": "",
            "second_file": "",
            "second_leaf_pte": "",
            "second_leaf_pte_nx": "",
            "second_leaf_pte_executable": "",
            "followed_hops": 0,
        }
        if not first_target:
            return empty
        proc = getattr(self, "_v09_processes", {}).get(pid)
        if proc is None:
            return empty
        try:
            process_layer_name = proc.add_process_layer()
            process_layer = self.context.layers[process_layer_name]
            kernel = self.context.modules[self.config["kernel"]]
            module_ranges = self._module_ranges(proc)
            vad_regions = self._vad_regions(self.context, kernel, proc)
        except (AttributeError, KeyError, ValueError, release.exceptions.InvalidAddressException):
            return empty

        first_region = self._target_region(
            process_layer, module_ranges, vad_regions, first_target
        )
        empty.update(
            {
                "first_module": first_region["module"],
                "first_protection": first_region["vad_protection"],
                "first_private": first_region["private"],
                "first_file": first_region["file"],
                "first_leaf_pte": first_region["leaf_pte"],
                "first_leaf_pte_nx": first_region["leaf_pte_nx"],
                "first_leaf_pte_executable": first_region[
                    "leaf_pte_executable"
                ],
                "followed_hops": 1,
            }
        )
        if not self._is_user_pointer(process_layer, first_target):
            empty["first_flow_status"] = "invalid_target"
            return empty

        captured = self._captured_bytes(
            self._callback_bytes(process_layer, first_target)
        )
        next_result = analyze_callback(captured, first_target)
        empty["first_flow_status"] = next_result.status
        empty["first_instructions"] = "; ".join(
            f"0x{instruction.address:x}: {instruction.mnemonic} {instruction.operands}".rstrip()
            for instruction in next_result.instructions
        )
        second_transfer, second_target = entry_transfer_target(next_result)
        if not second_target or second_target == first_target:
            return empty
        second_region = self._target_region(
            process_layer, module_ranges, vad_regions, second_target
        )
        empty.update(
            {
                "second_transfer": second_transfer,
                "second_target": second_target,
                "second_module": second_region["module"],
                "second_protection": second_region["vad_protection"],
                "second_private": second_region["private"],
                "second_file": second_region["file"],
                "second_leaf_pte": second_region["leaf_pte"],
                "second_leaf_pte_nx": second_region["leaf_pte_nx"],
                "second_leaf_pte_executable": second_region[
                    "leaf_pte_executable"
                ],
                "followed_hops": 2,
            }
        )
        return empty

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Object", format_hints.Hex),
                ("ObjectType", str),
                ("Callback", format_hints.Hex),
                ("CallbackModule", str),
                ("CallbackProtection", str),
                ("CallbackPrivate", str),
                ("CallbackDirty", str),
                ("CapturedBytes", int),
                ("CallbackBytesSHA256", str),
                ("FlowStatus", str),
                ("Decoder", str),
                ("AnalyzedBytes", int),
                ("InstructionSummary", str),
                ("TransferTargets", str),
                ("FlowSignals", str),
                ("Truncated", bool),
                ("FirstTransfer", str),
                ("FirstTarget", format_hints.Hex),
                ("FirstTargetModule", str),
                ("FirstTargetVadProtection", str),
                ("FirstTargetPrivate", str),
                ("FirstTargetFile", str),
                ("FirstTargetLeafPte", str),
                ("FirstTargetLeafPteNx", str),
                ("FirstTargetLeafPteExecutable", str),
                ("FirstTargetFlowStatus", str),
                ("FirstTargetInstructions", str),
                ("SecondTransfer", str),
                ("SecondTarget", format_hints.Hex),
                ("SecondTargetModule", str),
                ("SecondTargetVadProtection", str),
                ("SecondTargetPrivate", str),
                ("SecondTargetFile", str),
                ("SecondTargetLeafPte", str),
                ("SecondTargetLeafPteNx", str),
                ("SecondTargetLeafPteExecutable", str),
                ("FollowedHops", int),
                ("RiskLevel", str),
                ("RiskScore", int),
            ],
            self._callback_flow_generator(),
        )
