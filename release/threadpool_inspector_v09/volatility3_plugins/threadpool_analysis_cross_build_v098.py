"""Research-only expert views for an explicit cross-build hypothesis.

These entry points deliberately retain every restriction of
``ThreadPoolCrossBuildDetailsV098``: an exact hypothesis/profile pair, one PID,
and (for TP_IO resolution) separately hash-bound dispatcher evidence plus its
PE.  They do not register or promote an operating-system profile.

Candidate object offsets are applied only while the base rows are materialized
and are restored before a public generator yields.  Every emitted record also
carries the input hashes and an explicit ``ResearchOnly`` marker.
"""

from __future__ import annotations

from typing import ContextManager, Iterable, Mapping

from volatility3.framework import renderers
from volatility3.framework.renderers import format_hints

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.temporary_attributes import temporary_attributes
from threadpool_inspector_v09.volatility3_plugins import threadpool_analysis_v09 as v09

try:
    # Explicit plugin directories are mounted below volatility3.plugins.  Use
    # the canonical namespace at runtime so the parent entry point is not
    # registered twice by Volatility's plugin importer.
    from volatility3.plugins.cross_build_details_v098 import (
        ThreadPoolCrossBuildDetailsV098,
    )
except ImportError as error:  # Package import for unit/source tests.
    if error.name != "volatility3.plugins.cross_build_details_v098":
        raise
    from threadpool_inspector_v09.volatility3_plugins.cross_build_details_v098 import (
        ThreadPoolCrossBuildDetailsV098,
    )


ATTESTATION_COLUMNS = [
    ("HypothesisSHA256", str),
    ("ProbeProfileSHA256", str),
    ("ProbeProfileId", str),
    ("ResearchOnly", bool),
]


class _CrossBuildV098ObjectRowsMixin(v09._ObjectRowsMixin):
    """Adapts bounded cross-build rows to the ordinary expert views."""

    def _temporary_object_offsets(self) -> ContextManager[None]:
        self._load_candidate_profile()
        layout = self._candidate_object_layout
        if layout is None:
            raise ValueError("v0.9.8 cross-build object layout is unavailable")

        updates = {}
        for field, constant in self._offset_names().items():
            if field not in layout:
                raise ValueError(
                    f"v0.9.8 cross-build object layout is missing {field}"
                )
            updates[constant] = int(layout[field])
        return temporary_attributes(release, updates)

    def _v09_object_rows(self) -> Iterable[Mapping[str, object]]:
        self._require_single_pid()
        filter_func = release.pslist.PsList.create_pid_filter(self.config["pid"])
        all_procs = list(self._pool_scanned_processes())
        target_procs = [proc for proc in all_procs if not filter_func(proc)]
        self._v09_processes = {}
        self._vad_protection_sources = {}
        for proc in target_procs:
            try:
                self._v09_processes[int(proc.UniqueProcessId)] = proc
            except (
                TypeError,
                ValueError,
                release.exceptions.InvalidAddressException,
            ):
                continue

        # Do not suspend a public generator while release-module globals carry
        # candidate offsets.  Materialize first, then restore in the context
        # manager's finally path, and only afterwards yield normalized rows.
        with self._temporary_object_offsets():
            rows = list(
                self._objects_generator(
                    target_procs,
                    completion_source_procs=all_procs,
                )
            )
        for _level, values in rows:
            yield v09.object_row(values)

    def _attested(self, rows):
        for level, values in rows:
            yield (
                level,
                tuple(values)
                + (
                    self._cross_build_hypothesis_sha256,
                    self._cross_build_profile_sha256,
                    self._cross_build_profile_id,
                    True,
                ),
            )


class ThreadPoolIntegrityCrossBuildV098(
    _CrossBuildV098ObjectRowsMixin,
    ThreadPoolCrossBuildDetailsV098,
):
    """Structural findings for one explicitly attested research PID."""

    _version = (0, 9, 8)

    def _integrity_generator(self):
        return self._attested(v09.ThreadPoolIntegrityV09._integrity_generator(self))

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
            ]
            + ATTESTATION_COLUMNS,
            self._integrity_generator(),
        )


class ThreadPoolGraphCrossBuildV098(
    _CrossBuildV098ObjectRowsMixin,
    ThreadPoolCrossBuildDetailsV098,
):
    """Normalized evidence graph for one attested research PID."""

    _version = (0, 9, 8)

    def _graph_generator(self):
        return self._attested(v09.ThreadPoolGraphV09._graph_generator(self))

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
            ]
            + ATTESTATION_COLUMNS,
            self._graph_generator(),
        )


class ThreadPoolCallbackFlowCrossBuildV098(
    _CrossBuildV098ObjectRowsMixin,
    ThreadPoolCrossBuildDetailsV098,
):
    """Bounded, non-executing callback triage for one research PID."""

    _version = (0, 9, 8)
    _captured_bytes = staticmethod(v09.ThreadPoolCallbackFlowV09._captured_bytes)
    _target_region = v09.ThreadPoolCallbackFlowV09._target_region
    _leaf_pte_evidence = staticmethod(
        v09.ThreadPoolCallbackFlowV09._leaf_pte_evidence
    )
    _target_evidence = v09.ThreadPoolCallbackFlowV09._target_evidence

    def _callback_flow_generator(self):
        return self._attested(
            v09.ThreadPoolCallbackFlowV09._callback_flow_generator(self)
        )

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
            ]
            + ATTESTATION_COLUMNS,
            self._callback_flow_generator(),
        )
