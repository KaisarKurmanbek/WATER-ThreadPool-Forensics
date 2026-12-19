"""Compact public summary over the evidence-backed exact object stream."""

from __future__ import annotations

from volatility3.framework import renderers
from volatility3.plugins.windows import pslist

from threadpool_inspector_v09.row_adapter import object_row
from threadpool_inspector_v09.summary_model import summarize_object_rows
from threadpool_inspector_v09.volatility3_plugins.threadpool_global_v0110 import (
    ThreadPoolObjectsGlobalV0110,
)


class ThreadPoolSummaryV1(ThreadPoolObjectsGlobalV0110):
    """Emit one deterministic triage row from the exact object stream."""

    _version = (1, 0, 0)

    def _summary_generator(self):
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        all_processes = self._processes_v099()
        target_processes = [
            process for process in all_processes if not filter_func(process)
        ]
        rows = [
            object_row(values)
            for _level, values in self._objects_generator(
                target_processes,
                completion_source_procs=all_processes,
            )
        ]
        result = summarize_object_rows(rows, len(target_processes))
        risk_floor = str(self.config.get("min-risk", "info")).lower()
        low_confidence = (
            "Yes" if bool(self.config.get("include-low-confidence", False)) else "No"
        )
        yield (
            0,
            (
                result.status,
                risk_floor,
                low_confidence,
                result.processes_analyzed,
                result.processes_with_objects,
                result.objects,
                result.object_types["Work"],
                result.object_types["Timer"],
                result.object_types["Wait"],
                result.object_types["Io"],
                result.object_types["Unknown"],
                result.risk_levels["Critical"],
                result.risk_levels["High"],
                result.risk_levels["Medium"],
                result.risk_levels["Low"],
                result.risk_levels["Info"],
                result.risk_levels["Unscored"],
                result.max_risk_score,
                result.highest_risk_pids,
                result.top_risk_reasons,
                result.recommended_action,
                "Triage aggregation; not a malware verdict",
            ),
        )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("Status", str),
                ("RiskFloor", str),
                ("LowConfidenceIncluded", str),
                ("ProcessesAnalyzed", int),
                ("ProcessesWithObjects", int),
                ("Objects", int),
                ("Work", int),
                ("Timer", int),
                ("Wait", int),
                ("Io", int),
                ("Unknown", int),
                ("Critical", int),
                ("High", int),
                ("Medium", int),
                ("Low", int),
                ("Info", int),
                ("Unscored", int),
                ("MaxRiskScore", int),
                ("HighestRiskPIDs", str),
                ("TopRiskReasons", str),
                ("RecommendedAction", str),
                ("SafetyBoundary", str),
            ],
            self._summary_generator(),
        )
