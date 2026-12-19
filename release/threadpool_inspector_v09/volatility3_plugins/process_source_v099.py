"""Fail-closed process discovery for damaged or partial Windows captures.

The ordinary Volatility process list remains the preferred source.  A pool
scan is used only when explicitly requested or when the active list is empty.
Pool-scanned candidates are not trusted merely because an ``_EPROCESS``
signature was found: they must describe an active process, create a readable
process layer, and expose an authenticated native ntdll image mapping.
"""

from __future__ import annotations

import logging
from collections import defaultdict

from volatility3.framework import exceptions
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.plugins.windows import pslist, psscan


vollog = logging.getLogger(__name__)


class SafeProcessSourceV099Mixin:
    """Supplies bounded, authenticated process objects to v0.9.9 views."""

    MAX_SCANNED_EPROCESS = 4096
    PROCESS_SOURCE_CHOICES = ("active", "scan-fallback", "scanned")

    @classmethod
    def get_requirements(cls):
        inherited = list(super().get_requirements())
        names = {item.name for item in inherited}
        if "psscan" not in names:
            inherited.append(
                requirements.VersionRequirement(
                    name="psscan", component=psscan.PsScan, version=(2, 0, 0)
                )
            )
        inherited.append(
            requirements.ChoiceRequirement(
                name="process-source",
                description=(
                    "Process discovery source: prefer active list, use a safe "
                    "scan only when it is empty, or require the safe scan"
                ),
                choices=list(cls.PROCESS_SOURCE_CHOICES),
                default="scan-fallback",
                optional=True,
            )
        )
        return inherited

    @staticmethod
    def _active_process_candidate(proc) -> bool:
        try:
            pid = int(proc.UniqueProcessId)
            active_threads = int(proc.ActiveThreads)
            exit_time = int(proc.ExitTime.QuadPart)
            name = utility.array_to_string(proc.ImageFileName).encode(
                "ascii", "strict"
            )
        except (
            AttributeError,
            TypeError,
            ValueError,
            exceptions.InvalidAddressException,
        ):
            return False
        return bool(
            0 < pid <= 0xFFFFFFFF
            and active_threads > 0
            and exit_time == 0
            and name
            and len(name) <= 15
            and all(0x20 <= byte < 0x7F for byte in name)
        )

    def _authenticated_scanned_processes(self):
        """Returns only unique, live, native-ntdll-authenticated candidates."""

        candidates = defaultdict(list)
        scanned = 0
        for proc in psscan.PsScan.scan_processes(
            self.context, self.config["kernel"]
        ):
            scanned += 1
            if scanned > self.MAX_SCANNED_EPROCESS:
                raise ValueError(
                    "PsScan process bound exceeded; refusing an unbounded "
                    "process-source fallback"
                )
            if not self._active_process_candidate(proc):
                continue
            try:
                pid = int(proc.UniqueProcessId)
                layer_name = proc.add_process_layer()
                process_layer = self.context.layers[layer_name]
                identity, reason = self._process_ntdll_identity(
                    proc, process_layer
                )
            except (
                AttributeError,
                KeyError,
                TypeError,
                ValueError,
                exceptions.InvalidAddressException,
            ):
                continue
            if (
                identity is None
                or reason != "complete"
                or identity.machine != 0x8664
                or not identity.mapping_authenticated
            ):
                continue
            candidates[pid].append(proc)

        # Duplicate live EPROCESS records for one PID are ambiguous.  Dropping
        # all of them is safer than silently choosing a stale allocation.
        result = []
        ambiguous = []
        for pid, records in sorted(candidates.items()):
            offsets = {int(record.vol.offset) for record in records}
            if len(offsets) != 1:
                ambiguous.append(pid)
                continue
            result.append(records[0])
        if ambiguous:
            vollog.warning(
                "Dropped ambiguous pool-scanned process IDs: %s",
                ",".join(str(pid) for pid in ambiguous),
            )
        return result

    def _processes_v099(self):
        source = str(self.config.get("process-source", "scan-fallback"))
        if source not in self.PROCESS_SOURCE_CHOICES:
            raise ValueError(f"Unsupported process-source: {source}")
        active = list(
            pslist.PsList.list_processes(
                context=self.context,
                kernel_module_name=self.config["kernel"],
            )
        )
        if source == "active":
            if not active:
                raise ValueError(
                    "The active process list is empty and process-source=active"
                )
            self._process_source_v099 = "active"
            return active
        if source == "scan-fallback" and active:
            self._process_source_v099 = "active"
            return active

        scanned = self._authenticated_scanned_processes()
        if not scanned:
            raise ValueError(
                "No unique active pool-scanned process has an authenticated "
                "native ntdll mapping"
            )
        self._process_source_v099 = "scanned"
        vollog.warning(
            "Using %d authenticated pool-scanned processes because the "
            "selected process source is %s",
            len(scanned),
            source,
        )
        return scanned

