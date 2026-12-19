"""Research-only process/handle probe for PDB-less kernel bootstrap.

This is deliberately not a release entry point.  It replaces the unreliable
``PsActiveProcessHead`` global with a pool scan, while still requiring kernel
types and independently derived object-type globals.  Its output is used only
to decide whether a no-PDB bootstrap deserves full positive/benign replay.
"""

from __future__ import annotations

from typing import Iterator, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import handles, pslist, psscan


class ThreadPoolKernelBridgeHandleProbeV097(interfaces.plugins.PluginInterface):
    """Lists target handle types from active pool-scanned processes."""

    _required_framework_version = (2, 3, 1)
    _version = (0, 9, 7)
    TARGET_TYPES = frozenset(
        {"TpWorkerFactory", "IoCompletion", "WaitCompletionPacket"}
    )

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Windows kernel",
                architectures=["Intel64"],
            ),
            requirements.VersionRequirement(
                name="psscan", component=psscan.PsScan, version=(2, 0, 0)
            ),
            requirements.VersionRequirement(
                name="handles", component=handles.Handles, version=(4, 0, 0)
            ),
            requirements.ListRequirement(
                name="pid",
                element_type=int,
                description="Process IDs to include",
                optional=True,
            ),
        ]

    @staticmethod
    def _active_process(proc) -> bool:
        try:
            pid = int(proc.UniqueProcessId)
            threads = int(proc.ActiveThreads)
            exit_time = int(proc.ExitTime.QuadPart)
            return 0 <= pid <= 0xFFFFFFFF and threads > 0 and exit_time == 0
        except (AttributeError, TypeError, ValueError, exceptions.InvalidAddressException):
            return False

    def _generator(self) -> Iterator[Tuple[int, tuple]]:
        kernel_name = self.config["kernel"]
        type_map = handles.Handles.get_type_map(self.context, kernel_name)
        cookie = handles.Handles.find_cookie(self.context, kernel_name)
        if not self.TARGET_TYPES.issubset(set(type_map.values())):
            raise ValueError(
                "kernel bridge did not reconstruct all required object types"
            )
        pid_filter = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        seen = set()
        for proc in psscan.PsScan.scan_processes(self.context, kernel_name):
            if not self._active_process(proc) or pid_filter(proc):
                continue
            try:
                pid = int(proc.UniqueProcessId)
                name = utility.array_to_string(proc.ImageFileName)
                object_table = proc.ObjectTable
                process_layer = proc.add_process_layer()
            except (ValueError, exceptions.InvalidAddressException):
                continue
            if pid in seen or process_layer not in self.context.layers:
                continue
            seen.add(pid)
            for entry in handles.Handles.handles(
                self.context, kernel_name, object_table
            ):
                try:
                    object_type = entry.get_object_type(type_map, cookie)
                    if object_type not in self.TARGET_TYPES:
                        continue
                    yield (
                        0,
                        (
                            pid,
                            name,
                            int(entry.HandleValue),
                            object_type,
                            format_hints.Hex(int(entry.Body.vol.offset)),
                            format_hints.Hex(int(proc.vol.offset)),
                        ),
                    )
                except (ValueError, exceptions.InvalidAddressException):
                    continue

    def run(self):
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Handle", int),
                ("Type", str),
                ("Body", format_hints.Hex),
                ("EPROCESS", format_hints.Hex),
            ],
            self._generator(),
        )
