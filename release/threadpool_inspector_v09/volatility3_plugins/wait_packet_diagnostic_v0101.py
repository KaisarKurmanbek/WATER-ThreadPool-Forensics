"""Research-only WaitCompletionPacket field diagnostic.

This narrow helper is intentionally not a release detector.  It exposes the
two pointer-sized fields currently used to recover a ``FULL_TP_WAIT`` from a
kernel ``WaitCompletionPacket`` handle so exact-build research can distinguish
a stale capture/fixture assumption from an actual kernel layout change.
"""

from __future__ import annotations

from volatility3.framework import exceptions, renderers
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import handles, pslist

from threadpool_inspector.volatility3_plugins import threadpool as release

try:
    from volatility3.plugins.cross_build_probe_v098 import (
        ThreadPoolCrossBuildProbeV098,
    )
except ImportError as error:
    if error.name != "volatility3.plugins.cross_build_probe_v098":
        raise
    from threadpool_inspector_v09.volatility3_plugins.cross_build_probe_v098 import (
        ThreadPoolCrossBuildProbeV098,
    )


class ThreadPoolWaitPacketDiagnosticV0101(ThreadPoolCrossBuildProbeV098):
    """Render bounded raw packet fields for one explicitly selected PID."""

    _version = (0, 10, 1)

    def _generator(self):
        self._require_single_pid()
        self._load_candidate_profile()
        kernel_name = self.config["kernel"]
        kernel = self.context.modules[kernel_name]
        kernel_layer = self.context.layers[kernel.layer_name]
        type_map = handles.Handles.get_type_map(self.context, kernel_name)
        cookie = handles.Handles.find_cookie(self.context, kernel_name)
        filter_func = pslist.PsList.create_pid_filter(self.config["pid"])

        for proc in self._pool_scanned_processes():
            if filter_func(proc):
                continue
            try:
                pid = int(proc.UniqueProcessId)
                process_layer = self.context.layers[proc.add_process_layer()]
                entries = handles.Handles.handles(
                    self.context, kernel_name, proc.ObjectTable
                )
            except exceptions.InvalidAddressException:
                continue
            for entry in entries:
                try:
                    if entry.get_object_type(type_map, cookie) != "WaitCompletionPacket":
                        continue
                    packet_body = int(entry.Body.vol.offset)
                    key_context = release.ThreadPoolObjects._read_u64(
                        kernel_layer,
                        packet_body + release.WAIT_COMPLETION_KEY_CONTEXT,
                    )
                    apc_context = release.ThreadPoolObjects._read_u64(
                        kernel_layer,
                        packet_body + release.WAIT_COMPLETION_APC_CONTEXT,
                    )
                    candidate = release.ThreadPoolObjects._wait_completion_candidate(
                        kernel_layer,
                        process_layer,
                        packet_body,
                    )
                    yield (
                        0,
                        (
                            pid,
                            format_hints.Hex(int(entry.HandleValue)),
                            format_hints.Hex(packet_body),
                            format_hints.Hex(key_context),
                            format_hints.Hex(apc_context),
                            process_layer.is_valid(key_context, 0x40),
                            process_layer.is_valid(apc_context, 8),
                            candidate is not None,
                            format_hints.Hex(candidate[0] if candidate else 0),
                            self._cross_build_hypothesis_sha256,
                            self._cross_build_profile_sha256,
                            self._cross_build_profile_id,
                            True,
                        ),
                    )
                except (ValueError, exceptions.InvalidAddressException):
                    continue

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("PacketHandle", format_hints.Hex),
                ("PacketBody", format_hints.Hex),
                ("KeyContext", format_hints.Hex),
                ("ApcContext", format_hints.Hex),
                ("KeyContextValid", bool),
                ("ApcContextValid", bool),
                ("AcceptedCandidate", bool),
                ("RecoveredWait", format_hints.Hex),
                ("HypothesisSHA256", str),
                ("ProbeProfileSHA256", str),
                ("ProbeProfileId", str),
                ("ResearchOnly", bool),
            ],
            self._generator(),
        )


class ThreadPoolFileCompletionDiagnosticV0101(ThreadPoolCrossBuildProbeV098):
    """Render exact FILE_OBJECT completion keys before TP_IO normalization."""

    _version = (0, 10, 1)

    def _generator(self):
        self._require_single_pid()
        self._load_candidate_profile()
        kernel_name = self.config["kernel"]
        kernel = self.context.modules[kernel_name]
        kernel_layer = self.context.layers[kernel.layer_name]
        type_map = handles.Handles.get_type_map(self.context, kernel_name)
        cookie = handles.Handles.find_cookie(self.context, kernel_name)
        completion_context_offset = release.ThreadPoolObjects._kernel_member_offset(
            self.context, kernel, "_FILE_OBJECT", "CompletionContext"
        )
        completion_port_offset = release.ThreadPoolObjects._kernel_member_offset(
            self.context, kernel, "_IO_COMPLETION_CONTEXT", "Port"
        )
        completion_key_offset = release.ThreadPoolObjects._kernel_member_offset(
            self.context, kernel, "_IO_COMPLETION_CONTEXT", "Key"
        )
        filter_func = pslist.PsList.create_pid_filter(self.config["pid"])
        processes = [
            proc for proc in self._pool_scanned_processes() if not filter_func(proc)
        ]
        target_process = processes[0]
        process_layer = self.context.layers[target_process.add_process_layer()]
        io_completion_handles = {}
        for entry in handles.Handles.handles(
            self.context, kernel_name, target_process.ObjectTable
        ):
            try:
                if entry.get_object_type(type_map, cookie) != "IoCompletion":
                    continue
                io_completion_handles[int(entry.HandleValue)] = (
                    release.ThreadPoolObjects._normalized_kernel_pointer(
                        int(entry.Body.vol.offset)
                    )
                )
            except (ValueError, exceptions.InvalidAddressException):
                continue
        records = release.ThreadPoolObjects._collect_file_completion_records(
            self.context,
            kernel_name,
            kernel_layer,
            processes,
            type_map,
            cookie,
            completion_context_offset,
            completion_port_offset,
            completion_key_offset,
        )
        object_pool_offset = int(self._candidate_object_layout["object_pool"])
        io_direct_offset = int(self._candidate_object_layout["io_direct"])
        for record in records:
            if record.source_pid != int(target_process.UniqueProcessId):
                continue
            candidate = record.key - io_direct_offset
            try:
                pool = release.ThreadPoolObjects._read_u64(
                    process_layer, candidate + object_pool_offset
                )
            except exceptions.InvalidAddressException:
                continue
            normalized_record_port = (
                release.ThreadPoolObjects._normalized_kernel_pointer(record.port)
            )
            for pool_offset in range(0, 0x108, 8):
                try:
                    pool_value = release.ThreadPoolObjects._read_u64(
                        process_layer, pool + pool_offset
                    )
                except exceptions.InvalidAddressException:
                    continue
                matched_body = io_completion_handles.get(pool_value)
                if matched_body is None:
                    continue
                yield (
                    0,
                    (
                        record.source_pid,
                        record.source_process,
                        format_hints.Hex(record.file_handle),
                        format_hints.Hex(record.file_object),
                        format_hints.Hex(record.completion_context),
                        format_hints.Hex(record.port),
                        format_hints.Hex(normalized_record_port),
                        format_hints.Hex(record.key),
                        format_hints.Hex(candidate),
                        format_hints.Hex(pool),
                        format_hints.Hex(pool_offset),
                        format_hints.Hex(pool_value),
                        format_hints.Hex(matched_body),
                        matched_body == normalized_record_port,
                        self._cross_build_hypothesis_sha256,
                        self._cross_build_profile_sha256,
                        self._cross_build_profile_id,
                        True,
                    ),
                )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("FileHandle", format_hints.Hex),
                ("FileObject", format_hints.Hex),
                ("CompletionContext", format_hints.Hex),
                ("Port", format_hints.Hex),
                ("NormalizedPort", format_hints.Hex),
                ("Key", format_hints.Hex),
                ("Candidate", format_hints.Hex),
                ("Pool", format_hints.Hex),
                ("PoolOffset", format_hints.Hex),
                ("PoolHandle", format_hints.Hex),
                ("PoolHandleBody", format_hints.Hex),
                ("PortMatches", bool),
                ("HypothesisSHA256", str),
                ("ProbeProfileSHA256", str),
                ("ProbeProfileId", str),
                ("ResearchOnly", bool),
            ],
            self._generator(),
        )
