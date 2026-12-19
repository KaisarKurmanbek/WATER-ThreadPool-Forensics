"""Detailed, research-only view for one exact cross-build process.

This entry point deliberately inherits the bounded v0.9.8 probe contract.  It
therefore accepts exactly one PID and the same hash-bound hypothesis/profile
pair.  TP_IO wrapper resolution is enabled only when the exact dispatcher
evidence and PE are supplied to the parent entry point.

The class adds presentation only: it does not register, promote, or persist a
profile.  Candidate object offsets are restored in ``finally`` even when
Volatility raises while walking the process.
"""

from __future__ import annotations

from typing import Iterator, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, vadinfo

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.cross_build_vad_protection import (
    decode_vad_protection,
)
from volatility3.plugins.cross_build_probe_v098 import (
    ThreadPoolCrossBuildProbeV098,
)


class ThreadPoolCrossBuildDetailsV098(ThreadPoolCrossBuildProbeV098):
    """Expose callback/context evidence without granting profile authority."""

    _version = (0, 9, 8)

    def _vad_regions(self, context, kernel, proc):
        """Decode VAD protection with a narrow, provenance-labelled fallback."""

        try:
            protect_values = tuple(
                int(value)
                for value in vadinfo.VadInfo.protect_values(
                    context,
                    kernel.layer_name,
                    kernel.symbol_table_name,
                )
            )
        except (ValueError, TypeError, exceptions.InvalidAddressException):
            protect_values = ()

        try:
            pid = int(proc.UniqueProcessId)
        except (AttributeError, TypeError, ValueError):
            pid = -1
        source_ranges = []
        regions = []
        for vad in vadinfo.VadInfo.list_vads(proc):
            try:
                start = int(vad.get_start())
                end = int(vad.get_end())
                if end < start:
                    continue
                file_name = vad.get_file_name()
                if isinstance(file_name, interfaces.renderers.BaseAbsentValue):
                    file_name = ""
                protection, protection_source = decode_vad_protection(
                    vad.Protection,
                    protect_values,
                    vadinfo.winnt_protections,
                )
                regions.append(
                    release.VadRegion(
                        start=start,
                        end=end,
                        tag=str(vad.get_tag()),
                        protection=protection,
                        private_memory=bool(vad.get_private_memory()),
                        file_name=str(file_name) if file_name else "",
                    )
                )
                source_ranges.append((start, end, protection_source))
            except (
                AttributeError,
                IndexError,
                TypeError,
                ValueError,
                exceptions.InvalidAddressException,
            ):
                continue
        self._vad_protection_sources[pid] = tuple(sorted(source_ranges))
        return sorted(regions, key=lambda region: region.start)

    def _vad_protection_source(self, pid: int, address: int) -> str:
        for start, end, source in self._vad_protection_sources.get(pid, ()):
            if address < start:
                break
            if start <= address <= end:
                return source
        return "<not-vad-backed>"

    def _detail_generator(self, procs, all_procs) -> Iterator[Tuple[int, tuple]]:
        self._vad_protection_sources = {}
        self._load_candidate_profile()
        saved_offsets = {}
        if self._candidate_object_layout is not None:
            for field, constant in self._offset_names().items():
                saved_offsets[constant] = getattr(release, constant)
                setattr(
                    release,
                    constant,
                    int(self._candidate_object_layout[field]),
                )
        try:
            for _level, values in self._objects_generator(
                procs, completion_source_procs=all_procs
            ):
                pid = int(values[0])
                callback = int(values[16])
                callback_context = int(values[24])
                yield (
                    0,
                    (
                        pid,
                        str(values[1]),
                        format_hints.Hex(int(values[6])),
                        str(values[7]),
                        str(values[8]),
                        str(values[9]),
                        format_hints.Hex(int(values[10])),
                        format_hints.Hex(int(values[13])),
                        format_hints.Hex(int(values[14])),
                        str(values[15]),
                        format_hints.Hex(int(values[16])),
                        str(values[17]),
                        str(values[18]),
                        self._vad_protection_source(pid, callback),
                        str(values[19]),
                        str(values[20]),
                        str(values[21]),
                        str(values[22]),
                        str(values[23]),
                        format_hints.Hex(int(values[24])),
                        str(values[25]),
                        self._vad_protection_source(pid, callback_context),
                        str(values[51]),
                        int(values[52]),
                        str(values[53]),
                        str(values[54]),
                        self._cross_build_hypothesis_sha256,
                        self._cross_build_profile_sha256,
                        self._cross_build_profile_id,
                        True,
                    ),
                )
        finally:
            for constant, value in saved_offsets.items():
                setattr(release, constant, value)

    def run(self) -> renderers.TreeGrid:
        self._require_single_pid()
        filter_func = pslist.PsList.create_pid_filter(self.config["pid"])
        all_procs = list(self._pool_scanned_processes())
        procs = [proc for proc in all_procs if not filter_func(proc)]
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Object", format_hints.Hex),
                ("ObjectType", str),
                ("Provenance", str),
                ("TypeSource", str),
                ("VFuncs", format_hints.Hex),
                ("RawCallback", format_hints.Hex),
                ("RawContext", format_hints.Hex),
                ("CallbackSource", str),
                ("Callback", format_hints.Hex),
                ("CallbackModule", str),
                ("CallbackProtection", str),
                ("CallbackProtectionSource", str),
                ("CallbackPrivate", str),
                ("CallbackFile", str),
                ("CallbackDirty", str),
                ("CallbackBytes", str),
                ("CallbackPageSHA256", str),
                ("Context", format_hints.Hex),
                ("ContextProtection", str),
                ("ContextProtectionSource", str),
                ("Confidence", str),
                ("RiskScore", int),
                ("RiskLevel", str),
                ("RiskReasons", str),
                ("HypothesisSHA256", str),
                ("ProbeProfileSHA256", str),
                ("ProbeProfileId", str),
                ("ResearchOnly", bool),
            ],
            self._detail_generator(procs, all_procs),
        )
