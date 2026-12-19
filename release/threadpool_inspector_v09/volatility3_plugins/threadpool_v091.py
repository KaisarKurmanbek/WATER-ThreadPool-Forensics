"""Research Volatility entry points backed by strict external profiles.

The extraction implementation is inherited from the byte-frozen v0.8.2
plugin.  Only exact profile delivery is replaced here, which makes parity
testing possible before any release implementation is changed.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, Iterable, Optional, Tuple

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.profile_registry import ProfileRegistry
from threadpool_inspector_v09.io_callback_resolution import (
    DispatcherRegistry,
    ImageIdentity,
    resolve_io_callback,
)


def _release_profiles() -> Tuple[release.ThreadPoolProfile, ...]:
    registry = ProfileRegistry.from_directory(
        Path(__file__).resolve().parents[1] / "profiles"
    )
    converted = []
    for record in registry.profiles:
        layout = release.ThreadPoolLayout(build=record.build, **record.layout)
        converted.append(
            release.ThreadPoolProfile(
                profile_id=record.profile_id,
                build=record.build,
                product_types=record.product_types,
                machine=record.identity.machine,
                pe_timestamp=record.identity.pe_timestamp,
                size_of_image=record.identity.size_of_image,
                pdb_guid=record.identity.pdb_guid,
                pdb_age=record.identity.pdb_age,
                pdb_name=record.identity.pdb_name,
                layout=layout,
                vfunc_deltas={
                    delta: object_type
                    for object_type, delta in record.vfunc_deltas.items()
                },
                vfunc_rvas={
                    rva: object_type
                    for object_type, rva in record.vfunc_rvas.items()
                },
            )
        )
    return tuple(converted)


EXTERNAL_PROFILES = _release_profiles()
DISPATCHER_REGISTRY = DispatcherRegistry.from_path(
    Path(__file__).resolve().parents[1] / "io_wrapper_dispatchers.json"
)


class _ExternalProfileMixin:
    @classmethod
    def _select_system_ntdll_profile(
        cls,
        context,
        kernel_name: str,
        procs,
        profiles=None,
    ):
        # The optional argument is accepted for testability but callers cannot
        # silently replace the authenticated v0.9 registry.
        del profiles
        return super()._select_system_ntdll_profile(
            context,
            kernel_name,
            procs,
            profiles=EXTERNAL_PROFILES,
        )


class ThreadPoolTimersV09(_ExternalProfileMixin, release.ThreadPoolTimers):
    """v0.8.2 timer extraction with exact external-profile delivery."""

    _version = (0, 9, 0)


class ThreadPoolObjectsV091(_ExternalProfileMixin, release.ThreadPoolObjects):
    """v0.8.2 extraction plus exact TP_IO wrapper/direct resolution."""

    _version = (0, 9, 1)

    @staticmethod
    def _image_identity(parsed) -> Optional[ImageIdentity]:
        if (
            parsed is None
        ):
            return None
        return ImageIdentity(
            machine=parsed.machine,
            pe_timestamp=parsed.pe_timestamp,
            size_of_image=parsed.size_of_image,
            pdb_guid=parsed.pdb_guid or "",
            pdb_age=parsed.pdb_age or 0,
            pdb_name=parsed.pdb_name or "",
        )

    def _resolve_io_values(self, values, proc, profile, kernel):
        if str(values[7]) != "Io":
            return values
        process_layer = self.context.layers[proc.add_process_layer()]
        module_ranges = self._module_ranges(proc)

        def identity_for_module(base: int, size: int):
            parsed, _reason = self._parse_ntdll_identity(
                process_layer, base, size
            )
            return self._image_identity(parsed)

        def read_u64(address: int) -> int:
            try:
                return self._read_u64(process_layer, address)
            except release.exceptions.InvalidAddressException as exc:
                raise OSError("unreadable wrapper") from exc

        raw_callback = int(values[13])
        raw_context = int(values[14])
        resolution = resolve_io_callback(
            raw_callback=raw_callback,
            raw_context=raw_context,
            module_ranges=module_ranges,
            registry=DISPATCHER_REGISTRY,
            identity_for_module=identity_for_module,
            read_u64=read_u64,
            is_user_pointer=lambda value: self._is_user_pointer(
                process_layer, value
            ),
            wrapper_callback_offset=release.IO_WRAPPER_CALLBACK,
            wrapper_context_offset=release.IO_WRAPPER_CONTEXT,
        )

        # Exact KernelBase wrapper rows already carry the byte-frozen result.
        if resolution.source == "KernelBaseWrapper" and resolution.resolution_ok:
            return values

        corrected = list(values)
        corrected[15] = (
            "NativeDirect" if resolution.source == "NativeDirect" else "IoUnresolved"
        )
        corrected[16] = release.format_hints.Hex(resolution.callback)
        corrected[24] = release.format_hints.Hex(resolution.context)

        if (
            not resolution.resolution_ok
            or int(values[12]) != int(values[5])
        ):
            corrected[17] = "<unmapped>"
            corrected[18] = "<not-vad-backed>"
            corrected[19] = "Unknown"
            corrected[20] = "<not-vad-backed>"
            corrected[21] = "Unknown"
            corrected[22] = "<unreadable>"
            corrected[23] = "<unreadable>"
            corrected[25] = "<not-vad-backed>"
            corrected[51] = "Low"
            corrected[52] = 0
            corrected[53] = "Unscored"
            corrected[54] = (
                "object_pool_mismatch"
                if int(values[12]) != int(values[5])
                else f"io_callback_{resolution.reason}"
            )
            return tuple(corrected)

        callback = resolution.callback
        callback_context = resolution.context
        vad_regions = self._vad_regions(self.context, kernel, proc)
        callback_module = self._address_module(callback, module_ranges)
        callback_vad = self._vad_for_address(callback, vad_regions)
        context_vad = self._vad_for_address(callback_context, vad_regions)
        callback_dirty = self._dirty_status(process_layer, callback)
        corrected[17] = callback_module or "<unmapped>"
        corrected[18] = (
            callback_vad.protection if callback_vad else "<not-vad-backed>"
        )
        corrected[19] = (
            "Yes" if callback_vad and callback_vad.private_memory
            else "No" if callback_vad else "Unknown"
        )
        corrected[20] = (
            callback_vad.file_name or "<anonymous>"
            if callback_vad else "<not-vad-backed>"
        )
        corrected[21] = callback_dirty
        corrected[22] = self._callback_bytes(process_layer, callback)
        corrected[23] = self._callback_page_sha256(process_layer, callback)
        corrected[25] = (
            context_vad.protection if context_vad else "<not-vad-backed>"
        )

        try:
            start_routine = self._read_u64(
                process_layer,
                int(values[3]) + profile.layout.worker_factory_start_routine,
            )
        except release.exceptions.InvalidAddressException:
            start_routine = 0
        start_routine_module = self._address_module(
            start_routine, module_ranges
        )
        risk_score, risk_level, risk_reasons = self._score_pool_object_risk(
            object_type="Io",
            process_layer=process_layer,
            start_routine=start_routine,
            start_routine_module=start_routine_module,
            callback=callback,
            callback_module=callback_module,
            callback_vad=callback_vad,
            callback_dirty=callback_dirty,
            callback_context=callback_context,
            context_vad=context_vad,
        )
        if str(values[40]) == "CrossProcess":
            risk_score, risk_level, risk_reasons = self._augment_scored_risk(
                risk_score,
                risk_level,
                risk_reasons,
                15,
                "cross_process_file_completion_context",
            )
        corrected[51] = "High"
        corrected[52] = risk_score
        corrected[53] = risk_level
        corrected[54] = risk_reasons
        return tuple(corrected)

    def _objects_generator(self, procs, completion_source_procs=None):
        """Forces raw Io visibility, resolves it, then restores user filters."""

        target_procs = list(procs)
        source_procs = list(
            completion_source_procs
            if completion_source_procs is not None
            else target_procs
        )
        selection = self._select_system_ntdll_profile(
            self.context, self.config["kernel"], source_procs
        )
        if selection.profile is None:
            yield from super()._objects_generator(
                target_procs, completion_source_procs=source_procs
            )
            return

        requested_include_low = bool(
            self.config.get("include-low-confidence", False)
        )
        requested_minimum = self._minimum_risk_score(
            self.config.get("min-risk", "info")
        )
        saved: Dict[str, Tuple[bool, object]] = {}
        for key, value in (
            ("include-low-confidence", True),
            ("min-risk", "info"),
        ):
            saved[key] = (key in self.config, self.config.get(key))
            self.config[key] = value

        kernel = self.context.modules[self.config["kernel"]]
        proc_by_pid = {}
        for proc in target_procs:
            try:
                proc_by_pid[int(proc.UniqueProcessId)] = proc
            except (ValueError, release.exceptions.InvalidAddressException):
                continue
        try:
            for level, values in super()._objects_generator(
                target_procs, completion_source_procs=source_procs
            ):
                proc = proc_by_pid.get(int(values[0]))
                if proc is not None:
                    values = self._resolve_io_values(
                        values, proc, selection.profile, kernel
                    )
                if str(values[51]) == "Low" and not requested_include_low:
                    continue
                if int(values[52]) < requested_minimum:
                    continue
                yield level, values
        finally:
            for key, (was_present, value) in saved.items():
                if was_present:
                    self.config[key] = value
                else:
                    del self.config[key]
