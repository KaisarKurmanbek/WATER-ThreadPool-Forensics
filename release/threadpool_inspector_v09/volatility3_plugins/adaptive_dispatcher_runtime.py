"""Fail-closed RAM authentication for candidate-scoped Win32 TP_IO wrappers."""

from __future__ import annotations

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.adaptive_dispatchers import (
    CrossProcessWitnessRegistry,
    ExactDispatcherRegistry,
    RejectingDispatcherRegistry,
)
from threadpool_inspector_v09.volatility3_plugins import threadpool_v091 as v091


class AdaptiveDispatcherRuntimeMixin:
    """Uses an exact candidate registry only for one synchronous row resolve."""

    _adaptive_dispatcher_registry = None
    _adaptive_dispatcher_v2 = False
    _adaptive_dispatcher_witnesses = None

    @staticmethod
    def _canonical_system32_path(path: str, module_name: str) -> bool:
        normalized = str(path).replace("\\", "/").lower()
        return normalized.endswith(f"/windows/system32/{module_name.lower()}")

    def _wrapper_mapping_record(
        self, proc, raw_callback: int, registry: ExactDispatcherRegistry
    ):
        """Returns a shared-image record, None for native, or False if invalid."""

        candidates = []
        try:
            for entry in proc.load_order_modules():
                base = int(entry.DllBase)
                size = int(entry.SizeOfImage)
                name = entry.BaseDllName.get_string().lower()
                if (
                    name in registry.module_names
                    and base <= raw_callback < base + size
                ):
                    full_name = entry.FullDllName.get_string()
                    candidates.append((base, size, name, full_name))
        except (
            AttributeError,
            TypeError,
            ValueError,
            release.exceptions.InvalidAddressException,
        ):
            return False
        if not candidates:
            return None  # native/direct callback outside wrapper modules
        if len(candidates) != 1:
            return False
        base, size, name, full_name = candidates[0]
        if size <= 0 or not self._canonical_system32_path(full_name, name):
            return False

        matches = []
        try:
            for vad in release.vadinfo.VadInfo.list_vads(proc):
                start = int(vad.get_start())
                end = int(vad.get_end())
                if start != base or end + 1 < base + size:
                    continue
                file_name = vad.get_file_name()
                if not self._canonical_system32_path(file_name, name):
                    continue
                if bool(vad.get_private_memory()):
                    continue
                image = int(vad.Subsection.ControlArea.u.Flags.Image)
                if image != 1:
                    continue
                matches.append(
                    (
                        name,
                        base,
                        size,
                        int(vad.Subsection.ControlArea),
                    )
                )
        except (
            AttributeError,
            IndexError,
            TypeError,
            ValueError,
            release.exceptions.InvalidAddressException,
        ):
            return False
        return matches[0] if len(matches) == 1 else False

    def _exact_shared_image_witnesses(self, registry: ExactDispatcherRegistry):
        if self._adaptive_dispatcher_witnesses is not None:
            return self._adaptive_dispatcher_witnesses
        witnesses = set()
        required_modules = set(registry.module_names)
        try:
            processes = release.pslist.PsList.list_processes(
                context=self.context,
                kernel_module_name=self.config["kernel"],
            )
            for process in processes:
                try:
                    layer = self.context.layers[process.add_process_layer()]
                    for entry in process.load_order_modules():
                        name = entry.BaseDllName.get_string().lower()
                        if name not in registry.module_names:
                            continue
                        base = int(entry.DllBase)
                        size = int(entry.SizeOfImage)
                        parsed, _reason = self._parse_ntdll_identity(
                            layer, base, size
                        )
                        identity = self._image_identity(parsed)
                        if identity is None:
                            continue
                        profile = registry.match(name, identity)
                        if profile is None:
                            continue
                        mapping = self._wrapper_mapping_record(
                            process,
                            base + profile.basep_tp_io_callback_rva,
                            registry,
                        )
                        if mapping:
                            witnesses.add(mapping)
                            if {
                                record[0] for record in witnesses
                            } == required_modules:
                                break
                except (
                    AttributeError,
                    TypeError,
                    ValueError,
                    release.exceptions.InvalidAddressException,
                ):
                    continue
                if {
                    record[0] for record in witnesses
                } == required_modules:
                    break
        except (
            AttributeError,
            TypeError,
            ValueError,
            release.exceptions.InvalidAddressException,
        ):
            witnesses = set()
        self._adaptive_dispatcher_witnesses = frozenset(witnesses)
        return self._adaptive_dispatcher_witnesses

    def _resolve_io_values(self, values, proc, profile, kernel):
        registry = self._adaptive_dispatcher_registry
        if registry is None:
            return super()._resolve_io_values(values, proc, profile, kernel)
        selected = registry
        if self._adaptive_dispatcher_v2 and str(values[7]) == "Io":
            mapping = self._wrapper_mapping_record(
                proc, int(values[13]), registry
            )
            if mapping is False:
                selected = RejectingDispatcherRegistry(registry.profiles)
            elif mapping is not None:
                witnesses = self._exact_shared_image_witnesses(registry)
                if mapping in witnesses:
                    module, _base, _size, _control_area = mapping
                    allowed = {
                        (
                            profile.module_name,
                            profile.identity.machine,
                            profile.identity.pe_timestamp,
                            profile.identity.size_of_image,
                        )
                        for profile in registry.profiles
                        if profile.module_name == module
                    }
                    selected = CrossProcessWitnessRegistry(
                        registry.profiles, allowed
                    )

        # V091 is retained byte-for-byte for historical evidence.  Limit its
        # legacy module-global override to this synchronous call and restore it
        # even if parsing raises; it never spans a generator yield.
        saved = v091.DISPATCHER_REGISTRY
        v091.DISPATCHER_REGISTRY = selected
        try:
            return super()._resolve_io_values(values, proc, profile, kernel)
        finally:
            v091.DISPATCHER_REGISTRY = saved
