"""Narrow v0.9.6 wrapper-mapping validation for noisy VAD trees.

The v0.9.2 validator aborted the complete VAD walk when any unrelated VAD
raised while exposing optional file metadata.  A valid wrapper mapping could
therefore be rejected because of a different, unreadable region.  This mixin
still fails closed for the loader entry and VAD that cover the callback, but
ignores faults in VADs whose readable address range cannot cover that image.
"""

from __future__ import annotations

from threadpool_inspector.volatility3_plugins import threadpool as release


class AdaptiveDispatcherRuntimeV096Mixin:
    """Validates one exact wrapper image without trusting unrelated VADs."""

    def _wrapper_mapping_record(self, proc, raw_callback, registry):
        candidates = []
        try:
            modules = proc.load_order_modules()
        except (
            AttributeError,
            TypeError,
            ValueError,
            release.exceptions.InvalidAddressException,
        ):
            return False

        for entry in modules:
            try:
                base = int(entry.DllBase)
                size = int(entry.SizeOfImage)
            except (
                AttributeError,
                TypeError,
                ValueError,
                release.exceptions.InvalidAddressException,
            ):
                # An unreadable loader range cannot safely prove that it is
                # unrelated to the callback.
                return False
            if not (base <= raw_callback < base + size):
                continue
            try:
                name = entry.BaseDllName.get_string().lower()
                full_name = entry.FullDllName.get_string()
            except (
                AttributeError,
                TypeError,
                ValueError,
                release.exceptions.InvalidAddressException,
            ):
                return False
            if name in registry.module_names:
                candidates.append((base, size, name, full_name))

        if not candidates:
            return None
        if len(candidates) != 1:
            return False
        base, size, name, full_name = candidates[0]
        if size <= 0 or not self._canonical_system32_path(full_name, name):
            return False

        try:
            vads = release.vadinfo.VadInfo.list_vads(proc)
        except (
            AttributeError,
            TypeError,
            ValueError,
            release.exceptions.InvalidAddressException,
        ):
            return False

        matches = []
        for vad in vads:
            try:
                start = int(vad.get_start())
                end = int(vad.get_end())
            except (
                AttributeError,
                IndexError,
                TypeError,
                ValueError,
                release.exceptions.InvalidAddressException,
            ):
                # This VAD cannot be shown to cover the exact loader base.
                # It is not accepted as evidence, but neither can it poison a
                # separately readable, exact-base image VAD.
                continue
            if start != base or end + 1 < base + size:
                continue
            try:
                file_name = vad.get_file_name()
                private = bool(vad.get_private_memory())
                image = int(vad.Subsection.ControlArea.u.Flags.Image)
                control_area = int(vad.Subsection.ControlArea)
            except (
                AttributeError,
                IndexError,
                TypeError,
                ValueError,
                release.exceptions.InvalidAddressException,
            ):
                # Once the address range matches, missing provenance is a
                # hard rejection rather than an invitation to fall back.
                return False
            if not self._canonical_system32_path(file_name, name):
                continue
            if private or image != 1:
                continue
            matches.append((name, base, size, control_area))

        return matches[0] if len(matches) == 1 else False
