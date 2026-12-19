"""Read-only exact-profile diagnostics for the public release facade."""

from __future__ import annotations

from volatility3.framework import renderers
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.identity_diagnostics import (
    explain_selection_reason,
)
from threadpool_inspector_v09.volatility3_plugins.threadpool_global_v0110 import (
    GLOBAL_RELEASE_PROFILES_V0110,
    NO_PDB_SERVER_PROFILE_ID,
    ThreadPoolObjectsGlobalV0110,
)


class ThreadPoolProfileInfoV1(ThreadPoolObjectsGlobalV0110):
    """Report exact identity selection without parsing Thread Pool objects."""

    _version = (1, 0, 0)
    _requirement_names = frozenset(
        {"kernel", "pslist", "psscan", "process-source"}
    )

    @classmethod
    def get_requirements(cls):
        return [
            item
            for item in super().get_requirements()
            if item.name in cls._requirement_names
        ]

    def _profile_info_selection(self):
        """Select an exact profile using the requested safe process source."""

        source = str(self.config.get("process-source", "scan-fallback"))
        if source not in self.PROCESS_SOURCE_CHOICES:
            raise ValueError(f"Unsupported process-source: {source}")
        active = list(
            pslist.PsList.list_processes(
                context=self.context,
                kernel_module_name=self.config["kernel"],
            )
        )
        active_selection = self._raw_selection_v0110(active) if active else None

        if source == "active":
            if active_selection is None:
                return (
                    release.ProfileSelection(
                        None, None, "active_process_list_empty"
                    ),
                    "active",
                )
            return active_selection, "active"

        force_registered_scan = bool(
            source == "scan-fallback"
            and active_selection is not None
            and active_selection.profile is not None
            and active_selection.profile.profile_id == NO_PDB_SERVER_PROFILE_ID
        )
        if (
            source == "scan-fallback"
            and active_selection is not None
            and not force_registered_scan
        ):
            # Contradictory or ambiguous active evidence is terminal.  Scan
            # fallback is allowed only when the active list cannot observe an
            # identity at all.
            if (
                active_selection.profile is not None
                or active_selection.reason != "ntdll_identity_unknown"
            ):
                return active_selection, "active"

        scanned = self._authenticated_scanned_processes()
        if not scanned:
            if active_selection is not None:
                return active_selection, "active"
            return (
                release.ProfileSelection(
                    None, None, "no_authenticated_process_identity"
                ),
                "scanned",
            )
        scanned_selection = self._raw_selection_v0110(scanned)
        if force_registered_scan and (
            scanned_selection.profile is None
            or scanned_selection.profile.profile_id != NO_PDB_SERVER_PROFILE_ID
        ):
            return (
                release.ProfileSelection(
                    None, None, "registered_scan_identity_mismatch"
                ),
                "scanned",
            )
        return scanned_selection, "scanned"

    def _profile_info_generator(self):
        build = release.ThreadPoolTimers._windows_build(
            self.context, self.config["kernel"]
        )
        product_type = release.ThreadPoolTimers._windows_product_type(
            self.context, self.config["kernel"]
        )
        selection, process_source = self._profile_info_selection()
        profile = selection.profile
        identity = selection.identity
        diagnostic = explain_selection_reason(
            str(selection.reason), profile is not None
        )
        yield (
            0,
            (
                "Supported" if profile is not None else "Unsupported",
                str(selection.reason),
                diagnostic.explanation,
                diagnostic.recommended_action,
                int(build),
                str(product_type),
                profile.profile_id if profile is not None else "<none>",
                process_source,
                format_hints.Hex(
                    int(identity.machine) if identity is not None else 0
                ),
                format_hints.Hex(
                    int(identity.pe_timestamp) if identity is not None else 0
                ),
                format_hints.Hex(
                    int(identity.size_of_image) if identity is not None else 0
                ),
                str(identity.pdb_guid or "") if identity is not None else "",
                int(identity.pdb_age or 0) if identity is not None else 0,
                str(identity.pdb_name or "") if identity is not None else "",
                len(GLOBAL_RELEASE_PROFILES_V0110),
                "No Thread Pool object parsing performed",
            ),
        )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("Status", str),
                ("Reason", str),
                ("Explanation", str),
                ("RecommendedAction", str),
                ("KernelBuild", int),
                ("ProductType", str),
                ("ProfileID", str),
                ("ProcessSource", str),
                ("NtdllMachine", format_hints.Hex),
                ("NtdllPETimestamp", format_hints.Hex),
                ("NtdllSizeOfImage", format_hints.Hex),
                ("NtdllPdbGuid", str),
                ("NtdllPdbAge", int),
                ("NtdllPdbName", str),
                ("RegisteredProfiles", int),
                ("SafetyBoundary", str),
            ],
            self._profile_info_generator(),
        )
