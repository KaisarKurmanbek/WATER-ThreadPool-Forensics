"""Exact-capture, research-only full benign Thread Pool inventory.

This separate entry point leaves the single-PID cross-build probe unchanged.
It accepts one authorization cryptographically bound to an exercised benign
capture and emits every recovered process row with explicit research markers.
An external attested runner must verify the RAW hash before and after use.
"""

from __future__ import annotations

from volatility3.framework import renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from threadpool_inspector_v09.cross_build_benign_inventory import (
    bind_benign_full_dispatcher_authorization,
)
from volatility3.plugins.cross_build_probe_v098 import (
    ThreadPoolCrossBuildProbeV098,
)


class ThreadPoolCrossBuildBenignInventoryV098(ThreadPoolCrossBuildProbeV098):
    """Runs an unfiltered inventory only for one exact authorized benign RAW."""

    _version = (0, 9, 8)

    @classmethod
    def get_requirements(cls):
        inherited = [
            item
            for item in super().get_requirements()
            if item.name
            not in {
                "pid",
                "cross-build-dispatcher-evidence",
                "cross-build-dispatcher-pe",
            }
        ]
        return inherited + [
            requirements.StringRequirement(
                name="cross-build-dispatcher-evidence",
                description="Exact live dispatcher evidence bound to this inventory",
                optional=False,
            ),
            requirements.StringRequirement(
                name="cross-build-dispatcher-pe",
                description="Exact PE bound to the live dispatcher evidence",
                optional=False,
            ),
            requirements.StringRequirement(
                name="benign-full-authorization",
                description="Exact research-only benign full-inventory authorization",
                optional=False,
            ),
            requirements.StringRequirement(
                name="benign-finalized-capture",
                description="Finalized benign capture bound to the authorization",
                optional=False,
            ),
        ]

    def _bind_full_inventory_authorization(self) -> None:
        if self.config.get("pid", None) not in (None, []):
            raise ValueError("full benign inventory rejects every PID filter")
        authorization_path = self._candidate_path(
            str(self.config["benign-full-authorization"])
        )
        hypothesis_path = self._candidate_path(
            str(self.config["cross-build-hypothesis"])
        )
        profile_path = self._candidate_path(
            str(self.config["cross-build-probe-profile"])
        )
        finalized_path = self._candidate_path(
            str(self.config["benign-finalized-capture"])
        )
        dispatcher_evidence_path = self._candidate_path(
            str(self.config["cross-build-dispatcher-evidence"])
        )
        dispatcher_pe_path = self._candidate_path(
            str(self.config["cross-build-dispatcher-pe"])
        )
        authorization, authorization_sha = bind_benign_full_dispatcher_authorization(
            authorization_path,
            hypothesis_path,
            profile_path,
            finalized_path,
            dispatcher_evidence_path,
            dispatcher_pe_path,
        )
        self._benign_full_authorization = authorization
        self._benign_full_authorization_sha256 = authorization_sha

    # The parent profile loader calls this before scanning.  For this separate
    # entrypoint it validates the exact benign authorization instead of a PID.
    def _require_single_pid(self) -> int:
        self._bind_full_inventory_authorization()
        return int(self._benign_full_authorization["workload"]["pid"])

    def _full_generator(self, procs, all_procs):
        for level, values in self._attested_generator(procs, all_procs):
            yield (
                level,
                tuple(values)
                + (
                    self._benign_full_authorization_sha256,
                    True,
                ),
            )

    def run(self) -> renderers.TreeGrid:
        self._bind_full_inventory_authorization()
        all_procs = list(self._pool_scanned_processes())
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("NtdllBase", format_hints.Hex),
                ("WorkerFactory", format_hints.Hex),
                ("StartRoutine", format_hints.Hex),
                ("StartRoutineModule", str),
                ("StartParameter", format_hints.Hex),
                ("Pool", format_hints.Hex),
                ("PoolFlinkBack", format_hints.Hex),
                ("PoolBlinkForward", format_hints.Hex),
                ("CompletionPortCorrelated", bool),
                ("Object", format_hints.Hex),
                ("ExpectedType", str),
                ("VFuncs", format_hints.Hex),
                ("RawPool", format_hints.Hex),
                ("Roots", str),
                ("Callback", format_hints.Hex),
                ("CallbackModule", str),
                ("CallbackExecutable", bool),
                ("ObjectFlinkBack", format_hints.Hex),
                ("ObjectBlinkForward", format_hints.Hex),
                ("HypothesisSHA256", str),
                ("ProbeProfileSHA256", str),
                ("ProbeProfileId", str),
                ("ResearchOnly", bool),
                ("BenignFullAuthorizationSHA256", str),
                ("FullInventoryResearchOnly", bool),
            ],
            self._full_generator(all_procs, all_procs),
        )
