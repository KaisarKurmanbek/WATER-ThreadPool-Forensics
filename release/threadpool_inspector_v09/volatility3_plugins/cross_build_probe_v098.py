"""Bounded research-only RAM probe for an explicit cross-build hypothesis.

This entry point cannot load, register, or promote a normal profile.  It only
accepts a hash-bound hypothesis/profile pair and exactly one PID.  TP_IO wrapper
resolution remains fail-closed unless an explicit evidence document and its
exact PE are both supplied; runtime use additionally requires the inherited
shared-image ControlArea witness.
"""

from __future__ import annotations

from volatility3.framework import renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.adaptive_dispatchers import (
    ExactDispatcherRegistry,
    RejectingDispatcherRegistry,
)
from threadpool_inspector_v09.cross_build_dispatcher_evidence import (
    load_cross_build_dispatcher_profile,
)
from threadpool_inspector_v09.cross_build_probe_contract import (
    bind_cross_build_probe_inputs,
    read_stable_regular,
    require_single_pid,
)
from threadpool_inspector_v09.volatility3_plugins import threadpool_v091 as v091
from threadpool_inspector_v09.volatility3_plugins.adaptive_probe_no_pdb_v097 import (
    ThreadPoolNoPdbProbeV097,
)


class ThreadPoolCrossBuildProbeV098(ThreadPoolNoPdbProbeV097):
    """Emits attested raw rows without granting any profile authority."""

    _version = (0, 9, 8)

    @classmethod
    def get_requirements(cls):
        inherited = [
            item
            for item in super().get_requirements()
            if item.name not in {"no-pdb-evidence", "live-dispatcher-evidence"}
        ]
        return inherited + [
            requirements.StringRequirement(
                name="cross-build-hypothesis",
                description="Explicit research-only cross-build hypothesis",
                optional=False,
            ),
            requirements.StringRequirement(
                name="cross-build-probe-profile",
                description="Explicit non-loadable profile bound to the hypothesis",
                optional=False,
            ),
            requirements.StringRequirement(
                name="cross-build-dispatcher-evidence",
                description="Optional exact TP_IO dispatcher research evidence",
                optional=True,
            ),
            requirements.StringRequirement(
                name="cross-build-dispatcher-pe",
                description="Exact dispatcher PE bound to the optional evidence",
                optional=True,
            ),
        ]

    def _require_single_pid(self) -> int:
        return require_single_pid(self.config.get("pid", None))

    def _load_candidate_profile(self) -> None:
        self._require_single_pid()
        hypothesis_path = self._candidate_path(
            str(self.config["cross-build-hypothesis"])
        )
        profile_path = self._candidate_path(
            str(self.config["cross-build-probe-profile"])
        )
        bound = bind_cross_build_probe_inputs(hypothesis_path, profile_path)
        profile = bound.profile
        identity = profile["identity"]
        build = int(profile["build"])
        self._candidate_profile = release.ThreadPoolProfile(
            profile_id=str(profile["profile_id"]),
            build=build,
            product_types=(str(profile["product_type"]),),
            machine=int(identity["machine"]),
            pe_timestamp=int(identity["pe_timestamp"]),
            size_of_image=int(identity["size_of_image"]),
            pdb_guid=str(identity["pdb_guid"]),
            pdb_age=int(identity["pdb_age"]),
            pdb_name=str(identity["pdb_name"]),
            layout=release.ThreadPoolLayout(
                build=build,
                **{name: int(value) for name, value in profile["layout"].items()},
            ),
            vfunc_deltas={
                int(delta): object_type
                for object_type, delta in profile["vfunc_deltas"].items()
            },
            vfunc_rvas={
                int(rva): object_type
                for object_type, rva in profile["vfunc_rvas"].items()
            },
        )
        self._candidate_object_layout = {
            name: int(value)
            for name, value in profile["object_layout"].items()
        }
        dispatcher_evidence = self.config.get(
            "cross-build-dispatcher-evidence", None
        )
        dispatcher_pe = self.config.get("cross-build-dispatcher-pe", None)
        if bool(dispatcher_evidence) != bool(dispatcher_pe):
            raise ValueError(
                "cross-build dispatcher evidence and PE must be supplied together"
            )
        if dispatcher_evidence:
            evidence_path = self._candidate_path(str(dispatcher_evidence))
            pe_path = self._candidate_path(str(dispatcher_pe))
            _dispatcher_document, dispatcher_profile = (
                load_cross_build_dispatcher_profile(
                    evidence_raw=read_stable_regular(
                        evidence_path, "cross-build dispatcher evidence"
                    ),
                    hypothesis_raw=bound.hypothesis_raw,
                    profile_raw=bound.profile_raw,
                    dispatcher_pe=pe_path,
                )
            )
            self._adaptive_dispatcher_registry = ExactDispatcherRegistry(
                [dispatcher_profile]
            )
            self._adaptive_dispatcher_v2 = True
        else:
            # Keep wrapper-module recognition while rejecting every dispatcher
            # match. Otherwise a wrapper could be mistaken for a direct callback.
            self._adaptive_dispatcher_registry = RejectingDispatcherRegistry(
                v091.DISPATCHER_REGISTRY.profiles
            )
            self._adaptive_dispatcher_v2 = False
        self._adaptive_dispatcher_witnesses = None
        self._cross_build_hypothesis_sha256 = bound.hypothesis_sha256
        self._cross_build_profile_sha256 = bound.profile_sha256
        self._cross_build_profile_id = str(profile["profile_id"])

    def _attested_generator(self, procs, all_procs):
        for level, values in self._probe_generator(procs, all_procs):
            yield (
                level,
                tuple(values)
                + (
                    self._cross_build_hypothesis_sha256,
                    self._cross_build_profile_sha256,
                    self._cross_build_profile_id,
                    True,
                ),
            )

    def run(self) -> renderers.TreeGrid:
        self._require_single_pid()
        filter_func = pslist.PsList.create_pid_filter(self.config["pid"])
        all_procs = list(self._pool_scanned_processes())
        procs = [proc for proc in all_procs if not filter_func(proc)]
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
            ],
            self._attested_generator(procs, all_procs),
        )
