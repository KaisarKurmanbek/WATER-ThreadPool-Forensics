"""Candidate-v3 RAM probe with explicit pairing-heap layout authority."""

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.adaptive_candidate_v3 import (
    dispatcher_registry_for_candidate_v3,
    load_research_candidate_v3,
)
from threadpool_inspector_v09.volatility3_plugins.adaptive_probe_v096 import (
    ThreadPoolAdaptiveProbeV096,
)
from threadpool_inspector_v09.volatility3_plugins.timer_heap_orphan_v095 import (
    TimerHeapOrphanRootV095Mixin,
)


class ThreadPoolAdaptiveProbeV098(
    TimerHeapOrphanRootV095Mixin,
    ThreadPoolAdaptiveProbeV096,
):
    """V3-only probe; v1/v2 entry points remain byte-frozen."""

    _version = (0, 9, 8)

    def _load_candidate_profile(self) -> None:
        value = self.config.get("candidate-profile")
        if not value:
            raise ValueError("candidate v3 profile is required")
        candidate_raw = self._candidate_path(str(value)).read_bytes()
        candidate, facts, identity = load_research_candidate_v3(candidate_raw)
        self._adaptive_dispatcher_registry = dispatcher_registry_for_candidate_v3(
            candidate
        )
        self._adaptive_dispatcher_v2 = True
        self._adaptive_dispatcher_witnesses = None
        build = int(candidate["build_claim"])
        self._candidate_profile = release.ThreadPoolProfile(
            profile_id=f"probe-v3-{identity.pdb_guid[:8].lower()}",
            build=build,
            product_types=(str(candidate["product_type_claim"]),),
            machine=identity.machine,
            pe_timestamp=identity.pe_timestamp,
            size_of_image=identity.size_of_image,
            pdb_guid=identity.pdb_guid,
            pdb_age=identity.pdb_age,
            pdb_name=identity.pdb_name,
            layout=release.ThreadPoolLayout(build=build, **facts["layout"]),
            vfunc_deltas={
                delta: object_type
                for object_type, delta in facts["vfunc_deltas"].items()
            },
            vfunc_rvas={
                rva: object_type
                for object_type, rva in facts["vfunc_rvas"].items()
            },
        )
        self._candidate_object_layout = facts["object_layout"]
