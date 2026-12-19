"""Normal dump-scoped objects view for adaptive candidate schema v3."""

import json

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.adaptive_candidate_v3 import (
    dispatcher_registry_for_candidate_v3,
    prepare_runtime_profile_v3,
)
from threadpool_inspector_v09.adaptive_runtime import (
    local_path,
    require_capture_in_layer_stack,
)
from threadpool_inspector_v09.profile_registry import ProfileIdentity
from threadpool_inspector_v09.volatility3_plugins.threadpool_adaptive_v097 import (
    ThreadPoolObjectsAdaptiveV097,
)
from threadpool_inspector_v09.volatility3_plugins.timer_heap_orphan_v095 import (
    TimerHeapOrphanRootV095Mixin,
)


class ThreadPoolObjectsAdaptiveV098(
    TimerHeapOrphanRootV095Mixin,
    ThreadPoolObjectsAdaptiveV097,
):
    """Keeps old adaptive evidence frozen while loading v3 explicitly."""

    _version = (0, 9, 8)

    def _objects_generator(self, procs, completion_source_procs=None):
        """Score a heap-only timer after its narrow root is normalized.

        The orphan mixin removes the provisional ``PoolObjectList`` label only
        after the inherited v0.9.7 scorer has seen the row.  Reapply the
        idempotent orphan rule only for that newly exposed TimerHeap case;
        linked timers and independently rooted Wait/Io rows stay untouched.
        """

        for level, values in super()._objects_generator(
            procs,
            completion_source_procs=completion_source_procs,
        ):
            roots = {part for part in str(values[8]).split(",") if part}
            reasons = str(values[54]) if len(values) >= 55 else ""
            if (
                "TimerHeap" in roots
                and "PoolObjectList" not in roots
                and "object_unlinked_from_pool_list" not in reasons.split(";")
            ):
                values = self._augment_orphan_risk(values)
            yield level, values

    def _load_runtime_profile(self):
        candidate_raw = local_path(str(self.config["candidate-profile"])).read_bytes()
        candidate = json.loads(candidate_raw.decode("utf-8"))
        self._adaptive_dispatcher_registry = dispatcher_registry_for_candidate_v3(
            candidate
        )
        self._adaptive_dispatcher_v2 = True
        self._adaptive_dispatcher_witnesses = None
        report = json.loads(
            local_path(str(self.config["ram-consensus"])).read_text(encoding="utf-8")
        )
        capture_path = local_path(str(self.config["capture-path"]))
        kernel = self.context.modules[self.config["kernel"]]
        require_capture_in_layer_stack(self.context, kernel.layer_name, capture_path)
        document = prepare_runtime_profile_v3(candidate_raw, report, capture_path)
        identity = ProfileIdentity(**document["identity"]).normalized()
        self._runtime_profile = release.ThreadPoolProfile(
            profile_id=document["profile_id"],
            build=int(document["build"]),
            product_types=tuple(document["product_types"]),
            machine=identity.machine,
            pe_timestamp=identity.pe_timestamp,
            size_of_image=identity.size_of_image,
            pdb_guid=identity.pdb_guid,
            pdb_age=identity.pdb_age,
            pdb_name=identity.pdb_name,
            layout=release.ThreadPoolLayout(
                build=int(document["build"]), **document["layout"]
            ),
            vfunc_deltas={
                int(delta): object_type
                for object_type, delta in document["vfunc_deltas"].items()
            },
            vfunc_rvas={
                int(rva): object_type
                for object_type, rva in document["vfunc_rvas"].items()
            },
        )
        self._runtime_object_layout = document["object_layout"]
