"""Normal ThreadPoolObjects output using a verified dump-scoped profile."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict

from volatility3.framework.configuration import requirements

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.adaptive_runtime import (
    local_path,
    prepare_runtime_profile,
    require_capture_in_layer_stack,
)
from threadpool_inspector_v09.profile_registry import ProfileIdentity
from threadpool_inspector_v09.adaptive_dispatchers import registry_for_candidate
from threadpool_inspector_v09.volatility3_plugins.adaptive_dispatcher_runtime import (
    AdaptiveDispatcherRuntimeMixin,
)
from threadpool_inspector_v09.volatility3_plugins import threadpool_v091 as v091
from threadpool_inspector_v09.volatility3_plugins.threadpool_v091 import (
    ThreadPoolObjectsV091,
)


class ThreadPoolObjectsAdaptiveV092(
    AdaptiveDispatcherRuntimeMixin, ThreadPoolObjectsV091
):
    """Re-evaluates candidate+RAM proof before emitting normal object rows."""

    _version = (0, 9, 2)
    _runtime_profile = None
    _runtime_object_layout = None

    @classmethod
    def get_requirements(cls):
        return super().get_requirements() + [
            requirements.StringRequirement(
                name="candidate-profile",
                description="Complete symbol/disassembly research candidate",
                optional=False,
            ),
            requirements.StringRequirement(
                name="ram-consensus",
                description="RAM-consensus report produced by the adaptive probe",
                optional=False,
            ),
            requirements.StringRequirement(
                name="capture-path",
                description="Local RAW path; must back the active layer stack",
                optional=False,
            ),
        ]

    @staticmethod
    def _offset_names() -> Dict[str, str]:
        return {
            "pool_object_list": "POOL_OBJECT_LIST",
            "pool_task_queues": "POOL_TASK_QUEUES",
            "pool_completion_port_handle": "POOL_COMPLETION_PORT_HANDLE",
            "object_vfuncs": "OBJECT_VFUNCS",
            "object_callback": "OBJECT_CALLBACK",
            "object_context": "OBJECT_CONTEXT",
            "object_pool": "OBJECT_POOL",
            "object_pool_links": "OBJECT_POOL_LINKS",
            "wait_handle": "WAIT_HANDLE",
            "wait_packet": "WAIT_PACKET",
            "wait_direct": "WAIT_DIRECT",
            "wait_completion_key_context": "WAIT_COMPLETION_KEY_CONTEXT",
            "wait_completion_apc_context": "WAIT_COMPLETION_APC_CONTEXT",
            "io_file_handle": "IO_FILE_HANDLE",
            "io_direct": "IO_DIRECT",
            "io_wrapper_callback": "IO_WRAPPER_CALLBACK",
            "io_wrapper_context": "IO_WRAPPER_CONTEXT",
            "work_task_list": "WORK_TASK_LIST",
        }

    def _load_runtime_profile(self):
        candidate_raw = local_path(
            str(self.config["candidate-profile"])
        ).read_bytes()
        candidate_document = json.loads(candidate_raw.decode("utf-8"))
        self._adaptive_dispatcher_registry = registry_for_candidate(
            candidate_document, v091.DISPATCHER_REGISTRY
        )
        self._adaptive_dispatcher_v2 = (
            candidate_document.get("schema")
            == "threadpool-profile-candidate/v2"
        )
        self._adaptive_dispatcher_witnesses = None
        report = json.loads(
            local_path(str(self.config["ram-consensus"])).read_text(
                encoding="utf-8"
            )
        )
        capture_path = local_path(str(self.config["capture-path"]))
        kernel = self.context.modules[self.config["kernel"]]
        require_capture_in_layer_stack(
            self.context, kernel.layer_name, capture_path
        )
        document = prepare_runtime_profile(candidate_raw, report, capture_path)
        identity_doc = document["identity"]
        identity = ProfileIdentity(**identity_doc).normalized()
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

    def _select_system_ntdll_profile(
        self, context, kernel_name: str, procs, profiles=None
    ):
        del profiles
        if self._runtime_profile is not None:
            return release.ThreadPoolTimers._select_system_ntdll_profile(
                context,
                kernel_name,
                procs,
                profiles=(self._runtime_profile,),
            )
        return super()._select_system_ntdll_profile(context, kernel_name, procs)

    def _objects_generator(self, procs, completion_source_procs=None):
        self._load_runtime_profile()
        saved = {}
        try:
            for field, constant in self._offset_names().items():
                saved[constant] = getattr(release, constant)
                setattr(release, constant, int(self._runtime_object_layout[field]))
            yield from super()._objects_generator(
                procs, completion_source_procs=completion_source_procs
            )
        finally:
            for constant, value in saved.items():
                setattr(release, constant, value)
