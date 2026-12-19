"""Automatic exact-profile runtime after strict multi-capture registration."""

from pathlib import Path

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.adaptive_dispatchers import ExactDispatcherRegistry
from threadpool_inspector_v09.io_callback_resolution import DispatcherRegistry
from threadpool_inspector_v09.volatility3_plugins.adaptive_dispatcher_runtime import (
    AdaptiveDispatcherRuntimeMixin,
)
from threadpool_inspector_v09.volatility3_plugins.exact_rva_classification_v093 import (
    ExactRvaClassificationV093Mixin,
)
from threadpool_inspector_v09.volatility3_plugins.threadpool_v091 import (
    ThreadPoolObjectsV091,
)


GLOBAL_PROFILE_IDS = frozenset(
    {"adaptive-global-26100-c031d45b-d804386bb6c8"}
)
_dispatcher_source = Path(__file__).resolve().parents[1] / "global_io_wrapper_dispatchers.json"
GLOBAL_DISPATCHER_REGISTRY = ExactDispatcherRegistry(
    DispatcherRegistry.from_path(_dispatcher_source).profiles
)


class ThreadPoolObjectsGlobalV094(
    ExactRvaClassificationV093Mixin,
    AdaptiveDispatcherRuntimeMixin,
    ThreadPoolObjectsV091,
):
    """Ordinary no-extra-arguments view for globally registered identities."""

    _version = (0, 9, 4)

    def _objects_generator(self, procs, completion_source_procs=None):
        procs = tuple(procs)
        identity_procs = tuple(
            release.pslist.PsList.list_processes(
                context=self.context,
                kernel_module_name=self.config["kernel"],
            )
        )
        selection = self._select_system_ntdll_profile(
            self.context, self.config["kernel"], identity_procs
        )
        enabled = (
            selection.profile is not None
            and selection.profile.profile_id in GLOBAL_PROFILE_IDS
        )
        self._adaptive_dispatcher_registry = (
            GLOBAL_DISPATCHER_REGISTRY if enabled else None
        )
        self._adaptive_dispatcher_v2 = enabled
        self._adaptive_dispatcher_witnesses = None
        try:
            yield from super()._objects_generator(
                procs,
                completion_source_procs=(
                    identity_procs
                    if completion_source_procs is None
                    else completion_source_procs
                ),
            )
        finally:
            self._adaptive_dispatcher_registry = None
            self._adaptive_dispatcher_v2 = False
            self._adaptive_dispatcher_witnesses = None
