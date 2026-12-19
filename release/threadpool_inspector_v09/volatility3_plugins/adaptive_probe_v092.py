"""Raw RAM-consensus observations for dump-scoped adaptive promotion."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, Iterator, Set, Tuple
from urllib.parse import unquote, urlparse

from volatility3.framework import exceptions, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import handles, pslist

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.adaptive_promotion import load_research_candidate
from threadpool_inspector_v09.adaptive_dispatchers import registry_for_candidate
from threadpool_inspector_v09.volatility3_plugins.adaptive_dispatcher_runtime import (
    AdaptiveDispatcherRuntimeMixin,
)
from threadpool_inspector_v09.volatility3_plugins import threadpool_v091 as v091
from threadpool_inspector_v09.volatility3_plugins.threadpool_v091 import (
    ThreadPoolObjectsV091,
)


class ThreadPoolAdaptiveProbeV092(
    AdaptiveDispatcherRuntimeMixin, ThreadPoolObjectsV091
):
    """Emits raw cross-root values; it does not promote a profile itself."""

    _version = (0, 9, 2)
    _candidate_profile = None
    _candidate_object_layout = None

    @classmethod
    def get_requirements(cls):
        return super().get_requirements() + [
            requirements.StringRequirement(
                name="candidate-profile",
                description=(
                    "Complete research-only candidate used only to collect "
                    "promotion evidence"
                ),
                optional=True,
            )
        ]

    @staticmethod
    def _candidate_path(value: str) -> Path:
        parsed = urlparse(value)
        if parsed.scheme in ("", "file"):
            return Path(unquote(parsed.path if parsed.scheme else value))
        raise ValueError("candidate-profile must be a local path or file URI")

    def _load_candidate_profile(self) -> None:
        value = self.config.get("candidate-profile")
        if not value:
            self._candidate_profile = None
            self._candidate_object_layout = None
            self._adaptive_dispatcher_registry = v091.DISPATCHER_REGISTRY
            self._adaptive_dispatcher_v2 = False
            self._adaptive_dispatcher_witnesses = None
            return
        candidate_raw = self._candidate_path(str(value)).read_bytes()
        candidate, facts, identity = load_research_candidate(candidate_raw)
        self._adaptive_dispatcher_registry = registry_for_candidate(
            candidate, v091.DISPATCHER_REGISTRY
        )
        self._adaptive_dispatcher_v2 = (
            candidate.get("schema") == "threadpool-profile-candidate/v2"
        )
        self._adaptive_dispatcher_witnesses = None
        build = int(candidate["build_claim"])
        product_type = str(candidate["product_type_claim"])
        self._candidate_profile = release.ThreadPoolProfile(
            profile_id=f"probe-only-{identity.pdb_guid[:8].lower()}",
            build=build,
            product_types=(product_type,),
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

    def _select_system_ntdll_profile(
        self, context, kernel_name: str, procs, profiles=None
    ):
        del profiles
        if self._candidate_profile is not None:
            return release.ThreadPoolTimers._select_system_ntdll_profile(
                context,
                kernel_name,
                procs,
                profiles=(self._candidate_profile,),
            )
        return super()._select_system_ntdll_profile(
            context, kernel_name, procs
        )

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

    @classmethod
    def _list_reciprocity(cls, layer, owner: int, offset: int) -> Tuple[int, int]:
        try:
            head = owner + offset
            flink = cls._read_u64(layer, head)
            blink = cls._read_u64(layer, head + 8)
            return cls._read_u64(layer, flink + 8), cls._read_u64(layer, blink)
        except (ValueError, exceptions.InvalidAddressException):
            return 0, 0

    def _probe_generator(self, procs, all_procs) -> Iterator[Tuple[int, tuple]]:
        self._load_candidate_profile()
        saved_offsets = {}
        if self._candidate_object_layout is not None:
            for field, constant in self._offset_names().items():
                saved_offsets[constant] = getattr(release, constant)
                setattr(
                    release,
                    constant,
                    int(self._candidate_object_layout[field]),
                )
        try:
            yield from self._probe_generator_with_offsets(procs, all_procs)
        finally:
            for constant, value in saved_offsets.items():
                setattr(release, constant, value)

    def _probe_generator_with_offsets(
        self, procs, all_procs
    ) -> Iterator[Tuple[int, tuple]]:
        kernel_name = self.config["kernel"]
        kernel = self.context.modules[kernel_name]
        kernel_layer = self.context.layers[kernel.layer_name]
        selection = self._select_system_ntdll_profile(
            self.context, kernel_name, all_procs
        )
        if selection.profile is None:
            raise ValueError(
                f"No exact ntdll profile for RAM probe: {selection.reason}"
            )
        profile = selection.profile
        rows = list(
            self._objects_generator(procs, completion_source_procs=all_procs)
        )
        process_by_pid: Dict[int, object] = {}
        for proc in procs:
            try:
                process_by_pid[int(proc.UniqueProcessId)] = proc
            except (ValueError, exceptions.InvalidAddressException):
                continue
        pools_by_pid: Dict[int, Set[int]] = {}
        for _level, values in rows:
            pools_by_pid.setdefault(int(values[0]), set()).add(int(values[5]))

        type_map = handles.Handles.get_type_map(self.context, kernel_name)
        cookie = handles.Handles.find_cookie(self.context, kernel_name)
        correlated_pools: Set[Tuple[int, int]] = set()
        for pid, pools in pools_by_pid.items():
            proc = process_by_pid.get(pid)
            if proc is None:
                continue
            try:
                process_layer = self.context.layers[proc.add_process_layer()]
                handle_entries = handles.Handles.handles(
                    self.context,
                    kernel_name,
                    proc.ObjectTable,
                )
                io_completion_handles = set()
                for entry in handle_entries:
                    try:
                        if entry.get_object_type(type_map, cookie) == "IoCompletion":
                            io_completion_handles.add(int(entry.HandleValue))
                    except (ValueError, exceptions.InvalidAddressException):
                        continue
                for pool in pools:
                    completion_handle = self._read_u64(
                        process_layer,
                        pool + release.POOL_COMPLETION_PORT_HANDLE,
                    )
                    if completion_handle in io_completion_handles:
                        correlated_pools.add((pid, pool))
            except (ValueError, exceptions.InvalidAddressException):
                continue

        for _level, values in rows:
            pid = int(values[0])
            proc = process_by_pid.get(pid)
            if proc is None:
                continue
            try:
                process_layer = self.context.layers[proc.add_process_layer()]
                module_ranges = self._module_ranges(proc)
                ntdll_base = self._module_base("ntdll.dll", module_ranges) or 0
                factory = int(values[3])
                pool = int(values[5])
                obj = int(values[6])
                start_routine = self._read_u64(
                    kernel_layer,
                    factory + profile.layout.worker_factory_start_routine,
                )
                start_parameter = self._read_u64(
                    kernel_layer,
                    factory + profile.layout.worker_factory_start_parameter,
                )
                pool_flink_back, pool_blink_forward = self._list_reciprocity(
                    process_layer, pool, profile.layout.pool_links
                )
                roots = {part for part in str(values[8]).split(",") if part}
                if str(values[7]) == "Timer" and str(values[9]) == "TimerHeap":
                    roots.add("TimerHeap")
                if "PoolObjectList" in roots:
                    object_flink_back, object_blink_forward = (
                        self._list_reciprocity(
                            process_layer,
                            obj,
                            (
                                int(self._candidate_object_layout["object_pool_links"])
                                if self._candidate_object_layout is not None
                                else release.OBJECT_POOL_LINKS
                            ),
                        )
                    )
                else:
                    object_flink_back, object_blink_forward = 0, 0
            except (ValueError, exceptions.InvalidAddressException):
                continue

            yield (
                0,
                (
                    pid,
                    str(values[1]),
                    format_hints.Hex(ntdll_base),
                    format_hints.Hex(factory),
                    format_hints.Hex(start_routine),
                    self._address_module(start_routine, module_ranges)
                    or "<unmapped>",
                    format_hints.Hex(start_parameter),
                    format_hints.Hex(pool),
                    format_hints.Hex(pool_flink_back),
                    format_hints.Hex(pool_blink_forward),
                    (pid, pool) in correlated_pools,
                    format_hints.Hex(obj),
                    str(values[7]),
                    format_hints.Hex(int(values[10])),
                    format_hints.Hex(int(values[12])),
                    ",".join(sorted(roots)),
                    format_hints.Hex(int(values[16])),
                    str(values[17]),
                    "EXECUTE" in str(values[18]).upper(),
                    format_hints.Hex(object_flink_back),
                    format_hints.Hex(object_blink_forward),
                ),
            )

    def run(self) -> renderers.TreeGrid:
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        all_procs = list(
            pslist.PsList.list_processes(
                context=self.context,
                kernel_module_name=self.config["kernel"],
            )
        )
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
            ],
            self._probe_generator(procs, all_procs),
        )
