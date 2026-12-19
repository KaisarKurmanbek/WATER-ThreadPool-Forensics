"""Research-only no-PDB probe over pool-scanned active processes.

This entry point cannot promote or register a profile.  It combines a
``RESEARCH_ONLY_NOT_LOADABLE`` user-mode evidence document with a separately
prepared research kernel bridge so the ordinary RAM-consensus machinery can
be exercised when Microsoft has not published the exact PDBs.
"""

from __future__ import annotations

from typing import Iterator, Tuple

from volatility3.framework import exceptions, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, psscan

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.no_pdb_profile_evidence import (
    load_no_pdb_runtime_facts,
)
from threadpool_inspector_v09.live_dispatcher_evidence import (
    load_live_dispatcher_profile,
)
from threadpool_inspector_v09.adaptive_dispatchers import ExactDispatcherRegistry
from threadpool_inspector_v09.volatility3_plugins import threadpool_v091 as v091
from threadpool_inspector_v09.volatility3_plugins.adaptive_probe_v096 import (
    ThreadPoolAdaptiveProbeV096,
)
from threadpool_inspector_v09.volatility3_plugins.risk_scoring_v097 import (
    RiskScoringV097Mixin,
)


class ThreadPoolNoPdbProbeV097(
    RiskScoringV097Mixin,
    ThreadPoolAdaptiveProbeV096,
):
    """Emits raw probe rows but deliberately grants no loadability."""

    _version = (0, 9, 7)

    @classmethod
    def get_requirements(cls):
        inherited = [
            item
            for item in super().get_requirements()
            if item.name != "candidate-profile"
        ]
        return inherited + [
            requirements.StringRequirement(
                name="no-pdb-evidence",
                description="Research-only exact no-PDB profile evidence",
                optional=False,
            ),
            requirements.StringRequirement(
                name="live-dispatcher-evidence",
                description=(
                    "Optional exact-identity live TP_IO dispatcher evidence"
                ),
                optional=True,
            ),
            requirements.VersionRequirement(
                name="psscan", component=psscan.PsScan, version=(2, 0, 0)
            ),
        ]

    def _load_candidate_profile(self) -> None:
        path = self._candidate_path(str(self.config["no-pdb-evidence"]))
        _document, facts, identity = load_no_pdb_runtime_facts(path.read_bytes())
        dispatcher_path = self.config.get("live-dispatcher-evidence", None)
        if dispatcher_path:
            _dispatcher_document, dispatcher_profile = (
                load_live_dispatcher_profile(
                    self._candidate_path(str(dispatcher_path)).read_bytes()
                )
            )
            self._adaptive_dispatcher_registry = ExactDispatcherRegistry(
                [dispatcher_profile]
            )
            self._adaptive_dispatcher_v2 = True
        else:
            self._adaptive_dispatcher_registry = v091.DISPATCHER_REGISTRY
            self._adaptive_dispatcher_v2 = False
        self._adaptive_dispatcher_witnesses = None
        self._candidate_profile = release.ThreadPoolProfile(
            profile_id=(
                "no-pdb-probe-only-"
                + identity.pdb_guid.replace("-", "")[:8].lower()
            ),
            build=int(facts["build"]),
            product_types=(str(facts["product_type"]),),
            machine=identity.machine,
            pe_timestamp=identity.pe_timestamp,
            size_of_image=identity.size_of_image,
            pdb_guid=identity.pdb_guid,
            pdb_age=identity.pdb_age,
            pdb_name=identity.pdb_name,
            layout=release.ThreadPoolLayout(
                build=int(facts["build"]), **facts["layout"]
            ),
            vfunc_deltas={
                int(delta): object_type
                for object_type, delta in facts["vfunc_deltas"].items()
            },
            vfunc_rvas={
                int(rva): object_type
                for object_type, rva in facts["vfunc_rvas"].items()
            },
        )
        self._candidate_object_layout = facts["object_layout"]

    @staticmethod
    def _active(proc) -> bool:
        try:
            return (
                0 <= int(proc.UniqueProcessId) <= 0xFFFFFFFF
                and int(proc.ActiveThreads) > 0
                and int(proc.ExitTime.QuadPart) == 0
            )
        except (
            AttributeError,
            TypeError,
            ValueError,
            exceptions.InvalidAddressException,
        ):
            return False

    def _pool_scanned_processes(self):
        seen = set()
        for proc in psscan.PsScan.scan_processes(
            self.context, self.config["kernel"]
        ):
            if not self._active(proc):
                continue
            try:
                pid = int(proc.UniqueProcessId)
                layer_name = proc.add_process_layer()
            except (ValueError, exceptions.InvalidAddressException):
                continue
            if pid in seen or layer_name not in self.context.layers:
                continue
            seen.add(pid)
            yield proc

    def _exact_shared_image_witnesses(self, registry):
        """Authenticates one exact PE selector in two shared-image mappings."""

        if self._adaptive_dispatcher_witnesses is not None:
            return self._adaptive_dispatcher_witnesses
        mappings = {}
        required_modules = set(registry.module_names)
        try:
            for process in self._pool_scanned_processes():
                try:
                    pid = int(process.UniqueProcessId)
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
                        normalized = identity.normalized()
                        profiles = [
                            profile
                            for profile in registry.profiles
                            if (
                                profile.module_name,
                                profile.identity.machine,
                                profile.identity.pe_timestamp,
                                profile.identity.size_of_image,
                            )
                            == (
                                name,
                                normalized.machine,
                                normalized.pe_timestamp,
                                normalized.size_of_image,
                            )
                        ]
                        if len(profiles) != 1:
                            continue
                        profile = profiles[0]
                        mapping = self._wrapper_mapping_record(
                            process,
                            base + profile.basep_tp_io_callback_rva,
                            registry,
                        )
                        if mapping:
                            mappings.setdefault(mapping, set()).add(pid)
                except (
                    AttributeError,
                    TypeError,
                    ValueError,
                    exceptions.InvalidAddressException,
                ):
                    continue
        except (
            AttributeError,
            TypeError,
            ValueError,
            exceptions.InvalidAddressException,
        ):
            mappings = {}
        witnesses = {
            mapping
            for mapping, pids in mappings.items()
            if len(pids) >= 2
        }
        if {record[0] for record in witnesses} != required_modules:
            witnesses = set()
        self._adaptive_dispatcher_witnesses = frozenset(witnesses)
        return self._adaptive_dispatcher_witnesses

    def run(self) -> renderers.TreeGrid:
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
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
            ],
            self._probe_generator(procs, all_procs),
        )


class ThreadPoolNoPdbDetailsV097(ThreadPoolNoPdbProbeV097):
    """Exposes the native callback evidence behind research probe rows."""

    _version = (0, 9, 7)

    def _detail_generator(self, procs, all_procs) -> Iterator[Tuple[int, tuple]]:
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
            for _level, values in self._objects_generator(
                procs, completion_source_procs=all_procs
            ):
                yield (
                    0,
                    (
                        int(values[0]),
                        str(values[1]),
                        format_hints.Hex(int(values[6])),
                        str(values[7]),
                        str(values[8]),
                        str(values[9]),
                        format_hints.Hex(int(values[10])),
                        format_hints.Hex(int(values[13])),
                        str(values[15]),
                        format_hints.Hex(int(values[16])),
                        str(values[17]),
                        str(values[18]),
                        str(values[19]),
                        str(values[20]),
                        str(values[21]),
                        str(values[22]),
                        str(values[23]),
                        format_hints.Hex(int(values[24])),
                        str(values[25]),
                        str(values[51]),
                        int(values[52]),
                        str(values[53]),
                        str(values[54]),
                    ),
                )
        finally:
            for constant, value in saved_offsets.items():
                setattr(release, constant, value)

    def run(self) -> renderers.TreeGrid:
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        all_procs = list(self._pool_scanned_processes())
        procs = [proc for proc in all_procs if not filter_func(proc)]
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Object", format_hints.Hex),
                ("ObjectType", str),
                ("Provenance", str),
                ("TypeSource", str),
                ("VFuncs", format_hints.Hex),
                ("RawCallback", format_hints.Hex),
                ("CallbackSource", str),
                ("Callback", format_hints.Hex),
                ("CallbackModule", str),
                ("CallbackProtection", str),
                ("CallbackPrivate", str),
                ("CallbackFile", str),
                ("CallbackDirty", str),
                ("CallbackBytes", str),
                ("CallbackPageSHA256", str),
                ("Context", format_hints.Hex),
                ("ContextProtection", str),
                ("Confidence", str),
                ("RiskScore", int),
                ("RiskLevel", str),
                ("RiskReasons", str),
            ],
            self._detail_generator(procs, all_procs),
        )
