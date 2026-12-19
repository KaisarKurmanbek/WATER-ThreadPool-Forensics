"""Enumerates Windows Thread Pool objects from an offline memory image.

Initial research implementation.  It enables only layouts validated against
controlled memory images and deliberately refuses unknown ntdll identities.
"""

import contextlib
import dataclasses
import hashlib
import logging
import re
import struct
import uuid
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import handles, info, pslist, vadinfo


vollog = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True)
class ThreadPoolLayout:
    build: int
    worker_factory_start_routine: int
    worker_factory_start_parameter: int
    pool_links: int
    pool_absolute_window_start_root: int
    pool_relative_window_start_root: int
    timer_window_start_links: int
    timer_callback: int
    timer_context: int
    timer_pool: int
    timer_due_time: int
    timer_window: int
    timer_period: int
    timer_state_bytes: int
    ph_children: int = 0x10


@dataclasses.dataclass(frozen=True)
class NtdllIdentity:
    """Bounded identity fields recovered from one mapped native ntdll."""

    base: int
    machine: int
    optional_magic: int
    pe_timestamp: int
    size_of_image: int
    loader_size_of_image: int
    pdb_guid: Optional[str]
    pdb_age: Optional[int]
    pdb_name: Optional[str]
    loader_path: Optional[str] = None
    vad_file_name: Optional[str] = None
    vad_start: Optional[int] = None
    vad_end: Optional[int] = None
    vad_private_memory: Optional[bool] = None
    vad_image_backed: Optional[bool] = None
    mapping_authenticated: bool = False


@dataclasses.dataclass(frozen=True)
class ThreadPoolProfile:
    """One evidence-bound ntdll identity and its validated user-mode layout."""

    profile_id: str
    build: int
    product_types: Tuple[str, ...]
    machine: int
    pe_timestamp: int
    size_of_image: int
    pdb_guid: str
    pdb_age: int
    pdb_name: str
    layout: ThreadPoolLayout
    vfunc_deltas: Dict[int, str]
    vfunc_rvas: Dict[int, str]


@dataclasses.dataclass(frozen=True)
class ProfileSelection:
    """Fail-closed result of selecting a Thread Pool layout profile."""

    profile: Optional[ThreadPoolProfile]
    identity: Optional[NtdllIdentity]
    reason: str


@dataclasses.dataclass(frozen=True)
class VadRegion:
    """Stable subset of VAD metadata used to explain callback provenance."""

    start: int
    end: int
    tag: str
    protection: str
    private_memory: bool
    file_name: str
    image_backed: Optional[bool] = None


@dataclasses.dataclass(frozen=True)
class FileCompletionRecord:
    """Persistent FILE_OBJECT -> IO_COMPLETION_CONTEXT evidence."""

    source_pid: int
    source_process: str
    file_handle: int
    file_object: int
    completion_context: int
    port: int
    key: int


@dataclasses.dataclass(frozen=True)
class IoCompletionQueueRecord:
    """One bounded _IO_MINI_COMPLETION_PACKET_USER observation."""

    port: int
    port_handle: int
    packet: int
    packet_type: int
    key_context: int
    apc_context: int
    io_status: int
    io_status_information: int


SERVER2022_20348_LAYOUT = ThreadPoolLayout(
    build=20348,
    worker_factory_start_routine=0x18,
    worker_factory_start_parameter=0x20,
    pool_links=0x180,
    pool_absolute_window_start_root=0x80,
    pool_relative_window_start_root=0xF8,
    timer_window_start_links=0x120,
    timer_callback=0x50,
    timer_context=0x58,
    timer_pool=0x90,
    timer_due_time=0x148,
    timer_window=0x158,
    timer_period=0x15C,
    timer_state_bytes=0x160,
)
WIN11_26100_LAYOUT = ThreadPoolLayout(
    build=26100,
    worker_factory_start_routine=0x18,
    worker_factory_start_parameter=0x20,
    pool_links=0x180,
    pool_absolute_window_start_root=0x80,
    pool_relative_window_start_root=0xF8,
    timer_window_start_links=0x120,
    timer_callback=0x50,
    timer_context=0x58,
    timer_pool=0x90,
    timer_due_time=0x148,
    timer_window=0x158,
    timer_period=0x15C,
    timer_state_bytes=0x160,
)
SERVER2025_26100_LAYOUT = ThreadPoolLayout(
    build=26100,
    worker_factory_start_routine=0x18,
    worker_factory_start_parameter=0x20,
    pool_links=0x180,
    pool_absolute_window_start_root=0x80,
    pool_relative_window_start_root=0xF8,
    timer_window_start_links=0x120,
    timer_callback=0x50,
    timer_context=0x58,
    timer_pool=0x90,
    timer_due_time=0x148,
    timer_window=0x158,
    timer_period=0x15C,
    timer_state_bytes=0x160,
)

# FULL_TP_POOL / TPP_CLEANUP_GROUP_MEMBER offsets validated by controlled
# object-inventory images. Type deltas are relative to the timer VFuncs table,
# so they are independent of ntdll's ASLR base.
POOL_OBJECT_LIST = 0x50
POOL_TASK_QUEUES = 0x10
POOL_COMPLETION_PORT_HANDLE = 0x40
OBJECT_VFUNCS = 0x08
OBJECT_CALLBACK = 0x50
OBJECT_CONTEXT = 0x58
OBJECT_POOL = 0x90
OBJECT_POOL_LINKS = 0x98
WAIT_HANDLE = 0x168
WAIT_PACKET = 0x170
WAIT_DIRECT = 0x188
WAIT_COMPLETION_KEY_CONTEXT = 0x30
WAIT_COMPLETION_APC_CONTEXT = 0x38
IO_FILE_HANDLE = 0x110
IO_DIRECT = 0xC8
IO_WRAPPER_CALLBACK = 0x00
IO_WRAPPER_CONTEXT = 0x18
WORK_TASK_LIST = 0xD8
TASK_QUEUE_NAMES = ("High", "Normal", "Low")

SERVER2022_20348_PROFILE = ThreadPoolProfile(
    profile_id="server2022-20348-x64-a2f0e94c",
    build=20348,
    product_types=("NtProductServer",),
    machine=0x8664,
    pe_timestamp=0x07C75917,
    size_of_image=0x200000,
    pdb_guid="A2F0E94C-4497-9616-AA63-B8D27E4E0545",
    pdb_age=1,
    pdb_name="ntdll.pdb",
    layout=SERVER2022_20348_LAYOUT,
    vfunc_deltas={
        -0x20: "Work",
        0: "Timer",
        -0x70: "Wait",
        0x20: "Io",
    },
    vfunc_rvas={
        0x1261F0: "Work",
        0x126210: "Timer",
        0x1261A0: "Wait",
        0x126230: "Io",
    },
)

WIN11_26100_PROFILE = ThreadPoolProfile(
    profile_id="win11-ltsc-26100-x64-219d0663",
    build=26100,
    product_types=("NtProductWinNt",),
    machine=0x8664,
    pe_timestamp=0xB97E84A2,
    size_of_image=0x263000,
    pdb_guid="219D0663-E9DB-AD58-1E64-D9EC8618F542",
    pdb_age=1,
    pdb_name="ntdll.pdb",
    layout=WIN11_26100_LAYOUT,
    vfunc_deltas={
        -0x8F8: "Work",
        0: "Timer",
        0x20: "Wait",
        -0x40: "Io",
    },
    vfunc_rvas={
        0x1711F0: "Work",
        0x171E40: "Timer",
        0x171E60: "Wait",
        0x171E00: "Io",
    },
)

SERVER2025_26100_PROFILE = ThreadPoolProfile(
    profile_id="server2025-26100-x64-9c2df547",
    build=26100,
    product_types=("NtProductServer",),
    machine=0x8664,
    pe_timestamp=0xC0EF630D,
    size_of_image=0x267000,
    pdb_guid="9C2DF547-9734-883A-E216-C3023DD7DE26",
    pdb_age=1,
    pdb_name="ntdll.pdb",
    layout=SERVER2025_26100_LAYOUT,
    vfunc_deltas={
        -0x8F8: "Work",
        0: "Timer",
        0x20: "Wait",
        -0x40: "Io",
    },
    vfunc_rvas={
        0x173388: "Work",
        0x173C80: "Timer",
        0x173CA0: "Wait",
        0x173C40: "Io",
    },
)

THREADPOOL_PROFILES: Tuple[ThreadPoolProfile, ...] = (
    SERVER2022_20348_PROFILE,
    WIN11_26100_PROFILE,
    SERVER2025_26100_PROFILE,
)


class ThreadPoolTimers(interfaces.plugins.PluginInterface):
    """Recovers Windows Thread Pool timers, callbacks and contexts."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 8, 2)

    MAX_POOLS = 256
    MAX_TIMERS_PER_HEAP = 65536
    MAX_CHILDREN_PER_NODE = 65536
    MAX_OBJECTS_PER_POOL = 65536
    MAX_WORK_ITEMS_PER_QUEUE = 65536
    MAX_IOCP_PACKETS_PER_QUEUE = 65536
    MAX_PE_HEADER_OFFSET = 0x100000
    MAX_PE_OPTIONAL_HEADER = 0x1000
    MAX_PE_DEBUG_ENTRIES = 64
    MAX_CODEVIEW_RECORD = 0x1000
    ACCEPTED_TARGET_IDENTITY_REASONS = frozenset(
        {
            "complete",
            "debug_directory_unavailable",
            "debug_directory_unreadable",
            "codeview_unreadable",
        }
    )

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Windows kernel",
                architectures=["Intel64"],
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(3, 0, 0)
            ),
            requirements.VersionRequirement(
                name="handles", component=handles.Handles, version=(4, 0, 0)
            ),
            requirements.VersionRequirement(
                name="info", component=info.Info, version=(2, 0, 0)
            ),
            requirements.VersionRequirement(
                name="vadinfo", component=vadinfo.VadInfo, version=(2, 0, 0)
            ),
            requirements.ListRequirement(
                name="pid",
                element_type=int,
                description="Process IDs to include",
                optional=True,
            ),
            requirements.ChoiceRequirement(
                name="min-risk",
                description="Minimum risk level to display",
                choices=["info", "low", "medium", "high", "critical"],
                default="info",
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="include-low-confidence",
                description="Include structurally inconsistent candidates",
                default=False,
                optional=True,
            ),
        ]

    @staticmethod
    def _read(layer, address: int, size: int) -> bytes:
        return layer.read(address, size)

    @classmethod
    def _read_u8(cls, layer, address: int) -> int:
        return cls._read(layer, address, 1)[0]

    @classmethod
    def _read_u32(cls, layer, address: int) -> int:
        return struct.unpack("<I", cls._read(layer, address, 4))[0]

    @classmethod
    def _read_u64(cls, layer, address: int) -> int:
        return struct.unpack("<Q", cls._read(layer, address, 8))[0]

    @classmethod
    def _read_i64(cls, layer, address: int) -> int:
        return struct.unpack("<q", cls._read(layer, address, 8))[0]

    @staticmethod
    def _is_user_pointer(layer, value: int) -> bool:
        return 0x10000 <= value <= layer.maximum_address

    @staticmethod
    def _module_ranges(proc) -> List[Tuple[int, int, str]]:
        ranges = []
        with contextlib.suppress(exceptions.InvalidAddressException):
            for entry in proc.load_order_modules():
                try:
                    base = int(entry.DllBase)
                    size = int(entry.SizeOfImage)
                    name = entry.BaseDllName.get_string()
                except (ValueError, exceptions.InvalidAddressException):
                    continue
                if size > 0:
                    ranges.append((base, base + size, name))
        return ranges

    @staticmethod
    def _address_module(
        address: int, module_ranges: Iterable[Tuple[int, int, str]]
    ) -> Optional[str]:
        for start, end, name in module_ranges:
            if start <= address < end:
                return name
        return None

    @staticmethod
    def _module_base(
        module_name: str, module_ranges: Iterable[Tuple[int, int, str]]
    ) -> Optional[int]:
        for start, _end, name in module_ranges:
            if name.lower() == module_name.lower():
                return start
        return None

    @classmethod
    def _vad_regions(cls, context, kernel, proc) -> List[VadRegion]:
        """Snapshots the process VAD tree once for repeatable address lookups."""

        try:
            protect_values = tuple(
                int(value)
                for value in vadinfo.VadInfo.protect_values(
                    context,
                    kernel.layer_name,
                    kernel.symbol_table_name,
                )
            )
        except (ValueError, TypeError, exceptions.InvalidAddressException):
            return []

        regions = []
        for vad in vadinfo.VadInfo.list_vads(proc):
            try:
                start = int(vad.get_start())
                end = int(vad.get_end())
                if end < start:
                    continue
                file_name = vad.get_file_name()
                if isinstance(file_name, interfaces.renderers.BaseAbsentValue):
                    file_name = ""
                regions.append(
                    VadRegion(
                        start=start,
                        end=end,
                        tag=str(vad.get_tag()),
                        protection=str(
                            vad.get_protection(
                                protect_values, vadinfo.winnt_protections
                            )
                        ),
                        private_memory=bool(vad.get_private_memory()),
                        file_name=str(file_name) if file_name else "",
                    )
                )
            except (
                AttributeError,
                IndexError,
                TypeError,
                ValueError,
                exceptions.InvalidAddressException,
            ):
                continue
        return sorted(regions, key=lambda region: region.start)

    @staticmethod
    def _vad_for_address(
        address: int, regions: Iterable[VadRegion]
    ) -> Optional[VadRegion]:
        for region in regions:
            if address < region.start:
                return None
            if region.start <= address <= region.end:
                return region
        return None

    @staticmethod
    def _dirty_status(process_layer, address: int) -> str:
        try:
            page_size = int(process_layer.page_size)
            page = address & ~(page_size - 1)
            return "Yes" if process_layer.is_dirty(page) else "No"
        except (
            AttributeError,
            TypeError,
            ValueError,
            exceptions.InvalidAddressException,
        ):
            return "Unknown"

    @staticmethod
    def _callback_bytes(process_layer, address: int, size: int = 16) -> str:
        try:
            return process_layer.read(address, size).hex()
        except (TypeError, ValueError, exceptions.InvalidAddressException):
            return "<unreadable>"

    @staticmethod
    def _callback_page_sha256(process_layer, address: int) -> str:
        try:
            page_size = int(process_layer.page_size)
            page = address & ~(page_size - 1)
            data = process_layer.read(page, page_size)
            return hashlib.sha256(data).hexdigest()
        except (
            AttributeError,
            TypeError,
            ValueError,
            exceptions.InvalidAddressException,
        ):
            return "<unreadable>"

    @staticmethod
    def _risk_level(score: int) -> str:
        if score >= 85:
            return "Critical"
        if score >= 60:
            return "High"
        if score >= 30:
            return "Medium"
        if score > 0:
            return "Low"
        return "Info"

    @classmethod
    def _score_callback_risk(
        cls,
        process_layer,
        start_routine: int,
        start_routine_module: Optional[str],
        callback: int,
        callback_module: Optional[str],
        callback_vad: Optional[VadRegion],
        callback_dirty: str,
        callback_context: int,
        context_vad: Optional[VadRegion],
    ) -> Tuple[int, str, str]:
        """Returns a deterministic score with human-readable evidence."""

        score = 0
        reasons = []

        def add(points: int, reason: str) -> None:
            nonlocal score
            score += points
            reasons.append(reason)

        if not cls._is_user_pointer(process_layer, start_routine):
            add(50, "invalid_worker_start_routine")
        elif start_routine_module is None:
            add(30, "worker_start_routine_outside_module")
        elif start_routine_module.lower() != "ntdll.dll":
            add(25, "worker_start_routine_not_ntdll")

        if not cls._is_user_pointer(process_layer, callback):
            add(60, "invalid_callback_pointer")
        if callback_vad is None:
            # A missing VAD can result from an incomplete/paged memory image.
            # Preserve it as analyst-visible evidence, but do not turn the
            # absence of metadata into positive threat evidence by itself.
            add(0, "callback_not_vad_backed")
        else:
            protection = callback_vad.protection.upper()
            executable = "EXECUTE" in protection
            # PAGE_EXECUTE_WRITECOPY is normal for image-backed executable
            # sections.  PAGE_EXECUTE_READWRITE is the meaningful W+X signal.
            writable = "EXECUTE_READWRITE" in protection
            if not executable:
                add(30, "callback_vad_not_executable")
            if executable and writable:
                add(45, "callback_writable_executable")
            if executable and callback_vad.private_memory:
                add(35, "callback_private_executable")
            if executable and not callback_vad.file_name and callback_module is None:
                add(20, "callback_executable_without_file")
            if (
                executable
                and callback_dirty == "Yes"
                and (callback_vad.private_memory or callback_module is None)
            ):
                add(20, "callback_dirty_executable_page")

        if callback_module is None:
            add(25, "callback_outside_loaded_module")

        if callback_context == 0:
            pass
        elif not cls._is_user_pointer(process_layer, callback_context):
            add(15, "invalid_context_pointer")
        elif context_vad is None:
            # As with the callback VAD, a paged or incomplete image can omit
            # this metadata.  Report the condition without treating absence
            # as affirmative evidence of compromise.
            add(0, "context_not_vad_backed")

        score = min(score, 100)
        return score, cls._risk_level(score), ";".join(reasons) or "none"

    @classmethod
    def _score_pool_object_risk(
        cls,
        object_type: str,
        **risk_inputs,
    ) -> Tuple[int, str, str]:
        """Scores only objects whose callback layout has been classified."""

        if object_type == "Unknown":
            return 0, "Unscored", "unclassified_object_type"
        return cls._score_callback_risk(**risk_inputs)

    @classmethod
    def _augment_scored_risk(
        cls,
        score: int,
        level: str,
        reasons: str,
        points: int,
        reason: str,
    ) -> Tuple[int, str, str]:
        """Adds correlation evidence without promoting unscored objects."""

        if level == "Unscored":
            return score, level, reasons
        score = min(score + points, 100)
        reasons = reasons + ";" + reason if reasons != "none" else reason
        return score, cls._risk_level(score), reasons

    @staticmethod
    def _index_io_completion_handles(
        pairs: Iterable[Tuple[int, int]],
    ) -> Tuple[Dict[int, Tuple[int, ...]], Dict[int, int]]:
        """Builds lossless deterministic IoCompletion body/handle indexes."""

        handles_by_body: Dict[int, Set[int]] = {}
        body_by_handle: Dict[int, int] = {}
        for body, handle in pairs:
            handles_by_body.setdefault(body, set()).add(handle)
            body_by_handle[handle] = body
        return (
            {
                body: tuple(sorted(body_handles))
                for body, body_handles in handles_by_body.items()
            },
            body_by_handle,
        )

    @staticmethod
    def _minimum_risk_score(level: str) -> int:
        return {
            "info": 0,
            "low": 1,
            "medium": 30,
            "high": 60,
            "critical": 85,
        }[level]

    @classmethod
    def _walk_pools(
        cls,
        process_layer,
        start_pool: int,
        layout: ThreadPoolLayout,
        module_ranges: Iterable[Tuple[int, int, str]],
    ) -> Iterator[int]:
        """Walks FULL_TP_POOL.PoolLinks and rejects the ntdll list sentinel."""

        current_pool = start_pool
        seen: Set[int] = set()
        for _ in range(cls.MAX_POOLS):
            if current_pool in seen or not cls._is_user_pointer(
                process_layer, current_pool
            ):
                return
            if cls._address_module(current_pool, module_ranges):
                return
            if not process_layer.is_valid(current_pool + layout.pool_links, 16):
                return

            seen.add(current_pool)
            yield current_pool

            flink = cls._read_u64(process_layer, current_pool + layout.pool_links)
            if not cls._is_user_pointer(process_layer, flink):
                return
            next_pool = flink - layout.pool_links
            if next_pool == start_pool:
                return
            current_pool = next_pool

    @classmethod
    def _walk_timer_heap_links(
        cls,
        process_layer,
        root_links: int,
        layout: ThreadPoolLayout,
    ) -> Iterator[int]:
        """Walks the TPP_PH pairing heap through each node's Children list."""

        if not cls._is_user_pointer(process_layer, root_links):
            return

        pending = [root_links]
        seen: Set[int] = set()
        while pending and len(seen) < cls.MAX_TIMERS_PER_HEAP:
            links = pending.pop()
            if links in seen or not cls._is_user_pointer(process_layer, links):
                continue
            if not process_layer.is_valid(links, layout.ph_children + 16):
                continue
            seen.add(links)
            yield links

            children_head = links + layout.ph_children
            child_entry = cls._read_u64(process_layer, children_head)
            child_seen: Set[int] = set()
            while (
                child_entry != children_head
                and len(child_seen) < cls.MAX_CHILDREN_PER_NODE
            ):
                if (
                    child_entry in child_seen
                    or not cls._is_user_pointer(process_layer, child_entry)
                    or not process_layer.is_valid(child_entry, 16)
                ):
                    break
                child_seen.add(child_entry)
                pending.append(child_entry)
                child_entry = cls._read_u64(process_layer, child_entry)

    @classmethod
    def _timers_for_pool(
        cls,
        process_layer,
        pool: int,
        layout: ThreadPoolLayout,
    ) -> Iterator[Tuple[str, int]]:
        roots = (
            (
                "absolute",
                cls._read_u64(
                    process_layer,
                    pool + layout.pool_absolute_window_start_root,
                ),
            ),
            (
                "relative",
                cls._read_u64(
                    process_layer,
                    pool + layout.pool_relative_window_start_root,
                ),
            ),
        )
        for queue_kind, root in roots:
            for links in cls._walk_timer_heap_links(process_layer, root, layout):
                if links < layout.timer_window_start_links:
                    continue
                yield queue_kind, links - layout.timer_window_start_links

    @classmethod
    def _walk_pool_objects(
        cls,
        process_layer,
        pool: int,
    ) -> Iterator[int]:
        """Walks a valid FULL_TP_POOL.PoolObjectList and yields object bases."""

        head = pool + POOL_OBJECT_LIST
        if not process_layer.is_valid(head, 16):
            return
        entry = cls._read_u64(process_layer, head)
        head_blink = cls._read_u64(process_layer, head + 8)
        seen: Set[int] = set()
        entries: List[int] = []
        previous = head
        while entry != head:
            if (
                len(entries) >= cls.MAX_OBJECTS_PER_POOL
                or entry in seen
                or not cls._is_user_pointer(process_layer, entry)
                or entry < OBJECT_POOL_LINKS
                or not process_layer.is_valid(entry, 16)
            ):
                return
            if cls._read_u64(process_layer, entry + 8) != previous:
                return
            seen.add(entry)
            entries.append(entry)
            previous = entry
            entry = cls._read_u64(process_layer, entry)

        if head_blink != previous:
            return
        for validated_entry in entries:
            yield validated_entry - OBJECT_POOL_LINKS

    @classmethod
    def _walk_task_queue(
        cls,
        process_layer,
        pool: int,
        priority: int,
    ) -> Iterator[int]:
        """Walks one TPP_QUEUE and yields FULL_TP_WORK bases."""

        if priority < 0 or priority >= len(TASK_QUEUE_NAMES):
            return
        queue = cls._read_u64(
            process_layer, pool + POOL_TASK_QUEUES + (priority * 8)
        )
        if (
            not cls._is_user_pointer(process_layer, queue)
            or not process_layer.is_valid(queue, 16)
        ):
            return
        head = queue
        entry = cls._read_u64(process_layer, head)
        head_blink = cls._read_u64(process_layer, head + 8)
        seen: Set[int] = set()
        entries: List[int] = []
        previous = head
        while entry != head:
            if (
                len(entries) >= cls.MAX_WORK_ITEMS_PER_QUEUE
                or entry in seen
                or not cls._is_user_pointer(process_layer, entry)
                or entry < WORK_TASK_LIST
                or not process_layer.is_valid(entry, 16)
            ):
                return
            if cls._read_u64(process_layer, entry + 8) != previous:
                return
            seen.add(entry)
            entries.append(entry)
            previous = entry
            entry = cls._read_u64(process_layer, entry)

        if head_blink != previous:
            return
        for validated_entry in entries:
            yield validated_entry - WORK_TASK_LIST

    @staticmethod
    def _windows_build(context, kernel_name: str) -> int:
        kuser = info.Info.get_kuser_structure(context, kernel_name)
        return int(kuser.NtBuildNumber) & 0xFFFF

    @staticmethod
    def _windows_product_type(context, kernel_name: str) -> str:
        kuser = info.Info.get_kuser_structure(context, kernel_name)
        return str(kuser.NtProductType.description)

    @classmethod
    def _parse_ntdll_identity(
        cls, process_layer, base: int, loader_size_of_image: int
    ) -> Tuple[Optional[NtdllIdentity], str]:
        """Parses bounded PE/RSDS identity fields from a mapped ntdll.

        A valid PE header without a resident CodeView page is returned as a
        partial identity.  System-wide profile selection still requires an
        exact readable RSDS identity from at least one process.
        """

        try:
            if (
                base < 0x10000
                or loader_size_of_image <= 0
                or loader_size_of_image > 0x20000000
                or not process_layer.is_valid(base, 0x40)
            ):
                return None, "invalid_loader_mapping"
            dos = cls._read(process_layer, base, 0x40)
            if dos[:2] != b"MZ":
                return None, "missing_mz_signature"
            pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
            if pe_offset < 0x40 or pe_offset > cls.MAX_PE_HEADER_OFFSET:
                return None, "invalid_pe_header_offset"
            pe_address = base + pe_offset
            if not process_layer.is_valid(pe_address, 24):
                return None, "unreadable_pe_file_header"
            file_header = cls._read(process_layer, pe_address, 24)
            if file_header[:4] != b"PE\x00\x00":
                return None, "missing_pe_signature"
            machine = struct.unpack_from("<H", file_header, 4)[0]
            pe_timestamp = struct.unpack_from("<I", file_header, 8)[0]
            optional_size = struct.unpack_from("<H", file_header, 20)[0]
            if optional_size < 0x70 or optional_size > cls.MAX_PE_OPTIONAL_HEADER:
                return None, "invalid_optional_header_size"
            optional_address = pe_address + 24
            if not process_layer.is_valid(optional_address, optional_size):
                return None, "unreadable_optional_header"
            optional = cls._read(process_layer, optional_address, optional_size)
            magic = struct.unpack_from("<H", optional, 0)[0]
            if magic == 0x20B:
                directory_count_offset = 0x6C
                directory_offset = 0x70
            elif magic == 0x10B:
                directory_count_offset = 0x5C
                directory_offset = 0x60
            else:
                return None, "unsupported_optional_header_magic"
            size_of_image = struct.unpack_from("<I", optional, 0x38)[0]
            if (
                size_of_image <= 0
                or size_of_image > 0x20000000
                or size_of_image != loader_size_of_image
            ):
                return None, "loader_pe_size_mismatch"

            identity = NtdllIdentity(
                base=base,
                machine=machine,
                optional_magic=magic,
                pe_timestamp=pe_timestamp,
                size_of_image=size_of_image,
                loader_size_of_image=loader_size_of_image,
                pdb_guid=None,
                pdb_age=None,
                pdb_name=None,
            )
            if optional_size < directory_count_offset + 4:
                return identity, "debug_directory_unavailable"
            directory_count = struct.unpack_from(
                "<I", optional, directory_count_offset
            )[0]
            debug_entry_offset = directory_offset + (6 * 8)
            if directory_count <= 6 or optional_size < debug_entry_offset + 8:
                return identity, "debug_directory_unavailable"
            debug_rva, debug_size = struct.unpack_from(
                "<II", optional, debug_entry_offset
            )
            if (
                debug_rva == 0
                or debug_size < 28
                or debug_size > cls.MAX_PE_DEBUG_ENTRIES * 28
                or debug_rva > size_of_image
                or debug_size > size_of_image - debug_rva
                or not process_layer.is_valid(base + debug_rva, debug_size)
            ):
                return identity, "debug_directory_unreadable"

            codeview_identities: Set[Tuple[str, int, str]] = set()
            entry_count = min(debug_size // 28, cls.MAX_PE_DEBUG_ENTRIES)
            for index in range(entry_count):
                entry = cls._read(
                    process_layer, base + debug_rva + (index * 28), 28
                )
                entry_type = struct.unpack_from("<I", entry, 12)[0]
                codeview_size = struct.unpack_from("<I", entry, 16)[0]
                codeview_rva = struct.unpack_from("<I", entry, 20)[0]
                if entry_type != 2:
                    continue
                if (
                    codeview_size < 24
                    or codeview_size > cls.MAX_CODEVIEW_RECORD
                    or codeview_rva == 0
                    or codeview_rva > size_of_image
                    or codeview_size > size_of_image - codeview_rva
                    or not process_layer.is_valid(
                        base + codeview_rva, codeview_size
                    )
                ):
                    continue
                record = cls._read(
                    process_layer, base + codeview_rva, codeview_size
                )
                if record[:4] != b"RSDS":
                    continue
                name_bytes = record[24:]
                nul = name_bytes.find(b"\x00")
                if nul < 0:
                    continue
                pdb_path = name_bytes[:nul].decode("utf-8", errors="replace")
                pdb_name = pdb_path.replace("\\", "/").rsplit("/", 1)[-1]
                codeview_identities.add(
                    (
                        str(uuid.UUID(bytes_le=record[4:20])).upper(),
                        struct.unpack_from("<I", record, 20)[0],
                        pdb_name.lower(),
                    )
                )
            if not codeview_identities:
                return identity, "codeview_unreadable"
            if len(codeview_identities) != 1:
                return identity, "ambiguous_codeview_identity"
            pdb_guid, pdb_age, pdb_name = next(iter(codeview_identities))
            return dataclasses.replace(
                identity,
                pdb_guid=pdb_guid,
                pdb_age=pdb_age,
                pdb_name=pdb_name,
            ), "complete"
        except (ValueError, struct.error, exceptions.InvalidAddressException):
            return None, "invalid_or_unreadable_pe"

    @staticmethod
    def _normalize_ntdll_path(path: Optional[str]) -> Optional[str]:
        if not path:
            return None
        normalized = path.replace("/", "\\").rstrip("\x00")
        return normalized if normalized else None

    @classmethod
    def _is_canonical_ntdll_loader_path(cls, path: Optional[str]) -> bool:
        """Accepts only anchored native-loader paths for the system ntdll."""

        normalized = cls._normalize_ntdll_path(path)
        if normalized is None:
            return False
        return bool(
            re.fullmatch(
                r"C:\\Windows\\System32\\ntdll\.dll",
                normalized,
                flags=re.IGNORECASE,
            )
            or re.fullmatch(
                r"\\SystemRoot\\System32\\ntdll\.dll",
                normalized,
                flags=re.IGNORECASE,
            )
            or re.fullmatch(
                r"\\\?\?\\C:\\Windows\\System32\\ntdll\.dll",
                normalized,
                flags=re.IGNORECASE,
            )
        )

    @classmethod
    def _is_canonical_ntdll_vad_path(cls, path: Optional[str]) -> bool:
        """Accepts anchored VAD file-object forms for the system ntdll."""

        normalized = cls._normalize_ntdll_path(path)
        if normalized is None:
            return False
        return bool(
            re.fullmatch(
                r"\\Windows\\System32\\ntdll\.dll",
                normalized,
                flags=re.IGNORECASE,
            )
        )

    @classmethod
    def _is_canonical_ntdll_path(cls, path: Optional[str]) -> bool:
        """Compatibility helper: accepts either anchored loader or VAD form."""

        return cls._is_canonical_ntdll_loader_path(
            path
        ) or cls._is_canonical_ntdll_vad_path(path)

    @staticmethod
    def _vad_image_backed(vad) -> Optional[bool]:
        """Reads the authoritative CONTROL_AREA Image flag, fail-closed.

        Modern VADs reach the control area through Subsection; older layouts
        may expose ControlArea directly.  Multiple readable candidates must
        agree.  A missing or unreadable flag is not evidence of an image map.
        """

        candidates = []
        try:
            if vad.has_member("ControlArea"):
                candidates.append(vad.ControlArea)
            if vad.has_member("Subsection"):
                candidates.append(vad.Subsection.ControlArea)
        except (
            AttributeError,
            TypeError,
            ValueError,
            exceptions.InvalidAddressException,
        ):
            return None

        flags: Set[bool] = set()
        for control_area in candidates:
            try:
                image = int(control_area.u.Flags.Image)
            except (
                AttributeError,
                TypeError,
                ValueError,
                exceptions.InvalidAddressException,
            ):
                continue
            if image not in (0, 1):
                return None
            flags.add(bool(image))
        if len(flags) != 1:
            return None
        return next(iter(flags))

    @classmethod
    def _ntdll_vad_evidence(
        cls, proc, base: int, size_of_image: int
    ) -> Tuple[Optional[VadRegion], str]:
        """Returns the unique VAD covering the complete mapped ntdll image."""

        matches: List[VadRegion] = []
        try:
            for vad in vadinfo.VadInfo.list_vads(proc):
                try:
                    start = int(vad.get_start())
                    end = int(vad.get_end())
                    if not (start <= base and base + size_of_image - 1 <= end):
                        continue
                    file_name = vad.get_file_name()
                    if isinstance(
                        file_name, interfaces.renderers.BaseAbsentValue
                    ):
                        file_name = ""
                    matches.append(
                        VadRegion(
                            start=start,
                            end=end,
                            tag=str(vad.get_tag()),
                            protection="<not-required-for-identity>",
                            private_memory=bool(vad.get_private_memory()),
                            file_name=str(file_name) if file_name else "",
                            image_backed=cls._vad_image_backed(vad),
                        )
                    )
                except (
                    AttributeError,
                    TypeError,
                    ValueError,
                    exceptions.InvalidAddressException,
                ):
                    continue
        except exceptions.InvalidAddressException:
            return None, "ntdll_vad_unreadable"
        if not matches:
            return None, "ntdll_vad_unavailable"
        if len(matches) != 1:
            return None, "ambiguous_ntdll_vad"
        return matches[0], "complete"

    @classmethod
    def _process_ntdll_identity(
        cls, proc, process_layer
    ) -> Tuple[Optional[NtdllIdentity], str]:
        entries = []
        try:
            for entry in proc.load_order_modules():
                try:
                    if entry.BaseDllName.get_string().lower() == "ntdll.dll":
                        entries.append(entry)
                except (ValueError, exceptions.InvalidAddressException):
                    continue
        except exceptions.InvalidAddressException:
            return None, "module_list_unreadable"
        if not entries:
            return None, "ntdll_not_found"
        if len(entries) != 1:
            return None, "ambiguous_ntdll_modules"
        try:
            base = int(entries[0].DllBase)
            loader_size = int(entries[0].SizeOfImage)
        except (ValueError, exceptions.InvalidAddressException):
            return None, "ntdll_loader_entry_unreadable"
        loader_path = None
        try:
            candidate_path = entries[0].FullDllName.get_string()
            if isinstance(candidate_path, str) and candidate_path:
                loader_path = candidate_path
        except (AttributeError, ValueError, exceptions.InvalidAddressException):
            pass

        identity, parse_reason = cls._parse_ntdll_identity(
            process_layer, base, loader_size
        )
        if identity is None:
            return None, parse_reason
        vad_region, vad_reason = cls._ntdll_vad_evidence(
            proc, base, loader_size
        )
        if vad_region is None:
            return dataclasses.replace(
                identity, loader_path=loader_path
            ), vad_reason

        loader_path_valid = cls._is_canonical_ntdll_loader_path(loader_path)
        vad_path_valid = cls._is_canonical_ntdll_vad_path(
            vad_region.file_name
        )
        mapping_authenticated = all(
            (
                loader_path_valid,
                vad_path_valid,
                not vad_region.private_memory,
                vad_region.image_backed is True,
                vad_region.start <= base,
                base + loader_size - 1 <= vad_region.end,
            )
        )
        identity = dataclasses.replace(
            identity,
            loader_path=loader_path,
            vad_file_name=vad_region.file_name,
            vad_start=vad_region.start,
            vad_end=vad_region.end,
            vad_private_memory=vad_region.private_memory,
            vad_image_backed=vad_region.image_backed,
            mapping_authenticated=mapping_authenticated,
        )
        if not loader_path:
            return identity, "ntdll_loader_path_unavailable"
        if not loader_path_valid:
            return identity, "noncanonical_ntdll_loader_path"
        if vad_region.private_memory:
            return identity, "private_ntdll_mapping"
        if not vad_path_valid:
            return identity, "noncanonical_ntdll_vad_path"
        if vad_region.image_backed is False:
            return identity, "non_image_ntdll_mapping"
        if vad_region.image_backed is not True:
            return identity, "ntdll_image_map_unverified"
        return identity, parse_reason

    @staticmethod
    def _profile_matches_identity(
        profile: ThreadPoolProfile,
        identity: NtdllIdentity,
        build: int,
        product_type: str,
        require_codeview: bool,
    ) -> bool:
        if not all(
            (
                profile.build == build,
                product_type in profile.product_types,
                identity.machine == profile.machine,
                identity.optional_magic == 0x20B,
                identity.pe_timestamp == profile.pe_timestamp,
                identity.size_of_image == profile.size_of_image,
                identity.loader_size_of_image == profile.size_of_image,
                identity.mapping_authenticated,
            )
        ):
            return False
        if identity.pdb_guid is None:
            return not require_codeview
        return all(
            (
                identity.pdb_guid.upper() == profile.pdb_guid.upper(),
                identity.pdb_age == profile.pdb_age,
                (identity.pdb_name or "").lower() == profile.pdb_name.lower(),
            )
        )

    @classmethod
    def _select_system_ntdll_profile(
        cls,
        context,
        kernel_name: str,
        procs,
        profiles: Tuple[ThreadPoolProfile, ...] = THREADPOOL_PROFILES,
    ) -> ProfileSelection:
        """Selects exactly one profile from all readable native ntdll mappings."""

        build = cls._windows_build(context, kernel_name)
        product_type = cls._windows_product_type(context, kernel_name)
        compatible = tuple(
            profile
            for profile in profiles
            if profile.build == build and product_type in profile.product_types
        )
        if not compatible:
            return ProfileSelection(None, None, "unsupported_build_or_product")

        identities: List[NtdllIdentity] = []
        for proc in procs:
            try:
                layer_name = proc.add_process_layer()
                process_layer = context.layers[layer_name]
            except exceptions.InvalidAddressException:
                continue
            identity, reason = cls._process_ntdll_identity(proc, process_layer)
            if (
                reason == "ambiguous_codeview_identity"
                and identity is not None
                and identity.mapping_authenticated
            ):
                return ProfileSelection(None, None, "ambiguous_identity")
            if identity is None or identity.machine != 0x8664:
                continue
            if reason != "complete" or not identity.mapping_authenticated:
                continue
            identities.append(identity)
        return cls._select_profile_from_identities(
            identities, build, product_type, compatible
        )

    @classmethod
    def _select_profile_from_identities(
        cls,
        identities: Iterable[NtdllIdentity],
        build: int,
        product_type: str,
        profiles: Iterable[ThreadPoolProfile] = THREADPOOL_PROFILES,
    ) -> ProfileSelection:
        """Pure exact selector used by the system scan and unit tests."""

        matched_profiles: Dict[str, Tuple[ThreadPoolProfile, NtdllIdentity]] = {}
        observed = False
        for identity in identities:
            observed = True
            matches = [
                profile
                for profile in profiles
                if cls._profile_matches_identity(
                    profile, identity, build, product_type, True
                )
            ]
            if not matches:
                return ProfileSelection(
                    None, None, "strong_identity_mismatch"
                )
            if len(matches) != 1:
                return ProfileSelection(None, None, "ambiguous_profile")
            matched_profiles[matches[0].profile_id] = (matches[0], identity)

        if not observed:
            return ProfileSelection(None, None, "ntdll_identity_unknown")
        if not matched_profiles:
            return ProfileSelection(None, None, "ntdll_identity_unknown")
        if len(matched_profiles) != 1:
            return ProfileSelection(None, None, "ambiguous_profile")
        profile, identity = next(iter(matched_profiles.values()))
        return ProfileSelection(profile, identity, "exact_system_identity")

    def _generator(self, procs) -> Iterator[Tuple[int, tuple]]:
        kernel_name = self.config["kernel"]
        kernel = self.context.modules[kernel_name]
        kernel_layer = self.context.layers[kernel.layer_name]
        build = self._windows_build(self.context, kernel_name)
        product_type = self._windows_product_type(self.context, kernel_name)
        target_procs = list(procs)
        identity_procs = list(
            pslist.PsList.list_processes(
                context=self.context,
                kernel_module_name=kernel_name,
            )
        )
        selection = self._select_system_ntdll_profile(
            self.context, kernel_name, identity_procs
        )
        if selection.profile is None:
            raise ValueError(
                f"No exact ntdll Thread Pool profile: {selection.reason}; "
                "refusing to apply a user-mode layout"
            )
        profile = selection.profile
        layout = profile.layout
        minimum_score = self._minimum_risk_score(
            self.config.get("min-risk", "info")
        )
        include_low_confidence = self.config.get(
            "include-low-confidence", False
        )

        type_map = handles.Handles.get_type_map(self.context, kernel_name)
        cookie = handles.Handles.find_cookie(self.context, kernel_name)

        for proc in target_procs:
            try:
                pid = int(proc.UniqueProcessId)
                process_name = utility.array_to_string(proc.ImageFileName)
                process_layer_name = proc.add_process_layer()
                process_layer = self.context.layers[process_layer_name]
                object_table = proc.ObjectTable
            except exceptions.InvalidAddressException:
                continue

            module_ranges = self._module_ranges(proc)
            local_identity, identity_reason = self._process_ntdll_identity(
                proc, process_layer
            )
            if (
                local_identity is None
                or identity_reason not in self.ACCEPTED_TARGET_IDENTITY_REASONS
                or not self._profile_matches_identity(
                    profile,
                    local_identity,
                    build,
                    product_type,
                    require_codeview=False,
                )
            ):
                continue
            vad_regions: Optional[List[VadRegion]] = None
            seen_pools: Set[int] = set()
            seen_timers: Set[int] = set()

            for entry in handles.Handles.handles(
                self.context, kernel_name, object_table
            ):
                try:
                    object_type = entry.get_object_type(type_map, cookie)
                    if object_type != "TpWorkerFactory":
                        continue

                    worker_factory = int(entry.Body.vol.offset)
                    handle_value = int(entry.HandleValue)
                    start_routine = self._read_u64(
                        kernel_layer,
                        worker_factory + layout.worker_factory_start_routine,
                    )
                    start_parameter = self._read_u64(
                        kernel_layer,
                        worker_factory + layout.worker_factory_start_parameter,
                    )
                    start_routine_module = self._address_module(
                        start_routine, module_ranges
                    )
                except (ValueError, exceptions.InvalidAddressException):
                    continue

                if not self._is_user_pointer(process_layer, start_parameter):
                    continue

                for pool in self._walk_pools(
                    process_layer, start_parameter, layout, module_ranges
                ):
                    if pool in seen_pools:
                        continue
                    seen_pools.add(pool)

                    try:
                        timers = self._timers_for_pool(
                            process_layer, pool, layout
                        )
                        for queue_kind, timer in timers:
                            if timer in seen_timers:
                                continue
                            seen_timers.add(timer)

                            callback = self._read_u64(
                                process_layer, timer + layout.timer_callback
                            )
                            callback_context = self._read_u64(
                                process_layer, timer + layout.timer_context
                            )
                            timer_pool = self._read_u64(
                                process_layer, timer + layout.timer_pool
                            )
                            due_time = self._read_i64(
                                process_layer, timer + layout.timer_due_time
                            )
                            window = self._read_u32(
                                process_layer, timer + layout.timer_window
                            )
                            period = self._read_u32(
                                process_layer, timer + layout.timer_period
                            )
                            state = self._read_u8(
                                process_layer, timer + layout.timer_state_bytes
                            )
                            if (
                                timer_pool != pool
                                and not include_low_confidence
                            ):
                                continue
                            callback_module = self._address_module(
                                callback, module_ranges
                            )
                            if vad_regions is None:
                                vad_regions = self._vad_regions(
                                    self.context, kernel, proc
                                )
                            callback_vad = self._vad_for_address(
                                callback, vad_regions
                            )
                            context_vad = self._vad_for_address(
                                callback_context, vad_regions
                            )
                            callback_dirty = self._dirty_status(
                                process_layer, callback
                            )
                            callback_bytes = self._callback_bytes(
                                process_layer, callback
                            )
                            callback_page_sha256 = self._callback_page_sha256(
                                process_layer, callback
                            )
                            if timer_pool != pool:
                                confidence = "Low"
                            elif self._is_user_pointer(process_layer, callback):
                                confidence = "High"
                            else:
                                confidence = "Medium"

                            if confidence == "Low":
                                if not include_low_confidence:
                                    continue
                                risk_score = 0
                                risk_level = "Unscored"
                                risk_reasons = "structural_pool_mismatch"
                            else:
                                risk_score, risk_level, risk_reasons = (
                                    self._score_callback_risk(
                                        process_layer=process_layer,
                                        start_routine=start_routine,
                                        start_routine_module=start_routine_module,
                                        callback=callback,
                                        callback_module=callback_module,
                                        callback_vad=callback_vad,
                                        callback_dirty=callback_dirty,
                                        callback_context=callback_context,
                                        context_vad=context_vad,
                                    )
                                )
                            if risk_score < minimum_score:
                                continue

                            yield (
                                0,
                                (
                                    pid,
                                    process_name,
                                    build,
                                    format_hints.Hex(worker_factory),
                                    format_hints.Hex(handle_value),
                                    format_hints.Hex(start_routine),
                                    start_routine_module or "<unmapped>",
                                    format_hints.Hex(start_parameter),
                                    format_hints.Hex(pool),
                                    format_hints.Hex(timer_pool),
                                    queue_kind,
                                    format_hints.Hex(timer),
                                    format_hints.Hex(callback),
                                    callback_module or "<unmapped>",
                                    format_hints.Hex(
                                        callback_vad.start if callback_vad else 0
                                    ),
                                    format_hints.Hex(
                                        callback_vad.end if callback_vad else 0
                                    ),
                                    callback_vad.tag if callback_vad else "<none>",
                                    (
                                        callback_vad.protection
                                        if callback_vad
                                        else "<not-vad-backed>"
                                    ),
                                    (
                                        "Yes"
                                        if callback_vad
                                        and callback_vad.private_memory
                                        else "No" if callback_vad else "Unknown"
                                    ),
                                    (
                                        callback_vad.file_name or "<anonymous>"
                                        if callback_vad
                                        else "<not-vad-backed>"
                                    ),
                                    callback_dirty,
                                    callback_bytes,
                                    callback_page_sha256,
                                    format_hints.Hex(callback_context),
                                    format_hints.Hex(
                                        context_vad.start if context_vad else 0
                                    ),
                                    format_hints.Hex(
                                        context_vad.end if context_vad else 0
                                    ),
                                    context_vad.tag if context_vad else "<none>",
                                    (
                                        context_vad.protection
                                        if context_vad
                                        else "<not-vad-backed>"
                                    ),
                                    (
                                        "Yes"
                                        if context_vad and context_vad.private_memory
                                        else "No" if context_vad else "Unknown"
                                    ),
                                    (
                                        context_vad.file_name or "<anonymous>"
                                        if context_vad
                                        else "<not-vad-backed>"
                                    ),
                                    due_time,
                                    window,
                                    period,
                                    state,
                                    confidence,
                                    risk_score,
                                    risk_level,
                                    risk_reasons,
                                ),
                            )
                    except exceptions.InvalidAddressException:
                        continue

    def run(self) -> renderers.TreeGrid:
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        procs = pslist.PsList.list_processes(
            context=self.context,
            kernel_module_name=self.config["kernel"],
            filter_func=filter_func,
        )
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Build", int),
                ("WorkerFactory", format_hints.Hex),
                ("Handle", format_hints.Hex),
                ("StartRoutine", format_hints.Hex),
                ("StartRoutineModule", str),
                ("StartParameter", format_hints.Hex),
                ("Pool", format_hints.Hex),
                ("TimerPool", format_hints.Hex),
                ("Queue", str),
                ("Timer", format_hints.Hex),
                ("Callback", format_hints.Hex),
                ("CallbackModule", str),
                ("CallbackVadStart", format_hints.Hex),
                ("CallbackVadEnd", format_hints.Hex),
                ("CallbackVadTag", str),
                ("CallbackProtection", str),
                ("CallbackPrivate", str),
                ("CallbackFile", str),
                ("CallbackDirty", str),
                ("CallbackBytes", str),
                ("CallbackPageSHA256", str),
                ("Context", format_hints.Hex),
                ("ContextVadStart", format_hints.Hex),
                ("ContextVadEnd", format_hints.Hex),
                ("ContextVadTag", str),
                ("ContextProtection", str),
                ("ContextPrivate", str),
                ("ContextFile", str),
                ("DueTimeRaw", int),
                ("Window", int),
                ("PeriodMs", int),
                ("State", int),
                ("Confidence", str),
                ("RiskScore", int),
                ("RiskLevel", str),
                ("RiskReasons", str),
            ],
            self._generator(procs),
        )


class ThreadPoolObjects(ThreadPoolTimers):
    """Enumerates Thread Pool objects through user and kernel linkages."""

    _version = (0, 8, 2)

    @staticmethod
    def _normalized_kernel_pointer(value: int) -> int:
        """Normalizes x64 canonical pointers to Volatility object offsets."""

        return value & 0x0000FFFFFFFFFFFF

    @staticmethod
    def _kernel_member_offset(context, kernel, type_name: str, member: str) -> int:
        """Gets a member offset from the image's public kernel symbols."""

        qualified_name = f"{kernel.symbol_table_name}!{type_name}"
        type_object = context.symbol_space.get_type(qualified_name)
        try:
            return int(type_object.members[member][0])
        except KeyError as error:
            raise ValueError(
                f"Kernel symbols do not expose {type_name}.{member}"
            ) from error

    @classmethod
    def _file_completion_values(
        cls,
        kernel_layer,
        file_object: int,
        completion_context_offset: int,
        port_offset: int,
        key_offset: int,
    ) -> Optional[Tuple[int, int, int]]:
        """Returns (context, port, key) for one persistent file association."""

        try:
            completion_context = cls._read_u64(
                kernel_layer, file_object + completion_context_offset
            )
            if completion_context == 0:
                return None
            port = cls._read_u64(
                kernel_layer, completion_context + port_offset
            )
            key = cls._read_u64(
                kernel_layer, completion_context + key_offset
            )
        except exceptions.InvalidAddressException:
            return None
        if port == 0 or key == 0:
            return None
        return completion_context, port, key

    @classmethod
    def _walk_iocp_packets(
        cls,
        kernel_layer,
        port: int,
        port_handle: int,
        entry_list_offset: int,
        packet_type_offset: int,
        key_context_offset: int,
        apc_context_offset: int,
        io_status_offset: int,
        io_status_information_offset: int,
    ) -> Iterator[IoCompletionQueueRecord]:
        """Walks one IoCompletion KQUEUE with strict linkage validation."""

        normalized_port = cls._normalized_kernel_pointer(port)
        head = normalized_port + entry_list_offset
        try:
            current = cls._normalized_kernel_pointer(
                cls._read_u64(kernel_layer, head)
            )
            head_blink = cls._normalized_kernel_pointer(
                cls._read_u64(kernel_layer, head + 8)
            )
        except exceptions.InvalidAddressException:
            return

        previous = head
        seen: Set[int] = set()
        records: List[IoCompletionQueueRecord] = []
        while current != head and len(seen) < cls.MAX_IOCP_PACKETS_PER_QUEUE:
            if current in seen:
                return
            seen.add(current)
            try:
                next_entry = cls._normalized_kernel_pointer(
                    cls._read_u64(kernel_layer, current)
                )
                previous_entry = cls._normalized_kernel_pointer(
                    cls._read_u64(kernel_layer, current + 8)
                )
                if previous_entry != previous:
                    return
                packet_type = cls._read_u32(
                    kernel_layer, current + packet_type_offset
                )
                key_context = cls._read_u64(
                    kernel_layer, current + key_context_offset
                )
                apc_context = cls._read_u64(
                    kernel_layer, current + apc_context_offset
                )
                io_status = cls._read_u32(
                    kernel_layer, current + io_status_offset
                )
                io_status_information = cls._read_u64(
                    kernel_layer,
                    current + io_status_information_offset,
                )
            except exceptions.InvalidAddressException:
                return
            records.append(
                IoCompletionQueueRecord(
                    port=normalized_port,
                    port_handle=port_handle,
                    packet=current,
                    packet_type=packet_type,
                    key_context=key_context,
                    apc_context=apc_context,
                    io_status=io_status,
                    io_status_information=io_status_information,
                )
            )
            previous = current
            current = next_entry

        # Never return a prefix from a damaged or over-limit queue.  The
        # sentinel's Blink must close the same chain that Flink opened.
        if current != head or head_blink != previous:
            return
        yield from records

    @classmethod
    def _collect_file_completion_records(
        cls,
        context,
        kernel_name: str,
        kernel_layer,
        procs,
        type_map,
        cookie,
        completion_context_offset: int,
        port_offset: int,
        key_offset: int,
    ) -> List[FileCompletionRecord]:
        """Collects File completion keys globally, preserving source ownership."""

        records: List[FileCompletionRecord] = []
        for proc in procs:
            try:
                pid = int(proc.UniqueProcessId)
                process_name = utility.array_to_string(proc.ImageFileName)
                object_table = proc.ObjectTable
                handle_entries = list(
                    handles.Handles.handles(context, kernel_name, object_table)
                )
            except exceptions.InvalidAddressException:
                continue

            for entry in handle_entries:
                try:
                    if entry.get_object_type(type_map, cookie) != "File":
                        continue
                    file_object = int(entry.Body.vol.offset)
                    values = cls._file_completion_values(
                        kernel_layer,
                        file_object,
                        completion_context_offset,
                        port_offset,
                        key_offset,
                    )
                    if values is None:
                        continue
                    completion_context, port, key = values
                    records.append(
                        FileCompletionRecord(
                            source_pid=pid,
                            source_process=process_name,
                            file_handle=int(entry.HandleValue),
                            file_object=file_object,
                            completion_context=completion_context,
                            port=port,
                            key=key,
                        )
                    )
                except (ValueError, exceptions.InvalidAddressException):
                    continue
        return records

    @classmethod
    def _wait_completion_candidate(
        cls,
        kernel_layer,
        process_layer,
        packet_body: int,
    ) -> Optional[Tuple[int, int]]:
        """Returns (FULL_TP_WAIT, TP_DIRECT) from a packet kernel object."""

        try:
            key_context = cls._read_u64(
                kernel_layer,
                packet_body + WAIT_COMPLETION_KEY_CONTEXT,
            )
            wait_address = cls._read_u64(
                kernel_layer,
                packet_body + WAIT_COMPLETION_APC_CONTEXT,
            )
        except exceptions.InvalidAddressException:
            return None
        if not cls._is_user_pointer(process_layer, wait_address):
            return None
        if not cls._is_user_pointer(process_layer, key_context):
            return None
        if not process_layer.is_valid(wait_address + OBJECT_POOL, 8):
            return None
        if not process_layer.is_valid(key_context, 0x40):
            return None
        return wait_address, key_context

    @classmethod
    def _classify_pool_object(
        cls,
        profile: ThreadPoolProfile,
        object_address: int,
        vfuncs: int,
        timer_addresses: Set[int],
        timer_vfuncs: Set[int],
        ntdll_base: Optional[int],
    ) -> Tuple[str, str, int]:
        vfuncs_rva = vfuncs - ntdll_base if ntdll_base else 0
        if object_address in timer_addresses:
            return "Timer", "TimerHeap", vfuncs_rva

        delta_types = {
            object_type
            for timer_vfuncs_address in timer_vfuncs
            if (
                object_type := profile.vfunc_deltas.get(
                    vfuncs - timer_vfuncs_address
                )
            )
        }
        if len(delta_types) == 1:
            return delta_types.pop(), "VFuncsDelta", vfuncs_rva
        if len(delta_types) > 1:
            return "Unknown", "AmbiguousVFuncsDelta", vfuncs_rva

        object_type = profile.vfunc_rvas.get(vfuncs_rva)
        if object_type:
            return object_type, "VFuncsRva", vfuncs_rva
        return "Unknown", "Unclassified", vfuncs_rva

    def _objects_generator(
        self, procs, completion_source_procs=None
    ) -> Iterator[Tuple[int, tuple]]:
        kernel_name = self.config["kernel"]
        kernel = self.context.modules[kernel_name]
        kernel_layer = self.context.layers[kernel.layer_name]
        build = self._windows_build(self.context, kernel_name)
        product_type = self._windows_product_type(self.context, kernel_name)
        minimum_score = self._minimum_risk_score(
            self.config.get("min-risk", "info")
        )
        include_low_confidence = self.config.get(
            "include-low-confidence", False
        )

        type_map = handles.Handles.get_type_map(self.context, kernel_name)
        cookie = handles.Handles.find_cookie(self.context, kernel_name)

        completion_context_offset = self._kernel_member_offset(
            self.context, kernel, "_FILE_OBJECT", "CompletionContext"
        )
        completion_port_offset = self._kernel_member_offset(
            self.context, kernel, "_IO_COMPLETION_CONTEXT", "Port"
        )
        completion_key_offset = self._kernel_member_offset(
            self.context, kernel, "_IO_COMPLETION_CONTEXT", "Key"
        )
        iocp_entry_list_offset = self._kernel_member_offset(
            self.context, kernel, "_KQUEUE", "EntryListHead"
        )
        iocp_packet_type_offset = self._kernel_member_offset(
            self.context,
            kernel,
            "_IO_MINI_COMPLETION_PACKET_USER",
            "PacketType",
        )
        iocp_key_context_offset = self._kernel_member_offset(
            self.context,
            kernel,
            "_IO_MINI_COMPLETION_PACKET_USER",
            "KeyContext",
        )
        iocp_apc_context_offset = self._kernel_member_offset(
            self.context,
            kernel,
            "_IO_MINI_COMPLETION_PACKET_USER",
            "ApcContext",
        )
        iocp_io_status_offset = self._kernel_member_offset(
            self.context,
            kernel,
            "_IO_MINI_COMPLETION_PACKET_USER",
            "IoStatus",
        )
        iocp_information_offset = self._kernel_member_offset(
            self.context,
            kernel,
            "_IO_MINI_COMPLETION_PACKET_USER",
            "IoStatusInformation",
        )
        target_procs = list(procs)
        source_procs = list(
            completion_source_procs
            if completion_source_procs is not None
            else target_procs
        )
        selection = self._select_system_ntdll_profile(
            self.context, kernel_name, source_procs
        )
        if selection.profile is None:
            raise ValueError(
                f"No exact ntdll Thread Pool profile: {selection.reason}; "
                "refusing to apply a user-mode layout"
            )
        profile = selection.profile
        layout = profile.layout
        file_completion_records = self._collect_file_completion_records(
            self.context,
            kernel_name,
            kernel_layer,
            source_procs,
            type_map,
            cookie,
            completion_context_offset,
            completion_port_offset,
            completion_key_offset,
        )

        for proc in target_procs:
            try:
                pid = int(proc.UniqueProcessId)
                process_name = utility.array_to_string(proc.ImageFileName)
                process_layer_name = proc.add_process_layer()
                process_layer = self.context.layers[process_layer_name]
                object_table = proc.ObjectTable
            except exceptions.InvalidAddressException:
                continue

            module_ranges = self._module_ranges(proc)
            local_identity, identity_reason = self._process_ntdll_identity(
                proc, process_layer
            )
            if (
                local_identity is None
                or identity_reason not in self.ACCEPTED_TARGET_IDENTITY_REASONS
                or not self._profile_matches_identity(
                    profile,
                    local_identity,
                    build,
                    product_type,
                    require_codeview=False,
                )
            ):
                continue
            ntdll_base = local_identity.base
            vad_regions: Optional[List[VadRegion]] = None
            seen_pools: Set[int] = set()
            seen_objects: Set[int] = set()

            handle_entries = list(
                handles.Handles.handles(
                    self.context, kernel_name, object_table
                )
            )
            io_completion_pairs: List[Tuple[int, int]] = []
            for entry in handle_entries:
                try:
                    if entry.get_object_type(type_map, cookie) == "IoCompletion":
                        port_body = self._normalized_kernel_pointer(
                            int(entry.Body.vol.offset)
                        )
                        port_handle = int(entry.HandleValue)
                        io_completion_pairs.append((port_body, port_handle))
                except (ValueError, exceptions.InvalidAddressException):
                    continue
            (
                io_completion_handles,
                io_completion_bodies_by_handle,
            ) = self._index_io_completion_handles(io_completion_pairs)

            iocp_candidates: Dict[
                int, List[IoCompletionQueueRecord]
            ] = {}
            for port_body in io_completion_handles:
                for record in self._walk_iocp_packets(
                    kernel_layer,
                    port_body,
                    0,
                    iocp_entry_list_offset,
                    iocp_packet_type_offset,
                    iocp_key_context_offset,
                    iocp_apc_context_offset,
                    iocp_io_status_offset,
                    iocp_information_offset,
                ):
                    object_address = record.key_context - IO_DIRECT
                    if not self._is_user_pointer(
                        process_layer, record.key_context
                    ):
                        continue
                    if not self._is_user_pointer(process_layer, object_address):
                        continue
                    if not process_layer.is_valid(
                        object_address + OBJECT_POOL, 8
                    ):
                        continue
                    if not process_layer.is_valid(
                        object_address + OBJECT_VFUNCS, 8
                    ):
                        continue
                    iocp_candidates.setdefault(object_address, []).append(
                        record
                    )

            file_completion_candidates: Dict[
                int, List[FileCompletionRecord]
            ] = {}
            for record in file_completion_records:
                normalized_port = self._normalized_kernel_pointer(record.port)
                if normalized_port not in io_completion_handles:
                    continue
                object_address = record.key - IO_DIRECT
                if not self._is_user_pointer(process_layer, record.key):
                    continue
                if not self._is_user_pointer(process_layer, object_address):
                    continue
                if not process_layer.is_valid(object_address + OBJECT_POOL, 8):
                    continue
                if not process_layer.is_valid(object_address + OBJECT_VFUNCS, 8):
                    continue
                file_completion_candidates.setdefault(
                    object_address, []
                ).append(record)
            wait_completion_candidates: Dict[
                int, Tuple[int, int, int]
            ] = {}
            for entry in handle_entries:
                try:
                    object_type = entry.get_object_type(type_map, cookie)
                    if object_type != "WaitCompletionPacket":
                        continue
                    packet_body = int(entry.Body.vol.offset)
                    packet_handle = int(entry.HandleValue)
                    candidate = self._wait_completion_candidate(
                        kernel_layer,
                        process_layer,
                        packet_body,
                    )
                    if candidate is None:
                        continue
                    wait_address, key_context = candidate
                    wait_completion_candidates[wait_address] = (
                        packet_handle,
                        packet_body,
                        key_context,
                    )
                except (ValueError, exceptions.InvalidAddressException):
                    continue

            # PoolLinks connects multiple pools in the process.  Preserve
            # traversal as a fallback for pools without a visible factory,
            # but do not attribute a pool that has its own direct
            # TpWorkerFactory to whichever factory happened to be visited
            # first.
            direct_worker_pools: Set[int] = set()
            for entry in handle_entries:
                try:
                    if (
                        entry.get_object_type(type_map, cookie)
                        != "TpWorkerFactory"
                    ):
                        continue
                    direct_worker_factory = int(entry.Body.vol.offset)
                    direct_pool = self._read_u64(
                        kernel_layer,
                        direct_worker_factory
                        + layout.worker_factory_start_parameter,
                    )
                    if self._is_user_pointer(process_layer, direct_pool):
                        direct_worker_pools.add(direct_pool)
                except (ValueError, exceptions.InvalidAddressException):
                    continue

            for entry in handle_entries:
                try:
                    object_type = entry.get_object_type(type_map, cookie)
                    if object_type != "TpWorkerFactory":
                        continue
                    worker_factory = int(entry.Body.vol.offset)
                    handle_value = int(entry.HandleValue)
                    start_routine = self._read_u64(
                        kernel_layer,
                        worker_factory + layout.worker_factory_start_routine,
                    )
                    start_parameter = self._read_u64(
                        kernel_layer,
                        worker_factory + layout.worker_factory_start_parameter,
                    )
                    start_routine_module = self._address_module(
                        start_routine, module_ranges
                    )
                except (ValueError, exceptions.InvalidAddressException):
                    continue

                if not self._is_user_pointer(process_layer, start_parameter):
                    continue

                for pool in self._walk_pools(
                    process_layer, start_parameter, layout, module_ranges
                ):
                    if (
                        pool != start_parameter
                        and pool in direct_worker_pools
                    ):
                        continue
                    if pool in seen_pools:
                        continue
                    seen_pools.add(pool)

                    try:
                        pool_completion_port_handle = self._read_u64(
                            process_layer,
                            pool + POOL_COMPLETION_PORT_HANDLE,
                        )
                        pool_completion_port_body = (
                            io_completion_bodies_by_handle.get(
                                pool_completion_port_handle
                            )
                        )
                        timer_addresses = {
                            timer
                            for _queue, timer in self._timers_for_pool(
                                process_layer, pool, layout
                            )
                        }
                        object_sources: Dict[int, Set[str]] = {}
                        file_records_for_pool: Dict[
                            int, List[FileCompletionRecord]
                        ] = {}
                        iocp_records_for_pool: Dict[
                            int, List[IoCompletionQueueRecord]
                        ] = {}
                        for object_address in self._walk_pool_objects(
                            process_layer, pool
                        ):
                            object_sources.setdefault(
                                object_address, set()
                            ).add("PoolObjectList")
                        for priority, priority_name in enumerate(
                            TASK_QUEUE_NAMES
                        ):
                            for object_address in self._walk_task_queue(
                                process_layer, pool, priority
                            ):
                                object_sources.setdefault(
                                    object_address, set()
                                ).add(f"TaskQueue{priority_name}")
                        for object_address in wait_completion_candidates:
                            candidate_pool = self._read_u64(
                                process_layer,
                                object_address + OBJECT_POOL,
                            )
                            if candidate_pool == pool:
                                object_sources.setdefault(
                                    object_address, set()
                                ).add("WaitCompletionPacket")
                        for object_address, records in (
                            file_completion_candidates.items()
                        ):
                            matching_records = [
                                record
                                for record in records
                                if self._normalized_kernel_pointer(record.port)
                                == pool_completion_port_body
                                and pool_completion_port_handle
                                in io_completion_handles.get(
                                    pool_completion_port_body, ()
                                )
                            ]
                            if not matching_records:
                                continue
                            candidate_pool = self._read_u64(
                                process_layer,
                                object_address + OBJECT_POOL,
                            )
                            if candidate_pool == pool:
                                file_records_for_pool[object_address] = (
                                    matching_records
                                )
                                object_sources.setdefault(
                                    object_address, set()
                                ).add("FileCompletionContext")
                        if pool_completion_port_body is not None:
                            for object_address, records in iocp_candidates.items():
                                matching_records = [
                                    dataclasses.replace(
                                        record,
                                        port_handle=pool_completion_port_handle,
                                    )
                                    for record in records
                                    if record.port == pool_completion_port_body
                                    and pool_completion_port_handle
                                    in io_completion_handles.get(
                                        record.port, ()
                                    )
                                ]
                                if not matching_records:
                                    continue
                                candidate_pool = self._read_u64(
                                    process_layer,
                                    object_address + OBJECT_POOL,
                                )
                                if candidate_pool == pool:
                                    iocp_records_for_pool[object_address] = (
                                        matching_records
                                    )
                                    object_sources.setdefault(
                                        object_address, set()
                                    ).add("IoCompletionQueue")
                        object_addresses = list(object_sources)
                    except exceptions.InvalidAddressException:
                        continue

                    timer_vfuncs = set()
                    for timer in timer_addresses.intersection(object_addresses):
                        with contextlib.suppress(
                            exceptions.InvalidAddressException
                        ):
                            timer_vfuncs.add(
                                self._read_u64(
                                    process_layer, timer + OBJECT_VFUNCS
                                )
                            )

                    for object_address in object_addresses:
                        if object_address in seen_objects:
                            continue
                        seen_objects.add(object_address)
                        try:
                            vfuncs = self._read_u64(
                                process_layer, object_address + OBJECT_VFUNCS
                            )
                            raw_callback = self._read_u64(
                                process_layer, object_address + OBJECT_CALLBACK
                            )
                            raw_context = self._read_u64(
                                process_layer, object_address + OBJECT_CONTEXT
                            )
                            object_pool = self._read_u64(
                                process_layer, object_address + OBJECT_POOL
                            )
                        except exceptions.InvalidAddressException:
                            continue

                        detected_type, type_source, vfuncs_rva = (
                            self._classify_pool_object(
                                profile=profile,
                                object_address=object_address,
                                vfuncs=vfuncs,
                                timer_addresses=timer_addresses,
                                timer_vfuncs=timer_vfuncs,
                                ntdll_base=ntdll_base,
                            )
                        )
                        file_records = file_records_for_pool.get(
                            object_address, []
                        )
                        iocp_records = iocp_records_for_pool.get(
                            object_address, []
                        )
                        if file_records and detected_type != "Io":
                            object_sources[object_address].discard(
                                "FileCompletionContext"
                            )
                            file_records = []
                            if not object_sources[object_address]:
                                continue
                        if iocp_records and detected_type != "Io":
                            object_sources[object_address].discard(
                                "IoCompletionQueue"
                            )
                            iocp_records = []
                            if not object_sources[object_address]:
                                continue
                        provenance = ",".join(
                            sorted(object_sources[object_address])
                        )

                        callback = raw_callback
                        callback_context = raw_context
                        callback_source = "CleanupGroupMember"
                        wait_handle = 0
                        wait_packet = 0
                        completion_packet_handle = 0
                        completion_packet_body = 0
                        completion_key_context = 0
                        completion_direct_relation = "None"
                        io_file_handle = 0
                        file_completion_source_pid = 0
                        file_completion_source_process = "<none>"
                        file_completion_source_handle = 0
                        file_completion_object = 0
                        file_completion_context = 0
                        file_completion_port = 0
                        file_completion_key = 0
                        file_completion_relation = "None"
                        target_completion_port_handle = 0
                        iocp_port = 0
                        iocp_port_handle = 0
                        iocp_packet = 0
                        iocp_packet_type = 0
                        iocp_key_context = 0
                        iocp_apc_context = 0
                        iocp_io_status = 0
                        iocp_io_status_information = 0
                        iocp_direct_relation = "None"
                        callback_resolution_ok = True

                        packet_metadata = wait_completion_candidates.get(
                            object_address
                        )
                        if packet_metadata is not None:
                            (
                                completion_packet_handle,
                                completion_packet_body,
                                completion_key_context,
                            ) = packet_metadata
                            completion_direct_relation = (
                                "Embedded"
                                if completion_key_context
                                == object_address + WAIT_DIRECT
                                else "External"
                            )

                        file_record = None
                        if file_records:
                            file_record = sorted(
                                file_records,
                                key=lambda record: (
                                    record.source_pid == pid,
                                    record.source_pid,
                                    record.file_handle,
                                ),
                            )[0]
                            file_completion_source_pid = file_record.source_pid
                            file_completion_source_process = (
                                file_record.source_process
                            )
                            file_completion_source_handle = (
                                file_record.file_handle
                            )
                            file_completion_object = file_record.file_object
                            file_completion_context = (
                                file_record.completion_context
                            )
                            file_completion_port = file_record.port
                            file_completion_key = file_record.key
                            target_completion_port_handle = (
                                pool_completion_port_handle
                            )
                            file_completion_relation = (
                                "SameProcess"
                                if file_record.source_pid == pid
                                else "CrossProcess"
                            )

                        iocp_record = None
                        if iocp_records:
                            iocp_record = sorted(
                                iocp_records,
                                key=lambda record: (
                                    record.packet,
                                    record.packet_type,
                                ),
                            )[0]
                            iocp_port = iocp_record.port
                            iocp_port_handle = iocp_record.port_handle
                            iocp_packet = iocp_record.packet
                            iocp_packet_type = iocp_record.packet_type
                            iocp_key_context = iocp_record.key_context
                            iocp_apc_context = iocp_record.apc_context
                            iocp_io_status = iocp_record.io_status
                            iocp_io_status_information = (
                                iocp_record.io_status_information
                            )
                            iocp_direct_relation = "EmbeddedIo"

                        try:
                            if detected_type == "Io":
                                callback = self._read_u64(
                                    process_layer,
                                    raw_context + IO_WRAPPER_CALLBACK,
                                )
                                callback_context = self._read_u64(
                                    process_layer,
                                    raw_context + IO_WRAPPER_CONTEXT,
                                )
                                callback_resolution_ok = self._is_user_pointer(
                                    process_layer, callback
                                )
                                io_file_handle = self._read_u64(
                                    process_layer,
                                    object_address + IO_FILE_HANDLE,
                                )
                                callback_source = "IoWrapper"
                            elif detected_type == "Wait":
                                wait_handle = self._read_u64(
                                    process_layer, object_address + WAIT_HANDLE
                                )
                                wait_packet = self._read_u64(
                                    process_layer, object_address + WAIT_PACKET
                                )
                        except exceptions.InvalidAddressException:
                            callback = 0
                            callback_context = 0
                            callback_resolution_ok = False

                        pool_match = object_pool == pool
                        if (
                            (not pool_match or not callback_resolution_ok)
                            and not include_low_confidence
                        ):
                            continue

                        if vad_regions is None:
                            vad_regions = self._vad_regions(
                                self.context, kernel, proc
                            )
                        callback_module = self._address_module(
                            callback, module_ranges
                        )
                        callback_vad = self._vad_for_address(
                            callback, vad_regions
                        )
                        context_vad = self._vad_for_address(
                            callback_context, vad_regions
                        )
                        callback_dirty = self._dirty_status(
                            process_layer, callback
                        )
                        callback_bytes = self._callback_bytes(
                            process_layer, callback
                        )
                        callback_page_sha256 = self._callback_page_sha256(
                            process_layer, callback
                        )

                        if not pool_match or not callback_resolution_ok:
                            confidence = "Low"
                            risk_score = 0
                            risk_level = "Unscored"
                            risk_reasons = (
                                "object_pool_mismatch"
                                if not pool_match
                                else "io_wrapper_unreadable"
                            )
                        else:
                            confidence = (
                                "High"
                                if self._is_user_pointer(
                                    process_layer, callback
                                )
                                else "Medium"
                            )
                            risk_score, risk_level, risk_reasons = (
                                self._score_pool_object_risk(
                                    object_type=detected_type,
                                    process_layer=process_layer,
                                    start_routine=start_routine,
                                    start_routine_module=start_routine_module,
                                    callback=callback,
                                    callback_module=callback_module,
                                    callback_vad=callback_vad,
                                    callback_dirty=callback_dirty,
                                    callback_context=callback_context,
                                    context_vad=context_vad,
                                )
                            )
                            if completion_direct_relation == "External":
                                risk_score, risk_level, risk_reasons = (
                                    self._augment_scored_risk(
                                        risk_score,
                                        risk_level,
                                        risk_reasons,
                                        25,
                                        "external_wait_direct",
                                    )
                                )
                            if file_completion_relation == "CrossProcess":
                                risk_score, risk_level, risk_reasons = (
                                    self._augment_scored_risk(
                                        risk_score,
                                        risk_level,
                                        risk_reasons,
                                        15,
                                        "cross_process_file_completion_context",
                                    )
                                )
                        if risk_score < minimum_score:
                            continue

                        yield (
                            0,
                            (
                                pid,
                                process_name,
                                build,
                                format_hints.Hex(worker_factory),
                                format_hints.Hex(handle_value),
                                format_hints.Hex(pool),
                                format_hints.Hex(object_address),
                                detected_type,
                                provenance,
                                type_source,
                                format_hints.Hex(vfuncs),
                                format_hints.Hex(vfuncs_rva),
                                format_hints.Hex(object_pool),
                                format_hints.Hex(raw_callback),
                                format_hints.Hex(raw_context),
                                callback_source,
                                format_hints.Hex(callback),
                                callback_module or "<unmapped>",
                                (
                                    callback_vad.protection
                                    if callback_vad
                                    else "<not-vad-backed>"
                                ),
                                (
                                    "Yes"
                                    if callback_vad
                                    and callback_vad.private_memory
                                    else "No" if callback_vad else "Unknown"
                                ),
                                (
                                    callback_vad.file_name or "<anonymous>"
                                    if callback_vad
                                    else "<not-vad-backed>"
                                ),
                                callback_dirty,
                                callback_bytes,
                                callback_page_sha256,
                                format_hints.Hex(callback_context),
                                (
                                    context_vad.protection
                                    if context_vad
                                    else "<not-vad-backed>"
                                ),
                                format_hints.Hex(wait_handle),
                                format_hints.Hex(wait_packet),
                                format_hints.Hex(completion_packet_handle),
                                format_hints.Hex(completion_packet_body),
                                format_hints.Hex(completion_key_context),
                                completion_direct_relation,
                                format_hints.Hex(io_file_handle),
                                file_completion_source_pid,
                                file_completion_source_process,
                                format_hints.Hex(file_completion_source_handle),
                                format_hints.Hex(file_completion_object),
                                format_hints.Hex(file_completion_context),
                                format_hints.Hex(file_completion_port),
                                format_hints.Hex(file_completion_key),
                                file_completion_relation,
                                format_hints.Hex(target_completion_port_handle),
                                format_hints.Hex(iocp_port),
                                format_hints.Hex(iocp_port_handle),
                                format_hints.Hex(iocp_packet),
                                iocp_packet_type,
                                format_hints.Hex(iocp_key_context),
                                format_hints.Hex(iocp_apc_context),
                                format_hints.Hex(iocp_io_status),
                                format_hints.Hex(iocp_io_status_information),
                                iocp_direct_relation,
                                confidence,
                                risk_score,
                                risk_level,
                                risk_reasons,
                            ),
                        )

    def run(self) -> renderers.TreeGrid:
        filter_func = pslist.PsList.create_pid_filter(
            self.config.get("pid", None)
        )
        all_procs = list(pslist.PsList.list_processes(
            context=self.context,
            kernel_module_name=self.config["kernel"],
        ))
        procs = [proc for proc in all_procs if not filter_func(proc)]
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Build", int),
                ("WorkerFactory", format_hints.Hex),
                ("Handle", format_hints.Hex),
                ("Pool", format_hints.Hex),
                ("Object", format_hints.Hex),
                ("ObjectType", str),
                ("Provenance", str),
                ("TypeSource", str),
                ("VFuncs", format_hints.Hex),
                ("VFuncsRVA", format_hints.Hex),
                ("ObjectPool", format_hints.Hex),
                ("RawCallback", format_hints.Hex),
                ("RawContext", format_hints.Hex),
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
                ("WaitHandle", format_hints.Hex),
                ("WaitPacket", format_hints.Hex),
                ("CompletionPacketHandle", format_hints.Hex),
                ("CompletionPacketBody", format_hints.Hex),
                ("CompletionKeyContext", format_hints.Hex),
                ("CompletionDirectRelation", str),
                ("IoFileHandle", format_hints.Hex),
                ("FileCompletionSourcePID", int),
                ("FileCompletionSourceProcess", str),
                ("FileCompletionSourceHandle", format_hints.Hex),
                ("FileObject", format_hints.Hex),
                ("FileCompletionContext", format_hints.Hex),
                ("FileCompletionPort", format_hints.Hex),
                ("FileCompletionKey", format_hints.Hex),
                ("FileCompletionRelation", str),
                ("TargetCompletionPortHandle", format_hints.Hex),
                ("IocpPort", format_hints.Hex),
                ("IocpPortHandle", format_hints.Hex),
                ("IocpPacket", format_hints.Hex),
                ("IocpPacketType", int),
                ("IocpKeyContext", format_hints.Hex),
                ("IocpApcContext", format_hints.Hex),
                ("IocpIoStatus", format_hints.Hex),
                ("IocpIoStatusInformation", format_hints.Hex),
                ("IocpDirectRelation", str),
                ("Confidence", str),
                ("RiskScore", int),
                ("RiskLevel", str),
                ("RiskReasons", str),
            ],
            self._objects_generator(procs, completion_source_procs=all_procs),
        )
