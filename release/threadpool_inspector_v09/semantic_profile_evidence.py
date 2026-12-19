"""Fail-closed semantic evidence for profile fields omitted by public types.

The public ntdll PDB proves most Thread Pool layout facts, but several values
live in kernel object bodies or in the KernelBase Win32 I/O wrapper.  This
module derives those values from bounded disassembly of exact PE/PDB pairs.
It never promotes a profile and never executes recovered code.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import struct
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Sequence, Tuple

from threadpool_inspector_v09.isf_profile_evidence import (
    IsfEvidenceError,
    MAX_ISF_FILE_SIZE,
    _normalize_guid,
    _pdb_metadata,
    _verify_identity,
    load_isf,
)
from threadpool_inspector_v09.ntdll_identity import IdentityError, parse_ntdll_file


MAX_PE_FILE_SIZE = 64 * 1024 * 1024
MAX_SYMBOL_WINDOW = 4096
DISPATCHER_EVIDENCE_SCHEMA = "threadpool-exact-dispatcher-evidence/v1"
DISPATCHER_SYMBOL = "BasepTpIoCallback"
EXECUTABLE_SECTION = 0x20000000
SUPPORTED_DISPATCHER_MODULES = frozenset({"kernel32.dll", "kernelbase.dll"})


class SemanticEvidenceError(ValueError):
    """The exact evidence pair is malformed or the expected semantics moved."""


_FILE_IDENTITY_FIELDS = (
    "st_dev",
    "st_ino",
    "st_size",
    "st_mtime_ns",
    "st_ctime_ns",
)


def _stable_regular_file_snapshot(
    path: Path, label: str, maximum_size: int
) -> Tuple[Mapping[str, object], Tuple[int, ...]]:
    """Hashes one regular file while detecting replacement or mutation."""

    try:
        path_state = path.lstat()
    except OSError as error:
        raise SemanticEvidenceError(f"cannot stat {label}: {error}") from error
    if not stat.S_ISREG(path_state.st_mode):
        raise SemanticEvidenceError(f"{label} is not a regular non-symlink file")
    if path_state.st_size <= 0 or path_state.st_size > maximum_size:
        raise SemanticEvidenceError(f"{label} exceeds its bounded size limit")

    digest = hashlib.sha256()
    try:
        with path.open("rb") as source:
            opened = os.fstat(source.fileno())
            if any(
                getattr(opened, field) != getattr(path_state, field)
                for field in _FILE_IDENTITY_FIELDS
            ):
                raise SemanticEvidenceError(f"{label} changed before hashing")
            for chunk in iter(lambda: source.read(8 * 1024 * 1024), b""):
                digest.update(chunk)
            closed = os.fstat(source.fileno())
    except OSError as error:
        raise SemanticEvidenceError(f"cannot hash {label}: {error}") from error

    try:
        final_state = path.lstat()
    except OSError as error:
        raise SemanticEvidenceError(f"cannot restat {label}: {error}") from error
    if not stat.S_ISREG(final_state.st_mode) or any(
        getattr(opened, field) != getattr(closed, field)
        or getattr(closed, field) != getattr(final_state, field)
        for field in _FILE_IDENTITY_FIELDS
    ):
        raise SemanticEvidenceError(f"{label} changed while hashing")

    token = tuple(int(getattr(final_state, field)) for field in _FILE_IDENTITY_FIELDS)
    return (
        {
            "path": str(path),
            "size": int(final_state.st_size),
            "sha256": digest.hexdigest(),
        },
        token,
    )


def _dispatcher_section(
    image: bytes, rva: int, size_of_image: int
) -> Mapping[str, object]:
    """Proves that one dispatcher byte is file-backed and executable."""

    if rva <= 0 or rva >= size_of_image:
        raise SemanticEvidenceError("dispatcher RVA is outside SizeOfImage")
    if len(image) < 0x40 or image[:2] != b"MZ":
        raise SemanticEvidenceError("dispatcher PE has no bounded DOS header")
    pe = _u32(image, 0x3C)
    if pe < 0x40 or pe + 24 > len(image) or image[pe : pe + 4] != b"PE\0\0":
        raise SemanticEvidenceError("dispatcher PE signature is invalid")
    section_count = _u16(image, pe + 6)
    optional_size = _u16(image, pe + 20)
    section_table = pe + 24 + optional_size
    if (
        section_count <= 0
        or section_count > 96
        or section_table + section_count * 40 > len(image)
    ):
        raise SemanticEvidenceError("dispatcher PE section table is invalid")

    for index in range(section_count):
        entry = section_table + index * 40
        name = image[entry : entry + 8].split(b"\0", 1)[0].decode(
            "ascii", errors="replace"
        )
        virtual_size = _u32(image, entry + 8)
        virtual_address = _u32(image, entry + 12)
        raw_size = _u32(image, entry + 16)
        raw_offset = _u32(image, entry + 20)
        characteristics = _u32(image, entry + 36)
        mapped_size = max(virtual_size, raw_size)
        if not (virtual_address <= rva < virtual_address + mapped_size):
            continue
        delta = rva - virtual_address
        if delta >= raw_size or raw_offset + delta >= len(image):
            raise SemanticEvidenceError(
                "dispatcher RVA is not backed by file bytes"
            )
        if not characteristics & EXECUTABLE_SECTION:
            raise SemanticEvidenceError(
                "dispatcher RVA is not in an executable PE section"
            )
        return {
            "name": name,
            "characteristics": characteristics,
            "executable": True,
            "file_offset": raw_offset + delta,
        }
    raise SemanticEvidenceError(
        "dispatcher RVA is outside file-backed PE sections"
    )


def extract_exact_dispatcher_evidence(
    *,
    pe_path: Path,
    isf_path: Path,
    module_name: str,
    symbol_name: str = DISPATCHER_SYMBOL,
) -> Mapping[str, object]:
    """Returns non-loadable exact PE/ISF evidence for a Win32 TP_IO dispatcher.

    The result carries no runtime authority.  It is suitable for inclusion in
    a research candidate only after the caller separately validates its
    candidate schema and promotion rules.
    """

    normalized_module = Path(str(module_name).replace("\\", "/")).name.lower()
    if normalized_module not in SUPPORTED_DISPATCHER_MODULES:
        raise SemanticEvidenceError(
            f"unsupported dispatcher module: {normalized_module}"
        )
    if symbol_name != DISPATCHER_SYMBOL:
        raise SemanticEvidenceError(
            f"unsupported dispatcher symbol: {symbol_name}"
        )

    pe_before, pe_token = _stable_regular_file_snapshot(
        pe_path, "dispatcher PE", MAX_PE_FILE_SIZE
    )
    isf_before, isf_token = _stable_regular_file_snapshot(
        isf_path, "dispatcher ISF", MAX_ISF_FILE_SIZE
    )
    try:
        identity = parse_ntdll_file(pe_path)
        expected_pdb = normalized_module.rsplit(".", 1)[0] + ".pdb"
        if identity.architecture != "x64":
            raise SemanticEvidenceError("dispatcher PE is not native x64")
        if identity.pdb_name.lower() != expected_pdb:
            raise SemanticEvidenceError(
                "dispatcher PE RSDS name does not match its module"
            )
        if (
            identity.file_size != pe_before["size"]
            or identity.file_sha256 != pe_before["sha256"]
        ):
            raise SemanticEvidenceError(
                "dispatcher PE changed between hashing and identity parsing"
            )

        document, isf_source = load_isf(isf_path)
        if (
            isf_source.get("size") != isf_before["size"]
            or isf_source.get("sha256") != isf_before["sha256"]
        ):
            raise SemanticEvidenceError(
                "dispatcher ISF changed between hashing and parsing"
            )
        pdb_identity = _verify_semantic_identity(document, identity)
        symbol = document["symbols"].get(symbol_name)  # type: ignore[index]
        rva = symbol.get("address") if isinstance(symbol, dict) else None
        if isinstance(rva, bool) or not isinstance(rva, int) or rva <= 0:
            raise SemanticEvidenceError(
                f"required dispatcher symbol is absent: {symbol_name}"
            )

        image = pe_path.read_bytes()
        if hashlib.sha256(image).hexdigest() != pe_before["sha256"]:
            raise SemanticEvidenceError("dispatcher PE changed before section proof")
        section = _dispatcher_section(image, rva, identity.size_of_image)
    except SemanticEvidenceError:
        raise
    except (
        IdentityError,
        IsfEvidenceError,
        KeyError,
        OSError,
        TypeError,
        ValueError,
        struct.error,
    ) as error:
        raise SemanticEvidenceError(
            f"exact dispatcher evidence could not be proven: {error}"
        ) from error

    pe_after, pe_after_token = _stable_regular_file_snapshot(
        pe_path, "dispatcher PE", MAX_PE_FILE_SIZE
    )
    isf_after, isf_after_token = _stable_regular_file_snapshot(
        isf_path, "dispatcher ISF", MAX_ISF_FILE_SIZE
    )
    if (
        pe_after_token != pe_token
        or pe_after != pe_before
        or isf_after_token != isf_token
        or isf_after != isf_before
    ):
        raise SemanticEvidenceError(
            "dispatcher PE or ISF changed during evidence extraction"
        )

    return {
        "schema": DISPATCHER_EVIDENCE_SCHEMA,
        "status": "research_only_not_loadable",
        "module_name": normalized_module,
        "symbol": symbol_name,
        "identity": dict(identity.as_profile_identity()),
        "basep_tp_io_callback_rva": rva,
        "section": dict(section),
        "sources": {
            "pe": dict(pe_before),
            "isf": {
                **dict(isf_before),
                "json_size": int(isf_source["json_size"]),
            },
            "pdb_identity": dict(pdb_identity),
        },
    }


def _verify_semantic_identity(
    document: Mapping[str, object], identity
) -> Mapping[str, object]:
    """Accepts pdbconv's explicit ``unknown.pdb`` placeholder, not ambiguity.

    Some public PDBs omit the original database path and Volatility records
    ``unknown.pdb``.  GUID, Age, machine, and the PE's own RSDS PDB name still
    provide the exact binding.  All other name mismatches fail closed.
    """

    try:
        return _verify_identity(document, identity)
    except IsfEvidenceError:
        pdb = _pdb_metadata(document)
        observed = {
            "machine": int(pdb["machine_type"]),
            "pdb_guid": _normalize_guid(pdb["GUID"]),
            "pdb_age": int(pdb["age"]),
            "isf_database": Path(str(pdb["database"]).replace("\\", "/")).name.lower(),
        }
        expected = {
            "machine": identity.machine,
            "pdb_guid": identity.pdb_guid.replace("-", "").upper(),
            "pdb_age": identity.pdb_age,
        }
        if (
            observed["machine"] != expected["machine"]
            or observed["pdb_guid"] != expected["pdb_guid"]
            or observed["pdb_age"] != expected["pdb_age"]
            or observed["isf_database"] != "unknown.pdb"
        ):
            raise
        return {
            **expected,
            "pdb_name": identity.pdb_name.lower(),
            "isf_database": "unknown.pdb",
            "pdb_name_source": "pe_rsds_isf_database_placeholder",
        }


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _rva_to_offset(image: bytes, rva: int, size: int) -> int:
    if len(image) < 0x40 or image[:2] != b"MZ":
        raise SemanticEvidenceError("not a bounded PE image")
    pe = _u32(image, 0x3C)
    if pe + 24 > len(image) or image[pe : pe + 4] != b"PE\0\0":
        raise SemanticEvidenceError("invalid PE signature")
    section_count = _u16(image, pe + 6)
    optional_size = _u16(image, pe + 20)
    section_table = pe + 24 + optional_size
    if section_count > 96 or section_table + section_count * 40 > len(image):
        raise SemanticEvidenceError("invalid PE section table")
    for index in range(section_count):
        entry = section_table + index * 40
        virtual_size = _u32(image, entry + 8)
        virtual_address = _u32(image, entry + 12)
        raw_size = _u32(image, entry + 16)
        raw_offset = _u32(image, entry + 20)
        mapped_size = max(virtual_size, raw_size)
        if virtual_address <= rva and rva + size <= virtual_address + mapped_size:
            delta = rva - virtual_address
            if delta + size > raw_size or raw_offset + delta + size > len(image):
                raise SemanticEvidenceError("symbol window is not file-backed")
            return raw_offset + delta
    raise SemanticEvidenceError("symbol RVA is outside file-backed sections")


def _proof(instruction: Mapping[str, object]) -> Mapping[str, object]:
    return {
        "address": instruction["address"],
        "bytes": instruction["bytes"],
        "mnemonic": instruction["mnemonic"],
        "operands": instruction["operands"],
    }


def _decode_symbol(
    pe_path: Path,
    isf_path: Path,
    symbol_name: str,
    *,
    byte_count: int,
) -> Tuple[List[Mapping[str, object]], Mapping[str, object]]:
    if not 1 <= byte_count <= MAX_SYMBOL_WINDOW:
        raise SemanticEvidenceError("symbol window exceeds the bounded limit")
    if pe_path.stat().st_size > MAX_PE_FILE_SIZE:
        raise SemanticEvidenceError("PE image exceeds the bounded limit")
    if isf_path.stat().st_size > MAX_ISF_FILE_SIZE:
        raise SemanticEvidenceError("ISF exceeds the bounded limit")
    identity = parse_ntdll_file(pe_path)
    document, isf_source = load_isf(isf_path)
    pdb_identity = _verify_semantic_identity(document, identity)
    symbol = document["symbols"].get(symbol_name)  # type: ignore[index]
    address = symbol.get("address") if isinstance(symbol, dict) else None
    if isinstance(address, bool) or not isinstance(address, int) or address <= 0:
        raise SemanticEvidenceError(f"required symbol is absent: {symbol_name}")

    image = pe_path.read_bytes()
    file_offset = _rva_to_offset(image, address, byte_count)
    code = image[file_offset : file_offset + byte_count]
    try:
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    except ImportError as exc:
        raise SemanticEvidenceError("Capstone is required for semantic evidence") from exc
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    instructions = [
        {
            "address": instruction.address,
            "size": instruction.size,
            "bytes": instruction.bytes.hex(),
            "mnemonic": instruction.mnemonic.lower(),
            "operands": instruction.op_str.lower(),
        }
        for instruction in decoder.disasm(code, address)
    ]
    if not instructions or instructions[0]["address"] != address:
        raise SemanticEvidenceError(f"cannot decode symbol entry: {symbol_name}")
    return instructions, {
        "pe": {
            "path": str(pe_path),
            "size": identity.file_size,
            "sha256": identity.file_sha256,
            "machine": identity.machine,
            "pe_timestamp": identity.pe_timestamp,
            "size_of_image": identity.size_of_image,
        },
        "isf": dict(isf_source),
        "pdb_identity": dict(pdb_identity),
        "symbol": symbol_name,
        "symbol_rva": address,
        "window_size": byte_count,
    }


_LOAD_STACK = re.compile(
    r"^([a-z0-9]+), qword ptr \[rsp \+ 0x([0-9a-f]+)\]$"
)
_STORE_BASE = re.compile(
    r"^qword ptr \[([a-z0-9]+)(?: \+ 0x([0-9a-f]+))?\], ([a-z0-9]+)$"
)


def _entry_stack_delta(instructions: Sequence[Mapping[str, object]]) -> int:
    """Returns the fixed x64 frame size established by the entry prologue.

    Linear disassembly may place out-of-line blocks after the textual epilogue;
    recomputing through those bytes would incorrectly cancel the live frame.
    The two audited kernel routines establish one fixed frame at entry.
    """

    delta = 0
    for instruction in instructions[:40]:
        mnemonic = instruction["mnemonic"]
        operands = instruction["operands"]
        if mnemonic == "push":
            delta += 8
        elif mnemonic == "sub" and str(operands).startswith("rsp, "):
            delta += int(str(operands).split(", ", 1)[1], 0)
            return delta
    raise SemanticEvidenceError("fixed entry stack frame was not proven")


def _load_store_pairs(
    instructions: Sequence[Mapping[str, object]],
) -> Iterable[Tuple[int, int, str, int, str, int]]:
    for index, instruction in enumerate(instructions):
        if instruction["mnemonic"] != "mov":
            continue
        load = _LOAD_STACK.match(str(instruction["operands"]))
        if not load:
            continue
        register, stack_offset_hex = load.groups()
        for store_index in range(index + 1, min(index + 5, len(instructions))):
            candidate = instructions[store_index]
            if candidate["mnemonic"] != "mov":
                continue
            store = _STORE_BASE.match(str(candidate["operands"]))
            if not store:
                continue
            base, destination_hex, source = store.groups()
            if source == register:
                yield (
                    index,
                    store_index,
                    register,
                    int(stack_offset_hex, 16),
                    base,
                    int(destination_hex or "0", 16),
                )
                break


def _derive_wait_offsets(
    instructions: Sequence[Mapping[str, object]],
) -> Mapping[str, object]:
    entry_stack_aliases = {"rsp": None}
    for index, instruction in enumerate(instructions[:8]):
        if instruction["mnemonic"] != "mov":
            continue
        operands = str(instruction["operands"])
        match = re.match(r"^([a-z0-9]+), rsp$", operands)
        if match and match.group(1) != "rsp":
            entry_stack_aliases[match.group(1)] = (index, instruction)

    saved_key_stack = None
    for index, instruction in enumerate(instructions[:16]):
        if instruction["mnemonic"] != "mov":
            continue
        store = _STORE_BASE.match(str(instruction["operands"]))
        if not store:
            continue
        base, destination_hex, source = store.groups()
        alias_proof = entry_stack_aliases.get(base)
        alias_is_proven = base == "rsp" or (
            alias_proof is not None and alias_proof[0] < index
        )
        if (
            alias_is_proven
            and int(destination_hex or "0", 16) == 0x20
            and source == "r9"
        ):
            saved_key_stack = (index, instruction, alias_proof)
            break
    saved_key_register = next(
        (
            (index, str(instruction["operands"]).split(",", 1)[0], instruction)
            for index, instruction in enumerate(instructions[:32])
            if instruction["mnemonic"] == "mov"
            and str(instruction["operands"]).endswith(", r9")
            and not str(instruction["operands"]).startswith("qword ptr")
        ),
        None,
    )
    if saved_key_stack is None and saved_key_register is None:
        raise SemanticEvidenceError("Wait KeyContext ABI save was not proven")
    pairs = list(_load_store_pairs(instructions))
    delta = _entry_stack_delta(instructions)
    key_candidates = []
    if saved_key_stack is not None:
        for first in pairs:
            first_index, first_store, _reg, first_stack, base, first_dest = first
            if first_stack == delta + 0x20:
                key_proof = []
                if saved_key_stack[2] is not None:
                    key_proof.append(_proof(saved_key_stack[2][1]))
                key_proof.extend(
                    [
                        _proof(saved_key_stack[1]),
                        _proof(instructions[first_index]),
                        _proof(instructions[first_store]),
                    ]
                )
                key_candidates.append(
                    (
                        first_store,
                        base,
                        first_dest,
                        key_proof,
                    )
                )
    if saved_key_register is not None:
        save_index, register, save_instruction = saved_key_register
        for store_index, instruction in enumerate(instructions[save_index + 1 :], save_index + 1):
            if instruction["mnemonic"] != "mov":
                continue
            store = _STORE_BASE.match(str(instruction["operands"]))
            if store and store.group(3) == register:
                key_candidates.append(
                    (
                        store_index,
                        store.group(1),
                        int(store.group(2) or "0", 16),
                        [_proof(save_instruction), _proof(instruction)],
                    )
                )

    for key_store, base, key_dest, key_proof in key_candidates:
        for second in pairs:
            second_index, second_store, _reg2, second_stack, base2, second_dest = second
            if second_index <= key_store or base2 != base:
                continue
            if second_stack != delta + 0x28:
                continue
            return {
                "wait_completion_key_context": {
                    "value": key_dest,
                    "source_kind": "kernel_semantic_disassembly_abi",
                    "abi_source": "NtAssociateWaitCompletionPacket argument 4 (R9)",
                    "proof": key_proof,
                },
                "wait_completion_apc_context": {
                    "value": second_dest,
                    "source_kind": "kernel_semantic_disassembly_abi",
                    "abi_source": "NtAssociateWaitCompletionPacket argument 5 (stack +0x28)",
                    "proof": [
                        _proof(instructions[second_index]),
                        _proof(instructions[second_store]),
                    ],
                },
            }
    raise SemanticEvidenceError("Wait Key/Apc object stores were not proven")


def _derive_worker_factory_offsets(
    instructions: Sequence[Mapping[str, object]],
) -> Mapping[str, object]:
    pairs = list(_load_store_pairs(instructions))
    delta = _entry_stack_delta(instructions)
    for first in pairs:
        first_index, first_store, _reg, first_stack, base, first_dest = first
        if first_stack != delta + 0x30:
            continue
        for second in pairs:
            second_index, second_store, _reg2, second_stack, base2, second_dest = second
            if second_index <= first_store or base2 != base:
                continue
            if second_stack != delta + 0x38:
                continue
            return {
                "worker_factory_start_routine": {
                    "value": first_dest,
                    "source_kind": "kernel_semantic_disassembly_abi",
                    "abi_source": "NtCreateWorkerFactory argument 6 (stack +0x30)",
                    "proof": [
                        _proof(instructions[first_index]),
                        _proof(instructions[first_store]),
                    ],
                },
                "worker_factory_start_parameter": {
                    "value": second_dest,
                    "source_kind": "kernel_semantic_disassembly_abi",
                    "abi_source": "NtCreateWorkerFactory argument 7 (stack +0x38)",
                    "proof": [
                        _proof(instructions[second_index]),
                        _proof(instructions[second_store]),
                    ],
                },
            }
    raise SemanticEvidenceError("WorkerFactory StartRoutine/Parameter stores were not proven")


def _register_saved_from(
    instructions: Sequence[Mapping[str, object]], source: str
) -> str:
    suffix = f", {source}"
    for instruction in instructions[:40]:
        if instruction["mnemonic"] == "mov" and str(instruction["operands"]).endswith(suffix):
            return str(instruction["operands"]).split(",", 1)[0]
    raise SemanticEvidenceError(f"CreateThreadpoolIo did not preserve {source}")


def _derive_kernelbase_wrapper(
    instructions: Sequence[Mapping[str, object]], callback_rva: int
) -> Mapping[str, object]:
    callback_register = _register_saved_from(instructions, "rdx")
    context_register = _register_saved_from(instructions, "r8")
    for index, instruction in enumerate(instructions):
        if instruction["mnemonic"] != "mov" or not str(instruction["operands"]).endswith(", rax"):
            continue
        wrapper_register = str(instruction["operands"]).split(",", 1)[0]
        if not re.fullmatch(r"r(?:bx|si|di|1[2-5])", wrapper_register):
            continue
        stores = []
        for store_index in range(index + 1, min(index + 90, len(instructions))):
            candidate = instructions[store_index]
            if candidate["mnemonic"] != "mov":
                continue
            store = _STORE_BASE.match(str(candidate["operands"]))
            if store and store.group(1) == wrapper_register:
                stores.append((store_index, int(store.group(2) or "0", 16), store.group(3)))
        callback_store = next((item for item in stores if item[2] == callback_register), None)
        context_store = next((item for item in stores if item[2] == context_register), None)
        if callback_store is None or context_store is None:
            continue
        call_start = max(callback_store[0], context_store[0]) + 1
        r9_proof = None
        lea_proof = None
        call_proof = None
        for call_index in range(call_start, min(call_start + 24, len(instructions))):
            candidate = instructions[call_index]
            operands = str(candidate["operands"])
            if candidate["mnemonic"] == "mov" and operands == f"r9, {wrapper_register}":
                r9_proof = candidate
            elif candidate["mnemonic"] == "lea" and operands.startswith("r8, [rip "):
                match = re.search(r"\[rip ([+-]) 0x([0-9a-f]+)\]", operands)
                if match:
                    displacement = int(match.group(2), 16)
                    if match.group(1) == "-":
                        displacement = -displacement
                    target = int(candidate["address"]) + int(candidate["size"]) + displacement
                    if target == callback_rva:
                        lea_proof = candidate
            elif candidate["mnemonic"] == "call":
                call_proof = candidate
                if r9_proof is not None and lea_proof is not None:
                    return {
                        "io_wrapper_callback": {
                            "value": callback_store[1],
                            "source_kind": "kernelbase_semantic_disassembly_abi",
                            "abi_source": "CreateThreadpoolIo argument 2 (RDX)",
                            "dispatcher_symbol": "BasepTpIoCallback",
                            "proof": [
                                _proof(instructions[callback_store[0]]),
                                _proof(r9_proof),
                                _proof(lea_proof),
                                _proof(call_proof),
                            ],
                        },
                        "io_wrapper_context": {
                            "value": context_store[1],
                            "source_kind": "kernelbase_semantic_disassembly_abi",
                            "abi_source": "CreateThreadpoolIo argument 3 (R8)",
                            "dispatcher_symbol": "BasepTpIoCallback",
                            "proof": [
                                _proof(instructions[context_store[0]]),
                                _proof(r9_proof),
                                _proof(lea_proof),
                                _proof(call_proof),
                            ],
                        },
                    }
                break
    raise SemanticEvidenceError("KernelBase I/O wrapper semantics were not proven")


def extract_semantic_profile_evidence(
    *,
    kernel_pe: Path,
    kernel_isf: Path,
    kernelbase_pe: Path,
    kernelbase_isf: Path,
) -> Mapping[str, object]:
    """Derives the six non-ntdll-PDB fields without making them loadable."""

    wait_instructions, wait_source = _decode_symbol(
        kernel_pe,
        kernel_isf,
        "NtAssociateWaitCompletionPacket",
        byte_count=1536,
    )
    worker_instructions, worker_source = _decode_symbol(
        kernel_pe,
        kernel_isf,
        "NtCreateWorkerFactory",
        byte_count=3072,
    )
    io_instructions, io_source = _decode_symbol(
        kernelbase_pe,
        kernelbase_isf,
        "CreateThreadpoolIo",
        byte_count=1024,
    )
    kernelbase_document, _ = load_isf(kernelbase_isf)
    callback = kernelbase_document["symbols"].get("BasepTpIoCallback")  # type: ignore[index]
    callback_rva = callback.get("address") if isinstance(callback, dict) else None
    if isinstance(callback_rva, bool) or not isinstance(callback_rva, int):
        raise SemanticEvidenceError("BasepTpIoCallback symbol is absent")

    layout = dict(_derive_worker_factory_offsets(worker_instructions))
    object_layout = dict(_derive_wait_offsets(wait_instructions))
    object_layout.update(_derive_kernelbase_wrapper(io_instructions, callback_rva))
    return {
        "schema": "threadpool-semantic-profile-evidence/v1",
        "status": "research_only_not_loadable",
        "sources": {
            "kernel_wait": wait_source,
            "kernel_worker_factory": worker_source,
            "kernelbase_io_wrapper": io_source,
        },
        "facts": {"layout": layout, "object_layout": object_layout},
        "derived_values": {
            "layout": {name: fact["value"] for name, fact in layout.items()},
            "object_layout": {
                name: fact["value"] for name, fact in object_layout.items()
            },
        },
        "coverage": {"derived_fact_count": 6, "unresolved_fact_count": 0},
        "promotion_requirements": [
            "bind exact kernel and KernelBase identities alongside ntdll",
            "confirm every offset with independent non-circular RAM observations",
            "distinguish native TpAllocIoCompletion callbacks from KernelBase wrappers at runtime",
            "pass positive and benign full-distribution gates before profile promotion",
        ],
    }


def enrich_semantic_research_candidate(
    candidate: Mapping[str, object], evidence: Mapping[str, object]
) -> Mapping[str, object]:
    """Attaches semantic proof while preserving the non-loadable boundary."""

    result = dict(candidate)
    result["semantic_profile_evidence"] = evidence
    pdb_evidence = result.get("pdb_isf_evidence", {})
    unresolved = pdb_evidence.get("unresolved", {}) if isinstance(pdb_evidence, dict) else {}
    semantic_facts = evidence.get("facts", {})
    remaining = {}
    for section in ("layout", "object_layout", "vfunc_rvas", "vfunc_deltas"):
        names = unresolved.get(section, []) if isinstance(unresolved, dict) else []
        proven = semantic_facts.get(section, {}) if isinstance(semantic_facts, dict) else {}
        proven_names = set(proven) if isinstance(proven, dict) else set()
        remaining[section] = sorted(str(name) for name in names if name not in proven_names)

    requirements = [
        str(item)
        for item in result.get("unresolved_requirements", [])
        if not str(item).startswith(("resolve layout fields:", "resolve object_layout fields:"))
    ]
    for section in ("layout", "object_layout"):
        if remaining[section]:
            requirements.append(
                f"resolve {section} fields: {', '.join(remaining[section])}"
            )
    result["remaining_profile_facts"] = remaining
    result["unresolved_requirements"] = requirements
    result["status"] = "research_only_not_loadable"
    return result
