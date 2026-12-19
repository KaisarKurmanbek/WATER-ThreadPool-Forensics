"""Bounded standard-library PE/CodeView identity parser for ntdll candidates."""

from __future__ import annotations

import dataclasses
import hashlib
import struct
import uuid
from pathlib import Path
from typing import Mapping, Optional, Sequence, Tuple
from urllib.parse import quote


MAX_PE_SIZE = 128 * 1024 * 1024
MAX_SECTIONS = 96
MAX_DEBUG_ENTRIES = 64
MAX_PDB_NAME = 1024


class IdentityError(ValueError):
    pass


@dataclasses.dataclass(frozen=True)
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int


@dataclasses.dataclass(frozen=True)
class NtdllFileIdentity:
    machine: int
    architecture: str
    pe_timestamp: int
    size_of_image: int
    pdb_guid: str
    pdb_age: int
    pdb_name: str
    symbol_key: str
    file_size: int
    file_sha256: str

    @property
    def symbol_server_url(self) -> str:
        name = quote(self.pdb_name, safe="")
        return f"https://msdl.microsoft.com/download/symbols/{name}/{self.symbol_key}/{name}"

    def as_profile_identity(self) -> Mapping[str, object]:
        return {
            "machine": self.machine,
            "pe_timestamp": self.pe_timestamp,
            "size_of_image": self.size_of_image,
            "pdb_guid": self.pdb_guid,
            "pdb_age": self.pdb_age,
            "pdb_name": self.pdb_name,
        }


def _require(data: bytes, offset: int, size: int, label: str) -> None:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise IdentityError(f"{label} is outside the file")


def _u16(data: bytes, offset: int, label: str) -> int:
    _require(data, offset, 2, label)
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int, label: str) -> int:
    _require(data, offset, 4, label)
    return struct.unpack_from("<I", data, offset)[0]


def _rva_to_offset(
    rva: int,
    sections: Sequence[Section],
    *,
    size_of_headers: int,
    file_size: int,
) -> int:
    if 0 <= rva < size_of_headers and rva < file_size:
        return rva
    for section in sections:
        span = max(section.virtual_size, section.raw_size)
        if section.virtual_address <= rva < section.virtual_address + span:
            delta = rva - section.virtual_address
            if delta >= section.raw_size:
                raise IdentityError("RVA resolves to virtual padding without file bytes")
            offset = section.raw_offset + delta
            if offset >= file_size:
                raise IdentityError("RVA resolves beyond the file")
            return offset
    raise IdentityError(f"RVA 0x{rva:x} is not covered by a file-backed section")


def parse_ntdll_bytes(data: bytes) -> NtdllFileIdentity:
    if len(data) > MAX_PE_SIZE:
        raise IdentityError("PE file exceeds the bounded parser limit")
    _require(data, 0, 0x40, "DOS header")
    if data[:2] != b"MZ":
        raise IdentityError("missing DOS MZ signature")
    pe_offset = _u32(data, 0x3C, "e_lfanew")
    _require(data, pe_offset, 24, "PE header")
    if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise IdentityError("missing PE signature")

    coff = pe_offset + 4
    machine = _u16(data, coff, "COFF machine")
    section_count = _u16(data, coff + 2, "COFF section count")
    timestamp = _u32(data, coff + 4, "COFF timestamp")
    optional_size = _u16(data, coff + 16, "COFF optional-header size")
    if section_count <= 0 or section_count > MAX_SECTIONS:
        raise IdentityError("invalid or excessive PE section count")
    optional = coff + 20
    _require(data, optional, optional_size, "optional header")
    magic = _u16(data, optional, "optional-header magic")
    if magic == 0x20B:
        number_of_directories_offset = 0x6C
        directories_offset = 0x70
    elif magic == 0x10B:
        number_of_directories_offset = 0x5C
        directories_offset = 0x60
    else:
        raise IdentityError(f"unsupported optional-header magic 0x{magic:x}")
    size_of_image = _u32(data, optional + 0x38, "SizeOfImage")
    size_of_headers = _u32(data, optional + 0x3C, "SizeOfHeaders")
    directory_count = _u32(
        data, optional + number_of_directories_offset, "NumberOfRvaAndSizes"
    )
    if directory_count <= 6:
        raise IdentityError("PE has no debug data directory")
    debug_directory = optional + directories_offset + 6 * 8
    if debug_directory + 8 > optional + optional_size:
        raise IdentityError("debug data directory is outside the optional header")
    debug_rva = _u32(data, debug_directory, "debug-directory RVA")
    debug_size = _u32(data, debug_directory + 4, "debug-directory size")
    if not debug_rva or debug_size < 28:
        raise IdentityError("debug data directory is empty")

    section_table = optional + optional_size
    _require(data, section_table, section_count * 40, "section table")
    sections = []
    for index in range(section_count):
        offset = section_table + index * 40
        raw_name = data[offset : offset + 8].split(b"\x00", 1)[0]
        name = raw_name.decode("ascii", errors="replace")
        sections.append(
            Section(
                name=name,
                virtual_size=_u32(data, offset + 8, f"section {index} virtual size"),
                virtual_address=_u32(data, offset + 12, f"section {index} RVA"),
                raw_size=_u32(data, offset + 16, f"section {index} raw size"),
                raw_offset=_u32(data, offset + 20, f"section {index} raw offset"),
            )
        )

    debug_offset = _rva_to_offset(
        debug_rva,
        sections,
        size_of_headers=size_of_headers,
        file_size=len(data),
    )
    entry_count = min(debug_size // 28, MAX_DEBUG_ENTRIES)
    rsds_identities = set()
    for index in range(entry_count):
        entry = debug_offset + index * 28
        _require(data, entry, 28, f"debug entry {index}")
        (
            _characteristics,
            _debug_timestamp,
            _major,
            _minor,
            entry_type,
            entry_size,
            entry_rva,
            entry_raw,
        ) = struct.unpack_from("<IIHHIIII", data, entry)
        if entry_type != 2 or entry_size < 24:
            continue
        if entry_raw:
            codeview_offset = entry_raw
        elif entry_rva:
            codeview_offset = _rva_to_offset(
                entry_rva,
                sections,
                size_of_headers=size_of_headers,
                file_size=len(data),
            )
        else:
            continue
        bounded_size = min(entry_size, 24 + MAX_PDB_NAME)
        _require(data, codeview_offset, bounded_size, "CodeView record")
        record = data[codeview_offset : codeview_offset + bounded_size]
        if record[:4] != b"RSDS":
            continue
        guid = str(uuid.UUID(bytes_le=record[4:20])).upper()
        age = struct.unpack_from("<I", record, 20)[0]
        pdb_bytes = record[24:].split(b"\x00", 1)[0]
        pdb_path = pdb_bytes.decode("utf-8", errors="replace")
        pdb_name = pdb_path.replace("\\", "/").rsplit("/", 1)[-1]
        if age <= 0 or not pdb_name:
            raise IdentityError("CodeView RSDS identity is incomplete")
        rsds_identities.add((guid, age, pdb_name))

    if not rsds_identities:
        raise IdentityError("no bounded RSDS CodeView record was found")
    if len(rsds_identities) != 1:
        raise IdentityError("multiple distinct bounded RSDS identities were found")
    guid, age, pdb_name = next(iter(rsds_identities))
    symbol_key = guid.replace("-", "") + str(age)
    return NtdllFileIdentity(
        machine=machine,
        architecture={0x014C: "x86", 0x8664: "x64", 0xAA64: "arm64"}.get(
            machine, f"unknown_0x{machine:04x}"
        ),
        pe_timestamp=timestamp,
        size_of_image=size_of_image,
        pdb_guid=guid,
        pdb_age=age,
        pdb_name=pdb_name,
        symbol_key=symbol_key,
        file_size=len(data),
        file_sha256=hashlib.sha256(data).hexdigest(),
    )


def parse_ntdll_file(path: Path) -> NtdllFileIdentity:
    size = path.stat().st_size
    if size > MAX_PE_SIZE:
        raise IdentityError("PE file exceeds the bounded parser limit")
    return parse_ntdll_bytes(path.read_bytes())


def research_candidate(
    identity: NtdllFileIdentity,
    *,
    build: Optional[int] = None,
    product_type: Optional[str] = None,
) -> Mapping[str, object]:
    """Creates a non-loadable candidate; layout proof remains mandatory."""

    return {
        "schema": "threadpool-profile-candidate/v1",
        "status": "research_only_not_loadable",
        "build_claim": build,
        "product_type_claim": product_type,
        "architecture": identity.architecture,
        "identity": dict(identity.as_profile_identity()),
        "source_file": {
            "size": identity.file_size,
            "sha256": identity.file_sha256,
        },
        "symbols": {
            "pdb_symbol_key": identity.symbol_key,
            "microsoft_symbol_server_url": identity.symbol_server_url,
        },
        "unresolved_requirements": [
            "derive layout offsets from symbols/disassembly",
            "derive Work/Timer/Wait/Io VFuncs identities",
            "obtain independent RAM-structure consensus",
            "run controlled positive memory image",
            "run benign full-distribution memory image",
            "prove stable/develop output parity",
            "bind evidence in a release manifest",
        ],
    }
