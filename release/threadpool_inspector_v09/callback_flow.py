"""Bounded callback control-flow triage with an optional Capstone engine."""

from __future__ import annotations

import dataclasses
import hashlib
import struct
from typing import Optional, Tuple


@dataclasses.dataclass(frozen=True)
class Instruction:
    address: int
    size: int
    mnemonic: str
    operands: str
    control_flow: str
    direct_target: Optional[int]


@dataclasses.dataclass(frozen=True)
class CallbackFlowResult:
    status: str
    engine: str
    start_address: int
    analyzed_bytes: int
    bytes_sha256: str
    instructions: Tuple[Instruction, ...]
    signals: Tuple[str, ...]
    truncated: bool


def _entry_transfer_from_instructions(
    instructions: Tuple[Instruction, ...],
) -> Tuple[str, Optional[int]]:
    if not instructions:
        return "", None
    first = instructions[0]
    if (
        first.control_flow == "direct_jump"
        and first.direct_target is not None
    ):
        return first.control_flow, first.direct_target
    if len(instructions) < 2:
        return "", None
    second = instructions[1]
    if (
        first.mnemonic in {"mov", "movabs"}
        and first.control_flow == "none"
        and second.control_flow == "register_jump"
        and second.address == first.address + first.size
        and second.direct_target is not None
    ):
        return second.control_flow, second.direct_target
    return "", None


def entry_transfer_target(
    result: CallbackFlowResult,
) -> Tuple[str, Optional[int]]:
    """Returns only an unambiguous entry jump target.

    Calls are not treated as trampolines and RIP-relative memory jumps expose
    a pointer slot rather than a proven code target, so both are excluded.
    """

    return _entry_transfer_from_instructions(result.instructions)


def _manual_first_transfer(code: bytes, address: int) -> Tuple[Instruction, ...]:
    """Recognizes only unambiguous common x64 entry trampolines."""

    if len(code) >= 5 and code[0] in (0xE8, 0xE9):
        displacement = struct.unpack_from("<i", code, 1)[0]
        target = address + 5 + displacement
        is_call = code[0] == 0xE8
        return (
            Instruction(
                address,
                5,
                "call" if is_call else "jmp",
                f"0x{target:x}",
                "direct_call" if is_call else "direct_jump",
                target,
            ),
        )
    if len(code) >= 2 and code[0] == 0xEB:
        displacement = struct.unpack_from("<b", code, 1)[0]
        target = address + 2 + displacement
        return (
            Instruction(address, 2, "jmp", f"0x{target:x}", "direct_jump", target),
        )
    if len(code) >= 12 and code[:2] == b"\x48\xb8" and code[10:12] == b"\xff\xe0":
        target = struct.unpack_from("<Q", code, 2)[0]
        return (
            Instruction(address, 10, "mov", f"rax, 0x{target:x}", "none", None),
            Instruction(address + 10, 2, "jmp", "rax", "register_jump", target),
        )
    if len(code) >= 13 and code[:2] == b"\x49\xbb" and code[10:13] == b"\x41\xff\xe3":
        target = struct.unpack_from("<Q", code, 2)[0]
        return (
            Instruction(address, 10, "mov", f"r11, 0x{target:x}", "none", None),
            Instruction(address + 10, 3, "jmp", "r11", "register_jump", target),
        )
    if len(code) >= 6 and code[:2] == b"\xff\x25":
        displacement = struct.unpack_from("<i", code, 2)[0]
        pointer_slot = address + 6 + displacement
        return (
            Instruction(
                address,
                6,
                "jmp",
                f"qword ptr [rip + {displacement:+#x}]",
                "memory_indirect_jump",
                pointer_slot,
            ),
        )
    if code[:1] == b"\xc3":
        return (Instruction(address, 1, "ret", "", "return", None),)
    return ()


def _capstone_instructions(code: bytes, address: int, maximum: int) -> Tuple[Instruction, ...]:
    try:
        import capstone
        from capstone import x86_const
    except ImportError:
        return ()

    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    engine.detail = True
    result = []
    register_immediates = {}
    for decoded in engine.disasm(code, address, count=maximum):
        control_flow = "none"
        target = None
        if decoded.group(capstone.CS_GRP_CALL):
            control_flow = "indirect_call"
        elif decoded.group(capstone.CS_GRP_JUMP):
            control_flow = "indirect_jump"
        elif decoded.group(capstone.CS_GRP_RET):
            control_flow = "return"
        if decoded.operands and decoded.operands[0].type == x86_const.X86_OP_IMM:
            target = int(decoded.operands[0].imm) & 0xFFFFFFFFFFFFFFFF
            if control_flow == "indirect_call":
                control_flow = "direct_call"
            elif control_flow == "indirect_jump":
                control_flow = "direct_jump"
        if (
            decoded.mnemonic in {"mov", "movabs"}
            and len(decoded.operands) >= 2
            and decoded.operands[0].type == x86_const.X86_OP_REG
            and decoded.operands[1].type == x86_const.X86_OP_IMM
        ):
            register_immediates[decoded.operands[0].reg] = (
                int(decoded.operands[1].imm) & 0xFFFFFFFFFFFFFFFF
            )
        if (
            control_flow in {"indirect_call", "indirect_jump"}
            and decoded.operands
            and decoded.operands[0].type == x86_const.X86_OP_REG
            and decoded.operands[0].reg in register_immediates
        ):
            target = register_immediates[decoded.operands[0].reg]
            if control_flow == "indirect_jump":
                control_flow = "register_jump"
        result.append(
            Instruction(
                int(decoded.address),
                int(decoded.size),
                str(decoded.mnemonic),
                str(decoded.op_str),
                control_flow,
                target,
            )
        )
        if control_flow in {
            "direct_jump",
            "indirect_jump",
            "register_jump",
            "return",
        }:
            break
    return tuple(result)


def analyze_callback(
    code: bytes,
    address: int,
    *,
    max_bytes: int = 96,
    max_instructions: int = 16,
) -> CallbackFlowResult:
    """Analyzes a bounded prefix and never follows memory automatically."""

    if address <= 0:
        raise ValueError("address must be positive")
    if max_bytes <= 0 or max_bytes > 4096:
        raise ValueError("max_bytes must be between 1 and 4096")
    if max_instructions <= 0 or max_instructions > 128:
        raise ValueError("max_instructions must be between 1 and 128")
    bounded = bytes(code[:max_bytes])
    digest = hashlib.sha256(bounded).hexdigest()
    if not bounded:
        return CallbackFlowResult(
            "unavailable", "none", address, 0, digest, (), ("callback_bytes_unavailable",), False
        )

    decoded = _capstone_instructions(bounded, address, max_instructions)
    engine = "capstone" if decoded else "conservative_x64_entry_decoder"
    if not decoded:
        decoded = _manual_first_transfer(bounded, address)
    signals = []
    for instruction in decoded:
        if instruction.control_flow in {
            "indirect_call",
            "indirect_jump",
            "register_jump",
        }:
            signals.append("indirect_control_transfer")
        if instruction.control_flow == "direct_call":
            signals.append("direct_call_in_prefix")
    if _entry_transfer_from_instructions(decoded)[1] is not None:
        signals.append("entry_trampoline")
    if not decoded:
        signals.append("no_safe_control_flow_classification")
    analyzed_end = max(
        (instruction.address + instruction.size for instruction in decoded),
        default=address,
    )
    truncated = len(code) > len(bounded) or len(decoded) >= max_instructions
    return CallbackFlowResult(
        status="decoded" if decoded else "bytes_only",
        engine=engine,
        start_address=address,
        analyzed_bytes=max(0, analyzed_end - address),
        bytes_sha256=digest,
        instructions=decoded,
        signals=tuple(sorted(set(signals))),
        truncated=truncated,
    )
