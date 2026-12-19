"""Fail-closed VAD protection decoding for the bounded v0.9.8 view."""

from __future__ import annotations

from collections.abc import Mapping, Sequence


DYNAMIC_SOURCE = "DynamicMmProtectToValue"
CANONICAL_SOURCE = "CanonicalBaseIndexFallback"
UNSUPPORTED_SOURCE = "UnsupportedProtectionIndex"

# The low three-bit VAD Protection index has had this meaning across the
# supported Windows x64 families.  No modifier-index meaning is inferred when
# the kernel's MmProtectToValue table is unavailable or implausible.
CANONICAL_BASE_NAMES = (
    "PAGE_NOACCESS",
    "PAGE_READONLY",
    "PAGE_EXECUTE",
    "PAGE_EXECUTE_READ",
    "PAGE_READWRITE",
    "PAGE_WRITECOPY",
    "PAGE_EXECUTE_READWRITE",
    "PAGE_EXECUTE_WRITECOPY",
)
CANONICAL_BASE_VALUES = (0x01, 0x02, 0x10, 0x20, 0x04, 0x08, 0x40, 0x80)


def _integers(values: Sequence[object]) -> tuple[int, ...] | None:
    try:
        result = tuple(int(value) for value in values)
    except (TypeError, ValueError):
        return None
    if any(value < 0 for value in result):
        return None
    return result


def dynamic_protect_values_plausible(
    protect_values: Sequence[object],
    winnt_protections: Mapping[str, object],
) -> bool:
    """Accept only a table with the exact canonical eight base entries."""

    values = _integers(protect_values)
    if values is None or len(values) < len(CANONICAL_BASE_VALUES):
        return False
    if values[: len(CANONICAL_BASE_VALUES)] != CANONICAL_BASE_VALUES:
        return False
    try:
        allowed_mask = 0
        for mask in winnt_protections.values():
            allowed_mask |= int(mask)
    except (AttributeError, TypeError, ValueError):
        return False
    if allowed_mask <= 0:
        return False
    return all((value & ~allowed_mask) == 0 for value in values)


def decode_vad_protection(
    protection_index: object,
    protect_values: Sequence[object],
    winnt_protections: Mapping[str, object],
) -> tuple[str, str]:
    """Return a normalized protection and its explicit evidence source.

    A corrupt dynamic table permits only the eight canonical base indices.
    Higher indices may encode modifiers, so they remain unsupported rather
    than being guessed from their low bits.
    """

    try:
        index = int(protection_index)
    except (TypeError, ValueError):
        return "<unsupported-vad-protection-index>", UNSUPPORTED_SOURCE
    if index < 0:
        return f"<unsupported-vad-protection-index:{index}>", UNSUPPORTED_SOURCE

    if dynamic_protect_values_plausible(protect_values, winnt_protections):
        values = _integers(protect_values)
        if values is not None and index < len(values):
            value = values[index]
            names = []
            for name, mask in winnt_protections.items():
                try:
                    if value & int(mask):
                        names.append(str(name))
                except (TypeError, ValueError):
                    return (
                        f"<unsupported-vad-protection-index:{index}>",
                        UNSUPPORTED_SOURCE,
                    )
            if names:
                return "|".join(names), DYNAMIC_SOURCE
        return f"<unsupported-vad-protection-index:{index}>", UNSUPPORTED_SOURCE

    if index < len(CANONICAL_BASE_NAMES):
        return CANONICAL_BASE_NAMES[index], CANONICAL_SOURCE
    return f"<unsupported-vad-protection-index:{index}>", UNSUPPORTED_SOURCE
