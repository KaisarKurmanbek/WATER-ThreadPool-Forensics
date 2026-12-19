"""Pure input contract for the research-only cross-build RAM probe.

This module has no Volatility dependency and grants no profile authority.  It
only binds two explicit, stable local files and validates the single-PID
execution boundary used by the research entry point.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import stat
from typing import Mapping, Sequence

from threadpool_inspector_v09.cross_build_ram_probe_evidence import (
    load_cross_build_probe_profile,
)


MAX_EXPLICIT_INPUT_BYTES = 1024 * 1024


class CrossBuildProbeContractError(ValueError):
    """An explicit research input or PID boundary is invalid."""


@dataclass(frozen=True)
class BoundCrossBuildProbeInputs:
    hypothesis_raw: bytes
    profile_raw: bytes
    hypothesis_sha256: str
    profile_sha256: str
    profile: Mapping[str, object]


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def read_stable_regular(
    path: Path, label: str, *, max_bytes: int = MAX_EXPLICIT_INPUT_BYTES
) -> bytes:
    """Reads one small regular file and rejects symlinks or concurrent edits."""

    path = Path(path)
    try:
        before = path.lstat()
    except OSError as error:
        raise CrossBuildProbeContractError(f"{label} is not a regular file") from error
    if not stat.S_ISREG(before.st_mode):
        raise CrossBuildProbeContractError(f"{label} is not a regular file")
    if max_bytes <= 0 or before.st_size <= 0 or before.st_size > max_bytes:
        raise CrossBuildProbeContractError(f"{label} size is outside the bound")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise CrossBuildProbeContractError(f"{label} cannot be opened safely") from error
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(max_bytes + 1)
    try:
        after = path.lstat()
    except OSError as error:
        raise CrossBuildProbeContractError(f"{label} changed while being read") from error
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    if not (
        all(getattr(before, field) == getattr(opened, field) for field in fields)
        and all(getattr(opened, field) == getattr(after, field) for field in fields)
    ):
        raise CrossBuildProbeContractError(f"{label} changed while being read")
    if len(raw) != before.st_size:
        raise CrossBuildProbeContractError(f"{label} read length differs")
    return raw


def bind_cross_build_probe_inputs(
    hypothesis_path: Path, profile_path: Path
) -> BoundCrossBuildProbeInputs:
    """Loads and hash-binds one explicit non-loadable hypothesis/profile pair."""

    hypothesis_raw = read_stable_regular(hypothesis_path, "cross-build hypothesis")
    profile_raw = read_stable_regular(profile_path, "cross-build probe profile")
    try:
        profile = load_cross_build_probe_profile(profile_raw, hypothesis_raw)
    except ValueError as error:
        raise CrossBuildProbeContractError(str(error)) from error
    hypothesis_sha256 = _sha256(hypothesis_raw)
    if profile.get("hypothesis_sha256") != hypothesis_sha256:
        raise CrossBuildProbeContractError("profile hypothesis hash differs")
    return BoundCrossBuildProbeInputs(
        hypothesis_raw=hypothesis_raw,
        profile_raw=profile_raw,
        hypothesis_sha256=hypothesis_sha256,
        profile_sha256=_sha256(profile_raw),
        profile=profile,
    )


def require_single_pid(value: object) -> int:
    """Returns the only allowed PID or fails before any RAM scan starts."""

    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise CrossBuildProbeContractError("exactly one PID is required")
    if len(value) != 1:
        raise CrossBuildProbeContractError("exactly one PID is required")
    pid = value[0]
    if isinstance(pid, bool) or not isinstance(pid, int) or not 0 < pid <= 0xFFFFFFFF:
        raise CrossBuildProbeContractError("PID is outside the supported range")
    return pid
