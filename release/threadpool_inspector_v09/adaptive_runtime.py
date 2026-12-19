"""Runtime binding for dump-scoped adaptive profiles."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Mapping, Set
from urllib.parse import unquote, urlparse

from threadpool_inspector_v09.adaptive_promotion import (
    AdaptivePromotionError,
    evaluate_ram_consensus,
    validate_dump_scope,
)


def local_path(value: str) -> Path:
    parsed = urlparse(str(value))
    if parsed.scheme not in ("", "file"):
        raise AdaptivePromotionError("adaptive capture must be a local path or file URI")
    return Path(unquote(parsed.path if parsed.scheme else str(value))).resolve()


def hash_capture(path: Path, chunk_size: int = 8 * 1024 * 1024) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def prepare_runtime_profile(
    candidate_raw: bytes,
    report: Mapping[str, object],
    capture_path: Path,
) -> dict:
    """Re-evaluates the proof and binds it to bytes read from disk now."""

    profile = evaluate_ram_consensus(candidate_raw, report)
    capture_sha256, capture_size = hash_capture(capture_path)
    validate_dump_scope(
        profile,
        capture_sha256=capture_sha256,
        capture_size=capture_size,
    )
    return profile


def layer_stack_sources(context, root_layer_name: str) -> Set[Path]:
    """Returns local FileLayer sources reachable from one translation layer."""

    pending = [root_layer_name]
    seen = set()
    sources: Set[Path] = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        layer = context.layers[name]
        location = getattr(layer, "location", None)
        if location:
            try:
                sources.add(local_path(str(location)))
            except AdaptivePromotionError:
                pass
        pending.extend(str(item) for item in getattr(layer, "dependencies", ()))
    return sources


def require_capture_in_layer_stack(
    context, root_layer_name: str, capture_path: Path
) -> None:
    expected = capture_path.resolve()
    sources = layer_stack_sources(context, root_layer_name)
    if expected not in sources:
        rendered = ", ".join(str(path) for path in sorted(sources)) or "<none>"
        raise AdaptivePromotionError(
            f"adaptive capture is not the Volatility layer source; observed={rendered}"
        )
