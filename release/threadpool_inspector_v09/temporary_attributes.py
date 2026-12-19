"""Small exception-safe helpers for bounded runtime adaptation."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator, Mapping


@contextmanager
def temporary_attributes(
    target: object,
    updates: Mapping[str, object],
) -> Iterator[None]:
    """Temporarily changes existing attributes and restores them on exit."""

    # Resolve every original before changing anything, so a misspelled or
    # removed attribute fails without leaving a partially adapted target.
    saved = {name: getattr(target, name) for name in updates}
    try:
        for name, value in updates.items():
            setattr(target, name, value)
        yield
    finally:
        for name, value in saved.items():
            setattr(target, name, value)
