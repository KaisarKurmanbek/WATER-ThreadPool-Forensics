"""Research Volatility entry points backed by strict external profiles.

The extraction implementation is inherited from the byte-frozen v0.8.2
plugin.  Only exact profile delivery is replaced here, which makes parity
testing possible before any release implementation is changed.
"""

from __future__ import annotations

from pathlib import Path
from typing import Tuple

from threadpool_inspector.volatility3_plugins import threadpool as release
from threadpool_inspector_v09.profile_registry import ProfileRegistry


def _release_profiles() -> Tuple[release.ThreadPoolProfile, ...]:
    registry = ProfileRegistry.from_directory(
        Path(__file__).resolve().parents[1] / "profiles"
    )
    converted = []
    for record in registry.profiles:
        layout = release.ThreadPoolLayout(build=record.build, **record.layout)
        converted.append(
            release.ThreadPoolProfile(
                profile_id=record.profile_id,
                build=record.build,
                product_types=record.product_types,
                machine=record.identity.machine,
                pe_timestamp=record.identity.pe_timestamp,
                size_of_image=record.identity.size_of_image,
                pdb_guid=record.identity.pdb_guid,
                pdb_age=record.identity.pdb_age,
                pdb_name=record.identity.pdb_name,
                layout=layout,
                vfunc_deltas={
                    delta: object_type
                    for object_type, delta in record.vfunc_deltas.items()
                },
                vfunc_rvas={
                    rva: object_type
                    for object_type, rva in record.vfunc_rvas.items()
                },
            )
        )
    return tuple(converted)


EXTERNAL_PROFILES = _release_profiles()


class _ExternalProfileMixin:
    @classmethod
    def _select_system_ntdll_profile(
        cls,
        context,
        kernel_name: str,
        procs,
        profiles=None,
    ):
        # The optional argument is accepted for testability but callers cannot
        # silently replace the authenticated v0.9 registry.
        del profiles
        return super()._select_system_ntdll_profile(
            context,
            kernel_name,
            procs,
            profiles=EXTERNAL_PROFILES,
        )


class ThreadPoolTimersV09(_ExternalProfileMixin, release.ThreadPoolTimers):
    """v0.8.2 timer extraction with exact external-profile delivery."""

    _version = (0, 9, 0)


class ThreadPoolObjectsV09(_ExternalProfileMixin, release.ThreadPoolObjects):
    """v0.8.2 object extraction with exact external-profile delivery."""

    _version = (0, 9, 0)
