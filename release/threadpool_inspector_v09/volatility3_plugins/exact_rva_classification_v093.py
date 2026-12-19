"""Exact-RVA-first object classification for adaptive v0.9.3.

The historical extractor prefers a TimerHeap-derived relative delta before an
authenticated absolute RVA.  A noisy heap walk can therefore make a genuine
TP_WAIT vfunc become the zero-delta timer anchor.  Adaptive profiles already
bind an exact ntdll identity, so their exact vfunc RVA is the stronger fact.
"""

from __future__ import annotations


class ExactRvaClassificationV093Mixin:
    @classmethod
    def _classify_pool_object(
        cls,
        profile,
        object_address,
        vfuncs,
        timer_addresses,
        timer_vfuncs,
        ntdll_base,
    ):
        if ntdll_base:
            vfuncs_rva = int(vfuncs) - int(ntdll_base)
            object_type = profile.vfunc_rvas.get(vfuncs_rva)
            if object_type:
                source = (
                    "TimerHeap"
                    if object_type == "Timer" and object_address in timer_addresses
                    else "VFuncsRva"
                )
                return object_type, source, vfuncs_rva
            if object_address in timer_addresses:
                return "Unknown", "TimerHeapVFuncsMismatch", vfuncs_rva
        return super()._classify_pool_object(
            profile,
            object_address,
            vfuncs,
            timer_addresses,
            timer_vfuncs,
            ntdll_base,
        )
