"""Conservative PoolObjectList provenance attestation for adaptive probes.

The discovery layer can merge the same object from an independent root and a
best-effort pool-list walk.  A root label is evidence only when both list
directions point back to the object's embedded LIST_ENTRY.  Keep the object and
its independent roots, but remove an unproved PoolObjectList label.
"""

from typing import Iterable, Tuple


ROOTS_INDEX = 15
FLINK_BACK_INDEX = 19
BLINK_FORWARD_INDEX = 20


def attest_pool_object_list_root(values: Tuple[object, ...]) -> Tuple[object, ...]:
    """Returns a row whose PoolObjectList claim is backed by reciprocity."""

    roots = {part for part in str(values[ROOTS_INDEX]).split(",") if part}
    if "PoolObjectList" not in roots:
        return values
    if int(values[FLINK_BACK_INDEX]) > 0 and int(values[BLINK_FORWARD_INDEX]) > 0:
        return values
    roots.remove("PoolObjectList")
    normalized = list(values)
    normalized[ROOTS_INDEX] = ",".join(sorted(roots))
    return tuple(normalized)


class PoolRootAttestationV094Mixin:
    """Normalizes provenance labels without dropping recovered objects."""

    def _probe_generator(self, procs: Iterable[object], all_procs: Iterable[object]):
        for level, values in super()._probe_generator(procs, all_procs):
            yield level, attest_pool_object_list_root(values)
