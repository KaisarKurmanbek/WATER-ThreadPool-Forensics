"""Expose timers that survive only through the native timer heap.

The frozen extractor already walks both timer heaps to classify TP_TIMER
objects, but historically it emitted only objects reached through another
root such as PoolObjectList.  This mixin preserves every existing row and
adds only heap-resident timers that are absent from the official object list.
"""

from __future__ import annotations

class TimerHeapOrphanRootV095Mixin:
    """Adds a narrow TimerHeap root without changing linked-object output."""

    @staticmethod
    def _official_pool_objects_v095(process_layer, pool):
        from threadpool_inspector.volatility3_plugins import threadpool as release

        return release.ThreadPoolObjects._walk_pool_objects(
            process_layer,
            pool,
        )

    def _timers_for_pool(self, process_layer, pool, layout):
        timers = tuple(super()._timers_for_pool(process_layer, pool, layout))
        cache = getattr(self, "_timer_heap_roots_v095", None)
        if cache is not None:
            cache[(id(process_layer), int(pool))] = tuple(
                timer for _queue, timer in timers
            )
        yield from timers

    def _walk_pool_objects(self, process_layer, pool):
        official = tuple(super()._walk_pool_objects(process_layer, pool))
        yield from official

        cache = getattr(self, "_timer_heap_roots_v095", {})
        official_set = set(official)
        for timer in cache.get((id(process_layer), int(pool)), ()):
            if timer not in official_set:
                yield timer

    def _objects_generator(self, procs, completion_source_procs=None):
        target_procs = tuple(procs)
        source_procs = tuple(
            completion_source_procs
            if completion_source_procs is not None
            else target_procs
        )
        proc_by_pid = {}
        for proc in target_procs:
            try:
                proc_by_pid[int(proc.UniqueProcessId)] = proc
            except (TypeError, ValueError):
                continue

        self._timer_heap_roots_v095 = {}
        try:
            for level, values in super()._objects_generator(
                target_procs,
                completion_source_procs=source_procs,
            ):
                corrected = list(values)
                if str(corrected[9]) == "TimerHeap":
                    proc = proc_by_pid.get(int(corrected[0]))
                    if proc is not None:
                        process_layer = self.context.layers[
                            proc.add_process_layer()
                        ]
                        pool = int(corrected[5])
                        object_address = int(corrected[6])
                        official = set(
                            self._official_pool_objects_v095(
                                process_layer,
                                pool,
                            )
                        )
                        if object_address not in official:
                            roots = {
                                root
                                for root in str(corrected[8]).split(",")
                                if root and root != "PoolObjectList"
                            }
                            roots.add("TimerHeap")
                            corrected[8] = ",".join(sorted(roots))
                yield level, tuple(corrected)
        finally:
            self._timer_heap_roots_v095 = None
