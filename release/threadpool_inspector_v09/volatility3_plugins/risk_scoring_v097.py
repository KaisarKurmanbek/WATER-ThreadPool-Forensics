"""v0.9.7 callback risk scoring with VAD backing semantics.

Volatility reports allocation-level VAD protection.  File-backed image VADs
may therefore advertise an executable/writable maximum even when the present
callback page is not writable.  Treating that evidence exactly like private
or anonymous RWX memory creates avoidable false High/Critical findings.
"""


class RiskScoringV097Mixin:
    """Keeps private RWX strong while grading file-backed VAD evidence."""

    @classmethod
    def _score_callback_risk(
        cls,
        process_layer,
        start_routine: int,
        start_routine_module,
        callback: int,
        callback_module,
        callback_vad,
        callback_dirty: str,
        callback_context: int,
        context_vad,
    ):
        score = 0
        reasons = []

        def add(points: int, reason: str) -> None:
            nonlocal score
            score += points
            reasons.append(reason)

        if not cls._is_user_pointer(process_layer, start_routine):
            add(50, "invalid_worker_start_routine")
        elif start_routine_module is None:
            add(30, "worker_start_routine_outside_module")
        elif start_routine_module.lower() != "ntdll.dll":
            add(25, "worker_start_routine_not_ntdll")

        if not cls._is_user_pointer(process_layer, callback):
            add(60, "invalid_callback_pointer")
        if callback_vad is None:
            add(0, "callback_not_vad_backed")
        else:
            protection = callback_vad.protection.upper()
            executable = "EXECUTE" in protection
            writable = "EXECUTE_READWRITE" in protection
            file_backed = bool(callback_vad.file_name) and not bool(
                callback_vad.private_memory
            )
            if not executable:
                add(30, "callback_vad_not_executable")
            if executable and writable:
                if file_backed:
                    add(15, "callback_file_backed_writable_executable")
                else:
                    add(45, "callback_writable_executable")
            if executable and callback_vad.private_memory:
                add(35, "callback_private_executable")
            if executable and not callback_vad.file_name and callback_module is None:
                add(20, "callback_executable_without_file")
            if (
                executable
                and callback_dirty == "Yes"
                and (callback_vad.private_memory or callback_module is None)
            ):
                add(20, "callback_dirty_executable_page")

        if callback_module is None:
            if (
                callback_vad is not None
                and callback_vad.file_name
                and not callback_vad.private_memory
            ):
                add(10, "callback_outside_loaded_module_file_backed")
            else:
                add(25, "callback_outside_loaded_module")

        if callback_context == 0:
            pass
        elif not cls._is_user_pointer(process_layer, callback_context):
            add(15, "invalid_context_pointer")
        elif context_vad is None:
            add(0, "context_not_vad_backed")

        score = min(score, 100)
        return score, cls._risk_level(score), ";".join(reasons) or "none"

    @classmethod
    def _augment_orphan_risk(cls, values):
        """Adds risk only for an independently rooted, unlinked object."""

        if len(values) < 55:
            return values
        roots = {part for part in str(values[8]).split(",") if part}
        independent = roots.intersection(
            {"TimerHeap", "WaitCompletionPacket", "FileCompletionContext"}
        )
        if "PoolObjectList" in roots or not independent or str(values[53]) == "Unscored":
            return values
        corrected = list(values)
        score = min(int(values[52]) + 15, 100)
        reason = "object_unlinked_from_pool_list"
        reasons = str(values[54])
        if reason not in reasons.split(";"):
            reasons = reasons + ";" + reason if reasons != "none" else reason
        corrected[52] = score
        corrected[53] = cls._risk_level(score)
        corrected[54] = reasons
        return tuple(corrected)

    def _objects_generator(self, procs, completion_source_procs=None):
        for level, values in super()._objects_generator(
            procs,
            completion_source_procs=completion_source_procs,
        ):
            yield level, self._augment_orphan_risk(values)
