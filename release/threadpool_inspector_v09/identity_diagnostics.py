"""Human-readable, fail-closed explanations for exact identity selection."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class IdentityDiagnostic:
    explanation: str
    recommended_action: str


_SUPPORTED = IdentityDiagnostic(
    explanation=(
        "The kernel scope and one authenticated native ntdll.dll identity "
        "match exactly one registered profile."
    ),
    recommended_action=(
        "Preserve this ProfileInfo row and continue with threadpool.Objects."
    ),
)

_UNSUPPORTED = {
    "unsupported_build_or_product": IdentityDiagnostic(
        explanation=(
            "This kernel build and Windows client/server product scope have no "
            "registered exact profile."
        ),
        recommended_action=(
            "Do not force a nearby build; preserve the image and use the "
            "separate adaptive profile-development workflow."
        ),
    ),
    "strong_identity_mismatch": IdentityDiagnostic(
        explanation=(
            "A readable authenticated native ntdll.dll was found, but its "
            "PE/RSDS identity contradicts every profile registered for this "
            "kernel scope."
        ),
        recommended_action=(
            "Treat the image as unsupported; record the Ntdll* fields and do "
            "not copy offsets from another update."
        ),
    ),
    "ambiguous_identity": IdentityDiagnostic(
        explanation=(
            "The image exposes conflicting or ambiguous authenticated native "
            "ntdll.dll identity evidence."
        ),
        recommended_action=(
            "Review acquisition quality and process-source evidence; do not "
            "choose whichever profile produces plausible output."
        ),
    ),
    "ambiguous_profile": IdentityDiagnostic(
        explanation=(
            "The available identity evidence does not select exactly one "
            "registered profile."
        ),
        recommended_action=(
            "Stop ordinary parsing and investigate duplicate, mixed, or "
            "incomplete module identity evidence."
        ),
    ),
    "ntdll_identity_unknown": IdentityDiagnostic(
        explanation=(
            "No complete authenticated native ntdll.dll identity could be "
            "recovered from the selected process evidence."
        ),
        recommended_action=(
            "Preserve the result, review unreadable pages and acquisition "
            "quality, then try a documented process-source mode if justified."
        ),
    ),
    "active_process_list_empty": IdentityDiagnostic(
        explanation=(
            "process-source=active was requested, but the active process list "
            "contains no usable process evidence."
        ),
        recommended_action=(
            "Verify windows.pslist; use scan-fallback or scanned only when the "
            "case record documents why active-list evidence is damaged."
        ),
    ),
    "no_authenticated_process_identity": IdentityDiagnostic(
        explanation=(
            "Neither active nor authenticated scanned process evidence yielded "
            "a usable native ntdll.dll identity."
        ),
        recommended_action=(
            "Treat the image as insufficient for safe Thread Pool parsing and "
            "review acquisition completeness."
        ),
    ),
    "registered_scan_identity_mismatch": IdentityDiagnostic(
        explanation=(
            "The registered scan-routed server profile was not confirmed by "
            "the authenticated scanned process identity."
        ),
        recommended_action=(
            "Stop parsing and review active-versus-scanned identity evidence; "
            "never override this mismatch manually."
        ),
    ),
}

_UNKNOWN = IdentityDiagnostic(
    explanation=(
        "The exact selector rejected this image for a reason not recognized by "
        "this release's explanatory catalog."
    ),
    recommended_action=(
        "Preserve Reason, all identity fields, stderr, the image SHA-256, and "
        "the Volatility version; do not force a profile."
    ),
)


def explain_selection_reason(reason: str, supported: bool) -> IdentityDiagnostic:
    """Return deterministic guidance without weakening selector decisions."""

    if supported:
        return _SUPPORTED
    return _UNSUPPORTED.get(str(reason), _UNKNOWN)


__all__ = ["IdentityDiagnostic", "explain_selection_reason"]
