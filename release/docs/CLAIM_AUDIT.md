# Technical Claim Audit

Packaging revision 2026-12-18: this audit retains the predecessor archive and
independent-review history. The current source license, external-symbol demo,
archive SHA-256 and fresh validation are recorded in the final technical gate
published beside the release. The unchanged runtime retains the earlier evidence.


Audit date: 2026-11-23.

This audit binds the current user-facing technical claims to code or retained
evidence. It covers the final clean release, README, white papers, demo,
independent review records, and the exact `WATER-1.0.0.zip` archive.

## Audited claims

| Claim | Authority | Result |
|---|---|---|
| Nine exact registered identities | Nine `profiles/*.json` files, router `PROFILE_IDS`, final registration gate, compatibility table | All four sets are identical. |
| Windows x64 user mode only | Profile `machine == 0x8664`, Volatility `Intel64` requirement, registration claim boundary | Consistent. x86, ARM64, Linux, and kernel-mode pools are not claimed. |
| No build-number-only or family-wide selection | Exact router and registration claim boundary | `build_number_only_selection` and `windows_family_support` are both false. |
| Volatility 2.28.2 and 2.28.3 | Retained stable/develop matrices and facade tests | Both are explicitly tested; other versions are not implied. |
| Six public commands | Public facade `__all__` and user guides | `Objects`, `Integrity`, `Graph`, `CallbackFlow`, `ProfileInfo`, and `Summary`. |
| Unknown identity fails before object parsing | Exact selector, ProfileInfo tests, negative selector contract | Consistent; no neighboring-profile fallback is exposed. |
| Risk is triage, not a malware verdict | Summary `SafetyBoundary`, output reference, guides, limitations | Consistent. |
| Callback bytes are never executed | CallbackFlow implementation and public-runtime safety gate | Consistent; bounded read and decode only. |
| Graph is snapshot relationship evidence, not a historical timeline | Graph implementation, case study, limitations | Consistent. |
| No equivalent found in the reviewed prior-work scope | Dated novelty review | Properly scope-bounded; no “first in the world” claim is made. |
| Historical reviewed archive identity | Reproducible builds and independent final gate | `WATER-1.0.0.zip`, 911,978 bytes, SHA-256 `fb3b71b391d4d5a39e247752b23759cb804ee6b69ce4eabb47148c2382541eca`. |
| Blind usability result | Independent blind-review record | Six commands found without assistance; 12 objects and four Critical-priority findings reproduced. |
| Independent correctness and release safety | Correctness and release-safety review records | 18/18 focused adversarial checks, 17/17 builder/verifier regressions, and 1,000 rejected-open leak probes passed. |

## Identity-set comparison

The following authorities must remain equal:

```text
profiles/*.json profile_id values
        ==
threadpool_global_v0110.py PROFILE_IDS
        ==
registration-gate-v19-pathfix2.json profiles
        ==
COMPATIBILITY.md registered profile IDs
```

The automated claim test rejects a missing, duplicated, or extra ID in any of
these sets. It also requires every profile to be AMD64 (`0x8664`) and requires
the final gate to retain these exact boundaries:

```text
architecture: x64
exact_registered_identities: 9
build_number_only_selection: false
future_update_support: false
windows_family_support: false
```

## Wording policy

Use precise phrases:

- "nine registered exact identities", not "nine Windows versions";
- "tested on Volatility 2.28.2 and 2.28.3", not "works on every Volatility";
- "Critical-priority finding", not "confirmed malware";
- "recovered relationship in this snapshot", not "proved execution";
- "no equivalent found in the reviewed source set", not "first ever".

## Final audit boundary

The clean release tree, README, white papers, demo, archive, and independent
review records have been checked. The technical release gate is
`TECHNICAL_GO_INDEPENDENT_REVIEW_PASS_LEGAL_AND_SUBMISSION_DEFERRED`.

This audit does not grant legal approval and does not broaden compatibility.
Before submission, the signed ICLA, final license/owner approval, and the exact
submission form or letter must be checked separately. Any later technical or
marketing change requires this claim audit to be repeated.

