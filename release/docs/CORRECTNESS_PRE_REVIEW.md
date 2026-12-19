# Correctness pre-review

Original review date: 2026-11-19. Final closure update: 2026-11-23.

This is an internal, evidence-backed correctness review of the current public
runtime. It was the pre-review input to the later blind and independent review
of the clean release archive.

## Reviewed invariants

- Selection remains exact and fail-closed. The frozen V19 registration gate
  admits only the nine registered x64 identities and rejects unknown, mixed,
  duplicate, or incomplete identities before Thread Pool parsing.
- The six public commands retain the proven object stream and do not introduce
  an alternate discovery or scoring path.
- `Summary` aggregates only the exact `Objects` rows. `PID`, `RiskScore`, and
  `processes_analyzed` must be actual integers: booleans, floats, numeric
  strings, and null values fail closed instead of being coerced.
- Summary output is invariant to input row order; risk-reason output is sorted
  deterministically and bounded to five entries. Aggregation is single-pass:
  it no longer materializes the complete object stream in memory.
- Real benign, positive, and high-filter controls still reproduce the attested
  Summary values on Volatility 3 2.28.2 and 2.28.3.
- The public extension remains hash-bound to the frozen V19 core. Its verifier
  passes on macOS/Python 3.9.6 and Linux/Python 3.12.3 with the same manifest
  SHA-256.

## Defect found and fixed

The first implementation used Python integer coercion for `PID` and
`RiskScore`. That allowed values such as `True`, `7.0`, or `"7"` to become a
seemingly valid integer. Normal plugin rows already contain real integers, so
this was not observed in retained RAM controls, but it weakened the malformed
stream boundary.

The model now uses exact-type checks. A machine-readable adversarial corpus
records 15 rejected look-alike values, and the retained controls prove that the
change does not alter valid output.

## Regression result

The complete local source suite after the fixes and clean-release builder ran
1,027 tests in 261.152 seconds: 958 passed, 69 were expected skips because
Volatility is not installed
in the local Python environment, and there were zero failures or errors. The
Volatility-backed evidence and stable/develop parity remain recorded in their
existing remote attestations.

## Final independent closure

The clean archive and final documentation now exist. The independent
correctness review passed 18/18 focused adversarial checks, validated eight
frozen outputs, and reproduced 4/4 packaged smoke checks. The blind reviewer
found all six commands without assistance and reproduced 12 objects and four
Critical-priority findings. The independent release-safety review passed 17/17
builder/verifier regressions and 1,000 rejected-open resource-leak probes.

Exhaustive fuzzing of every third-party binary parser and final legal/license
approval remain outside this correctness claim.
