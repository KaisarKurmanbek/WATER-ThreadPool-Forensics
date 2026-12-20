# WATER 1.0.0 — release verification

Checkpoint: 18 December 2026.

Final ZIP SHA-256:

```text
d384f2b4f8a7523472c7a61cc564bb02e291c9e4f6bb47c40acd8618a95e0390
```

- 328,297 bytes; 174 regular ZIP members, 173 checksum records.
- Two clean builds produced identical archive bytes.
- 90 release and symbol tests, 40 core helper tests, 4 packaged smoke tests: 134 passed.
- Fresh installation from this exact ZIP: dependency check and all six command help checks passed.
- Full controlled RAM replay: 12 objects, 4 Critical controls, 8/8 frozen outputs matched.
- 123 runtime files, 9 extension files and 8 frozen outputs remained byte-identical to the predecessor.
- Prior independent reviews apply to the predecessor and unchanged runtime; no new independent review of December packaging is claimed.

The runtime and extension closure manifests and validation summary are in
`../release/evidence/`; the complete development evidence corpus is not bundled.
Selected results are now inspectable through the
[evidence companion](../evidence-companion/README.md), with explicit limits on
which claims are independently reproducible from the public sample.
The source ZIP is attached to the private GitHub release without modification.
Repository presentation files are not part of its checksum closure.

Sample kit SHA-256:

```text
6db0371bcd6af18d347f3d3ace1c70540f910b01fd2644d780292d6849ebed8f
```

These checks do not assert universal Windows compatibility, a malware-detection
rate, legal approval, or Foundation receipt of the ICLA.

## Documentation navigation

The frozen `release/docs/OUTPUT_REFERENCE.md` retains one development-relative
schema link. In this distribution, use the [packaged JSON schema](../release/threadpool_inspector_v09/schemas/public-output-v1.schema.json).
The verified ZIP is preserved byte-for-byte; this navigation note does not change
its source, results or checksum.

See the [1.0.0 semantic clarifications](../docs/errata/1.0.0.md) for the corrected
meaning of `CallbackDirty` and the scope of Summary's single-pass aggregation.
