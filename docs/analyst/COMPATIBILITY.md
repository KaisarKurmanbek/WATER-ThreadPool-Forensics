# WATER 1.0 Compatibility Contract

This document defines the compatibility claim of the current ordinary runtime.
It is intentionally narrower than a Windows marketing release or build family.

## Compatibility unit

A supported target is selected by all of the following:

```text
registered kernel build/product scope
  + native x64 ntdll.dll PE identity
  + ntdll.pdb RSDS identity
  + authorized KERNEL32/KernelBase dispatcher identity or attested witness
```

Neither a Windows marketing name nor a build number alone authorizes object
parsing. Unknown, ambiguous, duplicate, mixed, or build/product-mismatched
identities fail closed.

Architecture:

```text
x64 only
```

## Registered identities

| Operating system scope | Build / revision | Registered profile ID | Status |
|---|---|---|---|
| Windows 10 Pro 22H2 | `19045.2965` | `adaptive-exact-19045-76c7bbfd-c37fa3467ec4` | Exact identity registered |
| Windows 10 Pro 22H2 | `19045.6456` | `adaptive-exact-19045-180bf1b9-115dd453a072` | Exact identity registered |
| Windows 11 client 24H2 | `26100.9711` | `adaptive-global-26100-c031d45b-d804386bb6c8` | Exact identity registered |
| Windows 11 Enterprise LTSC 2024 | build `26100`, retained identity | `win11-ltsc-26100-x64-219d0663` | Exact product/identity scope registered |
| Windows 11 Pro | `26200.9974` | `adaptive-exact-26200-44294cbd-168c19201f10` | Exact identity registered |
| Windows 11 Pro | `26300.9974` | `adaptive-exact-26300-44294cbd-3ce880a6a46e` | Exact build/product/identity scope registered |
| Windows Server 2022 LTSC | build `20348`, retained identity | `server2022-20348-x64-a2f0e94c` | Exact identity registered |
| Windows Server 2025 LTSC | release build `26100`, retained identity | `server2025-26100-x64-9c2df547` | Exact identity registered |
| Windows Server 2025 | `26100.33822` | `adaptive-global-no-pdb-26100-bb58288f-9887d80a9d5b` | Separate exact no-public-PDB identity registered |

The exact native `ntdll.dll` identities are stored in `release/threadpool_inspector_v09/profiles/*.json` and
are validated by the strict profile registry. The table above is descriptive;
the profile records and final registration gate are authoritative.

## Shared-binary boundary

Windows 11 Pro `26200.9974` and `26300.9974` use identical retained
`ntdll.dll`, KERNEL32, and KernelBase bits. They are still represented as two
different profiles because selection also requires the kernel build and product
scope.

This explicitly prevents the following unsafe inference:

```text
same ntdll bits → every build using those bits is supported
```

Only the two registered build/product scopes may use the shared dispatcher
material.

## Volatility framework boundary

Historical framework checkpoint, **2026-12-18**: official GitHub and PyPI both report
**2.28.2**. A fresh installation of the official hash-verified wheel and the
unchanged WATER 1.0.0 ZIP passed all six command help checks, four packaged
tests and the full controlled RAM demo on macOS ARM64 / Python 3.12.15.
The demo recovered 12 objects, four controlled Critical findings, and matched
all eight frozen outputs exactly. See the external report at
`output/compatibility-20261218/README.md` in the development workspace.

This fresh run covers the controlled Windows 10 x64 19045.6456 identity.
The other registered identities retain their earlier matrix evidence.
It does not revalidate current develop HEAD; the 2.28.3 results below describe
the recorded historical development snapshots.

The aggregate registration evidence covers:

- Volatility 3 stable `2.28.2`;
- Volatility 3 develop `2.28.3`;
- 126 official tests per framework run;
- stable/develop output parity for the registered replay views.

Framework layer construction and plugin compatibility are separate concerns.
For some retained images, stock Volatility's automatic DTB discovery fails
before the plugin starts. An official hash-bound dump-scoped Volatility layer
configuration was used for the attested replay in those cases. This does not
change the WATER output, but generic automatic layer discovery
is not claimed for every memory image.

## What “adaptive” means

Some registered profile IDs contain `adaptive`. This records how their private
layout evidence was originally derived and validated. It does not mean the
ordinary runtime automatically accepts an unknown Windows update.

The ordinary runtime behaves as follows:

```text
registered exact identity → parse and analyze
unknown identity          → reject before object parsing
```

Research-mode adaptive analysis is separately bound to:

- a candidate profile;
- independent RAM consensus;
- the exact memory-image SHA-256;
- exact module identities.

A successful adaptive result is valid for that dump only. Reusable registration
requires independent positive captures, an exercised benign capture,
stable/develop parity, exact authority checks, and a final registration gate.

## Claims that are not made

The current release does not claim:

- every Windows 10 22H2 update;
- every Windows 11 24H2, 25H2, or later update;
- every Windows Server 2022 or Server 2025 cumulative update;
- every edition or SKU sharing the same build number;
- unknown future updates;
- x86 support;
- ARM64 support;
- automatic support derived from a marketing version;
- automatic support derived from a shared `ntdll.dll` alone;
- generic Volatility DTB autodiscovery for every memory-image format.

## Not currently registered

Examples of useful but currently unregistered scopes include:

- Windows 11 23H2 build `22631`;
- Windows 11 22H2 build `22621`;
- Windows 11 21H2 build `22000`;
- Windows 10 Enterprise LTSC 2021 build `19044`;
- Windows Server 2019 build `17763`;
- Windows Server 2016 build `14393`;
- Windows Server 23H2 build `25398`;
- Windows Server 2012 R2 build `9600`;
- Windows on ARM64.

These are roadmap items, not implied support.

## Analyst behavior on rejection

When an identity is rejected:

1. Run `threadpool.ProfileInfo` and preserve its JSON and stderr output.
2. Record the memory-image SHA-256.
3. Record `windows.info` output and Volatility version.
4. Do not force a neighboring profile.
5. Do not copy offsets from a similar build.
6. Escalate the image to the separate adaptive research workflow if the case
   justifies profile development.

An unsupported result is not evidence that the image is benign or that Thread
Pool activity was absent. It means the ordinary parser refused to make an
unverified structural claim.

## Evidence authority

Read-only exact-selector matrix:

```text
../evidence/release-v1-facade/profile-info-matrix-v1.json
9 identities × 2 Volatility frameworks = 18/18 PASS
```

Final aggregate registration gate:

```text
../evidence/global-v0110-nine-profile-registration/
  registration-gate-v19-pathfix2.json
SHA-256 740db0cb070f6bb28579ff4026cf6f4422c72bdb23d57f5444ca786b1cddd852
```

Bound evidence manifest:

```text
../evidence/global-v0110-nine-profile-registration/
  evidence-manifest-v19-pathfix2.json
SHA-256 a8e6a5f51219516c07c6888e8706974eb700244cd1560d510a0c59005536e456
```

The final gate's claim boundary is:

```text
architecture: x64
exact_registered_identities: 9
build_number_only_selection: false
future_update_support: false
windows_family_support: false
raw_images_packaged: false
```


## Current evidence access

Development-relative evidence paths above identify retained historical records;
the complete corpus is not bundled. Use the [evidence companion](../../evidence-companion/README.md)
and [release verification](../../verification/README.md) for accessible summaries
and the current archive identity.
