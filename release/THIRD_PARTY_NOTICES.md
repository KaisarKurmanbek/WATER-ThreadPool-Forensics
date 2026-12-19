# Third-party notices

## External dependencies (not vendored)

| Component | Tested version | License and source |
|---|---|---|
| Volatility 3 | 2.28.2 | Volatility Software License 1.0; https://github.com/volatilityfoundation/volatility3/blob/v2.28.2/LICENSE.txt |
| Capstone | 5.0.9 | BSD-style license; https://github.com/capstone-engine/capstone/blob/5.0.9/LICENSE.TXT |
| pefile | 2024.8.26 | MIT; https://github.com/erocarrera/pefile/blob/v2024.8.26/LICENSE |
| setuptools (build only) | 80.9.0 | MIT; https://github.com/pypa/setuptools/blob/v80.9.0/LICENSE |
| wheel (build only) | 0.45.1 | MIT; https://github.com/pypa/wheel/blob/0.45.1/LICENSE.txt |

Volatility copyright belongs to the Volatility Foundation and its contributors;
Capstone to COSEINC and its contributors; pefile to Ero Carrera and contributors;
setuptools and wheel to their respective copyright holders. Installing these
packages obtains their own license notices from their upstream distributions.
No dependency source or binary is copied into this source ZIP.

## Microsoft symbol data

No Microsoft PDB, executable, or converted kernel ISF is included in this ZIP.
The demo needs the ntkrnlmp.pdb identity
`F57E740B088E5056E8AF0772F1CC5BEB`, age `1`, AMD64. The analyst obtains it
from Microsoft's public symbol server using the installed Volatility converter,
or supplies a lawfully obtained matching ISF for offline use. This operation
is separate from WATER's read-only analysis and never executes captured code.

Microsoft terms:
https://learn.microsoft.com/en-us/legal/windows-sdk/microsoft-symbol-server-license-terms

The demo verifies all canonical ISF content against a recorded digest; only
converter producer metadata (timestamp/version) is excluded. Wrong types,
offsets, symbols, PDB identity or format fail validation. The original
compressed-file hash is retained in the manifest as historical provenance.
WATER's source license does not grant rights to Microsoft's symbol data.

## Project references and generated artifacts

The ZIP includes WATER source, a harmless controlled fixture source, generated
profile/evidence records and expected outputs. Research references are listed
in docs/NOVELTY_REVIEW.md. Microsoft symbol names, numeric offsets and module
identities in evidence describe the examined system; they are not claims of
ownership over Windows. No RAM image, Windows binary or third-party attack
implementation is included. The demonstration RAM sample is delivered separately.

## Distribution and contribution

WATER-authored material uses VSL 1.0 (LICENSE and NOTICE). Its source-availability
requirements apply when distributing covered additions. Publish the complete
corresponding source through an appropriate freely accessible distribution
system before or together with external release. GitHub is one option, not a
special contest submission requirement. The ICLA remains a separate agreement;
license-file preparation is not confirmation of receipt by the Foundation.
