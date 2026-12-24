# Start with the verified distribution

## 1. Download

Use the attached **WATER-1.0.0.zip** from the
[1.0.0 release](https://github.com/KaisarKurmanbek/WATER-ThreadPool-Forensics/releases/tag/v1.0.0).
The repository and release downloads are public; no GitHub invitation is required.

```text
SHA-256
d384f2b4f8a7523472c7a61cc564bb02e291c9e4f6bb47c40acd8618a95e0390
```

GitHub's automatic source archive includes this repository's documentation and
uses a different layout. The attached WATER ZIP is the verified distribution.

## 2. Install

Follow the [release README](../release/README.md) exactly. It creates separate
installation and verified copies, with the environment and outputs outside both.
This keeps build metadata from changing the source checksum closure.

The [one-page judge quickstart](../papers/WATER-Judge-Start-Here-2026.pdf) is a
compact companion. The command namespace remains `threadpool.*`.

## 3. Get the controlled memory sample

[Download the RAM sample kit](https://drive.google.com/file/d/1uf1LsARHlm4Nyp4oMGqi97APJcTeMsSD/view).
The sample is hosted separately on Google Drive and is available by link.

```text
Kit SHA-256
f194c5260c9ffba89123ddc99e861140f090b9fe3170c8341e7fdf407f7369e6
```

Allow about 1.07 GB for the compressed kit and about 6.58 GB for the decompressed
image, plus working space. Follow the kit's extraction instructions.

## 4. Run and interpret

Use the demo command in the release README. The runner verifies source and image
hashes, prepares the capture-specific layer configuration and compares eight
outputs. First-run symbol preparation requires Internet access; an exact matching
offline ISF may be supplied as documented.

Expected result: **12 objects · 4 Critical object rows · 8/8 matching outputs**.
The four Critical rows reference one shared callback; they are not four attacks.

For a different image, start with `threadpool.ProfileInfo`. Continue only after
exact support is established. An unsupported identity is not evidence of a clean
host. Read the [analyst guide](analyst/USER_GUIDE.md) before drawing conclusions.
