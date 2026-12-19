#!/usr/bin/env python3
"""Obtain demo symbols separately and check all content except producer metadata."""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.request

MAX_ISF = 32 * 1024 * 1024
MAX_PDB = 128 * 1024 * 1024
PDB_KEY = "F57E740B088E5056E8AF0772F1CC5BEB1"
PDB_URL = f"https://msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/{PDB_KEY}/ntkrnlmp.pdb"
IDENTITY = {"GUID": PDB_KEY[:-1], "age": 1, "database": "ntkrnlmp.pdb", "machine_type": 34404}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def checked_symbol(path, expected):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("Symbol must be a regular non-symlink file")
    with path.open("rb") as stream:
        head = stream.read(6)
        stream.seek(0)
        if head == b"\xfd7zXZ\x00":
            with lzma.LZMAFile(stream) as decoder:
                data = decoder.read(MAX_ISF + 1)
        else:
            data = stream.read(MAX_ISF + 1)
    if len(data) > MAX_ISF:
        raise ValueError("ISF exceeds bounded size")
    document = json.loads(data, object_pairs_hook=unique_object)
    if document.get("metadata", {}).get("windows", {}).get("pdb") != IDENTITY:
        raise ValueError("Kernel symbol identity mismatch")
    # Only build-tool provenance is ignored, never type/offset/address content.
    document["metadata"].pop("producer", None)
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    actual = hashlib.sha256(canonical).hexdigest()
    if actual != expected:
        raise ValueError("Kernel symbol canonical SHA-256 mismatch")
    return canonical


def obtain(manifest, destination, source=None):
    expected = manifest["memory_configuration"]["kernel_symbol_canonical_sha256"]
    destination = Path(destination)
    if destination.is_symlink():
        raise ValueError("Symbol destination is a symlink")
    if destination.exists():
        checked_symbol(destination, expected)
        return "verified-cache"
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="water-symbols-") as temporary:
        work = Path(temporary)
        if source:
            payload = checked_symbol(source, expected)
            method = "analyst-supplied-isf"
        else:
            print("Obtaining exact PDB from Microsoft over HTTPS; converting with installed Volatility.", flush=True)
            pdb = work / "ntkrnlmp.pdb"
            size = 0
            with urllib.request.urlopen(PDB_URL, timeout=60) as response, pdb.open("xb") as target:
                if not response.geturl().startswith("https://"):
                    raise ValueError("Symbol download downgraded HTTPS")
                while block := response.read(1024 * 1024):
                    size += len(block)
                    if size > MAX_PDB:
                        raise ValueError("PDB exceeds bounded size")
                    target.write(block)
            converted = work / "kernel.json"
            with (work / "conversion.log").open("wb") as log:
                completed = subprocess.run(
                    [sys.executable, "-m", "volatility3.framework.symbols.windows.pdbconv",
                     "-f", str(pdb), "-p", "ntkrnlmp.pdb", "-o", str(converted)],
                    stdout=log, stderr=subprocess.STDOUT, timeout=600,
                )
            if completed.returncode:
                raise ValueError("Volatility PDB conversion failed")
            payload = checked_symbol(converted, expected)
            method = "microsoft-https-and-volatility-conversion"
        # Exclusive creation cannot overwrite an existing file or follow a final symlink.
        with destination.open("xb") as target:
            target.write(payload)
    checked_symbol(destination, expected)
    return method


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source", type=Path, help="Optional lawfully obtained JSON or JSON.xz for offline use")
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text())
    try:
        method = obtain(manifest, args.output, args.source)
    except (OSError, ValueError, subprocess.SubprocessError, lzma.LZMAError) as error:
        parser.exit(1, f"SYMBOL FAIL: {error}\n")
    print(json.dumps({"status": "PASS", "method": method,
                      "canonical_sha256": manifest["memory_configuration"]["kernel_symbol_canonical_sha256"]}))


if __name__ == "__main__":
    main()
