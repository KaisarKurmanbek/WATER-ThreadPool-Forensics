#!/usr/bin/env python3
"""Prepare and verify the hash-bound WATER demo."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys
from typing import Any


HERE = Path(__file__).resolve().parent


class DemoError(RuntimeError):
    """Raised when a demo boundary does not match its manifest."""


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(16 * 1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def require_file(path: Path, label: str) -> Path:
    if not path.is_file() or path.is_symlink():
        raise DemoError(f"{label} must be a regular non-symlink file: {path}")
    return path


def verify_record(path: Path, record: dict[str, Any], label: str) -> None:
    require_file(path, label)
    actual_size = path.stat().st_size
    if actual_size != record["bytes"]:
        raise DemoError(
            f"{label} size mismatch: expected {record['bytes']}, got {actual_size}"
        )
    actual_hash = sha256(path)
    if actual_hash != record["sha256"]:
        raise DemoError(
            f"{label} SHA-256 mismatch: expected {record['sha256']}, got {actual_hash}"
        )


def safe_release_path(root: Path, name: str) -> Path:
    pure = PurePosixPath(name)
    if pure.is_absolute() or ".." in pure.parts or not pure.parts:
        raise DemoError(f"unsafe release checksum path: {name!r}")
    target = root.joinpath(*pure.parts)
    if not target.resolve().is_relative_to(root.resolve()):
        raise DemoError(f"release checksum escapes root: {name!r}")
    return target


def verify_release(root: Path, manifest: dict[str, Any]) -> int:
    root = root.resolve()
    build_info = load_json(require_file(root / "BUILD-INFO.json", "BUILD-INFO"))
    expected_artifact = manifest["release"]["artifact"]
    if build_info.get("artifact") != expected_artifact:
        raise DemoError(
            f"release artifact mismatch: expected {expected_artifact!r}, "
            f"got {build_info.get('artifact')!r}"
        )
    if build_info.get("version") != "1.0.0":
        raise DemoError("demo requires WATER 1.0.0")

    checksum_file = require_file(root / "checksums.sha256", "release checksums")
    verified = 0
    verified_names: set[str] = set()
    for line_number, line in enumerate(
        checksum_file.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line:
            continue
        try:
            expected, name = line.split("  ", 1)
        except ValueError as error:
            raise DemoError(f"malformed checksum line {line_number}") from error
        if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
            raise DemoError(f"invalid checksum on line {line_number}")
        target = safe_release_path(root, name)
        require_file(target, f"release file {name}")
        if name in verified_names:
            raise DemoError(f"duplicate release checksum path: {name}")
        if sha256(target) != expected:
            raise DemoError(f"release checksum mismatch: {name}")
        verified_names.add(name)
        verified += 1

    actual_names: set[str] = set()
    for target in root.rglob("*"):
        if target.is_symlink():
            raise DemoError(f"release contains a symlink: {target.relative_to(root)}")
        if target.is_file():
            name = target.relative_to(root).as_posix()
            if name != "checksums.sha256":
                actual_names.add(name)
    if actual_names != verified_names:
        missing = sorted(actual_names - verified_names)
        extra = sorted(verified_names - actual_names)
        raise DemoError(
            f"release checksum closure differs: unlisted={missing}, missing={extra}"
        )
    return verified


def prepare(arguments: argparse.Namespace) -> dict[str, Any]:
    manifest_path = Path(arguments.manifest).resolve()
    manifest = load_json(require_file(manifest_path, "demo manifest"))
    demo_root = manifest_path.parent
    memory = Path(arguments.memory).resolve()
    release = Path(arguments.release).resolve()
    output = Path(arguments.output).resolve()
    output.mkdir(parents=True, exist_ok=True)

    verified_release_files = verify_release(release, manifest)
    verify_record(memory, manifest["sample"], "RAM sample")

    memory_configuration = manifest["memory_configuration"]
    from prepare_symbols import checked_symbol
    symbol = Path(arguments.kernel_symbol).absolute()
    checked_symbol(symbol, memory_configuration["kernel_symbol_canonical_sha256"])
    ground_truth = manifest["ground_truth"]
    fixture_source = demo_root / ground_truth["source"]
    verify_record(
        fixture_source,
        {
            "bytes": fixture_source.stat().st_size,
            "sha256": ground_truth["source_sha256"],
        },
        "fixture source",
    )
    for name, record in manifest["expected_outputs"].items():
        verify_record(demo_root / "expected" / name, record, f"expected {name}")

    config = {
        "kernel.class": "volatility3.framework.contexts.Module",
        "kernel.layer_name.class": "volatility3.framework.layers.intel.WindowsIntel32e",
        "kernel.layer_name.kernel_virtual_offset": memory_configuration[
            "kernel_virtual_offset"
        ],
        "kernel.layer_name.memory_layer.class": "volatility3.framework.layers.physical.FileLayer",
        "kernel.layer_name.memory_layer.location": memory.as_uri(),
        "kernel.layer_name.page_map_offset": memory_configuration["page_map_offset"],
        "kernel.layer_name.swap_layers": True,
        "kernel.layer_name.swap_layers.number_of_elements": 0,
        "kernel.offset": memory_configuration["kernel_virtual_offset"],
        "kernel.symbol_table_name.class": "volatility3.framework.symbols.windows.WindowsKernelIntermedSymbols",
        "kernel.symbol_table_name.isf_url": symbol.as_uri(),
        "kernel.symbol_table_name.symbol_mask": 0,
    }
    config_path = output / "demo-config.json"
    config_path.write_text(
        json.dumps(config, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    result = {
        "schema": "windows-threadpool-inspector-demo-preflight/v1",
        "status": "PASS",
        "demo_id": manifest["demo_id"],
        "release_files_verified": verified_release_files,
        "ram_sha256": manifest["sample"]["sha256"],
        "config": str(config_path),
        "plugin_directory": str(release / "volatility3_plugins"),
        "symbol_directory": str(symbol.parent),
    }
    (output / "preflight.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return result


def profile_check(arguments: argparse.Namespace) -> dict[str, Any]:
    rows = load_json(require_file(Path(arguments.profile), "ProfileInfo output"))
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise DemoError("ProfileInfo output must contain exactly one row")
    row = rows[0]
    if row.get("Status") != "Supported":
        raise DemoError(f"ProfileInfo did not report Supported: {row.get('Status')!r}")
    expected = "adaptive-exact-19045-180bf1b9-115dd453a072"
    if row.get("ProfileID") != expected:
        raise DemoError(
            f"ProfileInfo selected an unexpected profile: {row.get('ProfileID')!r}"
        )
    return {"status": "PASS", "profile_id": expected}


def verify_outputs(arguments: argparse.Namespace) -> dict[str, Any]:
    manifest_path = Path(arguments.manifest).resolve()
    manifest = load_json(require_file(manifest_path, "demo manifest"))
    output = Path(arguments.output).resolve()
    for name, record in manifest["expected_outputs"].items():
        verify_record(output / name, record, f"actual {name}")

    profile_check(argparse.Namespace(profile=output / "ProfileInfo.json"))
    objects = load_json(output / "Objects.json")
    critical = [row for row in objects if row.get("RiskLevel") == "Critical"]
    actual_types = sorted(row.get("ObjectType") for row in critical)
    expected_types = sorted(manifest["ground_truth"]["expected_critical_types"])
    if len(critical) != manifest["ground_truth"]["expected_critical_count"]:
        raise DemoError("unexpected number of Critical object rows")
    if actual_types != expected_types:
        raise DemoError(
            f"Critical object types mismatch: expected {expected_types}, got {actual_types}"
        )
    if {row.get("PID") for row in critical} != {manifest["ground_truth"]["pid"]}:
        raise DemoError("Critical rows are not bound to the controlled fixture PID")

    summary_rows = load_json(output / "Summary.json")
    if len(summary_rows) != 1:
        raise DemoError("Summary must contain exactly one row")
    summary = summary_rows[0]
    expected_summary = {
        "Status": "PriorityCritical",
        "Objects": 12,
        "Critical": 4,
        "High": 0,
        "HighestRiskPIDs": str(manifest["ground_truth"]["pid"]),
        "MaxRiskScore": 100,
    }
    for name, expected in expected_summary.items():
        if summary.get(name) != expected:
            raise DemoError(
                f"Summary {name} mismatch: expected {expected!r}, got {summary.get(name)!r}"
            )

    result = {
        "schema": "windows-threadpool-inspector-demo-result/v1",
        "status": "PASS",
        "demo_id": manifest["demo_id"],
        "profile": "adaptive-exact-19045-180bf1b9-115dd453a072",
        "pid": manifest["ground_truth"]["pid"],
        "objects": len(objects),
        "critical": len(critical),
        "critical_types": actual_types,
        "max_risk_score": summary["MaxRiskScore"],
        "outputs_verified": len(manifest["expected_outputs"]),
        "safety_boundary": "Exact byte parity is evidence reproducibility, not a malware verdict",
    }
    (output / "demo-result.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return result


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    subparsers = result.add_subparsers(dest="command", required=True)

    prepare_parser = subparsers.add_parser("prepare")
    prepare_parser.add_argument("--manifest", default=HERE / "demo-manifest.json")
    prepare_parser.add_argument("--release", required=True)
    prepare_parser.add_argument("--memory", required=True)
    prepare_parser.add_argument("--output", required=True)
    prepare_parser.add_argument("--kernel-symbol", required=True)
    prepare_parser.set_defaults(function=prepare)

    profile_parser = subparsers.add_parser("check-profile")
    profile_parser.add_argument("--profile", required=True)
    profile_parser.set_defaults(function=profile_check)

    verify_parser = subparsers.add_parser("verify")
    verify_parser.add_argument("--manifest", default=HERE / "demo-manifest.json")
    verify_parser.add_argument("--output", required=True)
    verify_parser.set_defaults(function=verify_outputs)
    return result


def main() -> int:
    arguments = parser().parse_args()
    try:
        result = arguments.function(arguments)
    except (DemoError, OSError, ValueError, json.JSONDecodeError) as error:
        print(f"DEMO FAIL: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
