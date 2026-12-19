"""Validate the hash-bound public release extension source closure."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat


MAX_MANIFEST_BYTES = 1024 * 1024
MAX_CHECKSUM_BYTES = 4 * 1024 * 1024
EXPECTED_SCHEMA = "threadpool-release-extension-closure/v1"
EXPECTED_DISTRIBUTION_SCHEMA = "threadpool-release-extension-distribution/v1"
EXPECTED_RUNTIME_DISTRIBUTION_SCHEMA = "threadpool-runtime-distribution-closure/v1"
CHECKSUM_NAME = "checksums.sha256"
CHECKSUM_LINE = re.compile(r"([0-9a-f]{64})  ([^\r\n]+)")
EXPECTED_PATHS = frozenset(
    {
        "volatility3_plugins/threadpool.py",
        "threadpool_inspector_v09/profile_info_v1.py",
        "threadpool_inspector_v09/identity_diagnostics.py",
        "threadpool_inspector_v09/summary_v1.py",
        "threadpool_inspector_v09/summary_model.py",
        "threadpool_inspector_v09/schemas/public-output-v1.schema.json",
        "threadpool_inspector_v09/tools/export_threadpool_graph.py",
        "threadpool_inspector_v09/tools/validate_public_outputs.py",
        "threadpool_inspector_v09/tools/validate_release_extension_closure.py",
    }
)


class ClosureError(ValueError):
    """Raised when the public extension closure is incomplete or tampered."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ClosureError(message)


def _no_symlink_components(root: Path, path: Path, label: str) -> None:
    _require(root.is_absolute(), "root must be absolute")
    _require(not root.is_symlink(), "root is a symlink")
    current = root
    for component in path.relative_to(root).parts:
        current = current / component
        _require(not current.is_symlink(), f"{label} contains a symlink component")


def _stat_identity(value: os.stat_result) -> tuple:
    """Return metadata which must not change while a file is being read."""

    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_nlink,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _read_stable_file(
    root: Path,
    path: Path,
    label: str,
    *,
    capture: bool = False,
    max_bytes: int | None = None,
) -> tuple[int, str, bytes | None]:
    """Read and hash a regular file through one parent-anchored handle.

    On platforms with ``openat`` support every parent directory is opened with
    no-follow semantics and the file is opened relative to the final directory
    descriptor.  This binds all path components for the duration of the read,
    rather than merely checking them before a second pathname lookup.
    """

    try:
        path.relative_to(root)
    except ValueError as error:
        raise ClosureError(f"{label} escapes root") from error
    relative = path.relative_to(root)
    _require(relative.parts, f"{label} does not name a file")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptors: list[int] = []
    _require(
        os.open in getattr(os, "supports_dir_fd", set()),
        f"{label} cannot be verified: secure parent-anchored open is unavailable",
    )
    try:
        directory_flags = flags | getattr(os, "O_DIRECTORY", 0)
        current = os.open(root.anchor, directory_flags)
        descriptors.append(current)
        for component in root.parts[1:]:
            current = os.open(component, directory_flags, dir_fd=current)
            descriptors.append(current)
        for component in relative.parts[:-1]:
            current = os.open(component, directory_flags, dir_fd=current)
            descriptors.append(current)
        descriptor = os.open(relative.parts[-1], flags, dir_fd=current)
        descriptors.append(descriptor)
    except OSError as error:
        for opened in reversed(descriptors):
            os.close(opened)
        descriptors.clear()
        raise ClosureError(f"{label} cannot be opened safely: {error}") from error
    try:
        before = os.fstat(descriptor)
        _require(stat.S_ISREG(before.st_mode), f"{label} is not a regular file")
        if max_bytes is not None:
            _require(before.st_size <= max_bytes, f"{label} exceeds bounded size")
        digest = hashlib.sha256()
        chunks = [] if capture else None
        total = 0
        with os.fdopen(descriptor, "rb", closefd=False) as source:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if max_bytes is not None:
                    _require(total <= max_bytes, f"{label} exceeds bounded size")
                digest.update(chunk)
                if chunks is not None:
                    chunks.append(chunk)
        after = os.fstat(descriptor)
        _require(
            _stat_identity(before) == _stat_identity(after) and total == after.st_size,
            f"{label} changed while it was read",
        )
        payload = b"".join(chunks) if chunks is not None else None
        return total, digest.hexdigest(), payload
    finally:
        for opened in reversed(descriptors):
            os.close(opened)


def _json_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        _require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _read_json(root: Path, path: Path, label: str) -> tuple[dict, str]:
    _, digest, payload = _read_stable_file(
        root,
        path,
        label,
        capture=True,
        max_bytes=MAX_MANIFEST_BYTES,
    )
    assert payload is not None
    try:
        text = payload.decode("utf-8")
        document = json.loads(text, object_pairs_hook=_json_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ClosureError(f"{label} is not valid UTF-8 JSON") from error
    _require(isinstance(document, dict), f"{label} must be an object")
    return document, digest


def _valid_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _verify_file_record(root: Path, name: str, record: dict) -> None:
    target = root.joinpath(*PurePosixPath(name).parts)
    size, digest, _ = _read_stable_file(root, target, name)
    _require(size == record["size"], f"size mismatch: {name}")
    _require(digest == record["sha256"], f"sha256 mismatch: {name}")


def _release_file_set(root: Path) -> set[str]:
    files: set[str] = set()

    def visit(directory: Path) -> None:
        with os.scandir(directory) as entries:
            for entry in entries:
                path = directory / entry.name
                relative = path.relative_to(root).as_posix()
                metadata = entry.stat(follow_symlinks=False)
                _require(
                    not stat.S_ISLNK(metadata.st_mode),
                    f"release entry is a symlink: {relative}",
                )
                if stat.S_ISDIR(metadata.st_mode):
                    visit(path)
                elif stat.S_ISREG(metadata.st_mode):
                    files.add(relative)
                else:
                    raise ClosureError(f"release entry is not regular: {relative}")

    visit(root)
    return files


def _validate_checksum_closure(root: Path) -> None:
    """Validate the internal closure; the checksum file needs an external hash."""

    checksum_path = root / CHECKSUM_NAME
    _, _, payload = _read_stable_file(
        root,
        checksum_path,
        "release checksums",
        capture=True,
        max_bytes=MAX_CHECKSUM_BYTES,
    )
    assert payload is not None
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ClosureError("release checksums are not UTF-8") from error
    _require(text.endswith("\n"), "release checksums lack a final newline")

    checksums = {}
    for line in text.splitlines():
        match = CHECKSUM_LINE.fullmatch(line)
        _require(match is not None, "malformed release checksum line")
        digest, raw_name = match.groups()
        name = str(_relative_path(raw_name))
        _require(name != CHECKSUM_NAME, "release checksums must not list themselves")
        _require(name not in checksums, f"duplicate release checksum path: {name}")
        checksums[name] = digest

    first_snapshot = _release_file_set(root)
    _require(CHECKSUM_NAME in first_snapshot, "release checksums are missing")
    expected_files = first_snapshot - {CHECKSUM_NAME}
    _require(set(checksums) == expected_files, "release checksum file set differs")
    for name in sorted(checksums):
        path = root.joinpath(*PurePosixPath(name).parts)
        _, digest, _ = _read_stable_file(root, path, name)
        _require(digest == checksums[name], f"release checksum mismatch: {name}")
    _require(
        _release_file_set(root) == first_snapshot,
        "release file set changed during validation",
    )


def _relative_path(value: object) -> PurePosixPath:
    _require(isinstance(value, str) and value, "closure path must be a non-empty string")
    _require("\\" not in value, "closure path must use POSIX separators")
    candidate = PurePosixPath(value)
    _require(not candidate.is_absolute(), "closure path must be relative")
    _require(".." not in candidate.parts and "." not in candidate.parts, "closure path traversal is forbidden")
    _require(str(candidate) == value, "closure path must be canonical")
    return candidate


def validate(root: Path, manifest_path: Path) -> dict:
    root = root.absolute()
    manifest_path = manifest_path.absolute()
    _require(root.exists() and root.is_dir(), "root must be an existing directory")
    _require(not root.is_symlink(), "root is a symlink")
    try:
        manifest_path.relative_to(root)
    except ValueError as error:
        raise ClosureError("manifest escapes root") from error
    document, _ = _read_json(root, manifest_path, "manifest")
    _require(
        set(document) == {"schema", "core_authority", "files", "claim_boundary"},
        "manifest keys differ",
    )
    _require(document["schema"] == EXPECTED_SCHEMA, "manifest schema differs")
    _require(isinstance(document["files"], list), "manifest files must be a list")

    records = {}
    for record in document["files"]:
        _require(isinstance(record, dict), "closure record must be an object")
        _require(set(record) == {"path", "size", "sha256", "role"}, "closure record keys differ")
        relative = _relative_path(record["path"])
        name = str(relative)
        _require(name not in records, f"duplicate closure path: {name}")
        _require(type(record["size"]) is int and record["size"] >= 0, f"invalid size: {name}")
        _require(
            _valid_sha256(record["sha256"]),
            f"invalid sha256: {name}",
        )
        _require(isinstance(record["role"], str) and record["role"], f"invalid role: {name}")
        records[name] = record

    _require(set(records) == EXPECTED_PATHS, "public extension file set differs")
    for name in sorted(records):
        _verify_file_record(root, name, records[name])

    authority = document["core_authority"]
    _require(isinstance(authority, dict), "core authority must be an object")
    _require(
        set(authority) == {"path", "sha256", "status"},
        "core authority keys differ",
    )
    authority_relative = _relative_path(authority["path"])
    authority_path = root.joinpath(*authority_relative.parts)
    _require(_valid_sha256(authority["sha256"]), "core authority sha256 is invalid")
    _, authority_digest, _ = _read_stable_file(root, authority_path, "core authority")
    _require(authority_digest == authority["sha256"], "core authority sha256 mismatch")
    _require(
        authority["status"]
        == "NINE_EXACT_IDENTITIES_REGISTERED_VOLATILITY_2_28_2_2_28_3",
        "core authority status differs",
    )

    expected_boundary = {
        "extension_files": len(EXPECTED_PATHS),
        "extends_frozen_v19_core": True,
        "rewrites_frozen_v19_core": False,
        "public_commands": 6,
    }
    _require(document["claim_boundary"] == expected_boundary, "claim boundary differs")
    return {
        "status": "PUBLIC_EXTENSION_CLOSURE_PASS",
        "extension_files": len(records),
        "core_authority_sha256": authority["sha256"],
    }


def validate_distribution(root: Path, manifest_path: Path) -> dict:
    """Validate all internal release closures and their runtime/core binding.

    A successful result is meaningful only when the caller authenticates the
    hash of the root ``checksums.sha256`` through a trusted external channel.
    """

    root = root.absolute()
    manifest_path = manifest_path.absolute()
    _require(root.exists() and root.is_dir(), "root must be an existing directory")
    _require(not root.is_symlink(), "root is a symlink")
    try:
        manifest_path.relative_to(root)
    except ValueError as error:
        raise ClosureError("manifest escapes root") from error
    document, _ = _read_json(root, manifest_path, "manifest")
    _require(
        set(document)
        == {"schema", "core_authority", "runtime_closure", "files", "claim_boundary"},
        "distribution manifest keys differ",
    )
    _require(
        document["schema"] == EXPECTED_DISTRIBUTION_SCHEMA,
        "distribution manifest schema differs",
    )
    _require(isinstance(document["files"], list), "manifest files must be a list")

    records = {}
    for record in document["files"]:
        _require(isinstance(record, dict), "closure record must be an object")
        _require(set(record) == {"path", "size", "sha256", "role"}, "closure record keys differ")
        relative = _relative_path(record["path"])
        name = str(relative)
        _require(name not in records, f"duplicate closure path: {name}")
        _require(type(record["size"]) is int and record["size"] >= 0, f"invalid size: {name}")
        _require(
            _valid_sha256(record["sha256"]),
            f"invalid sha256: {name}",
        )
        _require(isinstance(record["role"], str) and record["role"], f"invalid role: {name}")
        records[name] = record

    _require(set(records) == EXPECTED_PATHS, "public extension file set differs")
    for name in sorted(records):
        _verify_file_record(root, name, records[name])

    authority = document["core_authority"]
    _require(isinstance(authority, dict), "core authority must be an object")
    _require(set(authority) == {"sha256", "status"}, "distribution core authority keys differ")
    _require(
        _valid_sha256(authority["sha256"]),
        "distribution core authority sha256 differs",
    )
    _require(
        authority["status"]
        == "NINE_EXACT_IDENTITIES_REGISTERED_VOLATILITY_2_28_2_2_28_3",
        "core authority status differs",
    )

    runtime = document["runtime_closure"]
    _require(isinstance(runtime, dict), "runtime closure must be an object")
    _require(set(runtime) == {"path", "sha256", "files"}, "runtime closure keys differ")
    _require(_valid_sha256(runtime.get("sha256")), "runtime closure sha256 is invalid")
    runtime_relative = _relative_path(runtime["path"])
    runtime_path = root.joinpath(*runtime_relative.parts)
    _require(
        type(runtime.get("files")) is int and runtime["files"] == 123,
        "runtime closure file count differs",
    )
    runtime_document, runtime_digest = _read_json(root, runtime_path, "runtime closure")
    _require(runtime_digest == runtime["sha256"], "runtime closure sha256 mismatch")
    _require(
        set(runtime_document) == {"schema", "core_registration_sha256", "files"},
        "runtime closure document keys differ",
    )
    _require(
        runtime_document["schema"] == EXPECTED_RUNTIME_DISTRIBUTION_SCHEMA,
        "runtime closure schema differs",
    )
    _require(
        runtime_document["core_registration_sha256"] == authority["sha256"],
        "runtime closure core binding differs",
    )
    runtime_records = runtime_document["files"]
    _require(isinstance(runtime_records, dict), "runtime closure files must be an object")
    _require(len(runtime_records) == 123, "runtime closure must contain 123 files")
    validated_runtime = {}
    for raw_name, record in runtime_records.items():
        name = str(_relative_path(raw_name))
        _require(name not in validated_runtime, f"duplicate runtime path: {name}")
        _require(isinstance(record, dict), f"runtime record must be an object: {name}")
        _require(
            set(record) == {"path", "size", "sha256"},
            f"runtime record keys differ: {name}",
        )
        _require(record["path"] == name, f"runtime record path differs: {name}")
        _require(
            type(record["size"]) is int and record["size"] >= 0,
            f"invalid runtime size: {name}",
        )
        _require(_valid_sha256(record["sha256"]), f"invalid runtime sha256: {name}")
        validated_runtime[name] = record
    for name in sorted(validated_runtime):
        _verify_file_record(root, name, validated_runtime[name])

    expected_boundary = {
        "extension_files": len(EXPECTED_PATHS),
        "extends_frozen_v19_core": True,
        "rewrites_frozen_v19_core": False,
        "public_commands": 6,
    }
    _require(document["claim_boundary"] == expected_boundary, "claim boundary differs")
    _validate_checksum_closure(root)
    return {
        "status": "PUBLIC_DISTRIBUTION_CLOSURE_PASS",
        "extension_files": len(records),
        "runtime_files": len(validated_runtime),
        "core_authority_sha256": authority["sha256"],
    }


def main() -> int:
    project_root = Path(__file__).resolve().parents[2]
    default_manifest = (
        project_root
        / "threadpool_inspector_v09"
        / "evidence"
        / "release-v1-facade"
        / "release-extension-closure-v1.json"
    )
    distribution_manifest = project_root / "evidence" / "release-extension-closure-v1.json"
    distribution_default = not default_manifest.exists() and distribution_manifest.exists()
    if distribution_default:
        default_manifest = distribution_manifest
    parser = argparse.ArgumentParser(
        description="Validate the public release extension source closure"
    )
    parser.add_argument("--root", type=Path, default=project_root)
    parser.add_argument("--manifest", type=Path, default=default_manifest)
    parser.add_argument(
        "--distribution",
        action="store_true",
        help="validate a privacy-safe distribution manifest",
    )
    arguments = parser.parse_args()
    try:
        validator = (
            validate_distribution
            if arguments.distribution or distribution_default
            else validate
        )
        result = validator(arguments.root, arguments.manifest)
    except (ClosureError, OSError) as error:
        print(json.dumps({"status": "FAIL", "reason": str(error)}, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
