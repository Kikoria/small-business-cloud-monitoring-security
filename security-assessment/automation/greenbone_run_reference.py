"""Fail-closed validation of an expected successful enrollment run."""

import hashlib
import json
import math
import re

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Mapping


MAX_RUN_AGE_SECONDS = 3600

RUN_ID_PATTERN = re.compile(
    r"[0-9]{8}-[0-9]{6}-[0-9]{3}"
)

SHA256_PATTERN = re.compile(
    r"[A-Fa-f0-9]{64}"
)

TIMESTAMP_PATTERN = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
    r"T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,7})?"
    r"(?:Z|[+-][0-9]{2}:[0-9]{2})"
)

PUBLICATION_FIELDS = frozenset({
    "schema_version",
    "run_id",
    "status",
    "completed_at",
    "manifest_sha256",
    "registry_sha256",
})

MANIFEST_FIELDS = frozenset({
    "manifest_version",
    "run_id",
    "generated_at",
    "hash_algorithm",
    "files",
})

MANIFEST_ENTRY_FIELDS = frozenset({
    "file",
    "algorithm",
    "hash",
    "size_bytes",
})

REQUIRED_AUDIT_FILES = frozenset({
    "enrollment.csv",
    "greenbone-targets.json",
    "reconciliation.csv",
    "run-metadata.json",
})

REQUIRED_STAGES = frozenset({
    "grafana_inventory",
    "greenbone_inventory",
    "reconciliation",
})

REQUIRED_SUMMARY_FIELDS = frozenset({
    "discovered_endpoints",
    "approved_endpoints",
    "pending_endpoints",
    "existing_targets",
    "missing_targets",
    "unauthorized_endpoints",
    "duplicate_targets",
})

METADATA_FIELDS = frozenset({
    "run_id",
    "started_at",
    "completed_at",
    "duration_seconds",
    "execution_mode",
    "grafana_access",
    "greenbone_access",
    "target_creation_enabled",
    "scanning_enabled",
    "status",
    "stages",
    "summary",
})


class RunReferenceError(RuntimeError):
    """The expected enrollment run could not be verified."""


@dataclass(frozen=True)
class VerifiedRun:
    """Immutable bytes captured and verified during validation."""

    run_id: str
    completed_at: datetime
    manifest_sha256: str
    registry_sha256: str
    publication_bytes: bytes
    manifest_bytes: bytes
    registry_bytes: bytes
    audit_files: Mapping[str, bytes]

    def snapshot(self, filename):
        if filename not in REQUIRED_AUDIT_FILES:
            raise RunReferenceError(
                f"Snapshot not allowlisted: {filename}"
            )

        return self.audit_files[filename]


def require(condition, message):
    if not condition:
        raise RunReferenceError(message)


def sha256_bytes(content):
    return hashlib.sha256(content).hexdigest()


def validate_sha256(value, description):
    require(
        isinstance(value, str)
        and SHA256_PATTERN.fullmatch(value) is not None,
        f"Invalid SHA256: {description}",
    )

    return value.lower()


def validate_run_id(value, description):
    require(
        isinstance(value, str)
        and RUN_ID_PATTERN.fullmatch(value) is not None,
        f"Invalid run identifier: {description}",
    )

    try:
        datetime.strptime(value, "%Y%m%d-%H%M%S-%f")
    except ValueError as error:
        raise RunReferenceError(
            f"Invalid run identifier date: {description}"
        ) from error

    return value


def reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        require(
            key not in result,
            f"Duplicate JSON key: {key}",
        )

        result[key] = value

    return result


def reject_nonfinite_constant(value):
    raise RunReferenceError(
        f"Non-finite JSON constant: {value}"
    )


def parse_finite_float(value):
    number = float(value)

    require(
        math.isfinite(number),
        "Non-finite JSON number",
    )

    return number


def parse_json_bytes(content, description):
    try:
        return json.loads(
            content.decode("utf-8-sig"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_nonfinite_constant,
            parse_float=parse_finite_float,
        )
    except (
        UnicodeError,
        ValueError,
        OverflowError,
        RecursionError,
        RunReferenceError,
    ) as error:
        raise RunReferenceError(
            f"Invalid JSON: {description}: {error}"
        ) from error


def require_exact_fields(value, fields, description):
    require(
        isinstance(value, dict),
        f"Expected JSON object: {description}",
    )

    require(
        set(value) == fields,
        f"Unexpected JSON fields: {description}",
    )


def parse_timestamp(value, description):
    require(
        isinstance(value, str)
        and TIMESTAMP_PATTERN.fullmatch(value) is not None,
        f"Invalid timestamp format: {description}",
    )

    # PowerShell emits seven fractional-second digits.
    # Python datetime supports microsecond precision.
    normalized = re.sub(
        r"(\.[0-9]{6})[0-9](?=Z|[+-])",
        r"\1",
        value,
    )

    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"

    try:
        timestamp = datetime.fromisoformat(normalized)

        require(
            timestamp.utcoffset() is not None,
            f"Missing timezone: {description}",
        )

        return timestamp.astimezone(timezone.utc)

    except (ValueError, OverflowError) as error:
        raise RunReferenceError(
            f"Invalid timestamp: {description}"
        ) from error


def validate_completion_age(completed_at, now):
    age = (now - completed_at).total_seconds()

    require(
        age >= 0,
        "Enrollment completion timestamp is in the future",
    )

    require(
        age <= MAX_RUN_AGE_SECONDS,
        "Enrollment run has expired",
    )


def validate_path(root, path, directory=False):
    """Reject unexpected resolved paths and symbolic links."""

    try:
        relative = path.relative_to(root)

        current = root

        for component in relative.parts:
            current = current / component

            require(
                not current.is_symlink(),
                f"Symbolic link not permitted: {current.name}",
            )

        require(
            path.resolve(strict=True) == path,
            f"Unexpected resolved path: {path.name}",
        )

        if directory:
            require(
                path.is_dir(),
                f"Missing directory: {path.name}",
            )
        else:
            require(
                path.is_file(),
                f"Missing regular file: {path.name}",
            )

    except (OSError, ValueError, RuntimeError) as error:
        if isinstance(error, RunReferenceError):
            raise

        raise RunReferenceError(
            f"Invalid input path: {path.name}: {error}"
        ) from error


def read_verified_input(root, path):
    validate_path(root, path)

    try:
        content = path.read_bytes()
    except OSError as error:
        raise RunReferenceError(
            f"Unable to read input: {path.name}"
        ) from error

    require(
        bool(content),
        f"Empty input: {path.name}",
    )

    return content


def validate_publication(publication, expected_run_id, now):
    require_exact_fields(
        publication,
        PUBLICATION_FIELDS,
        "publication",
    )

    require(
        type(publication["schema_version"]) is int
        and publication["schema_version"] == 1,
        "Unsupported publication schema",
    )

    validate_run_id(
        publication["run_id"],
        "publication",
    )

    require(
        publication["run_id"] == expected_run_id,
        "Publication does not reference the expected run",
    )

    require(
        publication["status"] == "SUCCESS",
        "Publication status is not SUCCESS",
    )

    completed_at = parse_timestamp(
        publication["completed_at"],
        "publication completion",
    )

    validate_completion_age(completed_at, now)

    manifest_hash = validate_sha256(
        publication["manifest_sha256"],
        "publication manifest",
    )

    registry_hash = validate_sha256(
        publication["registry_sha256"],
        "publication registry",
    )

    return completed_at, manifest_hash, registry_hash


def validate_manifest(manifest, expected_run_id, completed_at, now):
    require_exact_fields(
        manifest,
        MANIFEST_FIELDS,
        "manifest",
    )

    require(
        type(manifest["manifest_version"]) is int
        and manifest["manifest_version"] == 1,
        "Unsupported manifest version",
    )

    require(
        manifest["run_id"] == expected_run_id,
        "Manifest run identifier mismatch",
    )

    require(
        manifest["hash_algorithm"] == "SHA256",
        "Unsupported manifest hash algorithm",
    )

    generated_at = parse_timestamp(
        manifest["generated_at"],
        "manifest generation",
    )

    require(
        completed_at <= generated_at <= now,
        "Invalid manifest generation chronology",
    )

    entries = manifest["files"]

    require(
        isinstance(entries, list)
        and len(entries) == len(REQUIRED_AUDIT_FILES),
        "Invalid manifest entry count",
    )

    verified_entries = {}

    # Validate the entire allowlist before constructing
    # any paths from manifest filenames.
    for entry in entries:

        require_exact_fields(
            entry,
            MANIFEST_ENTRY_FIELDS,
            "manifest entry",
        )

        filename = entry["file"]

        require(
            isinstance(filename, str)
            and filename in REQUIRED_AUDIT_FILES,
            "Unexpected manifest filename",
        )

        require(
            filename not in verified_entries,
            f"Duplicate manifest filename: {filename}",
        )

        require(
            entry["algorithm"] == "SHA256",
            f"Unsupported file hash algorithm: {filename}",
        )

        digest = validate_sha256(
            entry["hash"],
            filename,
        )

        size = entry["size_bytes"]

        require(
            type(size) is int and size > 0,
            f"Invalid manifest file size: {filename}",
        )

        verified_entries[filename] = (digest, size)

    require(
        set(verified_entries) == REQUIRED_AUDIT_FILES,
        "Manifest file allowlist mismatch",
    )

    return verified_entries


def validate_metadata(
    metadata,
    publication,
    expected_run_id,
    completed_at,
):
    require_exact_fields(
        metadata,
        METADATA_FIELDS,
        "run metadata",
    )

    require(
        metadata["run_id"] == expected_run_id,
        "Metadata run identifier mismatch",
    )

    require(
        metadata["status"] == "SUCCESS",
        "Audit metadata status is not SUCCESS",
    )

    require(
        metadata["completed_at"]
        == publication["completed_at"],
        "Metadata completion timestamp mismatch",
    )

    started_at = parse_timestamp(
        metadata["started_at"],
        "audit start",
    )

    require(
        started_at <= completed_at,
        "Invalid audit timestamp chronology",
    )

    duration = metadata["duration_seconds"]

    require(
        type(duration) in (int, float)
        and math.isfinite(duration)
        and duration >= 0,
        "Invalid audit duration",
    )

    require(
        metadata["execution_mode"] == "manual",
        "Unexpected audit execution mode",
    )

    require(
        metadata["grafana_access"] == "read_only"
        and metadata["greenbone_access"] == "read_only",
        "Audit read-only access requirements not satisfied",
    )

    require(
        metadata["target_creation_enabled"] is False
        and metadata["scanning_enabled"] is False,
        "Unexpected audit execution safeguards",
    )

    stages = metadata["stages"]

    require_exact_fields(
        stages,
        REQUIRED_STAGES,
        "audit stages",
    )

    for stage in REQUIRED_STAGES:
        require(
            stages[stage] == "SUCCESS",
            f"Audit stage not successful: {stage}",
        )

    summary = metadata["summary"]

    require_exact_fields(
        summary,
        REQUIRED_SUMMARY_FIELDS,
        "audit summary",
    )

    for field in REQUIRED_SUMMARY_FIELDS:
        value = summary[field]

        require(
            type(value) is int and value >= 0,
            f"Invalid audit summary value: {field}",
        )


def validate_run_reference(root, expected_run_id):
    """Validate one independently identified enrollment run.

    The calling workflow must hold the shared execution lock
    across enrollment, validation and provisioning.

    This function does not acquire or verify that lock.
    It returns verified bytes and never falls back to another run.
    """

    validate_run_id(
        expected_run_id,
        "caller-supplied expected run",
    )

    try:
        root = Path(root).resolve(strict=True)
    except (OSError, ValueError, TypeError, RuntimeError) as error:
        raise RunReferenceError(
            "Invalid automation root"
        ) from error

    require(
        root.is_dir(),
        "Automation root is not a directory",
    )

    publication_path = (
        root / "output" / "latest-successful-enrollment.json"
    )

    registry_path = root / "approved-endpoints.json"

    publication_bytes = read_verified_input(
        root,
        publication_path,
    )

    publication = parse_json_bytes(
        publication_bytes,
        "publication",
    )

    now = datetime.now(timezone.utc)

    completed_at, manifest_hash, registry_hash = (
        validate_publication(
            publication,
            expected_run_id,
            now,
        )
    )

    run_directory = (
        root / "output" / "history" / expected_run_id
    )

    validate_path(
        root,
        run_directory,
        directory=True,
    )

    manifest_path = run_directory / "manifest.json"

    manifest_bytes = read_verified_input(
        root,
        manifest_path,
    )

    require(
        sha256_bytes(manifest_bytes) == manifest_hash,
        "Manifest SHA256 mismatch",
    )

    manifest = parse_json_bytes(
        manifest_bytes,
        "manifest",
    )

    entries = validate_manifest(
        manifest,
        expected_run_id,
        completed_at,
        now,
    )

    audit_files = {}

    for filename in sorted(REQUIRED_AUDIT_FILES):

        content = read_verified_input(
            root,
            run_directory / filename,
        )

        expected_hash, expected_size = entries[filename]

        require(
            len(content) == expected_size,
            f"Audit snapshot size mismatch: {filename}",
        )

        require(
            sha256_bytes(content) == expected_hash,
            f"Audit snapshot SHA256 mismatch: {filename}",
        )

        audit_files[filename] = content

    metadata = parse_json_bytes(
        audit_files["run-metadata.json"],
        "run metadata",
    )

    validate_metadata(
        metadata,
        publication,
        expected_run_id,
        completed_at,
    )

    registry_bytes = read_verified_input(
        root,
        registry_path,
    )

    require(
        sha256_bytes(registry_bytes) == registry_hash,
        "Authorization registry SHA256 mismatch",
    )

    registry = parse_json_bytes(
        registry_bytes,
        "authorization registry",
    )

    require(
        isinstance(registry, dict),
        "Authorization registry is not a JSON object",
    )

    # Detect persistent changes during validation.
    require(
        read_verified_input(root, publication_path)
        == publication_bytes,
        "Publication changed during validation",
    )

    require(
        read_verified_input(root, manifest_path)
        == manifest_bytes,
        "Manifest changed during validation",
    )

    require(
        read_verified_input(root, registry_path)
        == registry_bytes,
        "Authorization registry changed during validation",
    )

    validate_completion_age(
        completed_at,
        datetime.now(timezone.utc),
    )

    return VerifiedRun(
        run_id=expected_run_id,
        completed_at=completed_at,
        manifest_sha256=manifest_hash,
        registry_sha256=registry_hash,
        publication_bytes=publication_bytes,
        manifest_bytes=manifest_bytes,
        registry_bytes=registry_bytes,
        audit_files=MappingProxyType(audit_files),
    )
