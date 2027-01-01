#!/usr/bin/env python3
"""Inventory WP8.0 workflow inputs without extracting them.

Checks each profile input independently, records file size and SHA-256 (plus
SHA-1 for the pinned reference checks), validates the FFU and GPT geometry,
and writes a local JSON manifest. Missing, truncated, mistyped or
hash-mismatched inputs are reported individually and never auto-substituted.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from ffu import FFUError, FFUReader  # noqa: E402
from profiles import (  # noqa: E402
    PROFILES,
    InputProfile,
    file_hashes,
)

REQUIRED_PARTITIONS = ("MainOS", "Data", "EFIESP")
MANIFEST_HINT_KEYS = (
    "OSVersion",
    "PlatformId",
    "BuildNumber",
    "Build",
    "Locale",
    "ImageType",
)


def _write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    temporary.replace(path)


def inspect_profile_input(
    profile: InputProfile, inputs_dir: Path
) -> Dict[str, Any]:
    path = inputs_dir / profile.filename
    record: Dict[str, Any] = {
        "profile": profile.name,
        "filename": profile.filename,
        "purpose": profile.purpose,
        "required": profile.required,
        "output_tree": profile.output_tree,
        "present": False,
        "status": "missing",
        "path": str(path),
        "size": None,
        "sha1": None,
        "sha256": None,
        "expected_sha1": profile.expected_sha1,
        "hash_matches": None,
        "expected_build": profile.expected_build_text,
        "provenance_note": profile.provenance_note,
        "errors": [],
        "warnings": [],
        "ffu": None,
        "gpt": None,
        "partitions": {},
        "required_partitions": list(REQUIRED_PARTITIONS),
        "missing_partitions": [],
    }
    if not path.exists():
        record["errors"].append(f"missing input file: {profile.filename}")
        return record
    if not path.is_file():
        record["present"] = True
        record["status"] = "not-a-file"
        record["errors"].append(f"input is not a regular file: {path}")
        return record

    record["present"] = True
    try:
        size, sha1, sha256 = file_hashes(path)
    except OSError as exc:
        record["status"] = "unreadable"
        record["errors"].append(str(exc))
        return record
    record["size"] = size
    record["sha1"] = sha1
    record["sha256"] = sha256
    record["hash_matches"] = (
        None if profile.expected_sha1 is None else sha1 == profile.expected_sha1
    )
    if profile.expected_sha1 is not None and not record["hash_matches"]:
        record["status"] = "hash-mismatch"
        record["errors"].append(
            f"SHA-1 mismatch: expected {profile.expected_sha1}, got {sha1}"
        )
        return record

    try:
        with FFUReader(
            path, disk_size=profile.expected_disk_size_bytes
        ) as reader:
            record["ffu"] = {
                "header": reader.header,
                "image_header": reader.image_header,
                "version": reader.security,
                "manifest_hint": {
                    key: reader.manifest_fields[key]
                    for key in MANIFEST_HINT_KEYS
                    if key in reader.manifest_fields
                },
                "manifest_length": len(reader.manifest_bytes),
                "data_offset": reader.data_offset,
                "file_size": reader.file_size,
                "disk_size_bytes": reader.disk_size_bytes,
                "manifest_disk_size_bytes": reader.manifest_disk_size,
                "disk_capacity_source": reader.disk_capacity_source,
                "overlapping_writes": reader.overlapping_writes,
            }
            try:
                gpt = reader.read_gpt()
            except FFUError as exc:
                record["status"] = "invalid-gpt"
                record["errors"].append(str(exc))
                return record
            record["gpt"] = gpt.as_dict()
            by_name = {part.name.casefold(): part for part in gpt.partitions}
            for name in REQUIRED_PARTITIONS:
                part = by_name.get(name.casefold())
                if part is None:
                    record["missing_partitions"].append(name)
                else:
                    record["partitions"][name] = part.as_dict()
            if gpt.overlap_issues:
                record["warnings"].append(
                    "overlapping GPT partitions: "
                    + ", ".join(
                        f"{left}/{right}" for left, right in gpt.overlap_issues
                    )
                )
            if not gpt.backup_present:
                record["warnings"].append("backup GPT header is absent")
            elif not gpt.backup_consistent:
                record["warnings"].append("backup GPT does not match primary GPT")
            if record["missing_partitions"]:
                record["status"] = "missing-partitions"
                record["errors"].append(
                    "missing required GPT partitions: "
                    + ", ".join(record["missing_partitions"])
                )
                return record
    except FFUError as exc:
        record["status"] = "invalid-ffu"
        record["errors"].append(str(exc))
        return record

    record["status"] = "verified" if profile.expected_sha1 else "ready"
    if profile.expected_sha1 is None and profile.provenance_note:
        record["warnings"].append(profile.provenance_note)
    return record


def build_inventory(
    inputs_dir: Path, profiles: Sequence[InputProfile] = PROFILES
) -> Dict[str, Any]:
    entries = [inspect_profile_input(profile, inputs_dir) for profile in profiles]
    missing = [entry["profile"] for entry in entries if entry["status"] == "missing"]
    failed = [
        entry["profile"]
        for entry in entries
        if entry["status"]
        not in ("verified", "ready", "missing")
    ]
    optional_missing = [
        entry["profile"]
        for entry in entries
        if entry["status"] == "missing" and not entry["required"]
    ]
    return {
        "schema": 1,
        "tool": "wp80/input_inventory.py",
        "inputs_dir": str(inputs_dir),
        "profiles": entries,
        "missing": missing,
        "optional_missing": optional_missing,
        "failed": failed,
        "summary": {
            "verified": sum(1 for entry in entries if entry["status"] == "verified"),
            "ready": sum(1 for entry in entries if entry["status"] == "ready"),
            "missing": len(missing),
            "failed": len(failed),
        },
    }


def format_inventory_summary(manifest: Dict[str, Any]) -> str:
    lines: List[str] = []
    for entry in manifest["profiles"]:
        name = entry["profile"]
        if entry["status"] == "missing":
            weight = "required" if entry["required"] else "optional"
            lines.append(
                f"{name}: MISSING {entry['filename']} ({weight})"
            )
        elif entry["status"] in ("verified", "ready"):
            parts = entry["partitions"]
            geometry = ", ".join(
                f"{part}={parts[part]['first_lba']}..{parts[part]['last_lba']}"
                for part in REQUIRED_PARTITIONS
                if part in parts
            )
            lines.append(
                f"{name}: {entry['status'].upper()} {entry['filename']} "
                f"size={entry['size']} sha256={entry['sha256']} "
                f"sha1={entry['sha1']} partitions=[{geometry}]"
            )
        else:
            lines.append(
                f"{name}: {entry['status'].upper()} {entry['filename']}: "
                + "; ".join(entry["errors"])
            )
        for warning in entry.get("warnings", []):
            lines.append(f"  warning: {warning}")
    summary = manifest["summary"]
    lines.append(
        "summary: verified={verified} ready={ready} missing={missing} failed={failed}".format(
            **summary
        )
    )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check and report WP8.0 input FFU inventories."
    )
    parser.add_argument(
        "--inputs", default="work-wp80/inputs", help="input FFU directory"
    )
    parser.add_argument(
        "--reports", default="work-wp80/reports", help="local report directory"
    )
    parser.add_argument(
        "--manifest",
        default=None,
        help="manifest path (default: <reports>/inputs.json)",
    )
    args = parser.parse_args(argv)
    inputs_dir = Path(args.inputs)
    reports_dir = Path(args.reports)
    manifest_path = (
        Path(args.manifest) if args.manifest else reports_dir / "inputs.json"
    )

    if not inputs_dir.is_dir():
        print(
            f"input directory does not exist: {inputs_dir}",
            file=sys.stderr,
        )
    manifest = build_inventory(inputs_dir)
    try:
        _write_json(manifest_path, manifest)
    except OSError as exc:
        print(f"cannot write manifest {manifest_path}: {exc}", file=sys.stderr)
        return 2
    print(format_inventory_summary(manifest))
    print(f"manifest: {manifest_path}")

    required_profiles = [
        entry
        for entry in manifest["profiles"]
        if entry["required"]
    ]
    all_required_ok = all(
        entry["status"] in ("verified", "ready") for entry in required_profiles
    )
    return 0 if all_required_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
