#!/usr/bin/env python3
"""Reproducible read-only extraction of validated WP8.0 input FFUs.

For each validated profile the extractor stages all work under a temporary
directory, dumps MainOS/Data/EFIESP, extracts the MainOS tree and EFIESP FAT
contents, verifies System32/Drivers/SYSTEM/SOFTWARE and the expected OS build
from extracted registry metadata, and only then publishes the result. Failed
or stale trees are never published or reused.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_HERE = Path(__file__).resolve().parent
for _directory in (str(_HERE),):
    if _directory not in sys.path:
        sys.path.insert(0, _directory)

from fat import FATError, extract_fat  # noqa: E402
from ffu import FFUError, FFUReader, GPTInfo, GPTPartition  # noqa: E402
from input_inventory import REQUIRED_PARTITIONS, inspect_profile_input  # noqa: E402
from profiles import (  # noqa: E402
    PROFILES,
    PROFILE_BY_NAME,
    InputProfile,
    extract_os_build,
)
from registry import RegistryError, RegistryHive  # noqa: E402

_REPO_ROOT = _HERE.parent
_SCRIPTS_DIR = _REPO_ROOT / "scripts"


class ExtractionError(Exception):
    """Extraction or validation failed before publishing a tree."""


class _RawFile:
    def __init__(self, path: Path) -> None:
        self._handle = path.open("rb")

    def read(self, offset: int, size: int) -> bytes:
        self._handle.seek(offset)
        return self._handle.read(size)

    def close(self) -> None:
        self._handle.close()


def _load_tree_module():
    spec = importlib.util.spec_from_file_location(
        "wp80_scripts_tree", _SCRIPTS_DIR / "tree.py"
    )
    if spec is None or spec.loader is None:
        raise ExtractionError("cannot load scripts/tree.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _find_ci(root: Path, parts: Sequence[str]) -> Optional[Path]:
    current = root
    for part in parts:
        if not current.is_dir():
            return None
        try:
            matches = [
                entry
                for entry in current.iterdir()
                if entry.name.casefold() == part.casefold()
            ]
        except OSError:
            return None
        if not matches:
            return None
        current = sorted(matches, key=lambda entry: entry.name)[0]
    return current


def extract_main_tree(
    main_dump: Path, tree_out: Path, idx_out: Path
) -> Dict[str, Any]:
    tree_module = _load_tree_module()
    raw = _RawFile(main_dump)
    try:
        try:
            volume = tree_module.R.NTFS(raw, 0)
            files, bad, _seen = tree_module.walk(volume)
        except Exception as exc:
            raise ExtractionError(f"cannot read MainOS NTFS: {exc}") from exc
        issues: List[Tuple[str, str]] = list(bad)
        written = []
        tree_out.mkdir(parents=True, exist_ok=True)
        for ref, name in sorted(files, key=lambda item: item[1]):
            relative = name.lstrip("/")
            if not relative or ".." in Path(relative).parts:
                issues.append((name, "unsafe extracted path"))
                continue
            target = tree_out / relative
            try:
                payload = volume.file(ref)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(payload)
                written.append((ref, name))
            except Exception as exc:
                issues.append((name, repr(exc)[:200]))
        if issues:
            preview = "; ".join(f"{name}: {reason}" for name, reason in issues[:5])
            raise ExtractionError(
                f"MainOS tree extraction reported {len(issues)} issue(s): {preview}"
            )
        idx_out.write_text(
            "".join(f"{ref}\t{name}\n" for ref, name in written),
            encoding="utf-8",
        )
        return {"file_count": len(written)}
    finally:
        raw.close()


TREE_HASH_CHUNK = 1024 * 1024


def tree_integrity(tree_root: Path) -> Dict[str, Any]:
    """Return a deterministic digest over all files in an extracted tree."""
    root = Path(tree_root)
    if not root.is_dir():
        raise ExtractionError(f"extracted tree directory is missing: {root}")
    digest = hashlib.sha256()
    file_count = 0
    total_bytes = 0
    entries: List[Tuple[str, Path]] = []
    try:
        for path in root.rglob("*"):
            if path.is_symlink():
                raise ExtractionError(f"extracted tree contains a symlink: {path}")
            if path.is_file():
                entries.append((path.relative_to(root).as_posix(), path))
    except OSError as exc:
        raise ExtractionError(f"cannot walk extracted tree {root}: {exc}") from exc
    for relative, path in sorted(entries, key=lambda item: item[0]):
        file_hash = hashlib.sha256()
        size = 0
        try:
            with path.open("rb") as handle:
                while True:
                    chunk = handle.read(TREE_HASH_CHUNK)
                    if not chunk:
                        break
                    size += len(chunk)
                    file_hash.update(chunk)
        except OSError as exc:
            raise ExtractionError(
                f"cannot hash extracted file {path}: {exc}"
            ) from exc
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(str(size).encode("ascii"))
        digest.update(b"\0")
        digest.update(file_hash.hexdigest().encode("ascii"))
        digest.update(b"\n")
        file_count += 1
        total_bytes += size
    return {
        "algorithm": "sha256",
        "digest": digest.hexdigest(),
        "file_count": file_count,
        "total_bytes": total_bytes,
    }


def verify_tree_integrity(
    tree_root: Path, expected: Any
) -> Dict[str, Any]:
    """Recompute and check the tree digest recorded in an extraction sidecar."""
    if not isinstance(expected, dict):
        raise ExtractionError("tree integrity metadata is missing or malformed")
    if expected.get("algorithm") != "sha256":
        raise ExtractionError(
            f"unsupported tree integrity algorithm: {expected.get('algorithm')!r}"
        )
    recorded_digest = expected.get("digest")
    if not isinstance(recorded_digest, str) or not re.fullmatch(
        r"[0-9a-f]{64}", recorded_digest
    ):
        raise ExtractionError(
            f"tree integrity digest is missing or malformed: {recorded_digest!r}"
        )
    actual = tree_integrity(tree_root)
    if actual["digest"] != recorded_digest:
        raise ExtractionError(
            "extracted tree content changed: tree integrity digest "
            f"{actual['digest']} does not match recorded {recorded_digest}"
        )
    for field in ("file_count", "total_bytes"):
        if field in expected and expected[field] != actual[field]:
            raise ExtractionError(
                f"extracted tree {field} changed: {actual[field]} "
                f"does not match recorded {expected[field]}"
            )
    return actual


def validate_tree(tree_root: Path, profile: InputProfile) -> Dict[str, Any]:
    system32 = _find_ci(tree_root, ["windows", "system32"])
    if system32 is None or not system32.is_dir():
        raise ExtractionError(
            "extracted MainOS tree is missing Windows/System32"
        )
    drivers = _find_ci(tree_root, ["windows", "system32", "drivers"])
    if drivers is None or not drivers.is_dir():
        raise ExtractionError(
            "extracted MainOS tree is missing Windows/System32/Drivers"
        )
    config = _find_ci(tree_root, ["windows", "system32", "config"])
    if config is None or not config.is_dir():
        raise ExtractionError(
            "extracted MainOS tree is missing Windows/System32/config"
        )
    system_hive = _find_ci(
        tree_root, ["windows", "system32", "config", "system"]
    )
    software_hive = _find_ci(
        tree_root, ["windows", "system32", "config", "software"]
    )
    if system_hive is None or not system_hive.is_file():
        raise ExtractionError(
            "extracted MainOS tree is missing SYSTEM registry hive"
        )
    if software_hive is None or not software_hive.is_file():
        raise ExtractionError(
            "extracted MainOS tree is missing SOFTWARE registry hive"
        )
    try:
        RegistryHive(system_hive)
    except RegistryError as exc:
        raise ExtractionError(f"SYSTEM registry hive is unreadable: {exc}") from exc
    try:
        RegistryHive(software_hive)
    except RegistryError as exc:
        raise ExtractionError(
            f"SOFTWARE registry hive is unreadable: {exc}"
        ) from exc
    build = extract_os_build(system_hive)
    match, message = profile.matches_build(build["build_tuple"])
    if not match:
        raise ExtractionError(
            f"OS build verification failed for profile {profile.name}: {message}"
        )
    driver_files = sorted(
        str(path.relative_to(tree_root))
        for path in drivers.rglob("*")
        if path.is_file() and path.name.casefold().endswith(".sys")
    )
    return {
        "build_observed": build["build"],
        "build_expected": profile.expected_build_text,
        "build_message": message,
        "build_metadata": build,
        "system_hive_bytes": system_hive.stat().st_size,
        "software_hive_bytes": software_hive.stat().st_size,
        "driver_sys_count": len(driver_files),
    }


def _read_json(path: Path) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _existing_extraction_ok(
    work_dir: Path, profile: InputProfile, input_sha256: str
) -> Tuple[bool, Optional[Dict[str, Any]], str]:
    tree_path = work_dir / profile.output_tree
    sidecar = work_dir / f"{profile.output_tree}.wp80-extract.json"
    if not tree_path.exists() and not sidecar.exists():
        return False, None, ""
    if not sidecar.exists() or not tree_path.is_dir():
        return False, None, "existing extraction has no complete sidecar/tree"
    metadata = _read_json(sidecar)
    if metadata is None:
        return False, None, "existing extraction sidecar is not valid JSON"
    if metadata.get("status") != "complete":
        return False, None, "existing extraction sidecar is not complete"
    input_info = metadata.get("input", {})
    if input_info.get("sha256") != input_sha256:
        return False, None, "existing extraction belongs to a different input hash"
    try:
        validation = validate_tree(tree_path, profile)
    except ExtractionError as exc:
        return False, None, f"existing extraction validation failed: {exc}"
    tree_meta = metadata.get("tree", {})
    try:
        verify_tree_integrity(
            tree_path, tree_meta.get("integrity") if isinstance(tree_meta, dict) else None
        )
    except ExtractionError as exc:
        return False, None, f"existing extraction tree integrity check failed: {exc}"
    expected_build = metadata.get("build", {}).get("observed")
    if expected_build and validation["build_observed"] != expected_build:
        return False, None, "existing extraction build changed"
    idx_path = work_dir / f"{profile.output_tree}.idx"
    if not idx_path.is_file():
        return False, None, "existing extraction is missing its index file"
    dumps = work_dir / "dumps" / profile.name
    efiesp = work_dir / "efiesp" / profile.name
    if not dumps.is_dir() or not efiesp.is_dir():
        return False, None, "existing extraction is missing partition/EFIESP outputs"
    return True, metadata, ""


def _remove_existing_targets(
    work_dir: Path, profile: InputProfile
) -> None:
    targets = [
        work_dir / profile.output_tree,
        work_dir / f"{profile.output_tree}.idx",
        work_dir / f"{profile.output_tree}.wp80-extract.json",
        work_dir / "dumps" / profile.name,
        work_dir / "efiesp" / profile.name,
    ]
    for target in targets:
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target)
        elif target.exists() or target.is_symlink():
            target.unlink()


def extract_profile(
    profile: InputProfile,
    inputs_dir: Path,
    work_dir: Path,
    force: bool = False,
) -> Dict[str, Any]:
    info = inspect_profile_input(profile, inputs_dir)
    entry: Dict[str, Any] = {
        "profile": profile.name,
        "filename": profile.filename,
        "output_tree": profile.output_tree,
        "required": profile.required,
        "input_status": info["status"],
        "status": "failed",
        "error": None,
        "sidecar": None,
        "build": None,
        "sha256": info.get("sha256"),
        "sha1": info.get("sha1"),
        "size": info.get("size"),
    }
    if info["status"] == "missing":
        entry["status"] = "missing"
        entry["error"] = "; ".join(info["errors"])
        return entry
    if info["status"] not in ("verified", "ready"):
        entry["status"] = "rejected"
        entry["error"] = "; ".join(info["errors"]) or info["status"]
        return entry

    input_path = inputs_dir / profile.filename
    tree_path = work_dir / profile.output_tree
    sidecar_path = work_dir / f"{profile.output_tree}.wp80-extract.json"

    existing_ok, existing_meta, reason = _existing_extraction_ok(
        work_dir, profile, info["sha256"]
    )
    if existing_ok and not force:
        entry["status"] = "already-extracted"
        entry["sidecar"] = str(sidecar_path)
        if existing_meta:
            entry["build"] = existing_meta.get("build", {}).get("observed")
        return entry
    if (tree_path.exists() or sidecar_path.exists()) and not existing_ok and not force:
        entry["status"] = "stale"
        entry["error"] = (
            f"{reason} at {tree_path}; refusing to replace without --force"
        )
        return entry

    stage_root = work_dir / (
        f".staging-{profile.name}-{uuid.uuid4().hex[:10]}"
    )
    stage_tree = stage_root / profile.output_tree
    stage_idx = stage_root / f"{profile.output_tree}.idx"
    stage_dumps = stage_root / "dumps"
    stage_efiesp = stage_root / "efiesp"
    stage_sidecar = stage_root / "sidecar.json"
    moved_targets: List[Path] = []
    try:
        work_dir.mkdir(parents=True, exist_ok=True)
        stage_root.mkdir(parents=True, exist_ok=False)
        with FFUReader(
            input_path, disk_size=profile.expected_disk_size_bytes
        ) as reader:
            gpt = reader.read_gpt()
            by_name = {part.name.casefold(): part for part in gpt.partitions}
            partitions: Dict[str, GPTPartition] = {}
            for name in REQUIRED_PARTITIONS:
                part = by_name.get(name.casefold())
                if part is None:
                    raise ExtractionError(
                        f"required partition {name} is missing from GPT"
                    )
                partitions[name] = part
            for name in ("MainOS", "Data", "EFIESP"):
                suffix = "fat" if name == "EFIESP" else "ntfs"
                reader.dump_partition(
                    partitions[name], stage_dumps / f"{name}.{suffix}"
                )
            efiesp_bytes = reader.extract_partition_bytes(partitions["EFIESP"])

        efiesp_files = extract_fat(efiesp_bytes, stage_efiesp)
        tree_stats = extract_main_tree(
            stage_dumps / "MainOS.ntfs", stage_tree, stage_idx
        )
        validation = validate_tree(stage_tree, profile)
        integrity = tree_integrity(stage_tree)
        if integrity["file_count"] != tree_stats["file_count"]:
            raise ExtractionError(
                "extracted tree file count changed after extraction: "
                f"{integrity['file_count']} != {tree_stats['file_count']}"
            )

        metadata = {
            "schema": 1,
            "tool": "wp80/extract_inputs.py",
            "profile": profile.name,
            "status": "complete",
            "input": {
                "filename": profile.filename,
                "size": info["size"],
                "sha1": info["sha1"],
                "sha256": info["sha256"],
                "expected_sha1": info["expected_sha1"],
                "hash_matches": info["hash_matches"],
                "purpose": profile.purpose,
                "required": profile.required,
            },
            "ffu": info["ffu"],
            "gpt": info["gpt"],
            "partitions": {
                name: partitions[name].as_dict()
                for name in REQUIRED_PARTITIONS
            },
            "build": {
                "observed": validation["build_observed"],
                "expected": validation["build_expected"],
                "verified": True,
                "message": validation["build_message"],
                "metadata": validation["build_metadata"],
            },
            "tree": {
                "path": profile.output_tree,
                "idx": f"{profile.output_tree}.idx",
                "file_count": tree_stats["file_count"],
                "driver_sys_count": validation["driver_sys_count"],
                "system_hive_bytes": validation["system_hive_bytes"],
                "software_hive_bytes": validation["software_hive_bytes"],
                "integrity": integrity,
            },
            "dumps": {
                "MainOS": f"dumps/{profile.name}/MainOS.ntfs",
                "Data": f"dumps/{profile.name}/Data.ntfs",
                "EFIESP": f"dumps/{profile.name}/EFIESP.fat",
            },
            "efiesp": {
                "path": f"efiesp/{profile.name}",
                "file_count": len(efiesp_files),
                "files": efiesp_files,
            },
            "warnings": list(info.get("warnings", [])),
        }
        stage_sidecar.write_text(
            json.dumps(metadata, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        if tree_path.exists() or sidecar_path.exists():
            _remove_existing_targets(work_dir, profile)
        (work_dir / "dumps").mkdir(parents=True, exist_ok=True)
        (work_dir / "efiesp").mkdir(parents=True, exist_ok=True)
        publish_map = [
            (stage_tree, work_dir / profile.output_tree),
            (stage_idx, work_dir / f"{profile.output_tree}.idx"),
            (stage_dumps, work_dir / "dumps" / profile.name),
            (stage_efiesp, work_dir / "efiesp" / profile.name),
            (stage_sidecar, sidecar_path),
        ]
        for source, target in publish_map:
            if target.exists() or target.is_symlink():
                raise ExtractionError(f"publish target exists: {target}")
            shutil.move(str(source), str(target))
            moved_targets.append(target)
        entry["status"] = "complete"
        entry["sidecar"] = str(sidecar_path)
        entry["build"] = validation["build_observed"]
        return entry
    except (ExtractionError, FFUError, FATError, OSError) as exc:
        # If a publish failed halfway, remove newly moved partial targets.
        for target in reversed(moved_targets):
            try:
                if target.is_dir() and not target.is_symlink():
                    shutil.rmtree(target)
                elif target.exists():
                    target.unlink()
            except OSError:
                pass
        entry["status"] = "failed"
        entry["error"] = str(exc)
        return entry
    finally:
        if stage_root.exists():
            shutil.rmtree(stage_root, ignore_errors=True)


def _write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    temporary.replace(path)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Extract and validate WP8.0 MainOS trees from FFUs."
    )
    parser.add_argument(
        "--inputs", default="work-wp80/inputs", help="input FFU directory"
    )
    parser.add_argument(
        "--work", default="work-wp80", help="work/output directory"
    )
    parser.add_argument(
        "--reports", default="work-wp80/reports", help="report directory"
    )
    parser.add_argument(
        "--only",
        default=None,
        help="comma-separated profile names to process (default: all)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="replace a stale/mismatched existing extraction after successful staging",
    )
    args = parser.parse_args(argv)

    if args.only:
        names = [name.strip() for name in args.only.split(",") if name.strip()]
        unknown = [name for name in names if name not in PROFILE_BY_NAME]
        if unknown or not names:
            parser.error(f"unknown profile(s): {', '.join(unknown) or '<empty>'}")
        selected = [PROFILE_BY_NAME[name] for name in names]
    else:
        selected = list(PROFILES)

    inputs_dir = Path(args.inputs)
    work_dir = Path(args.work)
    reports_dir = Path(args.reports)
    entries = [
        extract_profile(profile, inputs_dir, work_dir, force=args.force)
        for profile in selected
    ]
    missing_required = [
        entry["profile"]
        for entry in entries
        if entry["status"] == "missing" and entry["required"]
    ]
    missing_optional = [
        entry["profile"]
        for entry in entries
        if entry["status"] == "missing" and not entry["required"]
    ]
    failed = [
        entry["profile"]
        for entry in entries
        if entry["status"] in ("failed", "rejected", "stale")
    ]
    summary = {
        "complete": sum(1 for entry in entries if entry["status"] == "complete"),
        "already_extracted": sum(
            1 for entry in entries if entry["status"] == "already-extracted"
        ),
        "missing": len(missing_required) + len(missing_optional),
        "failed": len(failed),
    }
    report = {
        "schema": 1,
        "tool": "wp80/extract_inputs.py",
        "inputs_dir": str(inputs_dir),
        "work_dir": str(work_dir),
        "profiles": entries,
        "missing_required": missing_required,
        "missing_optional": missing_optional,
        "failed": failed,
        "summary": summary,
    }
    report_path = reports_dir / "extractions.json"
    try:
        _write_json(report_path, report)
    except OSError as exc:
        print(f"cannot write extraction manifest {report_path}: {exc}", file=sys.stderr)
        return 2
    for entry in entries:
        line = f"{entry['profile']}: {entry['status']}"
        if entry.get("build"):
            line += f" build={entry['build']}"
        if entry.get("error"):
            line += f": {entry['error']}"
        print(line)
    print(f"manifest: {report_path}")
    return 0 if not missing_required and not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
