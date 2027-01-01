#!/usr/bin/env python3
"""Byte-for-byte battery provisioning guard for the WP8.0 port.

Uses the battery file names from the WP8.1 reference build. Required Mi 4
provisioning files must exist in the source and match the target byte for
byte; donor-specific related files may not remain in the target unless they
also match a Mi 4 source file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

REQUIRED_BATTERY_FILES = (
    "BATTERY.PROVISION",
    "batt_soc100_950mA.efi",
)
RELATED_BATTERY_FILES = (
    "battery.json",
    "PmicBattChg.cfg",
    "UefiChargerConf.bin",
)


class ProvisioningError(Exception):
    pass


def _find_file_ci(directory: Path, name: str) -> Optional[Path]:
    if not directory.is_dir():
        return None
    try:
        entries = sorted(directory.iterdir(), key=lambda entry: entry.name.casefold())
    except OSError:
        return None
    for entry in entries:
        if entry.name.casefold() == name.casefold() and entry.is_file():
            return entry
    return None


def _file_info(path: Optional[Path]) -> Dict[str, Any]:
    if path is None:
        return {"present": False, "size": None, "sha256": None}
    data = path.read_bytes()
    return {
        "present": True,
        "name": path.name,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": data,
    }


def compare_provisioning(
    mi4_efiesp_dir: str | Path,
    target_efiesp_dir: str | Path,
    donor_efiesp_dir: Optional[str | Path] = None,
) -> Dict[str, Any]:
    mi4_dir = Path(mi4_efiesp_dir)
    target_dir = Path(target_efiesp_dir)
    donor_dir = Path(donor_efiesp_dir) if donor_efiesp_dir is not None else None
    if not mi4_dir.is_dir():
        raise ProvisioningError(f"Mi 4 EFIESP directory does not exist: {mi4_dir}")
    if not target_dir.is_dir():
        raise ProvisioningError(f"target EFIESP directory does not exist: {target_dir}")
    issues: List[str] = []
    files: List[Dict[str, Any]] = []

    for name in REQUIRED_BATTERY_FILES:
        source_path = _find_file_ci(mi4_dir, name)
        target_path = _find_file_ci(target_dir, name)
        source = _file_info(source_path)
        target = _file_info(target_path)
        donor = _file_info(_find_file_ci(donor_dir, name)) if donor_dir else None
        status = "ok"
        if not source["present"]:
            status = "missing-source"
            issues.append(f"required Mi 4 battery file missing in source: {name}")
        elif not target["present"]:
            status = "missing-target"
            issues.append(f"required battery file missing in target: {name}")
        elif source["bytes"] != target["bytes"]:
            status = "byte-mismatch"
            issues.append(f"battery file does not match Mi 4 source byte-for-byte: {name}")
        entry = {
            "name": name,
            "required": True,
            "status": status,
            "source": {k: v for k, v in source.items() if k != "bytes"},
            "target": {k: v for k, v in target.items() if k != "bytes"},
        }
        if donor is not None:
            entry["donor"] = {k: v for k, v in donor.items() if k != "bytes"}
            entry["source_differs_from_donor"] = (
                source["present"] and donor["present"] and source["bytes"] != donor["bytes"]
            )
        files.append(entry)

    for name in RELATED_BATTERY_FILES:
        source_path = _find_file_ci(mi4_dir, name)
        target_path = _find_file_ci(target_dir, name)
        if target_path is None:
            continue
        source = _file_info(source_path)
        target = _file_info(target_path)
        ok = bool(source["present"] and source["bytes"] == target["bytes"])
        entry = {
            "name": name,
            "required": False,
            "status": "ok" if ok else "unexpected-donor-file",
            "source": {k: v for k, v in source.items() if k != "bytes"},
            "target": {k: v for k, v in target.items() if k != "bytes"},
        }
        if donor_dir:
            donor = _file_info(_find_file_ci(donor_dir, name))
            entry["donor"] = {k: v for k, v in donor.items() if k != "bytes"}
        if not ok:
            issues.append(
                f"related battery file remains in target without matching Mi 4 source: {name}"
            )
        files.append(entry)

    return {
        "ok": not issues,
        "issues": issues,
        "mi4_efiesp_dir": str(mi4_dir),
        "target_efiesp_dir": str(target_dir),
        "donor_efiesp_dir": str(donor_dir) if donor_dir else None,
        "files": files,
        "limits": [
            "compares extracted EFIESP files only; does not inspect a flash image",
        ],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify target EFIESP battery provisioning matches Mi 4 bytes."
    )
    parser.add_argument("--mi4-efiesp", required=True)
    parser.add_argument("--target-efiesp", required=True)
    parser.add_argument("--donor-efiesp", default=None)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    try:
        result = compare_provisioning(
            args.mi4_efiesp,
            args.target_efiesp,
            args.donor_efiesp,
        )
        if args.out:
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(
                json.dumps(result, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
    except (ProvisioningError, OSError) as exc:
        print(f"{parser.prog}: error: {exc}", file=sys.stderr)
        return 2
    if result["ok"]:
        print("battery provisioning matches Mi 4 source")
        return 0
    print("battery provisioning check failed:")
    for issue in result["issues"]:
        print(f"  - {issue}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
