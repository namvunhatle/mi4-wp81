#!/usr/bin/env python3
"""Collect offline compatibility evidence from three extracted MainOS trees.

This tool never declares a bootable image. It records build IDs, ownership
hash evidence, kernel-vs-full import control, SYSTEM hive boot dependencies,
KMDF/framework evidence and catalog coverage hash evidence for review.
Signature trust verification and real hardware behavior remain explicit
unknowns.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from acpi import ACPIError, compare_acpi_blobs  # noqa: E402
from bootdeps import BootDepsError, compare_system_hives  # noqa: E402
from control import analyze_control  # noqa: E402
from framework import (  # noqa: E402
    FrameworkError,
    analyze_kmdf,
    catalog_coverage,
)
from ownership import (  # noqa: E402
    OwnershipError,
    comparable_driver_evidence,
    scan_binaries,
)
from profiles import extract_os_build  # noqa: E402
from registry import RegistryError  # noqa: E402


class EvidenceError(Exception):
    pass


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


def _require_tree(root_arg: str, role: str) -> Path:
    root = Path(root_arg)
    if not root.exists():
        raise EvidenceError(f"{role} input directory does not exist: {root_arg}")
    if not root.is_dir():
        raise EvidenceError(f"{role} input is not a directory: {root_arg}")
    if _find_ci(root, ["windows", "system32"]) is None:
        raise EvidenceError(
            f"{role} input has no Windows/System32 directory: {root_arg}"
        )
    return root


def _system_hive(root: Path, role: str) -> Path:
    system_hive = _find_ci(
        root, ["windows", "system32", "config", "system"]
    )
    if system_hive is None or not system_hive.is_file():
        raise EvidenceError(f"{role} tree is missing Windows/System32/config/system")
    return system_hive


def _software_build(root: Path) -> Dict[str, Any]:
    software = _find_ci(
        root, ["windows", "system32", "config", "software"]
    )
    if software is None or not software.is_file():
        return {
            "build": None,
            "build_tuple": None,
            "registry_key_found": False,
            "error": "SOFTWARE registry hive is missing",
        }
    return extract_os_build(software)


def build_evidence(
    mi4_arg: str,
    wp81_arg: str,
    wp80_arg: str,
    *,
    acpi_left: Optional[str] = None,
    acpi_right: Optional[str] = None,
) -> Dict[str, Any]:
    roots = {
        "mi4": _require_tree(mi4_arg, "mi4"),
        "wp81": _require_tree(wp81_arg, "wp81"),
        "wp80": _require_tree(wp80_arg, "wp80"),
    }
    builds = {key: _software_build(root) for key, root in roots.items()}
    scans = {key: scan_binaries(root) for key, root in roots.items()}
    ownership = {
        "scans": scans,
        "mi4_vs_wp81": comparable_driver_evidence(scans["mi4"], scans["wp81"]),
        "mi4_vs_wp80": comparable_driver_evidence(scans["mi4"], scans["wp80"]),
        "signature_verification": "not-performed",
    }
    control = analyze_control(roots["mi4"], roots["wp81"], roots["wp80"])
    system = compare_system_hives(
        _system_hive(roots["mi4"], "mi4"),
        _system_hive(roots["wp81"], "wp81"),
        _system_hive(roots["wp80"], "wp80"),
    )
    framework = analyze_kmdf(roots["mi4"], roots["wp81"], roots["wp80"])
    catalogs = catalog_coverage(roots["mi4"], roots["wp81"], roots["wp80"])
    if acpi_left or acpi_right:
        if not (acpi_left and acpi_right):
            raise EvidenceError(
                "--acpi-left and --acpi-right must be supplied together"
            )
        try:
            acpi = compare_acpi_blobs(
                Path(acpi_left).read_bytes(), Path(acpi_right).read_bytes()
            )
            acpi["status"] = "compared"
        except OSError as exc:
            raise EvidenceError(f"cannot read ACPI blob: {exc}") from exc
        except ACPIError as exc:
            raise EvidenceError(f"cannot parse ACPI blob: {exc}") from exc
    else:
        acpi = {
            "status": "not-provided",
            "note": "supply --acpi-left/--acpi-right after extracting donor ACPI blobs; location is not assumed",
            "limits": [],
        }
    return {
        "schema": 1,
        "tool": "wp80/evidence_report.py",
        "inputs": {
            "mi4": str(mi4_arg),
            "wp81": str(wp81_arg),
            "wp80": str(wp80_arg),
        },
        "builds": builds,
        "ownership": ownership,
        "control": control,
        "system": system,
        "framework": framework,
        "catalog_coverage": catalogs,
        "acpi": acpi,
        "signature_verification": "not-performed",
        "global_limits": [
            "hash matches in catalogs are not signature or trust verification",
            "imports-ok and registry evidence cannot establish hardware bootability",
            "ACPI blob location in an FFU is not assumed; provide blobs explicitly",
        ],
    }


def _write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    temporary.replace(path)


def format_summary(result: Dict[str, Any]) -> str:
    lines = []
    for key in ("mi4", "wp81", "wp80"):
        build = result["builds"][key].get("build") or "unknown"
        lines.append(f"{key}: build={build}")
    control = result["control"]["summary"]
    lines.append(
        "control: drivers={driver_count} full_imports_ok={full_imports_ok} "
        "kernel_imports_ok={kernel_imports_ok} differences={difference_count}".format(
            **control
        )
    )
    ownership = result["ownership"]
    for donor in ("mi4_vs_wp81", "mi4_vs_wp80"):
        info = ownership[donor]
        lines.append(f"ownership {donor}: drivers={info['driver_count']}")
    system = result["system"]
    for donor in ("wp81", "wp80"):
        compared = system["comparisons"][donor]
        lines.append(
            f"system {donor}: services_only_mi4={len(compared['services_only_in_mi4'])} "
            f"services_only_donor={len(compared['services_only_in_donor'])} "
            f"changed={len(compared['service_differences'])} "
            f"device_ids_only_mi4={len(compared['device_ids_only_in_mi4'])}"
        )
    framework = result["framework"]
    lines.append(
        "framework: wp81={} wp80={}".format(
            framework["available_versions"]["wp81"] or "unknown",
            framework["available_versions"]["wp80"] or "unknown",
        )
    )
    lines.append(
        "catalog coverage: hash evidence only; signature verification not performed"
    )
    lines.append(f"acpi: {result['acpi'].get('status')}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Collect offline WP8.0 compatibility evidence from extracted trees."
    )
    parser.add_argument("--mi4", required=True, help="extracted Mi 4 MainOS tree")
    parser.add_argument("--wp81", required=True, help="extracted WP8.1 MainOS tree")
    parser.add_argument("--wp80", required=True, help="extracted WP8.0 MainOS tree")
    parser.add_argument(
        "--out",
        default="work-wp80/reports/evidence.json",
        help="evidence JSON output path",
    )
    parser.add_argument("--acpi-left", default=None, help="optional left ACPI blob")
    parser.add_argument("--acpi-right", default=None, help="optional right ACPI blob")
    args = parser.parse_args(argv)
    try:
        result = build_evidence(
            args.mi4,
            args.wp81,
            args.wp80,
            acpi_left=args.acpi_left,
            acpi_right=args.acpi_right,
        )
        _write_json(Path(args.out), result)
    except (
        EvidenceError,
        OwnershipError,
        BootDepsError,
        FrameworkError,
        RegistryError,
        OSError,
    ) as exc:
        print(f"{parser.prog}: error: {exc}", file=sys.stderr)
        return 2
    print(format_summary(result))
    print(f"manifest: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
