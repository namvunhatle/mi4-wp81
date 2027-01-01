"""Separate kernel-only import checking from the full analyzer result.

The broader analyzer resolves every imported module (drivers, vendor DLLs,
framework DLLs). This module reuses that resolver with an import filter for
kernel providers so the WP8.1 control can be reconciled without changing or
suppressing analyzer findings.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Set

import compare_drivers
from compare_drivers import OSTree
from pe import PEError, parse_pe

KERNEL_PROVIDERS = {
    "ntoskrnl.exe",
    "ntkrnlmp.exe",
    "ntkrnlpa.exe",
    "hal.dll",
}


def _module_name(module: str) -> str:
    return module.replace("\\", "/").split("/")[-1].strip().casefold()


def _kernel_filter(imports):
    return [
        item
        for item in imports
        if _module_name(item.module) in KERNEL_PROVIDERS
    ]


def analyze_control(mi4_root: str | Path, wp81_root: str | Path, wp80_root: str | Path) -> Dict[str, Any]:
    mi4 = OSTree(str(mi4_root), "mi4")
    wp81 = OSTree(str(wp81_root), "wp81")
    wp80 = OSTree(str(wp80_root), "wp80")
    rows: List[Dict[str, Any]] = []
    differences: List[Dict[str, Any]] = []

    for relative, path in compare_drivers.inventory_drivers(mi4):
        full = compare_drivers.analyze_driver(relative, path, wp81, wp80)
        row: Dict[str, Any] = {
            "driver": relative,
            "full_status": full["status"],
            "full_missing_wp81": full["missing_wp81"],
            "full_missing_wp80": full["missing_wp80"],
            "full_notes": full["notes"],
            "kernel_status": "unreadable",
            "kernel_missing_wp81": "unknown",
            "kernel_missing_wp80": "unknown",
            "kernel_notes": "",
            "kernel_import_count": 0,
        }
        try:
            image = parse_pe(path.read_bytes(), relative)
        except (OSError, PEError):
            row["kernel_notes"] = "driver unreadable; matches full analyzer unreadable row"
            rows.append(row)
            continue
        kernel_imports = _kernel_filter(image.imports)
        row["kernel_import_count"] = len(kernel_imports)
        filtered = SimpleNamespace(imports=kernel_imports)
        result81 = compare_drivers.inspect_imports(wp81, filtered)
        result80 = compare_drivers.inspect_imports(wp80, filtered)
        notes: List[str] = []
        for tag, result in (("wp81", result81), ("wp80", result80)):
            for reason in result.unknown:
                notes.append(f"{tag}: {reason}")
            for detail in result.details:
                notes.append(f"{tag}: {detail}")
        row["kernel_missing_wp81"] = (
            "unknown"
            if result81.outcome == "unknown"
            else ";".join(result81.missing)
        )
        row["kernel_missing_wp80"] = (
            "unknown"
            if result80.outcome == "unknown"
            else ";".join(result80.missing)
        )
        if result81.outcome == "unknown" or result80.outcome == "unknown":
            row["kernel_status"] = "unknown"
        elif result81.outcome == "missing" or result80.outcome == "missing":
            row["kernel_status"] = "missing-imports"
        else:
            row["kernel_status"] = "imports-ok"
        row["kernel_notes"] = "; ".join(notes)
        rows.append(row)
        if (
            row["full_status"] != row["kernel_status"]
            or row["full_missing_wp81"] != row["kernel_missing_wp81"]
            or row["full_missing_wp80"] != row["kernel_missing_wp80"]
        ):
            differences.append(
                {
                    "driver": relative,
                    "full_status": row["full_status"],
                    "kernel_status": row["kernel_status"],
                    "full_missing_wp81": row["full_missing_wp81"],
                    "kernel_missing_wp81": row["kernel_missing_wp81"],
                    "full_missing_wp80": row["full_missing_wp80"],
                    "kernel_missing_wp80": row["kernel_missing_wp80"],
                    "reason": _difference_reason(row),
                }
            )

    def count(field: str, value: str) -> int:
        return sum(1 for item in rows if item[field] == value)

    summary = {
        "driver_count": len(rows),
        "full_imports_ok": count("full_status", "imports-ok"),
        "full_missing_imports": count("full_status", "missing-imports"),
        "full_unknown": count("full_status", "unknown"),
        "full_unreadable": count("full_status", "unreadable"),
        "kernel_imports_ok": count("kernel_status", "imports-ok"),
        "kernel_missing_imports": count("kernel_status", "missing-imports"),
        "kernel_unknown": count("kernel_status", "unknown"),
        "kernel_unreadable": count("kernel_status", "unreadable"),
        "difference_count": len(differences),
    }
    return {
        "provider_scope": sorted(KERNEL_PROVIDERS),
        "summary": summary,
        "differences": differences,
        "rows": rows,
        "limits": [
            "imports-ok is only a static import check and cannot establish bootability",
            "no expected driver counts or specific driver exceptions are hard-coded",
            "full analyzer rows additionally check non-kernel providers/frameworks",
        ],
    }


def _difference_reason(row: Dict[str, Any]) -> str:
    full_status = row["full_status"]
    kernel_status = row["kernel_status"]
    if kernel_status == "imports-ok" and full_status == "unknown":
        return "non-kernel provider or framework unverified/missing in full check"
    if kernel_status == "imports-ok" and full_status == "missing-imports":
        return "only non-kernel imports are missing"
    if kernel_status == "missing-imports" and full_status == "missing-imports":
        return "kernel and full missing sets differ"
    if kernel_status == "unknown":
        return "kernel-only check has unavailable/unreadable evidence"
    return f"full={full_status}, kernel={kernel_status}"
