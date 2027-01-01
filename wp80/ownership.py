"""Read-only ownership and binary inventory evidence for extracted trees.

Catalog evidence is a hash match against .cat records only. It is never
reported as signature verification.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set

from catalog import CatalogIndex, CatalogError, catalog_scan_summary
from compare_drivers import OSTree, inventory_drivers
from pe import PEError, parse_pe

KERNEL_IMPORT_MODULES = {
    "ntoskrnl.exe",
    "ntkrnlmp.exe",
    "ntkrnlpa.exe",
    "hal.dll",
    "wdfldr.sys",
}


class OwnershipError(Exception):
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
        current = sorted(matches, key=lambda item: item.name)[0]
    return current


def _pe_info(data: bytes, display: str) -> Dict[str, Any]:
    if data[:2] != b"MZ":
        return {"is_pe": False, "parse_error": "missing MZ header"}
    try:
        image = parse_pe(data, display)
    except PEError as exc:
        return {"is_pe": False, "parse_error": str(exc)}
    return {
        "is_pe": True,
        "bits": image.bits,
        "company": image.company,
        "product": image.product,
        "file_version": image.file_version,
        "product_version": image.product_version,
        "fixed_file_version": image.fixed_file_version,
        "export_names": len(image.export_names),
        "import_names": len(image.imports),
    }


def scan_binaries(
    tree_root: str | Path, catalog_root: Optional[str | Path] = None
) -> Dict[str, Any]:
    root = Path(tree_root)
    if not root.is_dir():
        raise OwnershipError(f"input tree directory does not exist: {tree_root}")
    system32 = _find_ci(root, ["windows", "system32"])
    if system32 is None or not system32.is_dir():
        raise OwnershipError(
            f"input tree has no Windows/System32 directory: {tree_root}"
        )
    catalog_tree = Path(catalog_root) if catalog_root is not None else root
    catalog_index = CatalogIndex.from_tree(catalog_tree)
    records: Dict[str, Dict[str, Any]] = {}

    def add_category(relative: str, path: Path, category: str) -> Dict[str, Any]:
        key = relative
        record = records.get(key)
        if record is None:
            record = {
                "path": relative,
                "name": path.name,
                "size": path.stat().st_size,
                "categories": [],
            }
            records[key] = record
        if category not in record["categories"]:
            record["categories"].append(category)
        return record

    tree = OSTree(str(root), "inventory")
    for relative, path in inventory_drivers(tree):
        add_category(relative, path, "drivers_sys")

    # HAL extension candidates are named halext* anywhere under System32.
    for directory, _dirs, files in os.walk(system32):
        for name in sorted(files):
            if not name.casefold().startswith("halext"):
                continue
            path = Path(directory) / name
            relative = path.relative_to(system32).as_posix()
            add_category(relative, path, "hal_extension")

    # Boot/kernel DLLs directly in System32: PE DLLs importing kernel
    # providers (or exporting DriverEntry).
    for entry in sorted(system32.iterdir(), key=lambda item: item.name.casefold()):
        if not entry.is_file() or entry.name.casefold().endswith(".sys"):
            continue
        if entry.name.casefold().startswith("halext"):
            continue
        if not entry.name.casefold().endswith((".dll", ".exe")):
            continue
        try:
            data = entry.read_bytes()
        except OSError:
            continue
        if data[:2] != b"MZ":
            continue
        try:
            image = parse_pe(data, entry.name)
        except PEError:
            continue
        kernel_imports = sorted(
            {
                imp.module.replace("\\", "/").split("/")[-1].casefold()
                for imp in image.imports
                if imp.module.replace("\\", "/").split("/")[-1].casefold()
                in KERNEL_IMPORT_MODULES
            }
        )
        if kernel_imports or "DriverEntry" in image.export_names:
            relative = entry.relative_to(system32).as_posix()
            record = add_category(relative, entry, "boot_dll")
            record["kernel_imports"] = kernel_imports

    for relative in sorted(records, key=lambda item: (item.casefold(), item)):
        record = records[relative]
        path = system32 / relative
        record["categories"] = sorted(set(record["categories"]))
        try:
            data = path.read_bytes()
        except OSError as exc:
            record["error"] = str(exc)
            record["catalog"] = {
                "matched": False,
                "matched_catalogs": [],
                "match_methods": [],
                "catalog_owner_evidence": "unknown",
                "signature_verified": False,
                "verification_status": "unreadable",
            }
            record["pe"] = _pe_info(b"", relative)
            continue
        record["sha1"] = hashlib.sha1(data).hexdigest()
        record["sha256"] = hashlib.sha256(data).hexdigest()
        catalog_evidence = catalog_index.match_bytes(data)
        catalog_evidence["signature_verified"] = False
        record["catalog"] = catalog_evidence
        record["pe"] = _pe_info(data, relative)

    counts: Dict[str, int] = {
        "drivers_sys": 0,
        "hal_extension": 0,
        "boot_dll": 0,
        "vendor_catalog_evidence": 0,
        "inbox_catalog_evidence": 0,
        "unknown_catalog_evidence": 0,
        "signature_verified": 0,
    }
    for record in records.values():
        for category in record["categories"]:
            counts[category] = counts.get(category, 0) + 1
        owner = record["catalog"]["catalog_owner_evidence"]
        if owner == "vendor":
            counts["vendor_catalog_evidence"] += 1
        elif owner == "inbox":
            counts["inbox_catalog_evidence"] += 1
        else:
            counts["unknown_catalog_evidence"] += 1
    return {
        "tree_root": str(tree_root),
        "catalog_root": str(catalog_tree),
        "catalog_summary": catalog_scan_summary(catalog_index),
        "signature_verification": "not-performed",
        "counts": counts,
        "records": [records[key] for key in sorted(records, key=lambda item: (item.casefold(), item))],
    }


def comparable_driver_evidence(
    mi4_scan: Dict[str, Any], wp81_scan: Dict[str, Any]
) -> Dict[str, Any]:
    """Summarize Mi 4 driver ownership versus the WP8.1 tree.

    Presence by identical hash is evidence only; it is not a compatibility
    judgment and no expected count is hard-coded.
    """
    wp81_records = {row["path"].casefold(): row for row in wp81_scan["records"]}
    rows: List[Dict[str, Any]] = []
    for record in mi4_scan["records"]:
        if "drivers_sys" not in record["categories"]:
            continue
        other = wp81_records.get(record["path"].casefold())
        if other is None:
            presence = "absent-from-wp81"
        elif other.get("sha256") == record.get("sha256"):
            presence = "identical-hash-in-wp81"
        else:
            presence = "path-in-wp81-different-hash"
        rows.append(
            {
                "path": record["path"],
                "catalog_owner_evidence": record["catalog"]["catalog_owner_evidence"],
                "catalog_matched": record["catalog"]["matched"],
                "signature_verified": False,
                "wp81_presence": presence,
            }
        )
    summary: Dict[str, int] = {}
    for row in rows:
        for key in (
            f"owner={row['catalog_owner_evidence']}",
            f"presence={row['wp81_presence']}",
        ):
            summary[key] = summary.get(key, 0) + 1
    return {
        "driver_count": len(rows),
        "summary": dict(sorted(summary.items())),
        "rows": rows,
        "limits": [
            "catalog_owner_evidence is derived from catalog filename prefix and hash match only",
            "signature trust chains are not verified by this tool",
        ],
    }
