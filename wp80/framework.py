"""Framework/KMDF version and catalog coverage evidence."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from catalog import CatalogIndex, CatalogError, catalog_scan_summary
from compare_drivers import OSTree, inventory_drivers
from pe import PEError, parse_pe

FRAMEWORK_BASENAMES = {"wdf01000.sys", "wdfldr.sys"}
WDF_IMPORT_MODULES = {"wdfldr.sys", "wdf01000.sys"}


class FrameworkError(Exception):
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
        current = matches[0]
    return current


def _version_tuple(value: Optional[str]) -> Optional[Tuple[int, ...]]:
    if not value:
        return None
    match = re.search(r"\d+(?:\.\d+)+", str(value))
    if not match:
        groups = re.findall(r"\d+", str(value))
        if not groups:
            return None
        return tuple(int(group) for group in groups)
    return tuple(int(part) for part in match.group(0).split("."))


def _version_string(*candidates: Optional[str]) -> Optional[str]:
    for candidate in candidates:
        if candidate and _version_tuple(candidate) is not None:
            return candidate
    return None


def scan_framework_files(tree_root: str | Path) -> Dict[str, Any]:
    root = Path(tree_root)
    system32 = _find_ci(root, ["windows", "system32"])
    if system32 is None or not system32.is_dir():
        raise FrameworkError(
            f"input tree has no Windows/System32 directory: {tree_root}"
        )
    files = []
    for directory, _dirs, names in os.walk(system32):
        for name in sorted(names):
            if name.casefold() not in FRAMEWORK_BASENAMES:
                continue
            path = Path(directory) / name
            relative = path.relative_to(system32).as_posix()
            entry: Dict[str, Any] = {
                "path": relative,
                "name": path.name,
                "size": path.stat().st_size,
                "is_pe": False,
                "parse_error": None,
                "version_info": {},
                "file_version": None,
                "product_version": None,
                "fixed_file_version": None,
                "version": None,
            }
            try:
                data = path.read_bytes()
                image = parse_pe(data, relative)
                entry["is_pe"] = True
                entry["version_info"] = {
                    key: image.version_info[key]
                    for key in sorted(image.version_info)
                }
                entry["file_version"] = image.file_version
                entry["product_version"] = image.product_version
                entry["fixed_file_version"] = image.fixed_file_version
                entry["version"] = _version_string(
                    image.file_version,
                    image.product_version,
                    image.fixed_file_version,
                )
            except (OSError, PEError) as exc:
                entry["parse_error"] = str(exc)
            files.append(entry)
    files.sort(key=lambda item: (item["path"].casefold(), item["path"]))
    versions = sorted(
        {
            item["version"]
            for item in files
            if item["name"].casefold() == "wdf01000.sys" and item["version"]
        }
    )
    return {
        "tree_root": str(tree_root),
        "files": files,
        "framework_versions": versions,
        "version_evidence": "PE version metadata (FileVersion/ProductVersion or fixed file info)",
    }


def analyze_kmdf(
    mi4_root: str | Path, wp81_root: str | Path, wp80_root: str | Path
) -> Dict[str, Any]:
    framework = {
        "mi4": scan_framework_files(mi4_root),
        "wp81": scan_framework_files(wp81_root),
        "wp80": scan_framework_files(wp80_root),
    }
    available = {
        key: value["framework_versions"][0] if value["framework_versions"] else None
        for key, value in framework.items()
    }
    mi4_tree = OSTree(str(mi4_root), "mi4")
    drivers = []
    for relative, path in inventory_drivers(mi4_tree):
        entry: Dict[str, Any] = {
            "driver": relative,
            "uses_kmdf": False,
            "wdf_imports": [],
            "required_kmdf": "unknown",
            "requirement_evidence": "no-wdf-imports",
            "availability": {
                "wp81": available["wp81"] or "unknown",
                "wp80": available["wp80"] or "unknown",
            },
            "comparison": "not-applicable",
            "comparison_wp80": "not-applicable",
        }
        try:
            image = parse_pe(path.read_bytes(), relative)
        except (OSError, PEError) as exc:
            entry["error"] = str(exc)
            entry["comparison"] = "unreadable-driver"
            drivers.append(entry)
            continue
        wdf_imports = sorted(
            {
                f"{item.module.replace('\\', '/').split('/')[-1]}!{item.name if item.name is not None else '#' + str(item.ordinal)}"
                for item in image.imports
                if item.module.replace("\\", "/").split("/")[-1].casefold()
                in WDF_IMPORT_MODULES
            },
            key=str.casefold,
        )
        entry["wdf_imports"] = wdf_imports
        version_field = None
        for key in sorted(image.version_info, key=str.casefold):
            if key.casefold() in ("kmdfversion", "wdfversion"):
                version_field = image.version_info[key]
                break
        if wdf_imports or version_field:
            entry["uses_kmdf"] = True
            if version_field:
                entry["required_kmdf"] = version_field
                entry["requirement_evidence"] = "PE version metadata KmdfVersion/WdfVersion"
            else:
                entry["requirement_evidence"] = "WDF imports observed; explicit required version unsupported"
        if entry["uses_kmdf"]:
            required = _version_tuple(
                entry["required_kmdf"] if entry["required_kmdf"] != "unknown" else None
            )
            for donor, field in (("wp81", "comparison"), ("wp80", "comparison_wp80")):
                donor_available = _version_tuple(available[donor])
                if required is None:
                    result = "requirement-unknown"
                elif donor_available is None:
                    result = "unavailable-evidence"
                elif donor_available >= required:
                    result = f"satisfied-{donor}"
                else:
                    result = f"insufficient-{donor}"
                entry[field] = result
        else:
            # Non-WDF drivers have no KMDF requirement in either tree.
            entry["comparison_wp80"] = "not-applicable"
        drivers.append(entry)
    summary: Dict[str, int] = {}
    for entry in drivers:
        key = f"wp81:{entry['comparison']}"
        summary[key] = summary.get(key, 0) + 1
        key80 = f"wp80:{entry['comparison_wp80']}"
        summary[key80] = summary.get(key80, 0) + 1
    return {
        "framework": framework,
        "available_versions": available,
        "drivers": drivers,
        "summary": dict(sorted(summary.items())),
        "limits": [
            "KMDF requirement is only reported when PE metadata names it; otherwise unknown",
            "WP8.0 availability is reported when framework files exist in the extracted tree",
        ],
    }


def catalog_coverage(
    mi4_root: str | Path, wp81_root: str | Path, wp80_root: str | Path
) -> Dict[str, Any]:
    trees = {"mi4": Path(mi4_root), "wp81": Path(wp81_root), "wp80": Path(wp80_root)}
    indices: Dict[str, CatalogIndex] = {}
    summaries: Dict[str, Any] = {}
    for key, root in trees.items():
        index = CatalogIndex.from_tree(root)
        indices[key] = index
        summaries[key] = catalog_scan_summary(index)
    mi4_tree = OSTree(str(mi4_root), "mi4")
    rows = []
    summary_counts: Dict[str, int] = {}
    for relative, path in inventory_drivers(mi4_tree):
        try:
            data = path.read_bytes()
        except OSError as exc:
            rows.append({"driver": relative, "error": str(exc)})
            continue
        row: Dict[str, Any] = {
            "driver": relative,
            "sha256": hashlib.sha256(data).hexdigest(),
            "signature_verified": False,
            "catalogs": {},
        }
        for key in ("mi4", "wp81", "wp80"):
            match = indices[key].match_bytes(data)
            index = indices[key]
            if not index.catalog_files:
                status = "unknown-no-catalogs"
            elif match["matched"]:
                status = "hash-match-unverified-signature"
            else:
                status = "no-hash-match"
            row["catalogs"][key] = {
                "status": status,
                "matched_catalogs": match["matched_catalogs"],
                "match_methods": match["match_methods"],
                "signature_verified": False,
            }
            key_name = f"{key}:{status}"
            summary_counts[key_name] = summary_counts.get(key_name, 0) + 1
        rows.append(row)
    return {
        "catalog_summaries": summaries,
        "drivers": rows,
        "summary": dict(sorted(summary_counts.items())),
        "limits": [
            "catalog matching is hash evidence only; PKCS#7 signatures and trust chains are not verified",
            "an empty catalog index is reported as unknown, not as uncovered",
        ],
    }
