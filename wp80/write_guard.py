#!/usr/bin/env python3
"""Read-only GPT and proposed write-range guard for the WP8.0 port.

Rejects writes touching protected partitions (bootloader, TrustZone, RPM, PLAT,
modem, PERSIST, calibration/device data), unclassified partitions, GPT regions
or UEFI variables unless explicitly reviewed with the matching flag. Never
writes to a device or image.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from ffu import FFUError, FFUReader, GPTInfo  # noqa: E402

PROTECTED_TOKENS = (
    "sbl",
    "tz",
    "trustzone",
    "rpm",
    "plat",
    "modem",
    "persist",
    "fsg",
    "fsc",
    "devinfo",
    "calibration",
    "cal",
    "bootloader",
    "abl",
    "xbl",
    "hyp",
    "secaps",
)
PROTECTED_EXACT = {"uefi", "boot", "sec", "misc"}
UEFI_VARIABLE_NAMES = {"uefi_bs_nv", "uefi_rt_nv"}
WRITABLE_NAMES = {"mainos", "data", "efiesp"}
SECTOR_SIZE = 512


class WriteGuardError(Exception):
    pass


def _as_dict(gpt: Any) -> Dict[str, Any]:
    if isinstance(gpt, GPTInfo):
        return gpt.as_dict()
    if isinstance(gpt, dict):
        return gpt
    raise WriteGuardError(f"unsupported GPT object type: {type(gpt).__name__}")


def partition_class(name: str) -> str:
    low = name.casefold()
    if low in UEFI_VARIABLE_NAMES:
        return "uefi_variable"
    if low in WRITABLE_NAMES:
        return "writable"
    if low in PROTECTED_EXACT or any(token in low for token in PROTECTED_TOKENS):
        return "protected"
    return "unclassified"


def validate_gpt_layout(gpt: Any) -> Dict[str, Any]:
    data = _as_dict(gpt)
    issues: List[str] = []
    if not data.get("header_crc_valid", False):
        issues.append("primary GPT header CRC is invalid or not verified")
    if not data.get("entries_crc_valid", False):
        issues.append("primary GPT entries CRC is invalid or not verified")
    if not data.get("backup_present", False):
        issues.append("backup GPT header is absent")
    elif not data.get("backup_consistent", False):
        issues.append("backup GPT is inconsistent with primary GPT")
    overlaps = data.get("overlap_issues") or []
    if overlaps:
        issues.append(f"GPT partitions overlap: {overlaps!r}")
    partitions = data.get("partitions") or []
    if not partitions:
        issues.append("GPT has no partitions")
    first_usable = data.get("first_usable_lba")
    last_usable = data.get("last_usable_lba")
    backup_lba = data.get("backup_lba", 0)
    total_sectors = max(int(backup_lba) + 1 if backup_lba else 0, 0)
    for partition in partitions:
        name = partition.get("name", "")
        first = partition.get("first_lba")
        last = partition.get("last_lba")
        if not isinstance(first, int) or not isinstance(last, int) or first > last:
            issues.append(f"partition {name!r} has invalid LBA range")
            continue
        if first < 0 or (first_usable is not None and first < first_usable):
            issues.append(
                f"partition {name!r} starts before first usable LBA {first_usable}"
            )
        if last_usable is not None and last > last_usable:
            issues.append(
                f"partition {name!r} ends after last usable LBA {last_usable}"
            )
        total_sectors = max(total_sectors, last + 1)
    classes = {
        partition.get("name", ""): partition_class(partition.get("name", ""))
        for partition in partitions
    }
    protected = sorted(
        name for name, kind in classes.items() if kind == "protected"
    )
    return {
        "ok": not issues,
        "issues": issues,
        "total_sectors": total_sectors,
        "partition_classes": classes,
        "protected_partitions": protected,
        "writable_partitions": sorted(
            name for name, kind in classes.items() if kind == "writable"
        ),
        "uefi_variable_partitions": sorted(
            name for name, kind in classes.items() if kind == "uefi_variable"
        ),
        "unclassified_partitions": sorted(
            name for name, kind in classes.items() if kind == "unclassified"
        ),
    }


def _regions(gpt: Any, layout: Dict[str, Any]) -> List[Dict[str, Any]]:
    data = _as_dict(gpt)
    total_sectors = layout["total_sectors"]
    first_usable = data.get("first_usable_lba", 34)
    last_usable = data.get("last_usable_lba", total_sectors - 34)
    regions: List[Dict[str, Any]] = []
    if first_usable > 0:
        regions.append(
            {
                "type": "gpt_primary",
                "name": "GPT_PRIMARY",
                "start": 0,
                "end": first_usable - 1,
                "class": "gpt",
            }
        )
    if last_usable + 1 < total_sectors:
        regions.append(
            {
                "type": "gpt_backup",
                "name": "GPT_BACKUP",
                "start": last_usable + 1,
                "end": total_sectors - 1,
                "class": "gpt",
            }
        )
    for partition in data.get("partitions") or []:
        name = partition.get("name", "")
        regions.append(
            {
                "type": "partition",
                "name": name,
                "start": partition["first_lba"],
                "end": partition["last_lba"],
                "class": partition_class(name),
            }
        )
    return regions


def validate_flash_plan(
    gpt: Any,
    ranges: Sequence[Dict[str, Any]],
    *,
    allow_gpt: bool = False,
    allow_uefi_variables: bool = False,
) -> Dict[str, Any]:
    layout = validate_gpt_layout(gpt)
    issues: List[str] = list(layout["issues"])
    regions = _regions(gpt, layout) if layout["total_sectors"] else []
    total_sectors = layout["total_sectors"]
    normalized: List[Dict[str, Any]] = []
    for index, item in enumerate(ranges):
        if not isinstance(item, dict):
            issues.append(f"write range {index} is not an object")
            continue
        label = str(item.get("label", item.get("name", f"write_{index}")))
        start = item.get("start_sector", item.get("start"))
        count = item.get("sector_count", item.get("count"))
        sector_size = item.get("sector_size", SECTOR_SIZE)
        range_issues: List[str] = []
        if not isinstance(start, int) or isinstance(start, bool) or start < 0:
            range_issues.append(f"range {label!r} has invalid start sector {start!r}")
            start = 0
        if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
            range_issues.append(f"range {label!r} has invalid sector count {count!r}")
            count = 0
        if sector_size != SECTOR_SIZE:
            range_issues.append(
                f"range {label!r} uses sector size {sector_size}, expected {SECTOR_SIZE}"
            )
        end = start + count - 1 if count > 0 else start - 1
        if count > 0 and total_sectors and end >= total_sectors:
            range_issues.append(
                f"range {label!r} ends at sector {end}, past disk end {total_sectors - 1}"
            )
        overlaps: List[Dict[str, Any]] = []
        if count > 0 and end >= start:
            for region in regions:
                if region["start"] <= end and start <= region["end"]:
                    overlaps.append(region)
            contained = any(
                region["start"] <= start and end <= region["end"]
                for region in overlaps
            )
            if not contained:
                range_issues.append(
                    f"range {label!r} is not fully contained in one partition/GPT region"
                )
            for region in overlaps:
                rclass = region["class"]
                if rclass == "protected":
                    range_issues.append(
                        f"range {label!r} overlaps protected partition "
                        f"{region['name']} (rejected)"
                    )
                elif rclass == "gpt":
                    if not allow_gpt:
                        range_issues.append(
                            f"range {label!r} modifies {region['name']} without explicit allow_gpt review"
                        )
                elif rclass == "uefi_variable":
                    if not allow_uefi_variables:
                        range_issues.append(
                            f"range {label!r} modifies UEFI variable partition "
                            f"{region['name']} without explicit allow_uefi_variables review"
                        )
                elif rclass == "unclassified":
                    range_issues.append(
                        f"range {label!r} overlaps unclassified partition {region['name']} (rejected)"
                    )
        normalized.append(
            {
                "label": label,
                "start_sector": start,
                "sector_count": count,
                "end_sector": end,
                "overlaps": [
                    {
                        "name": region["name"],
                        "type": region["type"],
                        "class": region["class"],
                    }
                    for region in overlaps
                ],
                "issues": range_issues,
            }
        )
        issues.extend(range_issues)

    # Reject overlapping proposed write ranges.
    ordered = sorted(
        (item for item in normalized if item["sector_count"] > 0),
        key=lambda item: item["start_sector"],
    )
    for previous, current in zip(ordered, ordered[1:]):
        if current["start_sector"] <= previous["end_sector"]:
            message = (
                f"write ranges {previous['label']!r} and {current['label']!r} overlap"
            )
            issues.append(message)
            current["issues"].append(message)
    return {
        "ok": not issues,
        "issues": issues,
        "total_sectors": total_sectors,
        "gpt_layout": layout,
        "ranges": normalized,
        "allow_gpt": allow_gpt,
        "allow_uefi_variables": allow_uefi_variables,
        "device_writes_performed": False,
    }


def load_plan_ranges(path: str | Path) -> List[Dict[str, Any]]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("writes", "ranges", "program"):
            if isinstance(payload.get(key), list):
                return payload[key]
    raise WriteGuardError("plan must be a JSON list or object with a writes/ranges list")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate proposed write ranges against a target FFU GPT."
    )
    parser.add_argument("--target-ffu", required=True, help="target Mi 4 FFU")
    parser.add_argument(
        "--plan",
        required=True,
        help="JSON plan with writes/ranges [{label,start_sector,sector_count}]",
    )
    parser.add_argument("--out", default=None, help="write validation JSON report")
    parser.add_argument(
        "--allow-gpt",
        action="store_true",
        help="explicitly allow reviewed GPT primary/backup writes",
    )
    parser.add_argument(
        "--allow-uefi-variables",
        action="store_true",
        help="explicitly allow reviewed UEFI_BS_NV/UEFI_RT_NV writes",
    )
    args = parser.parse_args(argv)
    try:
        ranges = load_plan_ranges(args.plan)
        with FFUReader(args.target_ffu) as reader:
            gpt = reader.read_gpt()
        result = validate_flash_plan(
            gpt,
            ranges,
            allow_gpt=args.allow_gpt,
            allow_uefi_variables=args.allow_uefi_variables,
        )
        if args.out:
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(
                json.dumps(result, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
    except (FFUError, WriteGuardError, OSError, ValueError) as exc:
        print(f"{parser.prog}: error: {exc}", file=sys.stderr)
        return 2
    if result["ok"]:
        print(
            f"write plan accepted: {len(result['ranges'])} range(s), "
            f"{result['total_sectors']} target sectors"
        )
        return 0
    print("write plan rejected:")
    for issue in result["issues"]:
        print(f"  - {issue}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
