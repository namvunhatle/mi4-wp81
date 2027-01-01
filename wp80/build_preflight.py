#!/usr/bin/env python3
"""WP8.0 offline build entry point — preflight and guards only.

This is a separate entry point under wp80/ with its own output directory. It
verifies extracted-tree provenance/build sidecars, runs the evidence readers,
and optionally validates a proposed write plan against the target GPT and the
target EFIESP battery provisioning. It does not assemble or write an image:
image assembly remains blocked until validated real trees and the phase 2
compatibility review exist.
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

from evidence_report import EvidenceError, build_evidence  # noqa: E402
from extract_inputs import ExtractionError, validate_tree  # noqa: E402
from ffu import FFUError, FFUReader  # noqa: E402
from profiles import PROFILE_BY_NAME  # noqa: E402
from provisioning import ProvisioningError, compare_provisioning  # noqa: E402
from write_guard import (  # noqa: E402
    WriteGuardError,
    load_plan_ranges,
    validate_flash_plan,
)

REQUIRED_PROFILES = ("mi4", "lumia930", "icon")


class PreflightError(Exception):
    pass


def _read_json(path: Path) -> Optional[Dict[str, Any]]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def _validate_extracted_tree(
    tree_arg: str, profile_name: str
) -> Dict[str, Any]:
    profile = PROFILE_BY_NAME[profile_name]
    tree_path = Path(tree_arg)
    sidecar_path = tree_path.parent / f"{tree_path.name}.wp80-extract.json"
    result: Dict[str, Any] = {
        "profile": profile_name,
        "tree": str(tree_path),
        "sidecar": str(sidecar_path),
        "ok": False,
        "issues": [],
        "build": None,
        "input_sha256": None,
    }
    if not tree_path.is_dir():
        result["issues"].append(f"extracted tree directory is missing: {tree_path}")
        return result
    if not sidecar_path.is_file():
        result["issues"].append(
            f"extraction sidecar is missing for {profile_name}: {sidecar_path}"
        )
        return result
    sidecar = _read_json(sidecar_path)
    if sidecar is None:
        result["issues"].append(f"extraction sidecar is not valid JSON: {sidecar_path}")
        return result
    if sidecar.get("status") != "complete":
        result["issues"].append(f"extraction sidecar is not complete: {sidecar_path}")
    if sidecar.get("profile") != profile_name:
        result["issues"].append(
            f"sidecar profile {sidecar.get('profile')!r} does not match {profile_name!r}"
        )
    sidecar_tree = sidecar.get("tree", {})
    if sidecar_tree.get("path") != tree_path.name:
        result["issues"].append(
            f"sidecar tree path {sidecar_tree.get('path')!r} does not match {tree_path.name!r}"
        )
    try:
        validation = validate_tree(tree_path, profile)
    except (ExtractionError, OSError) as exc:
        result["issues"].append(f"tree validation failed: {exc}")
        return result
    result["build"] = validation["build_observed"]
    sidecar_build = sidecar.get("build", {}).get("observed")
    if sidecar_build != validation["build_observed"]:
        result["issues"].append(
            f"sidecar build {sidecar_build!r} does not match extracted build "
            f"{validation['build_observed']!r}"
        )
    result["input_sha256"] = sidecar.get("input", {}).get("sha256")
    if not result["input_sha256"]:
        result["issues"].append("sidecar has no input SHA-256 provenance")
    result["ok"] = not result["issues"]
    return result


def _evidence_review_items(evidence: Dict[str, Any]) -> List[str]:
    items: List[str] = []
    control = evidence["control"]["summary"]
    if control.get("difference_count"):
        items.append(
            f"full vs kernel-only import differences: {control['difference_count']}"
        )
    if control.get("full_missing_imports") or control.get("kernel_missing_imports"):
        items.append(
            "missing imports remain (full={full_missing_imports}, "
            "kernel={kernel_missing_imports})".format(**control)
        )
    if control.get("full_unknown") or control.get("kernel_unknown"):
        items.append(
            "unknown import evidence remains (full={full_unknown}, "
            "kernel={kernel_unknown})".format(**control)
        )
    for name, analysis in evidence["system"]["analyses"].items():
        missing = analysis["dependency_issues"]["missing_dependencies"]
        cycles = analysis["dependency_issues"]["dependency_cycles"]
        if missing:
            items.append(f"{name}: {len(missing)} missing service dependency record(s)")
        if cycles:
            items.append(f"{name}: {len(cycles)} service dependency cycle(s)")
        if not analysis["active_control_set"]["exists"]:
            items.append(f"{name}: active control set missing/unresolved")
    for driver in evidence["framework"]["drivers"]:
        comparison = driver.get("comparison")
        if comparison in (
            "requirement-unknown",
            "unavailable-evidence",
            "insufficient-wp81",
        ):
            items.append(f"KMDF {driver['driver']}: {comparison}")
    for driver in evidence["catalog_coverage"]["drivers"]:
        if driver.get("error"):
            items.append(f"catalog coverage unreadable for {driver['driver']}")
    items.append(
        "catalog signature/trust verification is not performed by the offline tooling"
    )
    items.append(
        "ACPI device comparison is not provided unless explicit blobs are supplied"
    )
    return items


def run_preflight(
    args: argparse.Namespace,
) -> Dict[str, Any]:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    blockers: List[str] = []
    trees: Dict[str, Any] = {}
    evidence: Optional[Dict[str, Any]] = None
    review_items: List[str] = []
    evidence_summary: Dict[str, Any] = {}

    tree_args = {
        "mi4": args.mi4,
        "lumia930": args.wp81,
        "icon": args.wp80,
    }
    for name in REQUIRED_PROFILES:
        check = _validate_extracted_tree(tree_args[name], name)
        trees[name] = check
        blockers.extend(f"{name}: {issue}" for issue in check["issues"])

    if not blockers and all(item["ok"] for item in trees.values()):
        try:
            evidence = build_evidence(
                args.mi4,
                args.wp81,
                args.wp80,
                acpi_left=args.acpi_left,
                acpi_right=args.acpi_right,
            )
            review_items = _evidence_review_items(evidence)
            evidence_summary = {
                "builds": {
                    key: value.get("build") for key, value in evidence["builds"].items()
                },
                "control_summary": evidence["control"]["summary"],
                "framework_available": evidence["framework"]["available_versions"],
                "signature_verification": "not-performed",
                "acpi_status": evidence["acpi"].get("status"),
            }
        except (
            EvidenceError,
            OSError,
            ValueError,
        ) as exc:
            blockers.append(f"evidence report failed: {exc}")

    write_plan_report: Optional[Dict[str, Any]] = None
    if args.target_ffu or args.plan:
        if not (args.target_ffu and args.plan):
            blockers.append("--target-ffu and --plan must be supplied together")
        else:
            try:
                ranges = load_plan_ranges(args.plan)
                with FFUReader(args.target_ffu) as reader:
                    gpt = reader.read_gpt()
                write_plan_report = validate_flash_plan(
                    gpt,
                    ranges,
                    allow_gpt=args.allow_gpt,
                    allow_uefi_variables=args.allow_uefi_variables,
                )
                if not write_plan_report["ok"]:
                    blockers.extend(
                        f"write plan: {issue}" for issue in write_plan_report["issues"]
                    )
            except (FFUError, WriteGuardError, OSError, ValueError) as exc:
                blockers.append(f"write plan validation failed: {exc}")

    provisioning_report: Optional[Dict[str, Any]] = None
    provisioning_args = [args.mi4_efiesp, args.target_efiesp]
    if any(provisioning_args):
        if not (args.mi4_efiesp and args.target_efiesp):
            blockers.append("--mi4-efiesp and --target-efiesp must be supplied together")
        else:
            try:
                provisioning_report = compare_provisioning(
                    args.mi4_efiesp,
                    args.target_efiesp,
                    args.donor_efiesp,
                )
                if not provisioning_report["ok"]:
                    blockers.extend(
                        f"battery provisioning: {issue}"
                        for issue in provisioning_report["issues"]
                    )
            except (ProvisioningError, OSError) as exc:
                blockers.append(f"provisioning validation failed: {exc}")

    if blockers:
        status = "blocked"
    elif not args.compatibility_reviewed:
        status = "review-required"
    else:
        status = "preflight-ok"
    return {
        "schema": 1,
        "tool": "wp80/build_preflight.py",
        "status": status,
        "blockers": blockers,
        "trees": trees,
        "evidence_summary": evidence_summary,
        "review_items": review_items,
        "write_plan": write_plan_report,
        "provisioning": provisioning_report,
        "compatibility_reviewed_flag": bool(args.compatibility_reviewed),
        "image_assembly_performed": False,
        "image_assembly_status": (
            "not implemented: requires validated real trees, compatibility review "
            "and donor registry/image schema validation"
        ),
        "out_dir": str(out_dir),
        "device_writes_performed": False,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "WP8.0 build preflight guard (checks trees/evidence/write plan/"
            "battery provisioning; never assembles or flashes an image)."
        )
    )
    parser.add_argument("--mi4", required=True, help="validated work-wp80/t10 tree")
    parser.add_argument("--wp81", required=True, help="validated work-wp80/t81 tree")
    parser.add_argument("--wp80", required=True, help="validated work-wp80/t80 tree")
    parser.add_argument(
        "--out-dir",
        default="work-wp80/build",
        help="separate WP8.0 build/preflight output directory",
    )
    parser.add_argument(
        "--compatibility-reviewed",
        action="store_true",
        help="assert phase 2 compatibility review has been completed",
    )
    parser.add_argument("--target-ffu", default=None, help="optional target Mi 4 FFU")
    parser.add_argument("--plan", default=None, help="optional write plan JSON")
    parser.add_argument("--allow-gpt", action="store_true")
    parser.add_argument("--allow-uefi-variables", action="store_true")
    parser.add_argument("--mi4-efiesp", default=None)
    parser.add_argument("--target-efiesp", default=None)
    parser.add_argument("--donor-efiesp", default=None)
    parser.add_argument("--acpi-left", default=None)
    parser.add_argument("--acpi-right", default=None)
    args = parser.parse_args(argv)
    try:
        report = run_preflight(args)
        out = Path(args.out_dir) / "preflight.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    except (OSError, ValueError) as exc:
        print(f"{parser.prog}: error: {exc}", file=sys.stderr)
        return 2
    print(f"preflight status: {report['status']}")
    for blocker in report["blockers"]:
        print(f"  blocker: {blocker}")
    for item in report["review_items"]:
        print(f"  review: {item}")
    print(f"image assembly performed: {report['image_assembly_performed']}")
    print(f"manifest: {out}")
    return 0 if report["status"] == "preflight-ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
