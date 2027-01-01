#!/usr/bin/env python3
"""Offline import compatibility check for Xiaomi Mi 4 drivers on WP8.1/WP8.0.

Reads three extracted MainOS trees (Mi 4, WP8.1 donor, WP8.0 GDR3 donor),
inventories the Mi 4 .sys drivers, resolves their PE imports independently
against each donor OS (including ordinals and forwarders), and writes the
driver compatibility CSV defined in wp80/README.md.

Only import resolution is examined. Registry, packages, hardware IDs, service
start types, KMDF requirements and catalog signatures are reported as unknown.
"""

from __future__ import annotations

import argparse
import csv
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

# Allow running as "python3 wp80/compare_drivers.py" from the repository root.
_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from pe import Import, PEImage, PEError, lookup_export, parse_pe  # noqa: E402

CSV_COLUMNS = [
    "driver",
    "package",
    "hardware_id",
    "start_type",
    "provider",
    "missing_wp81",
    "missing_wp80",
    "kmdf_required",
    "catalog",
    "status",
    "notes",
]

UNKNOWN = "unknown"
MAX_FORWARDER_DEPTH = 32


class InputError(Exception):
    """An input or output path is missing or cannot be used."""


def _sort_key(text: str) -> Tuple[str, str]:
    return (text.casefold(), text)


def _sorted_unique(values: Iterable[str]) -> List[str]:
    return sorted(set(values), key=_sort_key)


def _child_dir(parent: Path, wanted: str) -> Optional[Path]:
    try:
        entries = sorted(os.scandir(parent), key=lambda entry: entry.name.casefold())
    except OSError:
        return None
    for entry in entries:
        try:
            is_dir = entry.is_dir()
        except OSError:
            continue
        if is_dir and entry.name.casefold() == wanted.casefold():
            return Path(entry.path)
    return None


def _dir_files(directory: Optional[Path]) -> Dict[str, Path]:
    files: Dict[str, Path] = {}
    if directory is None:
        return files
    try:
        entries = sorted(os.scandir(directory), key=lambda entry: entry.name.casefold())
    except OSError:
        return files
    for entry in entries:
        try:
            if entry.is_file():
                files.setdefault(entry.name.casefold(), Path(entry.path))
        except OSError:
            continue
    return files


def _module_basename(module: str) -> str:
    return module.replace("\\", "/").split("/")[-1].strip().casefold()


def _normalize_module(module: str) -> str:
    name = _module_basename(module)
    if name and "." not in name:
        # Forwarder strings commonly omit the default .dll suffix.
        name += ".dll"
    return name


def _module_candidates(module: str) -> List[str]:
    name = _module_basename(module)
    if not name:
        return []
    if "." in name:
        return [name]
    return [name + ".dll", name + ".sys", name + ".exe", name]


@dataclass(frozen=True)
class ProviderLookup:
    status: str  # "found", "missing" or "unreadable"
    module: str
    path: Optional[Path] = None
    image: Optional[PEImage] = None
    error: Optional[str] = None


class OSTree:
    """An extracted MainOS tree and its case-insensitive provider lookup."""

    def __init__(self, root_arg: str, role: str) -> None:
        self.role = role
        self.input = str(root_arg)
        path = Path(root_arg)
        if not path.exists():
            raise InputError(f"{role} input directory does not exist: {root_arg}")
        if not path.is_dir():
            raise InputError(f"{role} input path is not a directory: {root_arg}")
        self.root = path
        windows = _child_dir(self.root, "Windows")
        if windows is None:
            raise InputError(
                f"{role} input directory has no Windows/System32 directory: {root_arg}"
            )
        system32 = _child_dir(windows, "System32")
        if system32 is None:
            raise InputError(
                f"{role} input directory has no Windows/System32 directory: {root_arg}"
            )
        self.system32 = system32
        self.drivers = _child_dir(self.system32, "Drivers")
        self._system32_files = _dir_files(self.system32)
        self._driver_files = _dir_files(self.drivers)
        self._provider_cache: Dict[str, ProviderLookup] = {}
        self._module_cache: Dict[str, ProviderLookup] = {}

    def _display_path(self, path: Path) -> str:
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            return path.name

    def _load_provider(self, path: Path) -> ProviderLookup:
        key = str(path.resolve())
        cached = self._provider_cache.get(key)
        if cached is not None:
            return cached
        display = self._display_path(path)
        try:
            data = path.read_bytes()
            image = parse_pe(data, display)
            result = ProviderLookup("found", display, path, image)
        except PEError as exc:
            result = ProviderLookup("unreadable", display, path, None, str(exc))
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            result = ProviderLookup(
                "unreadable", display, path, None, f"{display}: {reason}"
            )
        self._provider_cache[key] = result
        return result

    def find_provider(self, module: str) -> ProviderLookup:
        normalized = _normalize_module(module)
        cached = self._module_cache.get(normalized)
        if cached is not None:
            return cached
        candidates = _module_candidates(module)
        for candidate in candidates:
            for file_map in (self._driver_files, self._system32_files):
                path = file_map.get(candidate)
                if path is not None:
                    result = self._load_provider(path)
                    self._module_cache[normalized] = result
                    return result
        result = ProviderLookup("missing", normalized)
        self._module_cache[normalized] = result
        return result


def inventory_drivers(tree: OSTree) -> List[Tuple[str, Path]]:
    """Return sorted (path relative to System32, path) for Mi 4 .sys candidates."""

    found: Dict[str, Path] = {}

    def add_file(path: Path) -> None:
        rel = path.relative_to(tree.system32).as_posix()
        found[rel] = path

    for path in _dir_files(tree.system32).values():
        if path.name.casefold().endswith(".sys"):
            add_file(path)

    if tree.drivers is not None:
        stack = [tree.drivers]
        while stack:
            directory = stack.pop()
            try:
                entries = sorted(
                    os.scandir(directory), key=lambda entry: entry.name.casefold()
                )
            except OSError:
                continue
            for entry in entries:
                try:
                    if entry.is_file(follow_symlinks=False):
                        if entry.name.casefold().endswith(".sys"):
                            add_file(Path(entry.path))
                    elif entry.is_dir(follow_symlinks=False):
                        stack.append(Path(entry.path))
                except OSError:
                    continue

    return sorted(found.items(), key=lambda item: _sort_key(item[0]))


@dataclass(frozen=True)
class _Resolution:
    outcome: str  # "resolved", "missing" or "unknown"
    detail: Optional[str] = None


@dataclass(frozen=True)
class OSImportResult:
    outcome: str  # "ok", "missing" or "unknown"
    missing: List[str]
    unknown: List[str]
    details: List[str]


def _symbol_key(import_: Import) -> Tuple[str, object]:
    if import_.name is not None:
        return ("name", import_.name)
    return ("ordinal", import_.ordinal)


def _symbol_display(symbol: Tuple[str, object]) -> str:
    kind, value = symbol
    if kind == "name":
        return str(value)
    return f"#{value}"


def _format_ref(module: str, symbol: Tuple[str, object]) -> str:
    return f"{_normalize_module(module)}!{_symbol_display(symbol)}"


def _resolve_import(
    tree: OSTree,
    module: str,
    symbol: Tuple[str, object],
    stack: frozenset,
    chain: Tuple[str, ...],
) -> _Resolution:
    module_norm = _normalize_module(module)
    if not module_norm:
        return _Resolution("unknown", "empty provider module name")
    ref_label = _format_ref(module, symbol)
    lookup = tree.find_provider(module)
    chain_text = " -> ".join(chain + (ref_label,)) if chain else ref_label

    if lookup.status == "missing":
        if chain:
            return _Resolution(
                "unknown",
                f"forwarder chain {chain_text}: missing provider {module_norm}",
            )
        return _Resolution("unknown", f"missing provider {module_norm}")
    if lookup.status == "unreadable":
        if chain:
            return _Resolution(
                "unknown",
                f"forwarder chain {chain_text}: unreadable provider "
                f"{module_norm} ({lookup.error})",
            )
        return _Resolution(
            "unknown", f"unreadable provider {module_norm} ({lookup.error})"
        )

    image = lookup.image
    assert image is not None
    if symbol[0] == "name":
        entry = lookup_export(image, name=str(symbol[1]))
    else:
        entry = lookup_export(image, ordinal=int(symbol[1]))  # type: ignore[arg-type]
    if entry is None:
        if chain:
            return _Resolution(
                "missing", f"forwarder chain {chain_text} ends at a missing symbol"
            )
        return _Resolution("missing")

    if not entry.is_forwarder:
        return _Resolution("resolved")

    identity = (str(lookup.path), symbol)
    if identity in stack:
        cycle = " -> ".join(chain + (ref_label,))
        return _Resolution("unknown", f"forwarder cycle: {cycle}")
    if len(stack) >= MAX_FORWARDER_DEPTH:
        return _Resolution(
            "unknown", f"forwarder depth limit exceeded: {chain_text}"
        )

    forwarder = entry.forwarder or ""
    if "." not in forwarder:
        return _Resolution(
            "unknown",
            f"malformed forwarder {forwarder!r} in {ref_label}",
        )
    target_module, target_symbol_text = forwarder.rsplit(".", 1)
    target_module = target_module.strip()
    target_symbol_text = target_symbol_text.strip()
    if not target_module or not target_symbol_text:
        return _Resolution(
            "unknown",
            f"malformed forwarder {forwarder!r} in {ref_label}",
        )
    if target_symbol_text.startswith("#"):
        ordinal_text = target_symbol_text[1:]
        if not ordinal_text.isdigit():
            return _Resolution(
                "unknown",
                f"malformed forwarder {forwarder!r} in {ref_label}",
            )
        target_ordinal = int(ordinal_text)
        if target_ordinal < 0 or target_ordinal > 0xFFFF:
            return _Resolution(
                "unknown",
                f"malformed forwarder {forwarder!r} in {ref_label}",
            )
        target_symbol: Tuple[str, object] = ("ordinal", target_ordinal)
    else:
        target_symbol = ("name", target_symbol_text)

    return _resolve_import(
        tree,
        target_module,
        target_symbol,
        stack | {identity},
        chain + (ref_label,),
    )


def inspect_imports(tree: OSTree, image: PEImage) -> OSImportResult:
    missing: Set[str] = set()
    unknown: Set[str] = set()
    details: Set[str] = set()
    for import_ in image.imports:
        symbol = _symbol_key(import_)
        resolution = _resolve_import(tree, import_.module, symbol, frozenset(), ())
        if resolution.outcome == "missing":
            missing.add(_format_ref(import_.module, symbol))
            if resolution.detail:
                details.add(resolution.detail)
        elif resolution.outcome == "unknown":
            unknown.add(resolution.detail or "unknown resolution failure")
        elif resolution.outcome != "resolved":
            unknown.add(f"unexpected resolution outcome {resolution.outcome!r}")

    missing_sorted = _sorted_unique(missing)
    unknown_sorted = _sorted_unique(unknown)
    if unknown_sorted:
        outcome = "unknown"
    elif missing_sorted:
        outcome = "missing"
    else:
        outcome = "ok"
    return OSImportResult(
        outcome=outcome,
        missing=missing_sorted,
        unknown=unknown_sorted,
        details=_sorted_unique(details),
    )


def analyze_driver(
    driver_rel: str,
    driver_path: Path,
    wp81: OSTree,
    wp80: OSTree,
) -> Dict[str, str]:
    row = {
        "driver": driver_rel,
        "package": UNKNOWN,
        "hardware_id": UNKNOWN,
        "start_type": UNKNOWN,
        "provider": UNKNOWN,
        "missing_wp81": UNKNOWN,
        "missing_wp80": UNKNOWN,
        "kmdf_required": UNKNOWN,
        "catalog": UNKNOWN,
        "status": "unreadable",
        "notes": "",
    }

    try:
        data = driver_path.read_bytes()
        image = parse_pe(data, driver_rel)
    except PEError as exc:
        row["notes"] = f"driver parse error: {exc}"
        return row
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        row["notes"] = f"driver read error: {reason}"
        return row

    notes: List[str] = []
    provider = image.company or image.product
    if provider:
        row["provider"] = provider
        if "microsoft" in provider.casefold():
            notes.append("origin=inbox")
        else:
            notes.append("origin=vendor")
    if any(import_.delay for import_ in image.imports):
        notes.append("delay-load imports included")

    result81 = inspect_imports(wp81, image)
    result80 = inspect_imports(wp80, image)

    row["missing_wp81"] = (
        UNKNOWN if result81.outcome == "unknown" else ";".join(result81.missing)
    )
    row["missing_wp80"] = (
        UNKNOWN if result80.outcome == "unknown" else ";".join(result80.missing)
    )

    for tag, result in (("wp81", result81), ("wp80", result80)):
        for reason in result.unknown:
            notes.append(f"{tag}: {reason}")
        if result.outcome == "unknown" and result.missing:
            notes.append(f"{tag}: known missing " + ",".join(result.missing))
        for detail in result.details:
            notes.append(f"{tag}: {detail}")

    if result81.outcome == "unknown" or result80.outcome == "unknown":
        row["status"] = "unknown"
    elif result81.outcome == "missing" or result80.outcome == "missing":
        row["status"] = "missing-imports"
    else:
        row["status"] = "imports-ok"

    row["notes"] = "; ".join(notes)
    return row


def analyze(
    mi4: OSTree, wp81: OSTree, wp80: OSTree
) -> List[Dict[str, str]]:
    rows = [
        analyze_driver(rel, path, wp81, wp80)
        for rel, path in inventory_drivers(mi4)
    ]
    rows.sort(key=lambda row: _sort_key(row["driver"]))
    return rows


def write_report(rows: Sequence[Dict[str, str]], output: str) -> None:
    out_path = Path(output)
    if out_path.exists() and out_path.is_dir():
        raise InputError(f"output path is a directory: {output}")
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(
                handle,
                fieldnames=CSV_COLUMNS,
                lineterminator="\n",
                extrasaction="raise",
            )
            writer.writeheader()
            for row in rows:
                writer.writerow({column: row[column] for column in CSV_COLUMNS})
    except OSError as exc:
        reason = exc.strerror or str(exc)
        raise InputError(f"cannot write output report {output}: {reason}") from exc


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Compare Mi 4 driver imports against extracted WP8.1 and WP8.0 "
            "MainOS trees. Only import resolution is examined."
        )
    )
    parser.add_argument("--mi4", required=True, help="extracted Mi 4 MainOS tree")
    parser.add_argument(
        "--wp81", required=True, help="extracted WP8.1 donor MainOS tree"
    )
    parser.add_argument(
        "--wp80", required=True, help="extracted WP8.0 GDR3 donor MainOS tree"
    )
    parser.add_argument("--out", required=True, help="CSV report path")
    args = parser.parse_args(argv)

    try:
        mi4 = OSTree(args.mi4, "mi4")
        wp81 = OSTree(args.wp81, "wp81")
        wp80 = OSTree(args.wp80, "wp80")
        rows = analyze(mi4, wp81, wp80)
        write_report(rows, args.out)
    except InputError as exc:
        print(f"{parser.prog}: error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
