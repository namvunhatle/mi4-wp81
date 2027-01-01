"""Read-only SYSTEM hive evidence: control sets, services and boot order.

Parses active control set selection, service registration/start types/load
groups/dependencies, boot-service ordering and DriverDatabase package/device
ID/file associations. Unsupported or missing structures are reported as
issues/unknowns rather than filled with assumptions.
"""

from __future__ import annotations

import heapq
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from registry import RegistryError, RegistryHive, RegistryKey, RegistryValue

START_TYPES = {
    0: "boot",
    1: "system",
    2: "auto",
    3: "demand",
    4: "disabled",
}

SERVICE_TYPE_FLAGS = {
    0x1: "kernel-driver",
    0x2: "file-system-driver",
    0x4: "adapter",
    0x8: "recognizer",
    0x10: "win32-own",
    0x20: "win32-share",
    0x40: "user-service",
    0x80: "user-service-instance",
}

PRIORITY_KEYWORDS = [
    ("storage", ("scsi", "stor", "disk", "mmc", "sd", "ufs", "nvme")),
    ("interrupt", ("interrupt", "int", "gic", "gpio")),
    ("bus", ("pci", "bus", "platform", "i2c", "spi", "usb")),
    ("clock", ("clock", "clk", "timer")),
    ("power", ("power", "pmic", "rpm", "regulator", "battery", "charger")),
    ("display", ("display", "gpu", "dx", "kgsl", "mdp")),
    ("touch", ("touch", "hid", "input")),
]


class BootDepsError(Exception):
    pass


def _text(value: Optional[RegistryValue]) -> Optional[str]:
    if value is None:
        return None
    text = value.text_or_none()
    if text is not None:
        return text
    return None


def _text_or_number(value: Optional[RegistryValue]) -> Optional[str]:
    if value is None:
        return None
    return value.as_text_or_int()


def _int_value(key: RegistryKey, name: str) -> Optional[int]:
    value = key.value(name)
    if value is None:
        return None
    number = value.integer()
    if number is not None:
        return number
    text = value.text_or_none()
    if text is not None:
        try:
            return int(text.strip(), 0)
        except ValueError:
            return None
    return None


def _multi_value(key: RegistryKey, name: str) -> List[str]:
    value = key.value(name)
    if value is None:
        return []
    if value.value_type == 7:
        try:
            return value.multi_sz()
        except UnicodeDecodeError:
            return []
    text = value.text_or_none()
    if text is not None:
        return [part for part in text.split("\0") if part]
    return []


def _decoded_values(key: RegistryKey) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for name in sorted(key.values, key=lambda item: item.casefold()):
        value = key.values[name]
        text = value.as_text_or_int()
        if text is not None:
            result[name] = text
        else:
            result[name] = {
                "type": value.value_type,
                "length": len(value.data),
                "hex_prefix": value.data[:64].hex(),
            }
    return result


def _service_type_labels(raw: Optional[int]) -> List[str]:
    if raw is None:
        return []
    labels = [
        label
        for flag, label in SERVICE_TYPE_FLAGS.items()
        if raw & flag
    ]
    if not labels:
        return [f"raw-0x{raw:x}"]
    return labels


def active_control_set(hive: RegistryHive) -> Dict[str, Any]:
    select = hive.get_key("Select")
    info: Dict[str, Any] = {
        "select_key_present": select is not None,
        "select_values": {},
        "active": None,
        "exists": False,
        "candidates": [],
        "issues": [],
    }
    if select is not None:
        for name in ("Current", "Default", "LastKnownGood"):
            number = _int_value(select, name)
            if number is not None:
                info["select_values"][name] = number
        current = info["select_values"].get("Current")
        if current is None:
            info["issues"].append("Select\\Current is missing or unreadable")
        else:
            active = f"ControlSet{current:03d}"
            info["active"] = active
            info["exists"] = hive.get_key(active) is not None
            if not info["exists"]:
                info["issues"].append(
                    f"Select\\Current points to missing {active}"
                )
        for name in ("Default", "LastKnownGood"):
            if name in info["select_values"]:
                candidate = f"ControlSet{info['select_values'][name]:03d}"
                if candidate not in info["candidates"]:
                    info["candidates"].append(candidate)
    else:
        info["issues"].append("SYSTEM\\Select key is missing")
    try:
        for key in sorted(
            (child.name for child in hive.root.subkeys().values()),
            key=str.casefold,
        ):
            if key.casefold().startswith("controlset") and key not in info["candidates"]:
                info["candidates"].append(key)
    except RegistryError as exc:
        info["issues"].append(str(exc))
    return info


def _priority_classes(name: str, group: str) -> List[str]:
    haystack = f"{name} {group}".casefold()
    return [
        label
        for label, keywords in PRIORITY_KEYWORDS
        if any(keyword in haystack for keyword in keywords)
    ]


def parse_services(
    hive: RegistryHive, control_set: Optional[str]
) -> Dict[str, Dict[str, Any]]:
    if not control_set:
        return {}
    services_key = hive.get_key(f"{control_set}\\Services")
    if services_key is None:
        return {}
    services: Dict[str, Dict[str, Any]] = {}
    for service_key in sorted(
        services_key.subkeys().values(), key=lambda item: item.name.casefold()
    ):
        name = service_key.name
        start = _int_value(service_key, "Start")
        service_type = _int_value(service_key, "Type")
        group = _text(service_key.value("Group")) or ""
        image_path = _text(service_key.value("ImagePath"))
        tag = _int_value(service_key, "Tag")
        error_control = _int_value(service_key, "ErrorControl")
        dependencies = sorted(
            _multi_value(service_key, "DependOnService"), key=str.casefold
        )
        depend_groups = sorted(
            _multi_value(service_key, "DependOnGroup"), key=str.casefold
        )
        services[name] = {
            "name": name,
            "start": start,
            "start_type": START_TYPES.get(start, f"raw-{start}") if start is not None else "unknown",
            "type": service_type,
            "type_labels": _service_type_labels(service_type),
            "group": group,
            "tag": tag,
            "error_control": error_control,
            "image_path": image_path,
            "depend_on_service": dependencies,
            "depend_on_group": depend_groups,
            "display_name": _text(service_key.value("DisplayName")),
            "object_name": _text(service_key.value("ObjectName")),
            "priority_classes": _priority_classes(name, group),
        }
    return services


def _group_order(hive: RegistryHive, control_set: Optional[str]) -> List[str]:
    if not control_set:
        return []
    for key_name in ("ServiceGroupOrder", "GroupOrder"):
        key = hive.get_key(f"{control_set}\\Control\\{key_name}")
        if key is not None:
            values = _multi_value(key, "List")
            if values:
                return values
    return []


def _dependency_issues(services: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    by_casefold = {name.casefold(): name for name in services}
    missing: List[Dict[str, str]] = []
    graph: Dict[str, List[str]] = {}
    for name, service in services.items():
        deps = []
        for dependency in service["depend_on_service"]:
            key = dependency.casefold()
            if key in by_casefold:
                deps.append(by_casefold[key])
            else:
                missing.append({"service": name, "missing": dependency})
        graph[name] = sorted(set(deps), key=str.casefold)
    # DFS cycle detection, deterministic order.
    state: Dict[str, int] = {}
    stack: List[str] = []
    cycles: List[List[str]] = []

    def visit(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for child in graph.get(node, []):
            if state.get(child, 0) == 0:
                visit(child)
            elif state.get(child) == 1:
                start = stack.index(child)
                cycles.append(stack[start:] + [child])
        stack.pop()
        state[node] = 2

    for node in sorted(graph, key=str.casefold):
        if state.get(node, 0) == 0:
            visit(node)
    return {"missing_dependencies": missing, "dependency_cycles": cycles}


def boot_service_order(
    services: Dict[str, Dict[str, Any]], group_order: List[str]
) -> List[Dict[str, Any]]:
    order_index: Dict[str, int] = {
        group.casefold(): index for index, group in enumerate(group_order)
    }
    boot = [
        service
        for service in services.values()
        if service["start"] in (0, 1)
        and any(
            label in ("kernel-driver", "file-system-driver", "adapter")
            for label in service["type_labels"]
        )
    ]
    def sort_key(service: Dict[str, Any]) -> Tuple[int, int, str]:
        return (
            order_index.get(service["group"].casefold(), len(order_index) + 1),
            service["tag"] if service["tag"] is not None else 1 << 30,
            service["name"].casefold(),
        )

    # Dependency-aware topological order: a dependency starts before its
    # dependent; otherwise group order/tag/name breaks ties.
    by_casefold = {service["name"].casefold(): service for service in boot}
    remaining = set(by_casefold)
    indegree: Dict[str, int] = {}
    dependents: Dict[str, List[str]] = {name: [] for name in by_casefold}
    for key, service in by_casefold.items():
        dependencies = [
            dependency.casefold()
            for dependency in service["depend_on_service"]
            if dependency.casefold() in by_casefold
        ]
        indegree[key] = len(set(dependencies))
        for dependency in set(dependencies):
            dependents[dependency].append(key)
    ready: List[Tuple[Tuple[int, int, str], str]] = []
    for key in remaining:
        if indegree[key] == 0:
            heapq.heappush(ready, (sort_key(by_casefold[key]), key))
    order_keys: List[str] = []
    while ready:
        _key, name = heapq.heappop(ready)
        if name not in remaining:
            continue
        remaining.remove(name)
        order_keys.append(name)
        for dependent in dependents[name]:
            indegree[dependent] -= 1
            if indegree[dependent] == 0 and dependent in remaining:
                heapq.heappush(ready, (sort_key(by_casefold[dependent]), dependent))
    if remaining:
        # Dependency cycle: still emit deterministic group/tag order.
        order_keys.extend(sorted(remaining, key=lambda name: sort_key(by_casefold[name])))
    ordered = []
    for index, key in enumerate(order_keys):
        service = by_casefold[key]
        ordered.append(
            {
                "order": index + 1,
                "name": service["name"],
                "start_type": service["start_type"],
                "group": service["group"],
                "tag": service["tag"],
                "image_path": service["image_path"],
                "depend_on_service": service["depend_on_service"],
                "depend_on_group": service["depend_on_group"],
                "priority_classes": service["priority_classes"],
            }
        )
    return ordered


def parse_driver_database(hive: RegistryHive) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "present": False,
        "packages": [],
        "inf_files": [],
        "driver_files": [],
        "device_ids": [],
        "issues": [],
    }
    database = hive.get_key("DriverDatabase")
    if database is None:
        result["issues"].append("SYSTEM\\DriverDatabase key is missing")
        return result
    result["present"] = True

    packages_key = database.subkey("DriverPackages")
    if packages_key is not None:
        for package_key in sorted(
            packages_key.subkeys().values(), key=lambda item: item.name.casefold()
        ):
            services: Set[str] = set()
            stack = [package_key]
            while stack:
                node = stack.pop()
                for value in node.values.values():
                    if value.name.casefold() == "service":
                        text = value.text_or_none()
                        if text:
                            services.add(text)
                stack.extend(node.subkeys().values())
            values = _decoded_values(package_key)
            result["packages"].append(
                {
                    "name": package_key.name,
                    "values": values,
                    "provider": values.get("Provider") or values.get("provider"),
                    "version": values.get("Version") or values.get("version"),
                    "service_names": sorted(services, key=str.casefold),
                    "configuration_subkeys": sorted(
                        package_key.subkeys().keys(), key=str.casefold
                    ),
                }
            )
    else:
        result["issues"].append("DriverDatabase\\DriverPackages is missing")

    inf_key = database.subkey("DriverInfFiles")
    if inf_key is not None:
        for child in sorted(
            inf_key.subkeys().values(), key=lambda item: item.name.casefold()
        ):
            result["inf_files"].append(
                {"name": child.name, "values": _decoded_values(child)}
            )

    files_key = database.subkey("DriverFiles")
    if files_key is not None:
        for child in sorted(
            files_key.subkeys().values(), key=lambda item: item.name.casefold()
        ):
            result["driver_files"].append(
                {
                    "name": child.name,
                    "values": _decoded_values(child),
                    "subkeys": sorted(child.subkeys().keys(), key=str.casefold),
                }
            )

    device_key = database.subkey("DeviceIds")
    if device_key is not None:
        stack: List[Tuple[str, RegistryKey]] = [("", device_key)]
        while stack:
            suffix, node = stack.pop()
            packages = sorted(
                (name for name in node.values if name),
                key=str.casefold,
            )
            if packages or node.values:
                result["device_ids"].append(
                    {
                        "id": suffix,
                        "packages": packages,
                        "values": _decoded_values(node),
                    }
                )
            for name, child in sorted(
                node.subkeys().items(), key=lambda item: item[0].casefold()
            ):
                child_suffix = f"{suffix}\\{name}" if suffix else name
                stack.append((child_suffix, child))
        result["device_ids"].sort(key=lambda item: (item["id"].casefold(), item["id"]))
    return result


def analyze_system_hive(hive_path: str | Path) -> Dict[str, Any]:
    path = Path(hive_path)
    try:
        hive = RegistryHive(path)
    except (RegistryError, OSError) as exc:
        raise BootDepsError(f"cannot read SYSTEM hive {path}: {exc}") from exc
    control = active_control_set(hive)
    services = parse_services(hive, control["active"])
    group_order = _group_order(hive, control["active"])
    dependency = _dependency_issues(services)
    ordered = boot_service_order(services, group_order)
    database = parse_driver_database(hive)
    start_counts: Dict[str, int] = {}
    for service in services.values():
        label = service["start_type"]
        start_counts[label] = start_counts.get(label, 0) + 1
    return {
        "source": str(path),
        "active_control_set": control,
        "group_order": group_order,
        "service_count": len(services),
        "start_counts": dict(sorted(start_counts.items())),
        "services": [
            services[name]
            for name in sorted(services, key=str.casefold)
        ],
        "boot_services": ordered,
        "dependency_issues": dependency,
        "driver_database": database,
    }


def _service_map(analysis: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {service["name"].casefold(): service for service in analysis["services"]}


def _device_ids_map(database: Dict[str, Any]) -> Dict[str, List[str]]:
    return {
        item["id"].casefold(): item["packages"]
        for item in database.get("device_ids", [])
    }


def compare_system_hives(
    mi4_path: str | Path,
    wp81_path: str | Path,
    wp80_path: str | Path,
) -> Dict[str, Any]:
    analyses = {
        "mi4": analyze_system_hive(mi4_path),
        "wp81": analyze_system_hive(wp81_path),
        "wp80": analyze_system_hive(wp80_path),
    }
    service_maps = {key: _service_map(value) for key, value in analyses.items()}
    mi4_services = service_maps["mi4"]
    comparisons: Dict[str, Any] = {}
    for donor in ("wp81", "wp80"):
        donor_services = service_maps[donor]
        only_mi4 = sorted(
            {mi4_services[name]["name"] for name in mi4_services if name not in donor_services},
            key=str.casefold,
        )
        only_donor = sorted(
            {donor_services[name]["name"] for name in donor_services if name not in mi4_services},
            key=str.casefold,
        )
        changed: List[Dict[str, Any]] = []
        fields = (
            "start",
            "start_type",
            "type",
            "group",
            "tag",
            "image_path",
            "depend_on_service",
            "depend_on_group",
        )
        for name in sorted(set(mi4_services) & set(donor_services), key=str.casefold):
            left = mi4_services[name]
            right = donor_services[name]
            diffs = {
                field: {"mi4": left.get(field), donor: right.get(field)}
                for field in fields
                if left.get(field) != right.get(field)
            }
            if diffs:
                changed.append({"service": left["name"], "differences": diffs})

        mi4_ids = _device_ids_map(analyses["mi4"]["driver_database"])
        donor_ids = _device_ids_map(analyses[donor]["driver_database"])
        mi4_id_names = {
            item["id"].casefold(): item["id"]
            for item in analyses["mi4"]["driver_database"]["device_ids"]
        }
        device_only_mi4 = sorted(
            [
                item["id"]
                for item in analyses["mi4"]["driver_database"]["device_ids"]
                if item["id"].casefold() not in donor_ids
            ],
            key=str.casefold,
        )
        device_only_donor = sorted(
            [
                item["id"]
                for item in analyses[donor]["driver_database"]["device_ids"]
                if item["id"].casefold() not in mi4_ids
            ],
            key=str.casefold,
        )
        device_package_diffs = []
        for key in sorted(set(mi4_ids) & set(donor_ids), key=str.casefold):
            if sorted(mi4_ids[key], key=str.casefold) != sorted(
                donor_ids[key], key=str.casefold
            ):
                device_package_diffs.append(
                    {
                        "id": mi4_id_names.get(key, key),
                        "mi4_packages": sorted(mi4_ids[key], key=str.casefold),
                        donor + "_packages": sorted(donor_ids[key], key=str.casefold),
                    }
                )

        mi4_packages = {
            item["name"].casefold(): item
            for item in analyses["mi4"]["driver_database"]["packages"]
        }
        donor_packages = {
            item["name"].casefold(): item
            for item in analyses[donor]["driver_database"]["packages"]
        }
        comparisons[donor] = {
            "services_only_in_mi4": only_mi4,
            "services_only_in_donor": only_donor,
            "service_differences": changed,
            "device_ids_only_in_mi4": device_only_mi4,
            "device_ids_only_in_donor": device_only_donor,
            "device_id_package_differences": device_package_diffs,
            "packages_only_in_mi4": sorted(
                {mi4_packages[key]["name"] for key in mi4_packages if key not in donor_packages},
                key=str.casefold,
            ),
            "packages_only_in_donor": sorted(
                {donor_packages[key]["name"] for key in donor_packages if key not in mi4_packages},
                key=str.casefold,
            ),
            "package_common_count": len(set(mi4_packages) & set(donor_packages)),
            "boot_service_order_changed": [
                item["name"] for item in analyses["mi4"]["boot_services"]
            ] != [item["name"] for item in analyses[donor]["boot_services"]],
        }
    return {
        "analyses": analyses,
        "comparisons": comparisons,
        "limits": [
            "ACPI device enumeration is not derived from this registry view",
            "boot dependency analysis reports service registration evidence only",
        ],
    }
