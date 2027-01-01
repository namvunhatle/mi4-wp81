"""Extracted-tree fixtures for evidence-report tests."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, Optional

from hive_builder import REG_MULTI_SZ, hive_bytes, software_hive, versions_values
from pe_builder import build_pe


def evidence_system_hive(
    *,
    build: str = "8.0.10521.155",
    include_extra_service: bool = False,
    include_disk: bool = True,
    include_device_id: bool = True,
) -> bytes:
    services = {
        "TestSvc": {
            "values": {
                "Start": 3,
                "Type": 1,
                "Group": "Base",
                "ImagePath": r"\SystemRoot\System32\Drivers\test.sys",
                "DependOnService": (REG_MULTI_SZ, []),
            }
        }
    }
    if include_disk:
        services["BootDisk"] = {
            "values": {
                "Start": 0,
                "Type": 1,
                "Group": "Boot Bus Extender",
                "Tag": 1,
                "ImagePath": r"\SystemRoot\System32\Drivers\disk.sys",
                "DependOnService": (REG_MULTI_SZ, []),
            }
        }
    if include_extra_service:
        services["ExtraSvc"] = {
            "values": {
                "Start": 2,
                "Type": 0x10,
                "Group": "PlugPlay",
                "ImagePath": r"\SystemRoot\System32\svchost.exe -k extra",
                "DependOnService": (REG_MULTI_SZ, []),
            }
        }
    device_ids = (
        {
            "ACPI": {
                "subkeys": {
                    "PNP0A03": {"values": {"pkg~test": "installed"}}
                }
            }
        }
        if include_device_id
        else {}
    )
    return hive_bytes(
        {
            "name": "ROOT",
            "subkeys": {
                "Select": {
                    "values": {"Current": 1, "Default": 1, "LastKnownGood": 1}
                },
                "ControlSet001": {
                    "subkeys": {
                        "Control": {
                            "subkeys": {
                                "ServiceGroupOrder": {
                                    "values": {
                                        "List": (
                                            REG_MULTI_SZ,
                                            ["Boot Bus Extender", "Base", "PlugPlay"],
                                        )
                                    }
                                }
                            }
                        },
                        "Services": {"subkeys": services},
                    }
                },
                "DriverDatabase": {
                    "subkeys": {
                        "DriverPackages": {
                            "subkeys": {
                                "pkg~test": {
                                    "values": {
                                        "Provider": "Contoso",
                                        "Version": "1.0",
                                        "Service": "TestSvc",
                                    }
                                }
                            }
                        },
                        "DriverInfFiles": {
                            "subkeys": {"oem1.inf": {"values": {"": "pkg~test"}}}
                        },
                        "DriverFiles": {
                            "subkeys": {"test.sys": {"values": {"": "pkg~test"}}}
                        },
                        "DeviceIds": {"subkeys": device_ids},
                    }
                },
                "Versions": {"values": versions_values(build)},
            },
        }
    )


def make_evidence_tree(
    root: Path,
    *,
    build: str = "8.0.10521.155",
    wdf_version: str = "1.13.0.0",
    drivers: Optional[Dict[str, bytes]] = None,
    catalog_files: Optional[Dict[str, bytes]] = None,
    include_extra_service: bool = False,
    include_disk: bool = True,
    include_device_id: bool = True,
) -> Path:
    files: Dict[str, bytes] = {
        "Windows/System32/config/system": evidence_system_hive(
            build=build,
            include_extra_service=include_extra_service,
            include_disk=include_disk,
            include_device_id=include_device_id,
        ),
        "Windows/System32/config/software": software_hive("6.0.6001.16437"),
        "Windows/System32/ntoskrnl.exe": build_pe(exports=[("Foo", 1, None)]),
        "Windows/System32/Drivers/wdf01000.sys": build_pe(
            version_fields={"FileVersion": wdf_version}
        ),
        "Windows/System32/Drivers/wdfldr.sys": build_pe(
            version_fields={"FileVersion": wdf_version}
        ),
    }
    for relative, data in (drivers or {}).items():
        relative = relative.lstrip("/")
        if not relative.casefold().startswith("drivers/"):
            relative = "Drivers/" + relative
        files[f"Windows/System32/{relative}"] = data
    for name, data in (catalog_files or {}).items():
        files[
            f"Windows/System32/catroot/{{F750E6C3-38EE-11D1-85E5-00C04FC295EE}}/{name}"
        ] = data
    for relative, data in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return root
