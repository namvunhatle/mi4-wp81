import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
WP80_DIR = TESTS_DIR.parent
for directory in (str(WP80_DIR), str(TESTS_DIR)):
    if directory not in sys.path:
        sys.path.insert(0, directory)

from bootdeps import (  # noqa: E402
    analyze_system_hive,
    compare_system_hives,
    parse_services,
)
from hive_builder import REG_DWORD, REG_MULTI_SZ, hive_bytes  # noqa: E402
from registry import RegistryHive  # noqa: E402


def service(name, start=0, type_=1, group="", tag=None, deps=None, image=None):
    values = {
        "Start": start,
        "Type": type_,
        "Group": group,
        "ImagePath": image or rf"\SystemRoot\System32\Drivers\{name}.sys",
        "DependOnService": (REG_MULTI_SZ, deps or []),
    }
    if tag is not None:
        values["Tag"] = tag
    return {"values": values}


def system_hive(
    *,
    current_control_set=2,
    include_disk=True,
    include_extra_service=False,
    include_device_id=True,
    include_package=True,
):
    services = {
        "MyBus": service("MyBus", start=0, type_=1, group="Boot Bus Extender", tag=2),
        "MyDisk": service(
            "MyDisk",
            start=0,
            type_=1,
            group="Boot Bus Extender",
            tag=1,
            deps=["MyBus"],
        ),
        "Orphan": service(
            "Orphan",
            start=1,
            type_=1,
            group="Boot Critical",
            deps=["MissingSvc"],
        ),
        "CycleA": service("CycleA", start=3, deps=["CycleB"]),
        "CycleB": service("CycleB", start=3, deps=["CycleA"]),
    }
    if not include_disk:
        del services["MyDisk"]
    if include_extra_service:
        services["ExtraSvc"] = service(
            "ExtraSvc", start=2, type_=0x10, group="PlugPlay"
        )
    device_ids = {}
    if include_device_id:
        device_ids = {
            "PCI": {
                "subkeys": {
                    "VEN_1234": {
                        "values": {"pkg~one": "installed"}
                    }
                }
            }
        }
    return hive_bytes(
        {
            "name": "ROOT",
            "subkeys": {
                "Select": {
                    "values": {
                        "Current": current_control_set,
                        "Default": 1,
                        "LastKnownGood": 1,
                    }
                },
                "ControlSet001": {"subkeys": {"Services": {"subkeys": {}}}},
                "ControlSet002": {
                    "subkeys": {
                        "Control": {
                            "subkeys": {
                                "ServiceGroupOrder": {
                                    "values": {"List": (REG_MULTI_SZ, ["Boot Bus Extender", "Boot Critical"])}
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
                                "pkg~one": {
                                    "values": {
                                        "Provider": "Contoso",
                                        "Version": "1.0",
                                    },
                                    "subkeys": {
                                        "Configurations": {
                                            "values": {"Service": "MyDisk"}
                                        }
                                    },
                                }
                            }
                        }
                        if include_package
                        else {},
                        "DriverInfFiles": {
                            "subkeys": {"oem1.inf": {"values": {"": "pkg~one"}}}
                        },
                        "DriverFiles": {
                            "subkeys": {"disk.sys": {"values": {"": "pkg~one"}}}
                        },
                        "DeviceIds": {"subkeys": device_ids},
                    }
                },
            },
        }
    )


class BootDepsTests(unittest.TestCase):
    def test_parses_active_control_set_services_and_driver_database(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "system"
            path.write_bytes(system_hive())
            result = analyze_system_hive(path)
            control = result["active_control_set"]
            self.assertEqual(control["active"], "ControlSet002")
            self.assertTrue(control["exists"])
            self.assertEqual(control["select_values"]["Current"], 2)
            self.assertEqual(result["group_order"], ["Boot Bus Extender", "Boot Critical"])
            self.assertIn("kernel-driver", result["services"][0]["type_labels"])
            by_name = {item["name"]: item for item in result["services"]}
            self.assertEqual(by_name["MyDisk"]["start_type"], "boot")
            self.assertEqual(by_name["MyDisk"]["depend_on_service"], ["MyBus"])
            self.assertEqual(by_name["MyDisk"]["priority_classes"], ["storage", "bus"])
            missing = result["dependency_issues"]["missing_dependencies"]
            self.assertIn({"service": "Orphan", "missing": "MissingSvc"}, missing)
            cycles = result["dependency_issues"]["dependency_cycles"]
            self.assertTrue(any(set(cycle) == {"CycleA", "CycleB"} for cycle in cycles))
            boot_names = [item["name"] for item in result["boot_services"]]
            self.assertLess(boot_names.index("MyBus"), boot_names.index("MyDisk"))
            database = result["driver_database"]
            self.assertTrue(database["present"])
            self.assertEqual(database["packages"][0]["name"], "pkg~one")
            self.assertEqual(database["packages"][0]["provider"], "Contoso")
            self.assertIn("MyDisk", database["packages"][0]["service_names"])
            self.assertEqual(
                database["device_ids"][0]["id"], "PCI\\VEN_1234"
            )
            self.assertEqual(database["device_ids"][0]["packages"], ["pkg~one"])
            self.assertEqual(database["driver_files"][0]["name"], "disk.sys")

    def test_compare_hives_reports_service_device_and_package_differences(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            mi4 = root / "mi4"
            wp81 = root / "wp81"
            wp80 = root / "wp80"
            mi4.write_bytes(system_hive(include_extra_service=False))
            wp81.write_bytes(
                system_hive(
                    include_disk=False,
                    include_extra_service=True,
                    include_device_id=False,
                    include_package=False,
                )
            )
            wp80.write_bytes(
                system_hive(
                    include_disk=False,
                    include_extra_service=False,
                    include_device_id=False,
                )
            )
            result = compare_system_hives(mi4, wp81, wp80)
            compared = result["comparisons"]["wp81"]
            self.assertIn("MyDisk", compared["services_only_in_mi4"])
            self.assertIn("ExtraSvc", compared["services_only_in_donor"])
            self.assertIn("PCI\\VEN_1234", compared["device_ids_only_in_mi4"])
            self.assertIn("pkg~one", compared["packages_only_in_mi4"])
            compared80 = result["comparisons"]["wp80"]
            self.assertIn("MyDisk", compared80["services_only_in_mi4"])
            self.assertIn("PCI\\VEN_1234", compared80["device_ids_only_in_mi4"])

    def test_missing_select_and_driver_database_are_reported(self):
        empty = hive_bytes(
            {"name": "ROOT", "values": {"Dummy": 1}, "subkeys": {}}
        )
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "system"
            path.write_bytes(empty)
            result = analyze_system_hive(path)
            self.assertIn(
                "SYSTEM\\Select key is missing",
                result["active_control_set"]["issues"],
            )
            self.assertEqual(result["service_count"], 0)
            self.assertIn(
                "SYSTEM\\DriverDatabase key is missing",
                result["driver_database"]["issues"],
            )

    def test_active_control_set_missing_directory_is_explicit_issue(self):
        raw = system_hive(current_control_set=9)
        hive = RegistryHive(raw)
        result = analyze_system_hive_bytes(raw)
        self.assertEqual(result["active_control_set"]["active"], "ControlSet009")
        self.assertFalse(result["active_control_set"]["exists"])
        self.assertIn(
            "Select\\Current points to missing ControlSet009",
            result["active_control_set"]["issues"],
        )


def analyze_system_hive_bytes(raw: bytes):
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "system"
        path.write_bytes(raw)
        return analyze_system_hive(path)


if __name__ == "__main__":
    unittest.main()
