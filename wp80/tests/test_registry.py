import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
WP80_DIR = TESTS_DIR.parent
for directory in (str(WP80_DIR), str(TESTS_DIR)):
    if directory not in sys.path:
        sys.path.insert(0, directory)

from hive_builder import (  # noqa: E402
    REG_BINARY,
    REG_DWORD,
    REG_MULTI_SZ,
    REG_QWORD,
    hive_bytes,
    software_hive,
    system_versions_hive,
    versions_values,
)
from profiles import (  # noqa: E402
    PROFILE_BY_NAME,
    extract_os_build,
    file_hashes,
)
from registry import RegistryError, RegistryHive  # noqa: E402


class RegistryTests(unittest.TestCase):
    def test_round_trip_values_and_case_insensitive_lookup(self):
        raw = hive_bytes(
            {
                "name": "ROOT",
                "values": {
                    "Default": (REG_MULTI_SZ, ["one", "two"]),
                    "Number": 42,
                    "Big": (REG_QWORD, 0x123456789ABCDEF0),
                    "Blob": (REG_BINARY, b"\x01\x02\x03"),
                },
                "subkeys": {
                    "Microsoft": {
                        "subkeys": {
                            "Café": {"values": {"Text": "value"}}
                        }
                    }
                },
            }
        )
        hive = RegistryHive(raw)
        self.assertEqual(hive.get_value("", "default").multi_sz(), ["one", "two"])
        self.assertEqual(hive.get_value("", "NUMBER").integer(), 42)
        self.assertEqual(
            hive.get_value("", "Big").qword(), 0x123456789ABCDEF0
        )
        self.assertEqual(hive.get_value("", "Blob").data, b"\x01\x02\x03")
        self.assertEqual(
            hive.get_value("microsoft\\CAFÉ", "text").text(), "value"
        )
        paths = [path for path, _key in hive.iter_keys()]
        self.assertIn("Microsoft", paths)
        self.assertIn("Microsoft\\Café", paths)

    def test_real_wp_system_versions_schema(self):
        # Values observed in a real Lumia 1520 GDR3 SYSTEM hive.
        gdr3 = hive_bytes(
            {
                "name": "ROOT",
                "subkeys": {
                    "Versions": {
                        "values": {
                            "Builder": "wpbldlab",
                            "BuildNumber": "150",
                            "Label": "WP8_CXE_GDR3",
                            "MajorVersion": "8",
                            "MinorVersion": "00",
                            "ParentBranchBuild": "10517",
                            "QFELevel": "10517",
                            "TimeStamp": "20131007-1506",
                        }
                    }
                },
            }
        )
        build = extract_os_build(gdr3)
        self.assertEqual(build["build"], "8.0.10517.150")
        self.assertEqual(build["build_tuple"], (8, 0, 10517, 150))
        self.assertTrue(build["registry_key_found"])
        self.assertEqual(build["registry_values"]["MinorVersion"], "00")
        self.assertEqual(build["registry_values"]["Label"], "WP8_CXE_GDR3")

        # Values observed in a real Lumia 930 WP8.1 SYSTEM hive.
        wp81 = system_versions_hive("8.10.14219.341")
        wp81_result = extract_os_build(wp81)
        self.assertEqual(wp81_result["build"], "8.10.14219.341")
        self.assertEqual(wp81_result["build_tuple"], (8, 10, 14219, 341))

        # WP10/W10M uses the same SYSTEM\Versions layout.
        wp10 = system_versions_hive("10.0.14393.953")
        wp10_result = extract_os_build(wp10)
        self.assertEqual(wp10_result["build"], "10.0.14393.953")
        self.assertEqual(wp10_result["build_tuple"], (10, 0, 14393, 953))

    def test_software_currentversion_is_not_os_build(self):
        # Real firmware SOFTWARE hives contain stale WinPE 6.0.6001 metadata.
        stale = software_hive("6.0.6001.16437")
        result = extract_os_build(stale)
        self.assertIsNone(result["build"])
        self.assertFalse(result["registry_key_found"])
        self.assertIn("missing registry key SYSTEM\\Versions", result["error"])

        malformed = system_versions_hive(
            "8.0.10517.150", extra={"ParentBranchBuild": "not-a-number"}
        )
        bad = extract_os_build(malformed)
        self.assertIsNone(bad["build"])
        self.assertIn("SYSTEM\\Versions", bad["error"])
        self.assertIn("ParentBranchBuild", bad["error"])

    def test_profile_build_rules(self):
        icon = PROFILE_BY_NAME["icon"]
        self.assertTrue(icon.matches_build((8, 0, 10521, 155))[0])
        for rejected in (
            (8, 0, 10512, 142),
            (8, 0, 10512, 145),
            (8, 0, 10517, 150),
            (8, 0, 10501, 127),
            (8, 0, 10211, 204),
            (8, 10, 14219, 341),
            None,
        ):
            self.assertFalse(icon.matches_build(rejected)[0], rejected)
        lumia1520 = PROFILE_BY_NAME["lumia1520"]
        self.assertTrue(lumia1520.matches_build((8, 0, 10517, 150))[0])
        self.assertFalse(lumia1520.matches_build((8, 0, 10512, 142))[0])
        self.assertFalse(lumia1520.matches_build((8, 0, 10521, 155))[0])
        mi4 = PROFILE_BY_NAME["mi4"]
        self.assertTrue(mi4.matches_build((10, 0, 10586, 63))[0])
        self.assertFalse(mi4.matches_build((10, 0, 10586, 62))[0])
        self.assertEqual(mi4.expected_disk_size_bytes, 10737418240)
        lumia = PROFILE_BY_NAME["lumia930"]
        self.assertTrue(lumia.matches_build((8, 10, 14219, 341))[0])

    def test_malformed_hives_raise_clean_errors(self):
        with self.assertRaises(RegistryError):
            RegistryHive(b"not a hive")
        with self.assertRaises(RegistryError):
            RegistryHive(b"regf" + b"\0" * 5000)
        valid = system_versions_hive("8.0.10521.155")
        with self.assertRaises(RegistryError):
            RegistryHive(valid[:len(valid) // 2])

    def test_file_hashes_records_sha1_and_sha256(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "data.bin"
            path.write_bytes(b"abcdef")
            size, sha1, sha256 = file_hashes(path)
            self.assertEqual(size, 6)
            self.assertEqual(
                sha1, "1f8ac10f23c5b5bc1167bda84b833e5c057a77d2"
            )
            self.assertEqual(
                sha256,
                "bef57ec7f53a6d40beb640a780a639c83bc29ac8a9816f1fc6c5c6dcd93c4721",
            )

    def test_missing_versions_key_reports_no_build(self):
        raw = hive_bytes({"name": "ROOT", "subkeys": {"Other": {}}})
        result = extract_os_build(raw)
        self.assertIsNone(result["build"])
        self.assertFalse(result["registry_key_found"])
        self.assertIn("missing registry key SYSTEM\\Versions", result["error"])


if __name__ == "__main__":
    unittest.main()
