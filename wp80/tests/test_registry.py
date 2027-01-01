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

    def test_os_build_full_and_split_metadata(self):
        build = extract_os_build(software_hive("8.0.10512.142"))
        self.assertEqual(build["build"], "8.0.10512.142")
        self.assertEqual(build["build_tuple"], (8, 0, 10512, 142))

        split = hive_bytes(
            {
                "name": "ROOT",
                "subkeys": {
                    "Microsoft": {
                        "subkeys": {
                            "Windows NT": {
                                "subkeys": {
                                    "CurrentVersion": {
                                        "values": {
                                            "CurrentVersion": "10.0",
                                            "CurrentBuildNumber": "10586",
                                            "UBR": 63,
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
            }
        )
        split_build = extract_os_build(split)
        self.assertEqual(split_build["build"], "10.0.10586.63")
        self.assertEqual(split_build["build_tuple"], (10, 0, 10586, 63))

    def test_profile_build_rules(self):
        icon = PROFILE_BY_NAME["icon"]
        self.assertTrue(icon.matches_build((8, 0, 10512, 142))[0])
        self.assertTrue(icon.matches_build((8, 0, 10512, 145))[0])
        self.assertFalse(icon.matches_build((8, 10, 14219, 341))[0])
        self.assertFalse(icon.matches_build((8, 0, 10211, 204))[0])
        self.assertFalse(icon.matches_build(None)[0])
        mi4 = PROFILE_BY_NAME["mi4"]
        self.assertTrue(mi4.matches_build((10, 0, 10586, 63))[0])
        self.assertFalse(mi4.matches_build((10, 0, 10586, 62))[0])
        lumia = PROFILE_BY_NAME["lumia930"]
        self.assertTrue(lumia.matches_build((8, 10, 14219, 341))[0])

    def test_malformed_hives_raise_clean_errors(self):
        with self.assertRaises(RegistryError):
            RegistryHive(b"not a hive")
        with self.assertRaises(RegistryError):
            RegistryHive(b"regf" + b"\0" * 5000)
        valid = software_hive("8.0.10512.142")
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

    def test_missing_software_key_reports_no_build(self):
        raw = hive_bytes({"name": "ROOT", "subkeys": {"Other": {}}})
        result = extract_os_build(raw)
        self.assertIsNone(result["build"])
        self.assertFalse(result["registry_key_found"])
        self.assertIn("missing registry key", result["error"])


if __name__ == "__main__":
    unittest.main()
