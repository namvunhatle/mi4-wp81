import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
WP80_DIR = TESTS_DIR.parent
for directory in (str(WP80_DIR), str(TESTS_DIR)):
    if directory not in sys.path:
        sys.path.insert(0, directory)

from acpi import (  # noqa: E402
    compare_acpi_blobs,
    eisa_id_string,
    extract_device_ids,
    parse_acpi_blob,
)
from control import analyze_control  # noqa: E402
from framework import (  # noqa: E402
    analyze_kmdf,
    catalog_coverage,
    scan_framework_files,
)
from ownership import (  # noqa: E402
    comparable_driver_evidence,
    scan_binaries,
)
from pe_builder import build_pe  # noqa: E402


def write_tree(root: Path, files: dict) -> Path:
    for relative, data in files.items():
        parts = relative.split("/")
        for index, part in enumerate(parts):
            if part.casefold() == "windows":
                parts[index] = "Windows"
            elif part.casefold() == "system32":
                parts[index] = "System32"
            elif part.casefold() == "drivers":
                parts[index] = "Drivers"
            elif part.casefold() == "catroot":
                parts[index] = "catroot"
        path = root.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return root


def catalog_bytes(entries: dict) -> bytes:
    output = bytearray(b"\x30\x80")
    for entry in entries.values():
        output.extend(entry)
    return bytes(output)


class OwnershipAndControlTests(unittest.TestCase):
    def test_binary_inventory_categories_and_catalog_hash_evidence(self):
        vendor = build_pe(company="Contoso", exports=[("V", 1, None)])
        inbox = build_pe(company="Microsoft Corporation", exports=[("I", 1, None)])
        bootlib = build_pe(imports=[("ntoskrnl.exe", ["Foo"])])
        halext = b"MZ" + b"\x90" * 100
        catroot = "windows/system32/catroot/{F750E6C3}"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "mi4"
            write_tree(
                root,
                {
                    "windows/system32/drivers/vendor.sys": vendor,
                    "windows/system32/drivers/inbox.sys": inbox,
                    "windows/system32/bootlib.dll": bootlib,
                    "windows/system32/halext8974.dll": halext,
                    "windows/system32/ntoskrnl.exe": build_pe(exports=[("Foo", 1, None)]),
                    f"{catroot}/Contoso~1.cat": catalog_bytes(
                        {"v": b"\x04\x20" + hashlib.sha256(vendor).digest()}
                    ),
                    f"{catroot}/Microsoft-Windows~2.cat": catalog_bytes(
                        {"i": b"\x04\x20" + hashlib.sha256(inbox).digest()}
                    ),
                },
            )
            scan = scan_binaries(root)
            self.assertEqual(scan["signature_verification"], "not-performed")
            self.assertEqual(scan["catalog_summary"]["signature_verification"], "not-performed")
            by_path = {row["path"]: row for row in scan["records"]}
            vendor_row = by_path["Drivers/vendor.sys"]
            self.assertIn("drivers_sys", vendor_row["categories"])
            self.assertEqual(vendor_row["catalog"]["catalog_owner_evidence"], "vendor")
            self.assertFalse(vendor_row["catalog"]["signature_verified"])
            inbox_row = by_path["Drivers/inbox.sys"]
            self.assertEqual(inbox_row["catalog"]["catalog_owner_evidence"], "inbox")
            self.assertIn("hal_extension", by_path["halext8974.dll"]["categories"])
            boot_row = by_path["bootlib.dll"]
            self.assertIn("boot_dll", boot_row["categories"])
            self.assertIn("ntoskrnl.exe", boot_row["kernel_imports"])
            self.assertGreaterEqual(scan["counts"]["drivers_sys"], 2)
            self.assertEqual(scan["counts"]["hal_extension"], 1)
            self.assertEqual(scan["counts"]["boot_dll"], 1)
            self.assertEqual(scan["counts"]["signature_verified"], 0)

            # Comparable subset evidence against another tree.
            wp81 = Path(temp) / "wp81"
            write_tree(
                wp81,
                {
                    "windows/system32/drivers/inbox.sys": inbox,
                    "windows/system32/drivers/vendor.sys": build_pe(exports=[("Old", 1, None)]),
                },
            )
            wp81_scan = scan_binaries(wp81)
            comparison = comparable_driver_evidence(scan, wp81_scan)
            rows = {row["path"]: row for row in comparison["rows"]}
            self.assertEqual(
                rows["Drivers/inbox.sys"]["wp81_presence"], "identical-hash-in-wp81"
            )
            self.assertEqual(
                rows["Drivers/vendor.sys"]["wp81_presence"],
                "path-in-wp81-different-hash",
            )
            self.assertFalse(any(row["signature_verified"] for row in comparison["rows"]))

    def test_control_separates_kernel_only_from_full_imports(self):
        nt = build_pe(exports=[("Foo", 1, None)])
        ok_driver = build_pe(imports=[("ntoskrnl.exe", ["Foo"])])
        vendor_driver = build_pe(
            imports=[("ntoskrnl.exe", ["Foo"]), ("vendor.dll", ["Bar"])]
        )
        kernel_missing = build_pe(imports=[("ntoskrnl.exe", ["MissingFn"])])
        files = {
            "windows/system32/ntoskrnl.exe": nt,
            "windows/system32/drivers/ok.sys": ok_driver,
            "windows/system32/drivers/vendor_missing.sys": vendor_driver,
            "windows/system32/drivers/kernel_missing.sys": kernel_missing,
        }
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            mi4 = write_tree(root / "mi4", files)
            wp81 = write_tree(root / "wp81", {"windows/system32/ntoskrnl.exe": nt})
            wp80 = write_tree(root / "wp80", {"windows/system32/ntoskrnl.exe": nt})
            result = analyze_control(mi4, wp81, wp80)
            rows = {row["driver"]: row for row in result["rows"]}
            self.assertEqual(rows["Drivers/ok.sys"]["full_status"], "imports-ok")
            self.assertEqual(rows["Drivers/ok.sys"]["kernel_status"], "imports-ok")
            vendor = rows["Drivers/vendor_missing.sys"]
            self.assertEqual(vendor["full_status"], "unknown")
            self.assertEqual(vendor["kernel_status"], "imports-ok")
            self.assertIn("missing provider vendor.dll", vendor["full_notes"])
            self.assertEqual(
                rows["Drivers/kernel_missing.sys"]["kernel_missing_wp81"],
                "ntoskrnl.exe!MissingFn",
            )
            self.assertEqual(result["summary"]["difference_count"], 1)
            self.assertEqual(
                result["differences"][0]["driver"], "Drivers/vendor_missing.sys"
            )
            self.assertIn("non-kernel", result["differences"][0]["reason"])
            self.assertEqual(result["summary"]["driver_count"], 3)

    def test_control_with_unreadable_driver(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            nt = build_pe(exports=[("Foo", 1, None)])
            mi4 = write_tree(
                root / "mi4",
                {"windows/system32/drivers/bad.sys": b"not pe"},
            )
            wp81 = write_tree(root / "wp81", {"windows/system32/ntoskrnl.exe": nt})
            wp80 = write_tree(root / "wp80", {"windows/system32/ntoskrnl.exe": nt})
            result = analyze_control(mi4, wp81, wp80)
            self.assertEqual(result["rows"][0]["kernel_status"], "unreadable")
            self.assertEqual(result["summary"]["full_unreadable"], 1)


class FrameworkAndAcpiTests(unittest.TestCase):
    def test_kmdf_framework_versions_and_driver_requirements(self):
        wdf13 = build_pe(version_fields={"FileVersion": "1.13.0.0"})
        wdf11 = build_pe(version_fields={"FileVersion": "1.11.0.0"})
        d111 = build_pe(
            imports=[("wdfldr.sys", ["WdfVersionBind"])],
            version_fields={"KmdfVersion": "1.11.0.0"},
        )
        d115 = build_pe(
            imports=[("wdfldr.sys", ["WdfVersionBind"])],
            version_fields={"KmdfVersion": "1.15.0.0"},
        )
        dunknown = build_pe(imports=[("wdfldr.sys", ["WdfVersionBind"])])
        plain = build_pe(imports=[("ntoskrnl.exe", ["Foo"])])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            common = {
                "windows/system32/drivers/wdf01000.sys": wdf13,
                "windows/system32/drivers/wdfldr.sys": wdf13,
                "windows/system32/drivers/d111.sys": d111,
                "windows/system32/drivers/d115.sys": d115,
                "windows/system32/drivers/dunknown.sys": dunknown,
                "windows/system32/drivers/plain.sys": plain,
            }
            mi4 = write_tree(root / "mi4", common)
            wp81 = write_tree(root / "wp81", common)
            wp80_files = dict(common)
            wp80_files["windows/system32/drivers/wdf01000.sys"] = wdf11
            wp80 = write_tree(root / "wp80", wp80_files)
            scan = scan_framework_files(mi4)
            self.assertEqual(scan["framework_versions"], ["1.13.0.0"])
            kmdf = analyze_kmdf(mi4, wp81, wp80)
            self.assertEqual(kmdf["available_versions"]["wp81"], "1.13.0.0")
            self.assertEqual(kmdf["available_versions"]["wp80"], "1.11.0.0")
            by_driver = {row["driver"]: row for row in kmdf["drivers"]}
            self.assertEqual(
                by_driver["Drivers/d111.sys"]["comparison"], "satisfied-wp81"
            )
            self.assertEqual(
                by_driver["Drivers/d115.sys"]["comparison"], "insufficient-wp81"
            )
            self.assertEqual(
                by_driver["Drivers/dunknown.sys"]["comparison"],
                "requirement-unknown",
            )
            self.assertEqual(
                by_driver["Drivers/plain.sys"]["comparison"], "not-applicable"
            )
            self.assertIn("wdfldr.sys!WdfVersionBind", by_driver["Drivers/d111.sys"]["wdf_imports"][0])

    def test_catalog_coverage_is_hash_only_and_reports_missing_catalogs(self):
        driver = build_pe(imports=[("ntoskrnl.exe", ["Foo"])])
        driver_sha = hashlib.sha256(driver).digest()
        cat = catalog_bytes({"d": b"\x04\x20" + driver_sha})
        other = build_pe(exports=[("Other", 1, None)])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            tree_files = {
                "windows/system32/drivers/covered.sys": driver,
                "windows/system32/drivers/uncovered.sys": other,
                "windows/system32/catroot/{GUID}/Contoso~1.cat": cat,
            }
            mi4 = write_tree(root / "mi4", tree_files)
            wp81 = write_tree(root / "wp81", tree_files)
            wp80 = write_tree(root / "wp80", tree_files)
            coverage = catalog_coverage(mi4, wp81, wp80)
            by_driver = {row["driver"]: row for row in coverage["drivers"]}
            covered = by_driver["Drivers/covered.sys"]["catalogs"]["mi4"]
            self.assertEqual(
                covered["status"], "hash-match-unverified-signature"
            )
            self.assertFalse(covered["signature_verified"])
            self.assertEqual(
                by_driver["Drivers/uncovered.sys"]["catalogs"]["wp81"]["status"],
                "no-hash-match",
            )
            self.assertFalse(
                any(
                    row.get("signature_verified", False)
                    for row in coverage["drivers"]
                )
            )
            # A tree with no catalogs yields unknown, not a false negative.
            bare = write_tree(
                root / "bare",
                {"windows/system32/drivers/covered.sys": driver},
            )
            bare_cov = catalog_coverage(bare, bare, bare)
            self.assertEqual(
                bare_cov["drivers"][0]["catalogs"]["mi4"]["status"],
                "unknown-no-catalogs",
            )

    def test_acpi_table_parse_and_device_compare(self):
        self.assertEqual(eisa_id_string(0x41D00A03), "PNP0A03")

        def table(signature: str, oem_table_id: str, body: bytes) -> bytes:
            length = 36 + len(body)
            raw = bytearray(length)
            raw[0:4] = signature.encode("ascii")
            struct.pack_into("<I", raw, 4, length)
            raw[8] = 2
            raw[10:16] = b"TESTID"
            raw[16:24] = oem_table_id.encode("ascii").ljust(8, b"\0")[:8]
            raw[28:32] = b"ACPI"
            raw[36:] = body
            raw[9] = (-sum(raw)) & 0xFF
            return bytes(raw)

        aml_left = (
            b"_HID\x0d\x07" + b"PNP0A03"
            + b"_CID\x0c" + bytes.fromhex("41D00C0A")
        )
        aml_right = (
            b"_HID\x0d\x07" + b"PNP0A03"
            + b"_HID\x0d\x07" + b"PNP0C0A"
        )
        left = table("FACP", "FACPTAB", b"same") + table("DSDT", "DSDT1", aml_left)
        right = table("FACP", "FACPTAB", b"same") + table("DSDT", "DSDT1", aml_right)
        parsed = parse_acpi_blob(left)
        self.assertEqual([t["signature"] for t in parsed["tables"]], ["FACP", "DSDT"])
        ids = extract_device_ids(aml_left)
        self.assertIn({"name": "_HID", "value": "PNP0A03"}, ids)
        self.assertIn({"name": "_CID", "value": "PNP0C0A"}, ids)
        compared = compare_acpi_blobs(left, right)
        facp = next(item for item in compared["comparisons"] if item["signature"] == "FACP")
        dsdt = next(item for item in compared["comparisons"] if item["signature"] == "DSDT")
        self.assertTrue(facp["byte_identical"])
        self.assertFalse(dsdt["byte_identical"])
        self.assertTrue(dsdt["device_ids_left_only"])
        self.assertTrue(dsdt["device_ids_right_only"])


if __name__ == "__main__":
    unittest.main()
