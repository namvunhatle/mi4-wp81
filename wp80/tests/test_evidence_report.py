import hashlib
import json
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

import evidence_report  # noqa: E402
from evidence_fixtures import make_evidence_tree  # noqa: E402
from pe_builder import build_pe  # noqa: E402


def _run(argv):
    import contextlib
    import io

    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = evidence_report.main(argv)
    return code, out.getvalue(), err.getvalue()


def _acpi_table(signature="FACP", body=b"same"):
    length = 36 + len(body)
    raw = bytearray(length)
    raw[0:4] = signature.encode("ascii")
    struct.pack_into("<I", raw, 4, length)
    raw[8] = 2
    raw[10:16] = b"TESTID"
    raw[16:24] = b"TABLE\0\0\0"
    raw[28:32] = b"ACPI"
    raw[36:] = body
    raw[9] = (-sum(raw)) & 0xFF
    return bytes(raw)


class EvidenceReportTests(unittest.TestCase):
    def test_builds_combined_evidence_report(self):
        kernel_driver = build_pe(imports=[("ntoskrnl.exe", ["Foo"])])
        wdf_driver = build_pe(
            imports=[("wdfldr.sys", ["WdfVersionBind"])],
            version_fields={"KmdfVersion": "1.11.0.0"},
        )
        cat = b"\x30\x80\x04\x20" + hashlib.sha256(kernel_driver).digest()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            mi4 = make_evidence_tree(
                root / "mi4",
                build="10.0.10586.63",
                wdf_version="1.15.0.0",
                drivers={
                    "kernel.sys": kernel_driver,
                    "wdf.sys": wdf_driver,
                },
                catalog_files={"Contoso~1.cat": cat},
                include_extra_service=False,
            )
            wp81 = make_evidence_tree(
                root / "wp81",
                build="8.10.14219.341",
                wdf_version="1.13.0.0",
                include_extra_service=True,
                include_disk=False,
            )
            wp80 = make_evidence_tree(
                root / "wp80",
                build="8.0.10512.142",
                wdf_version="1.11.0.0",
                include_extra_service=False,
                include_device_id=False,
            )
            out = root / "reports" / "evidence.json"
            code, stdout, stderr = _run(
                [
                    "--mi4",
                    str(mi4),
                    "--wp81",
                    str(wp81),
                    "--wp80",
                    str(wp80),
                    "--out",
                    str(out),
                ]
            )
            self.assertEqual(code, 0, stdout + stderr)
            self.assertIn("mi4: build=10.0.10586.63", stdout)
            self.assertIn("control: drivers=", stdout)
            self.assertIn("acpi: not-provided", stdout)
            report = json.loads(out.read_text())
            self.assertEqual(report["builds"]["mi4"]["build"], "10.0.10586.63")
            self.assertEqual(report["builds"]["wp81"]["build"], "8.10.14219.341")
            self.assertEqual(report["builds"]["wp80"]["build"], "8.0.10512.142")
            self.assertEqual(report["signature_verification"], "not-performed")
            self.assertFalse(
                any(
                    row.get("signature_verified", False)
                    for row in report["catalog_coverage"]["drivers"]
                )
            )
            framework = report["framework"]
            self.assertEqual(framework["available_versions"]["wp81"], "1.13.0.0")
            comparisons = {
                row["driver"]: row["comparison"]
                for row in framework["drivers"]
            }
            self.assertEqual(comparisons["Drivers/wdf.sys"], "satisfied-wp81")
            self.assertIn(
                "BootDisk",
                report["system"]["comparisons"]["wp81"]["services_only_in_mi4"],
            )
            self.assertIn(
                "ExtraSvc",
                report["system"]["comparisons"]["wp81"]["services_only_in_donor"],
            )
            # WP8.0 tree lacks ACPI device ID and extra service but keeps BootDisk.
            self.assertEqual(
                report["system"]["comparisons"]["wp80"]["services_only_in_mi4"],
                [],
            )
            self.assertEqual(
                report["system"]["comparisons"]["wp80"]["device_ids_only_in_mi4"],
                ["ACPI\\PNP0A03"],
            )
            self.assertEqual(report["acpi"]["status"], "not-provided")

    def test_acpi_optional_pair_and_argument_validation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            mi4 = make_evidence_tree(root / "mi4")
            wp81 = make_evidence_tree(root / "wp81")
            wp80 = make_evidence_tree(root / "wp80")
            left = root / "left.acpi"
            right = root / "right.acpi"
            left.write_bytes(_acpi_table())
            right.write_bytes(_acpi_table())
            out = root / "evidence.json"
            code, stdout, stderr = _run(
                [
                    "--mi4",
                    str(mi4),
                    "--wp81",
                    str(wp81),
                    "--wp80",
                    str(wp80),
                    "--out",
                    str(out),
                    "--acpi-left",
                    str(left),
                    "--acpi-right",
                    str(right),
                ]
            )
            self.assertEqual(code, 0, stdout + stderr)
            report = json.loads(out.read_text())
            self.assertEqual(report["acpi"]["status"], "compared")
            self.assertTrue(report["acpi"]["comparisons"][0]["byte_identical"])

            code, _stdout, stderr = _run(
                [
                    "--mi4",
                    str(mi4),
                    "--wp81",
                    str(wp81),
                    "--wp80",
                    str(wp80),
                    "--out",
                    str(root / "bad.json"),
                    "--acpi-left",
                    str(left),
                ]
            )
            self.assertEqual(code, 2)
            self.assertIn("--acpi-left and --acpi-right", stderr)

    def test_missing_inputs_fail_clearly(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            missing = root / "missing"
            valid = make_evidence_tree(root / "valid")
            code, _stdout, stderr = _run(
                [
                    "--mi4",
                    str(missing),
                    "--wp81",
                    str(valid),
                    "--wp80",
                    str(valid),
                    "--out",
                    str(root / "out.json"),
                ]
            )
            self.assertEqual(code, 2)
            self.assertIn(str(missing), stderr)
            no_system = root / "no-system"
            no_system.mkdir()
            code, _stdout, stderr = _run(
                [
                    "--mi4",
                    str(valid),
                    "--wp81",
                    str(no_system),
                    "--wp80",
                    str(valid),
                    "--out",
                    str(root / "out.json"),
                ]
            )
            self.assertEqual(code, 2)
            self.assertIn("Windows/System32", stderr)


if __name__ == "__main__":
    unittest.main()
