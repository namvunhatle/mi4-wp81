import csv
import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
WP80_DIR = TESTS_DIR.parent
for directory in (str(WP80_DIR), str(TESTS_DIR)):
    if directory not in sys.path:
        sys.path.insert(0, directory)

import compare_drivers  # noqa: E402
from pe_builder import build_pe  # noqa: E402

SCRIPT = WP80_DIR / "compare_drivers.py"


def make_tree(root: Path, system32_files=None, drivers=None) -> Path:
    system32 = root / "Windows" / "System32"
    (system32 / "Drivers").mkdir(parents=True, exist_ok=True)
    for relative, data in (system32_files or {}).items():
        path = system32 / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    for relative, data in (drivers or {}).items():
        path = system32 / "Drivers" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return root


def run_case(tmp: Path, mi4_drivers, wp81_files, wp80_files):
    mi4 = make_tree(tmp / "mi4", drivers=mi4_drivers)
    wp81 = make_tree(tmp / "wp81", system32_files=wp81_files)
    wp80 = make_tree(tmp / "wp80", system32_files=wp80_files)
    trees = (
        compare_drivers.OSTree(str(mi4), "mi4"),
        compare_drivers.OSTree(str(wp81), "wp81"),
        compare_drivers.OSTree(str(wp80), "wp80"),
    )
    rows = compare_drivers.analyze(*trees)
    return {row["driver"]: row for row in rows}


class CompareDriversTests(unittest.TestCase):
    def test_matching_imports_and_origin_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            provider = build_pe(exports=[("Bar", 1, None), ("Second", 2, None)])
            driver = build_pe(
                imports=[("foo.dll", ["Bar", "Second"])],
                company="Qualcomm Technologies, Inc.",
            )
            inbox_driver = build_pe(
                imports=[("foo.dll", ["Bar"])],
                company="Microsoft Corporation",
            )
            rows = run_case(
                tmp,
                {"vendor.sys": driver, "inbox.sys": inbox_driver},
                {"foo.dll": provider},
                {"foo.dll": provider},
            )
            vendor = rows["Drivers/vendor.sys"]
            self.assertEqual(vendor["status"], "imports-ok")
            self.assertEqual(vendor["missing_wp81"], "")
            self.assertEqual(vendor["missing_wp80"], "")
            self.assertEqual(vendor["provider"], "Qualcomm Technologies, Inc.")
            self.assertIn("origin=vendor", vendor["notes"])
            for column in (
                "package",
                "hardware_id",
                "start_type",
                "kmdf_required",
                "catalog",
            ):
                self.assertEqual(vendor[column], "unknown")
            inbox = rows["Drivers/inbox.sys"]
            self.assertEqual(inbox["status"], "imports-ok")
            self.assertEqual(inbox["provider"], "Microsoft Corporation")
            self.assertIn("origin=inbox", inbox["notes"])

    def test_wp81_only_export_is_missing_on_wp80(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            driver = build_pe(imports=[("newapi.dll", ["Only81"])])
            wp81 = build_pe(exports=[("Only81", 1, None)])
            wp80 = build_pe(exports=[("Other", 1, None)])
            rows = run_case(
                tmp,
                {"new.sys": driver},
                {"newapi.dll": wp81},
                {"newapi.dll": wp80},
            )
            row = rows["Drivers/new.sys"]
            self.assertEqual(row["status"], "missing-imports")
            self.assertEqual(row["missing_wp81"], "")
            self.assertEqual(row["missing_wp80"], "newapi.dll!Only81")
            self.assertNotIn("unknown", row["notes"].casefold())

    def test_missing_provider_is_unknown_not_a_missing_symbol(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            driver = build_pe(imports=[("absent.dll", ["Needed"])])
            provider = build_pe(exports=[("Needed", 1, None)])
            rows = run_case(
                tmp,
                {"needsabsent.sys": driver},
                {"absent.dll": provider},
                {"Other.dll": provider},
            )
            row = rows["Drivers/needsabsent.sys"]
            self.assertEqual(row["status"], "unknown")
            self.assertEqual(row["missing_wp81"], "")
            self.assertEqual(row["missing_wp80"], "unknown")
            self.assertIn("wp80: missing provider absent.dll", row["notes"])
            self.assertNotIn("absent.dll!Needed", row["missing_wp80"])

    def test_ordinal_and_named_imports(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            provider = build_pe(
                exports=[(None, 7, None), ("Named", 8, None), ("Other", 9, None)]
            )
            ok_driver = build_pe(imports=[("ords.dll", [7, "Named"])])
            missing_driver = build_pe(imports=[("ords.dll", [7, 10])])
            rows = run_case(
                tmp,
                {"ordok.sys": ok_driver, "ordmissing.sys": missing_driver},
                {"ords.dll": provider},
                {"ords.dll": provider},
            )
            self.assertEqual(rows["Drivers/ordok.sys"]["status"], "imports-ok")
            missing = rows["Drivers/ordmissing.sys"]
            self.assertEqual(missing["status"], "missing-imports")
            self.assertEqual(missing["missing_wp81"], "ords.dll!#10")
            self.assertEqual(missing["missing_wp80"], "ords.dll!#10")

    def test_forwarded_exports_follow_named_and_ordinal_targets(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            target = build_pe(exports=[("Real", 1, None), (None, 3, None)])
            fwd = build_pe(
                exports=[
                    ("Visible", 1, "target.Real"),
                    ("OrdFwd", 2, "target.#3"),
                    ("Broken", 3, "target.Nope"),
                ]
            )
            ok_driver = build_pe(imports=[("fwd.dll", ["Visible", "OrdFwd"])])
            broken_driver = build_pe(imports=[("fwd.dll", ["Broken"])])
            rows = run_case(
                tmp,
                {"fwdok.sys": ok_driver, "fwdbroken.sys": broken_driver},
                {"fwd.dll": fwd, "target.dll": target},
                {"FWD.DLL": fwd, "TARGET.DLL": target},
            )
            self.assertEqual(rows["Drivers/fwdok.sys"]["status"], "imports-ok")
            broken = rows["Drivers/fwdbroken.sys"]
            self.assertEqual(broken["status"], "missing-imports")
            self.assertEqual(broken["missing_wp81"], "fwd.dll!Broken")
            self.assertEqual(broken["missing_wp80"], "fwd.dll!Broken")
            self.assertIn("forwarder chain", broken["notes"])
            self.assertIn("fwd.dll!Broken -> target.dll!Nope", broken["notes"])

    def test_forwarder_to_missing_provider_is_unknown(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            fwd = build_pe(exports=[("Visible", 1, "gone.Symbol")])
            driver = build_pe(imports=[("fwd.dll", ["Visible"])])
            rows = run_case(
                tmp, {"fwds.sys": driver}, {"fwd.dll": fwd}, {"fwd.dll": fwd}
            )
            row = rows["Drivers/fwds.sys"]
            self.assertEqual(row["status"], "unknown")
            self.assertEqual(row["missing_wp81"], "unknown")
            self.assertEqual(row["missing_wp80"], "unknown")
            self.assertIn("missing provider gone.dll", row["notes"])

    def test_forwarder_cycle_is_detected_and_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            a = build_pe(exports=[("X", 1, "b.Y")])
            b = build_pe(exports=[("Y", 1, "a.X")])
            self_cycle = build_pe(exports=[("Loop", 1, "self.Loop")])
            driver = build_pe(
                imports=[("a.dll", ["X"]), ("self.dll", ["Loop"])]
            )
            rows = run_case(
                tmp,
                {"cycle.sys": driver},
                {"a.dll": a, "b.dll": b, "self.dll": self_cycle},
                {"a.dll": a, "b.dll": b, "self.dll": self_cycle},
            )
            row = rows["Drivers/cycle.sys"]
            self.assertEqual(row["status"], "unknown")
            self.assertEqual(row["missing_wp81"], "unknown")
            self.assertEqual(row["missing_wp80"], "unknown")
            self.assertIn("forwarder cycle: a.dll!X -> b.dll!Y -> a.dll!X", row["notes"])
            self.assertIn("forwarder cycle: self.dll!Loop -> self.dll!Loop", row["notes"])

    def test_malformed_driver_and_provider(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            good = build_pe(exports=[("Foo", 1, None)])
            driver = build_pe(imports=[("broken.dll", ["Foo"])])
            rows = run_case(
                tmp,
                {
                    "notpe.sys": b"not a portable executable",
                    "trunc.sys": good[:120],
                    "usesbroken.sys": driver,
                },
                {"broken.dll": b"MZ" + b"\0" * 32},
                {"broken.dll": good},
            )
            for name in ("Drivers/notpe.sys", "Drivers/trunc.sys"):
                row = rows[name]
                self.assertEqual(row["status"], "unreadable")
                self.assertEqual(row["provider"], "unknown")
                self.assertEqual(row["missing_wp81"], "unknown")
                self.assertEqual(row["missing_wp80"], "unknown")
                self.assertIn("driver parse error:", row["notes"])
            broken_provider = rows["Drivers/usesbroken.sys"]
            self.assertEqual(broken_provider["status"], "unknown")
            self.assertEqual(broken_provider["missing_wp81"], "unknown")
            self.assertEqual(broken_provider["missing_wp80"], "")
            self.assertIn(
                "wp81: unreadable provider broken.dll", broken_provider["notes"]
            )

    def test_delay_imports_are_checked(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            provider = build_pe(exports=[("Later", 1, None)])
            driver = build_pe(delay_imports=[("late.dll", ["Later"])])
            rows = run_case(
                tmp,
                {"delayed.sys": driver},
                {"late.dll": provider},
                {"late.dll": provider},
            )
            row = rows["Drivers/delayed.sys"]
            self.assertEqual(row["status"], "imports-ok")
            self.assertIn("delay-load imports included", row["notes"])

    def test_csv_columns_ordering_stability_and_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            provider = build_pe(exports=[("Sym", 1, None)])
            driver = build_pe(imports=[("prov.dll", ["Sym"])])
            mi4 = make_tree(
                tmp / "mi4",
                system32_files={"root.sys": driver},
                drivers={
                    "zeta.sys": driver,
                    "Alpha.sys": driver,
                    "Sub/Beta.sys": driver,
                },
            )
            wp81 = make_tree(tmp / "wp81", system32_files={"prov.dll": provider})
            wp80 = make_tree(tmp / "wp80", system32_files={"prov.dll": provider})
            out1 = tmp / "reports" / "one" / "drivers.csv"
            out2 = tmp / "reports" / "two" / "drivers.csv"
            args = [
                "--mi4",
                str(mi4),
                "--wp81",
                str(wp81),
                "--wp80",
                str(wp80),
            ]
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(compare_drivers.main(args + ["--out", str(out1)]), 0)
                self.assertEqual(compare_drivers.main(args + ["--out", str(out2)]), 0)
            self.assertEqual(stderr.getvalue(), "")
            first = out1.read_bytes()
            self.assertEqual(first, out2.read_bytes())
            with out1.open(encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(
                list(rows[0].keys()), compare_drivers.CSV_COLUMNS
            )
            self.assertEqual(
                [row["driver"] for row in rows],
                [
                    "Drivers/Alpha.sys",
                    "Drivers/Sub/Beta.sys",
                    "Drivers/zeta.sys",
                    "root.sys",
                ],
            )
            self.assertTrue(all(row["notes"] == "" for row in rows))

    def test_missing_input_directories_fail_clearly(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            provider = build_pe(exports=[("Sym", 1, None)])
            driver = build_pe(imports=[("prov.dll", ["Sym"])])
            valid = make_tree(
                tmp / "valid", drivers={"ok.sys": driver}, system32_files={"prov.dll": provider}
            )
            missing = tmp / "does-not-exist"
            out = tmp / "out.csv"
            for flag in ("--mi4", "--wp81", "--wp80"):
                args = {
                    "--mi4": str(valid),
                    "--wp81": str(valid),
                    "--wp80": str(valid),
                    "--out": str(out),
                }
                args[flag] = str(missing)
                command = [sys.executable, str(SCRIPT)]
                for key, value in args.items():
                    command.extend([key, value])
                result = subprocess.run(command, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(str(missing), result.stderr)
                self.assertFalse(out.exists())

            bad_tree = tmp / "no-system32"
            bad_tree.mkdir()
            command = [
                sys.executable,
                str(SCRIPT),
                "--mi4",
                str(bad_tree),
                "--wp81",
                str(valid),
                "--wp80",
                str(valid),
                "--out",
                str(out),
            ]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Windows/System32", result.stderr)
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
