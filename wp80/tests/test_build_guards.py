import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
WP80_DIR = TESTS_DIR.parent
for directory in (str(WP80_DIR), str(TESTS_DIR)):
    if directory not in sys.path:
        sys.path.insert(0, directory)

import build_preflight  # noqa: E402
from disk_builder import build_ffu, build_gpt_disk_with_guids  # noqa: E402
from evidence_fixtures import make_evidence_tree  # noqa: E402
from ffu import FFUReader  # noqa: E402
from provisioning import compare_provisioning  # noqa: E402
from write_guard import (  # noqa: E402
    partition_class,
    validate_flash_plan,
    validate_gpt_layout,
)


def run_cli(module, argv):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = module.main(argv)
    return code, out.getvalue(), err.getvalue()


PARTITION_NAMES = [
    "SBL1",
    "TZ",
    "RPM",
    "PLAT",
    "MODEM",
    "PERSIST",
    "DPP",
    "UEFI_BS_NV",
    "UEFI_RT_NV",
    "UEFI",
    "EFIESP",
    "MainOS",
    "Data",
]

TYPE_GUID = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"


def make_target(tmp: Path):
    parts = []
    for index, name in enumerate(PARTITION_NAMES):
        unique = f"00000000-0000-4000-8000-{index + 1:012d}"
        parts.append((name, TYPE_GUID, unique, bytes([index + 1]) * 4096))
    disk = build_gpt_disk_with_guids(parts, first_lba=64, alignment=64)
    ffu = build_ffu(disk, block_size_kb=4)
    path = tmp / "target.ffu"
    path.write_bytes(ffu)
    with FFUReader(path) as reader:
        gpt = reader.read_gpt().as_dict()
    return path, gpt


def range_for(gpt, name, offset=0, count=None):
    part = next(item for item in gpt["partitions"] if item["name"] == name)
    if count is None:
        count = min(10, part["sector_count"] - offset)
    return {
        "label": name.lower(),
        "start_sector": part["first_lba"] + offset,
        "sector_count": count,
    }


def write_sidecar(tree: Path, profile: str, build: str):
    sidecar = tree.parent / f"{tree.name}.wp80-extract.json"
    sidecar.write_text(
        json.dumps(
            {
                "schema": 1,
                "profile": profile,
                "status": "complete",
                "input": {"filename": f"{profile}.ffu", "sha256": "0" * 64},
                "build": {"observed": build, "verified": True},
                "tree": {"path": tree.name},
            }
        )
    )
    return sidecar


class WriteGuardTests(unittest.TestCase):
    def test_partition_classification(self):
        self.assertEqual(partition_class("SBL1"), "protected")
        self.assertEqual(partition_class("TZ"), "protected")
        self.assertEqual(partition_class("PERSIST"), "protected")
        self.assertEqual(partition_class("MODEM"), "protected")
        self.assertEqual(partition_class("MainOS"), "writable")
        self.assertEqual(partition_class("UEFI_BS_NV"), "uefi_variable")
        self.assertEqual(partition_class("UEFI"), "protected")
        self.assertEqual(partition_class("DPP"), "unclassified")

    def test_valid_writes_and_review_flags(self):
        with tempfile.TemporaryDirectory() as temp:
            _path, gpt = make_target(Path(temp))
            layout = validate_gpt_layout(gpt)
            self.assertTrue(layout["ok"], layout["issues"])
            self.assertIn("SBL1", layout["protected_partitions"])
            self.assertIn("MainOS", layout["writable_partitions"])
            self.assertIn("DPP", layout["unclassified_partitions"])
            plan = [
                range_for(gpt, "EFIESP"),
                range_for(gpt, "MainOS"),
                range_for(gpt, "Data"),
            ]
            result = validate_flash_plan(gpt, plan)
            self.assertTrue(result["ok"], result["issues"])
            self.assertEqual(len(result["ranges"]), 3)
            self.assertFalse(result["device_writes_performed"])

            # GPT and UEFI variable writes require explicit review flags.
            gpt_range = {"label": "gpt", "start_sector": 0, "sector_count": 34}
            uefi_range = range_for(gpt, "UEFI_BS_NV")
            rejected = validate_flash_plan(gpt, [gpt_range, uefi_range])
            self.assertFalse(rejected["ok"])
            self.assertTrue(any("allow_gpt" in issue for issue in rejected["issues"]))
            self.assertTrue(
                any("allow_uefi_variables" in issue for issue in rejected["issues"])
            )
            accepted = validate_flash_plan(
                gpt,
                [gpt_range, uefi_range],
                allow_gpt=True,
                allow_uefi_variables=True,
            )
            self.assertTrue(accepted["ok"], accepted["issues"])

    def test_protected_unclassified_and_invalid_plans_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            _path, gpt = make_target(Path(temp))
            for name in ("SBL1", "TZ", "RPM", "PLAT", "MODEM", "PERSIST", "UEFI"):
                result = validate_flash_plan(gpt, [range_for(gpt, name)])
                self.assertFalse(result["ok"], name)
                self.assertTrue(
                    any("protected partition" in issue for issue in result["issues"]),
                    result["issues"],
                )
            dpp = validate_flash_plan(gpt, [range_for(gpt, "DPP")])
            self.assertFalse(dpp["ok"])
            self.assertTrue(any("unclassified" in issue for issue in dpp["issues"]))

            # Crossing a partition boundary is rejected.
            main = next(p for p in gpt["partitions"] if p["name"] == "MainOS")
            crossing = {
                "label": "cross",
                "start_sector": main["last_lba"] - 1,
                "sector_count": 5,
            }
            result = validate_flash_plan(gpt, [crossing])
            self.assertFalse(result["ok"])
            self.assertTrue(
                any("not fully contained" in issue for issue in result["issues"])
            )

            # Overlapping ranges and bad sector geometry are rejected.
            main_range = range_for(gpt, "MainOS", offset=0, count=10)
            overlap = range_for(gpt, "MainOS", offset=5, count=10)
            result = validate_flash_plan(gpt, [main_range, overlap])
            self.assertFalse(result["ok"])
            self.assertTrue(any("overlap" in issue for issue in result["issues"]))
            result = validate_flash_plan(
                gpt,
                [
                    {"label": "zero", "start_sector": 100, "sector_count": 0},
                    {
                        "label": "size",
                        "start_sector": main["first_lba"],
                        "sector_count": 1,
                        "sector_size": 4096,
                    },
                    {"label": "past", "start_sector": 10**9, "sector_count": 10},
                ],
            )
            self.assertFalse(result["ok"])
            self.assertTrue(any("invalid sector count" in i for i in result["issues"]))
            self.assertTrue(any("sector size" in i for i in result["issues"]))
            self.assertTrue(any("past disk end" in i for i in result["issues"]))

    def test_inconsistent_gpt_is_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            _path, gpt = make_target(Path(temp))
            gpt["backup_consistent"] = False
            result = validate_flash_plan(gpt, [range_for(gpt, "MainOS")])
            self.assertFalse(result["ok"])
            self.assertTrue(
                any("backup GPT is inconsistent" in issue for issue in result["issues"])
            )

    def test_write_guard_cli(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            target, gpt = make_target(tmp)
            valid = tmp / "valid.json"
            valid.write_text(
                json.dumps({"writes": [range_for(gpt, "MainOS")]})
            )
            out = tmp / "report.json"
            code, stdout, stderr = run_cli(
                __import__("write_guard"),
                [
                    "--target-ffu",
                    str(target),
                    "--plan",
                    str(valid),
                    "--out",
                    str(out),
                ],
            )
            self.assertEqual(code, 0, stdout + stderr)
            self.assertTrue(json.loads(out.read_text())["ok"])

            bad = tmp / "bad.json"
            bad.write_text(json.dumps([range_for(gpt, "PERSIST")]))
            code, stdout, stderr = run_cli(
                __import__("write_guard"),
                [
                    "--target-ffu",
                    str(target),
                    "--plan",
                    str(bad),
                    "--out",
                    str(tmp / "bad-report.json"),
                ],
            )
            self.assertEqual(code, 1)
            self.assertIn("protected partition", stdout)
            code, _stdout, stderr = run_cli(
                __import__("write_guard"),
                [
                    "--target-ffu",
                    str(tmp / "missing.ffu"),
                    "--plan",
                    str(valid),
                ],
            )
            self.assertEqual(code, 2)
            self.assertIn("missing.ffu", stderr)


class ProvisioningTests(unittest.TestCase):
    def test_byte_for_byte_provisioning_guard(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            mi4 = tmp / "mi4"
            donor = tmp / "donor"
            target = tmp / "target"
            for directory in (mi4, donor, target):
                directory.mkdir()
            battery = {"BATTERY.PROVISION": b"mi4-provision", "batt_soc100_950mA.efi": b"mi4-efi"}
            for name, data in battery.items():
                (mi4 / name).write_bytes(data)
                (target / name).write_bytes(data)
                (donor / name).write_bytes(b"lumia-" + data)
            (target / "battery.json").write_bytes(b"extra")
            result = compare_provisioning(mi4, target, donor)
            self.assertFalse(result["ok"])
            self.assertTrue(
                any("related battery file remains" in issue for issue in result["issues"])
            )
            (target / "battery.json").unlink()
            result = compare_provisioning(mi4, target, donor)
            self.assertTrue(result["ok"], result["issues"])
            entry = next(item for item in result["files"] if item["name"] == "BATTERY.PROVISION")
            self.assertTrue(entry["source_differs_from_donor"])

            (target / "BATTERY.PROVISION").write_bytes(b"wrong")
            result = compare_provisioning(mi4, target, donor)
            self.assertFalse(result["ok"])
            self.assertTrue(any("byte-for-byte" in issue for issue in result["issues"]))
            (target / "BATTERY.PROVISION").unlink()
            result = compare_provisioning(mi4, target, donor)
            self.assertFalse(result["ok"])
            self.assertTrue(any("missing in target" in issue for issue in result["issues"]))

    def test_provisioning_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            mi4 = tmp / "mi4"
            target = tmp / "target"
            mi4.mkdir()
            target.mkdir()
            for name in ("BATTERY.PROVISION", "batt_soc100_950mA.efi"):
                (mi4 / name).write_bytes(b"same")
                (target / name).write_bytes(b"same")
            out = tmp / "report.json"
            code, stdout, stderr = run_cli(
                __import__("provisioning"),
                [
                    "--mi4-efiesp",
                    str(mi4),
                    "--target-efiesp",
                    str(target),
                    "--out",
                    str(out),
                ],
            )
            self.assertEqual(code, 0, stdout + stderr)
            self.assertTrue(json.loads(out.read_text())["ok"])
            code, _stdout, stderr = run_cli(
                __import__("provisioning"),
                [
                    "--mi4-efiesp",
                    str(tmp / "missing"),
                    "--target-efiesp",
                    str(target),
                ],
            )
            self.assertEqual(code, 2)
            self.assertIn("missing", stderr)


class BuildPreflightTests(unittest.TestCase):
    def _trees(self, root: Path):
        mi4 = make_evidence_tree(root / "t10", build="10.0.10586.63", wdf_version="1.15.0.0")
        wp81 = make_evidence_tree(root / "t81", build="8.10.14219.341", wdf_version="1.13.0.0")
        wp80 = make_evidence_tree(root / "t80", build="8.0.10512.142", wdf_version="1.11.0.0")
        write_sidecar(mi4, "mi4", "10.0.10586.63")
        write_sidecar(wp81, "lumia930", "8.10.14219.341")
        write_sidecar(wp80, "icon", "8.0.10512.142")
        return mi4, wp81, wp80

    def test_preflight_requires_review_and_never_assembles_image(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            mi4, wp81, wp80 = self._trees(root)
            out_dir = root / "build"
            base_args = [
                "--mi4",
                str(mi4),
                "--wp81",
                str(wp81),
                "--wp80",
                str(wp80),
                "--out-dir",
                str(out_dir),
            ]
            code, stdout, stderr = run_cli(build_preflight, base_args)
            self.assertEqual(code, 1)
            self.assertIn("review-required", stdout)
            report = json.loads((out_dir / "preflight.json").read_text())
            self.assertEqual(report["status"], "review-required")
            self.assertFalse(report["image_assembly_performed"])
            self.assertFalse(report["device_writes_performed"])
            self.assertTrue(report["review_items"])

            code, stdout, stderr = run_cli(
                build_preflight, base_args + ["--compatibility-reviewed"]
            )
            self.assertEqual(code, 0, stdout + stderr)
            self.assertIn("preflight-ok", stdout)
            report = json.loads((out_dir / "preflight.json").read_text())
            self.assertEqual(report["status"], "preflight-ok")
            self.assertFalse(report["image_assembly_performed"])
            self.assertEqual(report["evidence_summary"]["signature_verification"], "not-performed")

    def test_preflight_blocks_missing_sidecar_and_bad_write_plan(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            mi4, wp81, wp80 = self._trees(root)
            (mi4.parent / "t10.wp80-extract.json").unlink()
            out_dir = root / "build"
            code, stdout, stderr = run_cli(
                build_preflight,
                [
                    "--mi4",
                    str(mi4),
                    "--wp81",
                    str(wp81),
                    "--wp80",
                    str(wp80),
                    "--out-dir",
                    str(out_dir),
                    "--compatibility-reviewed",
                ],
            )
            self.assertEqual(code, 1)
            self.assertIn("blocked", stdout)
            report = json.loads((out_dir / "preflight.json").read_text())
            self.assertTrue(any("sidecar is missing" in item for item in report["blockers"]))

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            mi4, wp81, wp80 = self._trees(root)
            target, gpt = make_target(root)
            plan = root / "plan.json"
            plan.write_text(json.dumps([range_for(gpt, "MainOS")]))
            mi4_efi = root / "mi4efi"
            target_efi = root / "targetefi"
            mi4_efi.mkdir()
            target_efi.mkdir()
            for name in ("BATTERY.PROVISION", "batt_soc100_950mA.efi"):
                (mi4_efi / name).write_bytes(b"prov")
                (target_efi / name).write_bytes(b"prov")
            out_dir = root / "build2"
            code, stdout, stderr = run_cli(
                build_preflight,
                [
                    "--mi4",
                    str(mi4),
                    "--wp81",
                    str(wp81),
                    "--wp80",
                    str(wp80),
                    "--out-dir",
                    str(out_dir),
                    "--compatibility-reviewed",
                    "--target-ffu",
                    str(target),
                    "--plan",
                    str(plan),
                    "--mi4-efiesp",
                    str(mi4_efi),
                    "--target-efiesp",
                    str(target_efi),
                ],
            )
            self.assertEqual(code, 0, stdout + stderr)
            report = json.loads((out_dir / "preflight.json").read_text())
            self.assertTrue(report["write_plan"]["ok"])
            self.assertTrue(report["provisioning"]["ok"])

            bad_plan = root / "bad-plan.json"
            bad_plan.write_text(json.dumps([range_for(gpt, "PERSIST")]))
            code, stdout, stderr = run_cli(
                build_preflight,
                [
                    "--mi4",
                    str(mi4),
                    "--wp81",
                    str(wp81),
                    "--wp80",
                    str(wp80),
                    "--out-dir",
                    str(out_dir),
                    "--compatibility-reviewed",
                    "--target-ffu",
                    str(target),
                    "--plan",
                    str(bad_plan),
                ],
            )
            self.assertEqual(code, 1)
            report = json.loads((out_dir / "preflight.json").read_text())
            self.assertEqual(report["status"], "blocked")
            self.assertTrue(any("protected partition" in b for b in report["blockers"]))


if __name__ == "__main__":
    unittest.main()
