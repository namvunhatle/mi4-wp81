import contextlib
import hashlib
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

import extract_inputs  # noqa: E402
import input_inventory  # noqa: E402
from disk_builder import build_ffu, build_gpt_disk_with_guids  # noqa: E402
from extract_inputs import extract_profile  # noqa: E402
from fat import extract_fat  # noqa: E402
from ffu import FFUReader  # noqa: E402
from input_inventory import build_inventory, inspect_profile_input  # noqa: E402
from profiles import PROFILES, PROFILE_BY_NAME, InputProfile  # noqa: E402
from workflow_fixtures import (  # noqa: E402
    DATA_TYPE,
    EFIESP_TYPE,
    MAINOS_TYPE,
    sha1_hex,
    synthetic_ffu,
)
from fat_builder import build_fat12  # noqa: E402


def run_cli(module, argv):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = module.main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class WorkflowTests(unittest.TestCase):
    def test_missing_inputs_reported_individually(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            inputs = tmp / "inputs"
            inputs.mkdir()
            reports = tmp / "reports"
            code, out, err = run_cli(
                input_inventory,
                ["--inputs", str(inputs), "--reports", str(reports)],
            )
            self.assertEqual(code, 1)
            self.assertEqual(err, "")
            for name in ("mi4", "lumia930", "icon"):
                self.assertIn(f"{name}: MISSING", out)
            self.assertIn("lumia1520: MISSING", out)
            manifest = json.loads((reports / "inputs.json").read_text())
            statuses = {entry["profile"]: entry for entry in manifest["profiles"]}
            self.assertEqual(statuses["mi4"]["status"], "missing")
            self.assertEqual(statuses["lumia930"]["status"], "missing")
            self.assertEqual(statuses["icon"]["status"], "missing")
            self.assertFalse(statuses["lumia1520"]["required"])
            self.assertEqual(manifest["summary"]["missing"], 4)

    def test_hash_mismatch_rejected_before_ffu_extraction(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            inputs = tmp / "inputs"
            inputs.mkdir()
            (inputs / "mi4.ffu").write_bytes(b"not a real rom")
            reports = tmp / "reports"
            code, out, err = run_cli(
                input_inventory,
                ["--inputs", str(inputs), "--reports", str(reports)],
            )
            self.assertEqual(code, 1)
            self.assertIn("mi4: HASH-MISMATCH", out)
            manifest = json.loads((reports / "inputs.json").read_text())
            mi4 = next(
                entry
                for entry in manifest["profiles"]
                if entry["profile"] == "mi4"
            )
            self.assertEqual(mi4["status"], "hash-mismatch")
            self.assertIsNone(mi4["ffu"])
            self.assertIn("SHA-1 mismatch", mi4["errors"][0])

            # A profile whose pinned SHA-1 does not match rejects before parse.
            profile = InputProfile(
                name="check",
                filename="check.ffu",
                output_tree="tcheck",
                purpose="test",
                expected_sha1="0" * 40,
            )
            (inputs / "check.ffu").write_bytes(b"not even an FFU")
            info = inspect_profile_input(profile, inputs)
            self.assertEqual(info["status"], "hash-mismatch")
            self.assertIsNone(info["ffu"])
            result = extract_profile(profile, inputs, tmp / "work")
            self.assertEqual(result["status"], "rejected")
            self.assertFalse((tmp / "work" / "tcheck").exists())

    def test_pinned_profile_match_and_complete_extraction(self):
        ffu = synthetic_ffu("8.0.10512.142")
        profile = InputProfile(
            name="testdonor",
            filename="testdonor.ffu",
            output_tree="t90",
            purpose="synthetic pinned donor",
            expected_sha1=sha1_hex(ffu),
            expected_build=(8, 0, 10512, 142),
            expected_build_text="8.0.10512.142",
        )
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            inputs = tmp / "inputs"
            inputs.mkdir()
            (inputs / "testdonor.ffu").write_bytes(ffu)
            info = inspect_profile_input(profile, inputs)
            self.assertEqual(info["status"], "verified")
            self.assertTrue(info["hash_matches"])
            self.assertEqual(info["errors"], [])
            work = tmp / "work"
            first = extract_profile(profile, inputs, work)
            self.assertEqual(first["status"], "complete", first["error"])
            self.assertEqual(first["build"], "8.0.10512.142")
            tree = work / "t90"
            self.assertTrue((tree / "windows/system32/config/system").is_file())
            self.assertTrue((tree / "windows/system32/config/software").is_file())
            self.assertTrue((tree / "windows/system32/drivers/test.sys").is_file())
            self.assertTrue((work / "t90.idx").is_file())
            self.assertTrue((work / "dumps/testdonor/MainOS.ntfs").is_file())
            self.assertTrue((work / "dumps/testdonor/Data.ntfs").is_file())
            self.assertTrue((work / "dumps/testdonor/EFIESP.fat").is_file())
            self.assertTrue((work / "efiesp/testdonor/BATT.PRV").is_file())
            sidecar = work / "t90.wp80-extract.json"
            metadata = json.loads(sidecar.read_text())
            self.assertEqual(metadata["input"]["sha256"], hashlib.sha256(ffu).hexdigest())
            self.assertEqual(metadata["build"]["observed"], "8.0.10512.142")
            self.assertTrue(metadata["build"]["verified"])
            self.assertEqual(
                metadata["build"]["metadata"]["registry_values"]["ParentBranchBuild"],
                "10512",
            )
            self.assertEqual(metadata["tree"]["driver_sys_count"], 1)
            self.assertIn("BATT.PRV", metadata["efiesp"]["files"])
            integrity = metadata["tree"]["integrity"]
            self.assertEqual(integrity["algorithm"], "sha256")
            self.assertEqual(integrity["digest"], extract_inputs.tree_integrity(tree)["digest"])
            self.assertEqual(integrity["file_count"], metadata["tree"]["file_count"])

            sidecar_before = sidecar.read_bytes()
            idx_before = (work / "t90.idx").read_bytes()
            second = extract_profile(profile, inputs, work)
            self.assertEqual(second["status"], "already-extracted")
            self.assertEqual(sidecar.read_bytes(), sidecar_before)
            self.assertEqual((work / "t90.idx").read_bytes(), idx_before)

    def test_icon_ready_needs_extracted_build_and_cli_reports(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            inputs = tmp / "inputs"
            inputs.mkdir()
            (inputs / "icon.ffu").write_bytes(synthetic_ffu("8.0.10521.155"))
            reports = tmp / "reports"
            code, out, err = run_cli(
                input_inventory,
                ["--inputs", str(inputs), "--reports", str(reports)],
            )
            self.assertEqual(code, 1)  # mi4 and lumia930 are still missing
            self.assertIn("icon: READY", out)
            manifest = json.loads((reports / "inputs.json").read_text())
            icon = next(
                e for e in manifest["profiles"] if e["profile"] == "icon"
            )
            self.assertIsNone(icon["hash_matches"])
            self.assertTrue(icon["warnings"])
            self.assertIn("MainOS", icon["partitions"])
            self.assertIn("EFIESP", icon["partitions"])
            self.assertIn("Data", icon["partitions"])

            work = tmp / "work"
            code, out, err = run_cli(
                extract_inputs,
                [
                    "--inputs",
                    str(inputs),
                    "--work",
                    str(work),
                    "--reports",
                    str(reports),
                    "--only",
                    "icon",
                ],
            )
            self.assertEqual(code, 0, out + err)
            self.assertIn("icon: complete build=8.0.10521.155", out)
            self.assertTrue((work / "t80/windows/system32/config/software").is_file())
            sidecar = json.loads((work / "t80.wp80-extract.json").read_text())
            self.assertEqual(sidecar["build"]["observed"], "8.0.10521.155")
            self.assertEqual(sidecar["tree"]["integrity"]["algorithm"], "sha256")
            extraction_manifest = json.loads(
                (reports / "extractions.json").read_text()
            )
            self.assertEqual(extraction_manifest["summary"]["complete"], 1)
            self.assertEqual(extraction_manifest["missing_required"], [])

            code, out, err = run_cli(
                extract_inputs,
                [
                    "--inputs",
                    str(inputs),
                    "--work",
                    str(work),
                    "--reports",
                    str(reports),
                    "--only",
                    "icon",
                ],
            )
            self.assertEqual(code, 0, out + err)
            self.assertIn("icon: already-extracted", out)
            extraction_manifest = json.loads(
                (reports / "extractions.json").read_text()
            )
            self.assertEqual(extraction_manifest["summary"]["already_extracted"], 1)

    def test_wrong_version_icon_is_rejected_and_not_published(self):
        for build in (
            "8.10.14219.341",
            "8.0.10211.204",
            "8.0.10501.127",
            "8.0.10512.142",
            "8.0.10517.150",
            "8.0.10521.154",
        ):
            with self.subTest(build=build):
                with tempfile.TemporaryDirectory() as temp:
                    tmp = Path(temp)
                    inputs = tmp / "inputs"
                    inputs.mkdir()
                    (inputs / "icon.ffu").write_bytes(synthetic_ffu(build))
                    work = tmp / "work"
                    result = extract_profile(
                        PROFILE_BY_NAME["icon"], inputs, work
                    )
                    self.assertEqual(result["status"], "failed")
                    self.assertIn("OS build verification failed", result["error"])
                    self.assertFalse((work / "t80").exists())
                    self.assertFalse((work / "t80.wp80-extract.json").exists())
                    self.assertFalse(
                        any(work.glob(".staging-*"))
                        if work.exists()
                        else False
                    )

    def test_truncated_and_missing_partition_inputs_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            inputs = tmp / "inputs"
            inputs.mkdir()
            good = synthetic_ffu("8.0.10521.155")
            (inputs / "icon.ffu").write_bytes(good[: len(good) // 2])
            info = inspect_profile_input(PROFILE_BY_NAME["icon"], inputs)
            self.assertEqual(info["status"], "invalid-ffu")
            result = extract_profile(PROFILE_BY_NAME["icon"], inputs, tmp / "work")
            self.assertEqual(result["status"], "rejected")
            self.assertFalse((tmp / "work" / "t80").exists())

        disk = build_gpt_disk_with_guids(
            [
                (
                    "EFIESP",
                    EFIESP_TYPE,
                    "aaaaaaaa-1111-4111-8111-111111111111",
                    build_fat12({"BOOT.NSH": b"x"}),
                ),
                (
                    "MainOS",
                    MAINOS_TYPE,
                    "bbbbbbbb-1111-4111-8111-111111111111",
                    b"NTFS" + b"\0" * 508,
                ),
            ],
            first_lba=64,
            alignment=64,
        )
        missing_data = build_ffu(disk, block_size_kb=4)
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            inputs = tmp / "inputs"
            inputs.mkdir()
            (inputs / "icon.ffu").write_bytes(missing_data)
            info = inspect_profile_input(PROFILE_BY_NAME["icon"], inputs)
            self.assertEqual(info["status"], "missing-partitions")
            self.assertEqual(info["missing_partitions"], ["Data"])
            result = extract_profile(PROFILE_BY_NAME["icon"], inputs, tmp / "work")
            self.assertEqual(result["status"], "rejected")

    def test_partial_extraction_leaves_no_published_tree(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            inputs = tmp / "inputs"
            inputs.mkdir()
            (inputs / "icon.ffu").write_bytes(
                synthetic_ffu(
                    "8.0.10521.155", include_software_hive=False
                )
            )
            work = tmp / "work"
            result = extract_profile(PROFILE_BY_NAME["icon"], inputs, work)
            self.assertEqual(result["status"], "failed")
            self.assertIn("SOFTWARE", result["error"])
            self.assertFalse((work / "t80").exists())
            self.assertFalse((work / "t80.idx").exists())
            self.assertFalse((work / "t80.wp80-extract.json").exists())
            self.assertEqual(list(work.glob(".staging-*")), [])

        # Also check a corrupt MainOS filesystem fails before publishing.
        disk = build_gpt_disk_with_guids(
            [
                (
                    "EFIESP",
                    EFIESP_TYPE,
                    "aaaaaaaa-1111-4111-8111-111111111111",
                    build_fat12({"BOOT.NSH": b"x"}),
                ),
                (
                    "MainOS",
                    MAINOS_TYPE,
                    "bbbbbbbb-1111-4111-8111-111111111111",
                    b"\0" * 4096,
                ),
                (
                    "Data",
                    DATA_TYPE,
                    "cccccccc-1111-4111-8111-111111111111",
                    b"data",
                ),
            ],
            first_lba=64,
            alignment=64,
        )
        bad_ffu = build_ffu(disk, block_size_kb=4)
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            inputs = tmp / "inputs"
            inputs.mkdir()
            (inputs / "icon.ffu").write_bytes(bad_ffu)
            work = tmp / "work"
            result = extract_profile(PROFILE_BY_NAME["icon"], inputs, work)
            self.assertEqual(result["status"], "failed")
            self.assertIn("MainOS NTFS", result["error"])
            self.assertFalse((work / "t80").exists())

    def test_stale_tree_refused_and_force_replaces(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            inputs = tmp / "inputs"
            inputs.mkdir()
            (inputs / "icon.ffu").write_bytes(synthetic_ffu("8.0.10521.155"))
            work = tmp / "work"
            (work / "t80").mkdir(parents=True)
            stale_marker = work / "t80" / "stale.txt"
            stale_marker.write_text("old")
            result = extract_profile(PROFILE_BY_NAME["icon"], inputs, work)
            self.assertEqual(result["status"], "stale")
            self.assertIn("--force", result["error"])
            self.assertTrue(stale_marker.is_file())
            result = extract_profile(
                PROFILE_BY_NAME["icon"], inputs, work, force=True
            )
            self.assertEqual(result["status"], "complete", result["error"])
            self.assertFalse(stale_marker.exists())
            self.assertTrue((work / "t80/windows/system32/config/system").is_file())

            # A complete extraction whose input hash changed is also stale.
            sidecar = work / "t80.wp80-extract.json"
            metadata = json.loads(sidecar.read_text())
            metadata["input"]["sha256"] = "0" * 64
            sidecar.write_text(json.dumps(metadata))
            result = extract_profile(PROFILE_BY_NAME["icon"], inputs, work)
            self.assertEqual(result["status"], "stale")
            self.assertIn("different input hash", result["error"])
            result = extract_profile(
                PROFILE_BY_NAME["icon"], inputs, work, force=True
            )
            self.assertEqual(result["status"], "complete", result["error"])

            # A modified extracted file invalidates reuse through the digest.
            (work / "t80/windows/system32/drivers/test.sys").write_bytes(
                b"tampered"
            )
            result = extract_profile(PROFILE_BY_NAME["icon"], inputs, work)
            self.assertEqual(result["status"], "stale")
            self.assertIn("tree integrity", result["error"])
            result = extract_profile(
                PROFILE_BY_NAME["icon"], inputs, work, force=True
            )
            self.assertEqual(result["status"], "complete", result["error"])
            self.assertEqual(
                (work / "t80/windows/system32/drivers/test.sys").read_bytes(),
                b"MZ" + b"\x90" * 300,
            )

    def test_extraction_cli_missing_inputs_manifest(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            inputs = tmp / "inputs"
            inputs.mkdir()
            reports = tmp / "reports"
            work = tmp / "work"
            code, out, err = run_cli(
                extract_inputs,
                [
                    "--inputs",
                    str(inputs),
                    "--work",
                    str(work),
                    "--reports",
                    str(reports),
                ],
            )
            self.assertEqual(code, 1)
            for name in ("mi4", "lumia930", "icon"):
                self.assertIn(f"{name}: missing", out)
            manifest = json.loads((reports / "extractions.json").read_text())
            self.assertEqual(
                sorted(manifest["missing_required"]),
                ["icon", "lumia930", "mi4"],
            )
            self.assertEqual(manifest["missing_optional"], ["lumia1520"])
            self.assertFalse((work / "t10").exists())

    def test_fat_extractor_rejects_cycle_and_bounds(self):
        good = build_fat12({"BOOT.NSH": b"ok"})
        with tempfile.TemporaryDirectory() as temp:
            files = extract_fat(good, Path(temp) / "out")
            self.assertEqual(files, ["BOOT.NSH"])
            self.assertEqual((Path(temp) / "out" / "BOOT.NSH").read_bytes(), b"ok")
        bad = bytearray(good)
        # Point file cluster 2 at itself in FAT12 to create a cycle.
        fat_offset = 512
        bad[fat_offset + 3] = 0x02
        bad[fat_offset + 4] = 0x00
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(Exception):
                extract_fat(bytes(bad), Path(temp) / "out")

    def test_lumia1520_alternate_profile_extracts_separately(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            inputs = tmp / "inputs"
            inputs.mkdir()
            (inputs / "lumia1520.ffu").write_bytes(
                synthetic_ffu("8.0.10517.150")
            )
            work = tmp / "work"
            result = extract_profile(
                PROFILE_BY_NAME["lumia1520"], inputs, work
            )
            self.assertEqual(result["status"], "complete", result["error"])
            self.assertTrue((work / "t80-lumia1520").is_dir())
            self.assertFalse((work / "t80").exists())
            sidecar = json.loads(
                (work / "t80-lumia1520.wp80-extract.json").read_text()
            )
            self.assertEqual(sidecar["build"]["observed"], "8.0.10517.150")

            # A different 8.0 GDR3 build is not accepted by this profile.
            wrong_inputs = tmp / "wrong-inputs"
            wrong_inputs.mkdir()
            (wrong_inputs / "lumia1520.ffu").write_bytes(
                synthetic_ffu("8.0.10512.142")
            )
            result = extract_profile(
                PROFILE_BY_NAME["lumia1520"], wrong_inputs, tmp / "work-wrong"
            )
            self.assertEqual(result["status"], "failed")
            self.assertIn("OS build verification failed", result["error"])


if __name__ == "__main__":
    unittest.main()
