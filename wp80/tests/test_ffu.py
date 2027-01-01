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

from disk_builder import build_ffu, build_gpt_disk_with_guids  # noqa: E402
from ffu import FFUError, FFUReader  # noqa: E402
from workflow_fixtures import synthetic_ffu  # noqa: E402


class FFUTests(unittest.TestCase):
    def _write_read_ffu(self, data: bytes, callback):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "input.ffu"
            path.write_bytes(data)
            callback(path)

    def test_reads_header_manifest_gpt_and_partition_data(self):
        ffu = synthetic_ffu("8.0.10521.155")

        def check(path: Path):
            with FFUReader(path) as reader:
                self.assertEqual(reader.manifest_fields["OSVersion"], "8.0.10521.155")
                self.assertEqual(
                    reader.manifest_fields["PlatformId"], "Qualcomm MSM8974"
                )
                self.assertEqual(reader.security["platform"], "Qualcomm MSM8974")
                self.assertEqual(reader.security["major"], 1)
                self.assertEqual(reader.block_size, 4096)
                gpt = reader.read_gpt()
                self.assertTrue(gpt.backup_present)
                self.assertTrue(gpt.backup_consistent)
                self.assertEqual(
                    [part.name for part in gpt.partitions],
                    ["EFIESP", "MainOS", "Data"],
                )
                main = gpt.partition("MainOS")
                self.assertIsNotNone(main)
                self.assertGreater(main.size_bytes, 0)
                raw = reader.read(main.first_lba * 512, 512)
                self.assertEqual(raw[3:7], b"NTFS")
                with tempfile.TemporaryDirectory() as out_temp:
                    out = Path(out_temp) / "MainOS.ntfs"
                    reader.dump_partition(main, out)
                    self.assertEqual(out.stat().st_size, main.size_bytes)
                    self.assertEqual(out.read_bytes()[:512], raw)

        self._write_read_ffu(ffu, check)

    def test_truncated_ffu_is_rejected(self):
        ffu = synthetic_ffu("8.0.10521.155")

        def check(path: Path):
            with self.assertRaises(FFUError):
                FFUReader(path)

        self._write_read_ffu(ffu[: len(ffu) // 2], check)

    def test_corrupt_gpt_crc_is_rejected(self):
        ffu = bytearray(synthetic_ffu("8.0.10521.155"))
        # Flip one byte in the primary GPT header CRC field region.
        header_offset = 4096 * 3 + 512
        ffu[header_offset + 20] ^= 0xFF

        def check(path: Path):
            with FFUReader(path) as reader:
                with self.assertRaises(FFUError):
                    reader.read_gpt()

        self._write_read_ffu(bytes(ffu), check)

    def test_missing_gpt_is_rejected(self):
        disk = bytes(128 * 512)
        ffu = build_ffu(disk, block_size_kb=4)

        def check(path: Path):
            with FFUReader(path) as reader:
                with self.assertRaises(FFUError):
                    reader.read_gpt()

        self._write_read_ffu(ffu, check)

    def test_unsupported_descriptor_method_is_rejected(self):
        ffu = bytearray(synthetic_ffu("8.0.10521.155"))
        # The descriptor group entry (method=0, ix=0) is 24 bytes after the
        # security header begins (248 bytes).
        security_offset = None
        # Locate descriptors by searching for the known group header pattern:
        # n=1, cnt=block_count, followed by method=0, ix=0.
        block_count = None
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "input.ffu"
            path.write_bytes(bytes(ffu))
            with FFUReader(path) as reader:
                block_count = reader.total_data_blocks
                # Header block + image/security blocks position.
                # Find exact security offset from layout arithmetic.
                header = reader.header
                block = reader.block_size_header
                align = lambda value: (
                    (value + block - 1) // block * block
                )
                image_offset = align(
                    header["update_header_size"]
                    + header["field4"]
                    + header["field5"]
                )
                security_offset = align(
                    image_offset
                    + reader.image_header["header_size"]
                    + reader.image_header["manifest_length"]
                )
        self.assertIsNotNone(security_offset)
        descriptor_offset = security_offset + 248 + 8  # skip group n,cnt
        struct.pack_into("<I", ffu, descriptor_offset, 7)

        def check(path: Path):
            with self.assertRaises(FFUError):
                FFUReader(path)

        self._write_read_ffu(bytes(ffu), check)

    def test_inconsistent_backup_gpt_is_reported_not_crashing(self):
        ffu = bytearray(synthetic_ffu("8.0.10521.155"))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "input.ffu"
            path.write_bytes(bytes(ffu))
            with FFUReader(path) as reader:
                gpt = reader.read_gpt()
                backup_lba = gpt.backup_lba
                # Corrupt the backup header signature in the FFU block data.
                # Find its virtual block and mutate in the FFU file.
                block = reader.block_map[backup_lba // 8]
                file_offset = reader.data_offset + block * reader.block_size + (
                    backup_lba % 8
                ) * 512
            with path.open("r+b") as handle:
                handle.seek(file_offset)
                handle.write(b"BROKEN!!")
            with FFUReader(path) as reader:
                gpt2 = reader.read_gpt()
                self.assertTrue(gpt2.backup_present is False or gpt2.backup_consistent is False)

    def test_end_relative_block_uses_verified_capacity(self):
        block_size_kb = 4
        block_size = block_size_kb * 1024
        payload = b"".join(
            bytes([index + 1]) * block_size for index in range(4)
        )
        groups = [(3, [(0, 0)]), (1, [(2, 0)])]
        store_manifest = (
            "OSVersion=8.0.10521.155\n"
            "[Store]\n"
            "SectorSize = 512\n"
            "MinSectorCount = 32\n"
        )
        ffu_with_manifest = build_ffu(
            block_size_kb=block_size_kb,
            payload=payload,
            descriptor_groups=groups,
            manifest=store_manifest,
        )
        ffu_without_geometry = build_ffu(
            block_size_kb=block_size_kb,
            payload=payload,
            descriptor_groups=groups,
            manifest="OSVersion=8.0.10521.155\n",
        )

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "manifest.ffu"
            path.write_bytes(ffu_with_manifest)
            with FFUReader(path) as reader:
                self.assertEqual(reader.disk_capacity_source, "manifest")
                self.assertEqual(reader.disk_size_bytes, 4 * block_size)
                self.assertEqual(reader.read(0, len(payload)), payload)
                self.assertEqual(reader.block_map[3], 3)

            path.write_bytes(ffu_without_geometry)
            with self.assertRaisesRegex(FFUError, "end-relative"):
                FFUReader(path)
            with FFUReader(path, disk_size=4 * block_size) as reader:
                self.assertEqual(reader.disk_capacity_source, "explicit")
                self.assertEqual(reader.read(0, len(payload)), payload)

    def test_sparse_ffu_reads_unmapped_blocks_as_zero(self):
        block_size_kb = 4
        block_size = block_size_kb * 1024
        payload = b"A" * block_size + b"B" * block_size
        ffu = build_ffu(
            block_size_kb=block_size_kb,
            payload=payload,
            descriptor_groups=[(1, [(0, 0)]), (1, [(0, 5)])],
            manifest="OSVersion=8.0.10521.155\n",
        )
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sparse.ffu"
            path.write_bytes(ffu)
            with FFUReader(path, disk_size=8 * block_size) as reader:
                self.assertEqual(reader.total_data_blocks, 2)
                self.assertEqual(reader.total_disk_blocks, 8)
                self.assertEqual(reader.disk_size_bytes, 8 * block_size)
                self.assertEqual(reader.read(0, block_size), b"A" * block_size)
                self.assertEqual(
                    reader.read(block_size, 4 * block_size),
                    b"\0" * (4 * block_size),
                )
                self.assertEqual(
                    reader.read(5 * block_size, block_size), b"B" * block_size
                )
                self.assertEqual(
                    reader.read(6 * block_size, 2 * block_size),
                    b"\0" * (2 * block_size),
                )

    def test_multiple_block_and_multiple_location_descriptors(self):
        block_size_kb = 4
        block_size = block_size_kb * 1024
        payload = b"".join(
            bytes([index + 1]) * block_size for index in range(3)
        )
        manifest = (
            "[Store]\nSectorSize = 512\nMinSectorCount = 64\n"
        )
        ffu = build_ffu(
            block_size_kb=block_size_kb,
            payload=payload,
            descriptor_groups=[(3, [(0, 0), (0, 5)])],
            manifest=manifest,
        )
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "multi.ffu"
            path.write_bytes(ffu)
            with FFUReader(path) as reader:
                self.assertEqual(reader.disk_size_bytes, 8 * block_size)
                self.assertEqual(reader.read(0, len(payload)), payload)
                self.assertEqual(reader.read(5 * block_size, len(payload)), payload)
                self.assertEqual(
                    reader.read(3 * block_size, 2 * block_size),
                    b"\0" * (2 * block_size),
                )
                self.assertEqual(reader.overlapping_writes, 0)

    def test_overlapping_writes_follow_last_write_wins(self):
        block_size_kb = 4
        block_size = block_size_kb * 1024
        payload = b"".join(
            bytes([index + 1]) * block_size for index in range(4)
        )
        manifest = "[Store]\nSectorSize = 512\nMinSectorCount = 24\n"
        ffu = build_ffu(
            block_size_kb=block_size_kb,
            payload=payload,
            descriptor_groups=[(2, [(0, 0)]), (2, [(0, 1)])],
            manifest=manifest,
        )
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "overlap.ffu"
            path.write_bytes(ffu)
            with FFUReader(path) as reader:
                self.assertEqual(reader.disk_size_bytes, 3 * block_size)
                self.assertEqual(reader.overlapping_writes, 1)
                self.assertEqual(reader.read(0, block_size), bytes([1]) * block_size)
                self.assertEqual(reader.read(block_size, block_size), bytes([3]) * block_size)
                self.assertEqual(reader.read(2 * block_size, block_size), bytes([4]) * block_size)

    def test_end_relative_multiblock_and_invalid_geometry(self):
        block_size_kb = 4
        block_size = block_size_kb * 1024
        payload = b"X" * block_size + b"Y" * block_size
        manifest = "[Store]\nSectorSize = 512\nMinSectorCount = 64\n"
        valid = build_ffu(
            block_size_kb=block_size_kb,
            payload=payload,
            descriptor_groups=[(2, [(2, 1)])],
            manifest=manifest,
        )
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "valid.ffu"
            path.write_bytes(valid)
            with FFUReader(path) as reader:
                self.assertEqual(reader.read(6 * block_size, 2 * block_size), payload)

            bad_method0 = build_ffu(
                block_size_kb=block_size_kb,
                payload=payload[:block_size],
                descriptor_groups=[(1, [(0, 9)])],
                manifest=manifest,
            )
            path.write_bytes(bad_method0)
            with self.assertRaisesRegex(FFUError, "outside disk capacity"):
                FFUReader(path)

            path.write_bytes(valid)
            with self.assertRaisesRegex(FFUError, "does not match manifest"):
                FFUReader(path, disk_size=10 * block_size)
            with self.assertRaisesRegex(FFUError, "multiple of FFU block size"):
                FFUReader(path, disk_size=1024)

            misaligned_manifest = build_ffu(
                block_size_kb=block_size_kb,
                payload=payload[:block_size],
                descriptor_groups=[(1, [(0, 0)])],
                manifest="[Store]\nSectorSize = 512\nMinSectorCount = 1\n",
            )
            path.write_bytes(misaligned_manifest)
            with self.assertRaisesRegex(FFUError, "not aligned"):
                FFUReader(path)


if __name__ == "__main__":
    unittest.main()
