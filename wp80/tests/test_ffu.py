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
        ffu = synthetic_ffu("8.0.10512.142")

        def check(path: Path):
            with FFUReader(path) as reader:
                self.assertEqual(reader.manifest_fields["OSVersion"], "8.0.10512.142")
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
        ffu = synthetic_ffu("8.0.10512.142")

        def check(path: Path):
            with self.assertRaises(FFUError):
                FFUReader(path)

        self._write_read_ffu(ffu[: len(ffu) // 2], check)

    def test_corrupt_gpt_crc_is_rejected(self):
        ffu = bytearray(synthetic_ffu("8.0.10512.142"))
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
        ffu = bytearray(synthetic_ffu("8.0.10512.142"))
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
        ffu = bytearray(synthetic_ffu("8.0.10512.142"))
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


if __name__ == "__main__":
    unittest.main()
