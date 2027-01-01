"""Read-only FFU v1/GPT reader and partition dumper.

Follows the FFU layout used by scripts/ffu2img.py and scripts/rntfs.py, with
bounds and integrity checks so truncated or malformed inputs fail clearly
before any extraction.

Descriptor methods 0 (from disk start) and 2 (from disk end) are supported.
End-relative descriptors require independently verified disk capacity: either
an explicit ``disk_size`` argument (build.sh passes 10737418240 for the Mi 4
FFU) or the manifest ``[Store]`` ``SectorSize * MinSectorCount`` geometry.
Overlapping descriptor writes follow the reference reader semantics: writes
are applied in stream order and later writes replace earlier mappings.
"""

from __future__ import annotations

import os
import re
import struct
import uuid
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


class FFUError(Exception):
    """The FFU image is malformed, truncated or uses unsupported features."""


@dataclass(frozen=True)
class GPTPartition:
    index: int
    name: str
    type_guid: str
    unique_guid: str
    first_lba: int
    last_lba: int
    attributes: int
    sector_size: int = 512

    @property
    def sector_count(self) -> int:
        return self.last_lba - self.first_lba + 1

    @property
    def size_bytes(self) -> int:
        return self.sector_count * self.sector_size

    def as_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "type_guid": self.type_guid,
            "unique_guid": self.unique_guid,
            "first_lba": self.first_lba,
            "last_lba": self.last_lba,
            "sector_count": self.sector_count,
            "size_bytes": self.size_bytes,
            "attributes": self.attributes,
        }


@dataclass
class GPTInfo:
    sector_size: int
    header_size: int
    current_lba: int
    backup_lba: int
    first_usable_lba: int
    last_usable_lba: int
    disk_guid: str
    partition_entry_lba: int
    entry_count: int
    entry_size: int
    header_crc_valid: bool
    entries_crc_valid: bool
    partitions: List[GPTPartition]
    backup_present: bool = False
    backup_consistent: bool = False
    overlap_issues: List[Tuple[str, str]] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.overlap_issues is None:
            self.overlap_issues = []

    def partition(self, name: str) -> Optional[GPTPartition]:
        for partition in self.partitions:
            if partition.name.casefold() == name.casefold():
                return partition
        return None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "sector_size": self.sector_size,
            "header_size": self.header_size,
            "current_lba": self.current_lba,
            "backup_lba": self.backup_lba,
            "first_usable_lba": self.first_usable_lba,
            "last_usable_lba": self.last_usable_lba,
            "disk_guid": self.disk_guid,
            "partition_entry_lba": self.partition_entry_lba,
            "entry_count": self.entry_count,
            "entry_size": self.entry_size,
            "header_crc_valid": self.header_crc_valid,
            "entries_crc_valid": self.entries_crc_valid,
            "backup_present": self.backup_present,
            "backup_consistent": self.backup_consistent,
            "overlap_issues": [
                list(issue) for issue in self.overlap_issues
            ],
            "partitions": [partition.as_dict() for partition in self.partitions],
        }


class FFUReader:
    """Open an FFU file read-only and expose its virtual disk and metadata."""

    def __init__(
        self, path: str | Path, *, disk_size: Optional[int] = None
    ) -> None:
        self.path = Path(path)
        try:
            self._file = self.path.open("rb")
        except OSError as exc:
            raise FFUError(f"cannot open FFU {path}: {exc}") from exc
        self.file_size = os.fstat(self._file.fileno()).st_size
        self.requested_disk_size = disk_size
        self.block_size_header = 0
        self.block_size = 0
        self.header = {}
        self.image_header = {}
        self.security = {}
        self.manifest_bytes = b""
        self.manifest_fields: Dict[str, str] = {}
        self.manifest_disk_size: Optional[int] = None
        self.disk_capacity_bytes: int = 0
        self.disk_capacity_source: str = "unresolved"
        self.overlapping_writes = 0
        self.overlap_samples: List[Tuple[int, int, int]] = []
        self.data_offset = 0
        self.block_map: Dict[int, int] = {}
        self.total_data_blocks = 0
        self._total_disk_blocks = 0
        try:
            self._parse()
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        try:
            self._file.close()
        except Exception:
            pass

    def __enter__(self) -> "FFUReader":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    def _fail(self, message: str) -> None:
        raise FFUError(f"{self.path}: {message}")

    def _read_at(self, offset: int, size: int, what: str) -> bytes:
        if offset < 0 or size < 0 or offset + size > self.file_size:
            self._fail(
                f"{what} is outside the file (offset 0x{offset:x}, size 0x{size:x})"
            )
        self._file.seek(offset)
        data = self._file.read(size)
        if len(data) != size:
            self._fail(f"{what} is truncated")
        return data

    def _parse(self) -> None:
        if self.file_size < 32:
            self._fail("file is shorter than the 32-byte FFU header")
        raw_header = self._read_at(0, 32, "FFU header")
        (
            h0,
            signature,
            block_size_kb,
            h3,
            h4,
            h5,
        ) = struct.unpack("<I12sIIII", raw_header)
        if block_size_kb == 0:
            self._fail("FFU header declares a zero block size")
        block_size_header = block_size_kb * 1024
        if block_size_header > 1 << 30:
            self._fail("FFU header block size is unreasonably large")
        self.block_size_header = block_size_header
        self.header = {
            "update_header_size": h0,
            "signature": signature.rstrip(b"\0").decode("latin-1", errors="replace"),
            "block_size_kb": block_size_kb,
            "field3": h3,
            "field4": h4,
            "field5": h5,
        }

        def align(value: int) -> int:
            return (value + block_size_header - 1) // block_size_header * block_size_header

        image_header_offset = align(h0 + h4 + h5)
        image_raw = self._read_at(image_header_offset, 24, "FFU image header")
        ih0, ih_signature, manifest_length, ih3 = struct.unpack(
            "<I12sII", image_raw
        )
        if ih0 < 24:
            self._fail(f"invalid image header size {ih0}")
        if manifest_length > 64 * 1024 * 1024:
            self._fail("manifest length is unreasonably large")
        self.image_header = {
            "header_size": ih0,
            "signature": ih_signature.rstrip(b"\0").decode(
                "latin-1", errors="replace"
            ),
            "manifest_length": manifest_length,
            "field3": ih3,
        }
        if image_header_offset + 24 + manifest_length > self.file_size:
            self._fail("manifest extends past the end of the file")
        self.manifest_bytes = self._read_at(
            image_header_offset + 24,
            manifest_length,
            "FFU manifest",
        )
        self.manifest_fields = self._parse_manifest(self.manifest_bytes)

        security_offset = align(image_header_offset + ih0 + manifest_length)
        security_raw = self._read_at(security_offset, 248, "FFU security header")
        update_type, major, minor, fmajor, fminor = struct.unpack_from(
            "<IHHHH", security_raw, 0
        )
        platform = security_raw[12:204].split(b"\0", 1)[0].decode(
            "latin-1", errors="replace"
        )
        bs, nw, lw, nv, lv = struct.unpack_from("<5I", security_raw, 204)
        if bs == 0 or bs > 1 << 30:
            self._fail(f"invalid block size {bs} in security header")
        if lw > 256 * 1024 * 1024 or lv > 256 * 1024 * 1024:
            self._fail("write descriptor or validation length is unreasonably large")
        self.block_size = bs
        self.manifest_disk_size = self._manifest_disk_size()
        self.security = {
            "update_type": update_type,
            "major": major,
            "minor": minor,
            "firmware_major": fmajor,
            "firmware_minor": fminor,
            "platform": platform,
            "block_size": bs,
            "write_groups": nw,
            "write_length": lw,
            "validation_count": nv,
            "validation_length": lv,
        }

        descriptor_offset = security_offset + 248 + lv
        if descriptor_offset + lw > self.file_size:
            self._fail("write descriptors extend past the end of the file")
        descriptor_data = self._read_at(
            descriptor_offset, lw, "FFU write descriptors"
        )
        self.data_offset = align(descriptor_offset + lw)
        if self.data_offset > self.file_size:
            self._fail("block data offset is past the end of the file")

        position = 0
        stream_block = 0
        writes: List[Tuple[int, int, int, int]] = []
        for group_index in range(nw):
            if position + 8 > len(descriptor_data):
                self._fail(f"write descriptor group {group_index} is truncated")
            entry_count, block_count = struct.unpack_from(
                "<II", descriptor_data, position
            )
            position += 8
            if entry_count > 1_000_000 or block_count > 100_000_000:
                self._fail("write descriptor group has an invalid count")
            for entry_index in range(entry_count):
                if position + 8 > len(descriptor_data):
                    self._fail(
                        f"write descriptor group {group_index} is truncated"
                    )
                method, block_index = struct.unpack_from(
                    "<II", descriptor_data, position
                )
                position += 8
                if method not in (0, 2):
                    self._fail(
                        f"unsupported FFU block descriptor method {method}"
                    )
                writes.append((method, block_index, block_count, stream_block))
            stream_block += block_count
        if position > len(descriptor_data):
            self._fail("write descriptors exceed their declared length")
        self.total_data_blocks = stream_block

        has_end_relative = any(method == 2 for method, _i, _c, _s in writes)
        explicit_size = self.requested_disk_size
        if explicit_size is not None:
            if isinstance(explicit_size, bool) or not isinstance(explicit_size, int):
                self._fail("explicit disk size must be an integer")
            if explicit_size <= 0:
                self._fail("explicit disk size must be positive")
            if explicit_size % self.block_size:
                self._fail(
                    "explicit disk size must be a multiple of FFU block size "
                    f"{self.block_size}"
                )
            if (
                self.manifest_disk_size is not None
                and explicit_size != self.manifest_disk_size
            ):
                self._fail(
                    "explicit disk size "
                    f"{explicit_size} does not match manifest store geometry "
                    f"{self.manifest_disk_size}"
                )
            disk_capacity = explicit_size
            capacity_source = "explicit"
        elif self.manifest_disk_size is not None:
            disk_capacity = self.manifest_disk_size
            capacity_source = "manifest"
        elif has_end_relative:
            self._fail(
                "end-relative FFU block descriptors require explicit disk "
                "size or manifest [Store] SectorSize/MinSectorCount geometry"
            )
        else:
            forward_highest = 0
            for method, block_index, block_count, _stream in writes:
                if method == 0:
                    forward_highest = max(
                        forward_highest, block_index + block_count
                    )
            disk_capacity = forward_highest * self.block_size
            capacity_source = "forward-extent"

        if disk_capacity % self.block_size:
            self._fail("disk capacity is not aligned to FFU block size")
        total_disk_blocks = disk_capacity // self.block_size
        if disk_capacity and total_disk_blocks == 0:
            self._fail("disk capacity is smaller than one FFU block")

        for group_index, (method, block_index, block_count, start_stream) in enumerate(writes):
            if method == 0:
                first_target = block_index
            else:
                # Match scripts/ffu2img.py: an end-relative chunk begins at
                # size - (ix + 1) * block_size and spans block_count blocks.
                first_target = total_disk_blocks - block_index - 1
            last_target = first_target + block_count - 1
            if block_count and (
                first_target < 0 or last_target >= total_disk_blocks
            ):
                self._fail(
                    f"write descriptor {group_index} method {method} "
                    f"(index {block_index}, blocks {block_count}) is outside "
                    f"disk capacity {disk_capacity} bytes "
                    f"({capacity_source})"
                )
            for offset in range(block_count):
                target = first_target + offset
                data_block = start_stream + offset
                if data_block >= self.total_data_blocks:
                    self._fail(
                        "block map references a data block out of range"
                    )
                if target in self.block_map:
                    self.overlapping_writes += 1
                    if len(self.overlap_samples) < 16:
                        self.overlap_samples.append(
                            (target, self.block_map[target], data_block)
                        )
                # Last-write-wins, matching sequential writes in ffu2img.py.
                self.block_map[target] = data_block

        self.disk_capacity_bytes = disk_capacity
        self.disk_capacity_source = capacity_source
        self._total_disk_blocks = total_disk_blocks

        if self.total_data_blocks:
            data_end = self.data_offset + self.total_data_blocks * self.block_size
            if data_end > self.file_size:
                self._fail(
                    "FFU block data is truncated "
                    f"(needs {data_end} bytes, file has {self.file_size})"
                )

    def _manifest_disk_size(self) -> Optional[int]:
        sector_text = self._manifest_value("SectorSize")
        count_text = self._manifest_value("MinSectorCount")
        if sector_text is None or count_text is None:
            return None
        try:
            sector_size = int(sector_text.strip(), 10)
            min_sector_count = int(count_text.strip(), 10)
        except ValueError:
            self._fail(
                "manifest store geometry has non-integer SectorSize/"
                "MinSectorCount"
            )
        if sector_size <= 0 or min_sector_count <= 0:
            self._fail("manifest store geometry must be positive")
        disk_size = sector_size * min_sector_count
        if disk_size % self.block_size:
            self._fail(
                f"manifest store geometry {disk_size} bytes is not aligned to "
                f"FFU block size {self.block_size}"
            )
        return disk_size

    def _manifest_value(self, name: str) -> Optional[str]:
        wanted = name.casefold()
        for key, value in self.manifest_fields.items():
            if key.casefold() == wanted:
                return value
        return None

    @staticmethod
    def _parse_manifest(raw: bytes) -> Dict[str, str]:
        text = raw.decode("utf-8", errors="replace")
        fields: Dict[str, str] = {}
        for line in text.splitlines():
            line = line.strip().rstrip("\0")
            if not line:
                continue
            match = re.match(r"^([A-Za-z][A-Za-z0-9_.-]*)\s*[:=]\s*(.+)$", line)
            if match:
                fields.setdefault(match.group(1), match.group(2).strip().strip('"\''))
                continue
            match = re.search(
                r"<([A-Za-z][A-Za-z0-9_.-]*)>\s*([^<]+)\s*</\1>", line
            )
            if match:
                fields.setdefault(match.group(1), match.group(2).strip())
        # Be tolerant of manifests that put several key=value pairs on one line.
        for match in re.finditer(
            r"([A-Za-z][A-Za-z0-9_.-]*)\s*[:=]\s*([^\s,;<>]+)", text
        ):
            fields.setdefault(match.group(1), match.group(2))
        return fields

    @property
    def total_disk_blocks(self) -> int:
        return self._total_disk_blocks

    @property
    def disk_size_bytes(self) -> int:
        return self._total_disk_blocks * self.block_size

    def read(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            self._fail("negative disk read offset or size")
        if size == 0:
            return b""
        result = bytearray()
        while size:
            block, within = divmod(offset, self.block_size)
            take = min(size, self.block_size - within)
            data_block = self.block_map.get(block)
            if data_block is None:
                result.extend(b"\0" * take)
            else:
                file_offset = self.data_offset + data_block * self.block_size + within
                result.extend(self._read_at(file_offset, take, "FFU block data"))
            offset += take
            size -= take
        return bytes(result)

    def read_gpt(self, sector_size: int = 512) -> GPTInfo:
        if sector_size != 512:
            self._fail("only 512-byte GPT sectors are supported")
        header_raw = self.read(sector_size, sector_size)
        if header_raw[:8] != b"EFI PART":
            self._fail("missing primary GPT header at LBA 1")
        try:
            (
                _signature,
                revision,
                header_size,
                header_crc,
                _reserved,
                current_lba,
                backup_lba,
                first_usable,
                last_usable,
                disk_guid_raw,
                entry_lba,
                entry_count,
                entry_size,
                entries_crc,
            ) = struct.unpack_from("<8sIIIIQQQQ16sQIII", header_raw, 0)
        except struct.error as exc:
            self._fail(f"truncated GPT header: {exc}")
        if header_size < 92 or header_size > sector_size:
            self._fail(f"invalid GPT header size {header_size}")
        if entry_count == 0 or entry_count > 4096 or entry_size < 128 or entry_size > 4096:
            self._fail(
                f"invalid GPT entry geometry: {entry_count} x {entry_size}"
            )
        if entries_crc != zlib.crc32(
            self.read(entry_lba * sector_size, entry_count * entry_size)
        ) & 0xFFFFFFFF:
            self._fail("primary GPT partition entries CRC does not match")
        header_for_crc = bytearray(header_raw[:header_size])
        struct.pack_into("<I", header_for_crc, 16, 0)
        if header_crc != zlib.crc32(bytes(header_for_crc)) & 0xFFFFFFFF:
            self._fail("primary GPT header CRC does not match")

        entries_raw = self.read(
            entry_lba * sector_size, entry_count * entry_size
        )
        partitions: List[GPTPartition] = []
        for index in range(entry_count):
            raw = entries_raw[index * entry_size : (index + 1) * entry_size]
            if raw[:16] == b"\0" * 16:
                continue
            type_guid = str(uuid.UUID(bytes_le=raw[0:16]))
            unique_guid = str(uuid.UUID(bytes_le=raw[16:32]))
            first_lba, last_lba, attributes = struct.unpack_from("<QQQ", raw, 32)
            if first_lba > last_lba:
                self._fail(f"GPT partition {index} has an inverted LBA range")
            name = raw[56:128].decode("utf-16le", errors="replace").split("\0", 1)[0]
            partitions.append(
                GPTPartition(
                    index=index,
                    name=name,
                    type_guid=type_guid,
                    unique_guid=unique_guid,
                    first_lba=first_lba,
                    last_lba=last_lba,
                    attributes=attributes,
                    sector_size=sector_size,
                )
            )

        # Detect overlapping partition ranges.
        ordered = sorted(partitions, key=lambda item: item.first_lba)
        overlaps: List[Tuple[str, str]] = []
        for previous, current in zip(ordered, ordered[1:]):
            if current.first_lba <= previous.last_lba:
                overlaps.append((previous.name, current.name))

        backup_present = False
        backup_consistent = False
        if backup_lba > 0:
            backup_raw = self.read(backup_lba * sector_size, sector_size)
            if backup_raw[:8] == b"EFI PART":
                backup_present = True
                try:
                    (
                        _bsig,
                        _brev,
                        bheader_size,
                        bheader_crc,
                        _bres,
                        bcurrent,
                        bbackup,
                        bfirst,
                        blast,
                        bguid,
                        bentry_lba,
                        bentry_count,
                        bentry_size,
                        bentries_crc,
                    ) = struct.unpack_from("<8sIIIIQQQQ16sQIII", backup_raw, 0)
                    if (
                        bheader_size >= 92
                        and bentry_count == entry_count
                        and bentry_size == entry_size
                        and bfirst == first_usable
                        and blast == last_usable
                        and bguid == disk_guid_raw
                    ):
                        bheader_crc_raw = bytearray(backup_raw[:bheader_size])
                        struct.pack_into("<I", bheader_crc_raw, 16, 0)
                        b_entries = self.read(
                            bentry_lba * sector_size,
                            bentry_count * bentry_size,
                        )
                        backup_consistent = (
                            bheader_crc
                            == zlib.crc32(bytes(bheader_crc_raw)) & 0xFFFFFFFF
                            and bentries_crc
                            == zlib.crc32(b_entries) & 0xFFFFFFFF
                            and b_entries == entries_raw
                            and bcurrent == backup_lba
                            and bbackup == current_lba
                        )
                except (FFUError, struct.error):
                    backup_consistent = False

        return GPTInfo(
            sector_size=sector_size,
            header_size=header_size,
            current_lba=current_lba,
            backup_lba=backup_lba,
            first_usable_lba=first_usable,
            last_usable_lba=last_usable,
            disk_guid=str(uuid.UUID(bytes_le=disk_guid_raw)),
            partition_entry_lba=entry_lba,
            entry_count=entry_count,
            entry_size=entry_size,
            header_crc_valid=True,
            entries_crc_valid=True,
            partitions=partitions,
            backup_present=backup_present,
            backup_consistent=backup_consistent,
            overlap_issues=overlaps,
        )

    def dump_partition(
        self,
        partition: GPTPartition,
        output: str | Path,
        chunk_size: int = 1024 * 1024,
        sparse: bool = True,
    ) -> None:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        total = partition.size_bytes
        base = partition.first_lba * partition.sector_size
        with out_path.open("wb") as target:
            target.truncate(total)
            position = 0
            while position < total:
                length = min(chunk_size, total - position)
                data = self.read(base + position, length)
                if not sparse or data.count(0) != len(data):
                    target.seek(position)
                    target.write(data)
                position += length

    def extract_partition_bytes(self, partition: GPTPartition) -> bytes:
        return self.read(
            partition.first_lba * partition.sector_size, partition.size_bytes
        )
