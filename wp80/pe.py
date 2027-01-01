"""Small, dependency-free PE reader used by the offline WP8.0 analyzer.

Only the parts needed for import/export comparison are implemented: PE32 and
PE32+ headers, sections, regular and delay-load imports, exports (including
forwarded exports), and the VS_VERSIONINFO CompanyName/ProductName strings.
Malformed input raises PEError instead of returning partial evidence.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


class PEError(Exception):
    """The file is not a readable PE image for our purposes."""


@dataclass(frozen=True)
class Import:
    module: str
    name: Optional[str] = None
    ordinal: Optional[int] = None
    delay: bool = False

    def __post_init__(self) -> None:
        if (self.name is None) == (self.ordinal is None):
            raise ValueError("an import needs exactly one of name or ordinal")


@dataclass(frozen=True)
class ExportEntry:
    target_rva: Optional[int] = None
    forwarder: Optional[str] = None

    def __post_init__(self) -> None:
        if (self.target_rva is None) == (self.forwarder is None):
            raise ValueError("an export needs exactly one of target_rva or forwarder")

    @property
    def is_forwarder(self) -> bool:
        return self.forwarder is not None


@dataclass(frozen=True)
class _Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_pointer: int


class PEImage:
    """Parsed PE image with imports, exports and version strings."""

    def __init__(self, data: bytes, path: str = "<memory>") -> None:
        self.path = path
        self.data = data
        self.bits = 0
        self.image_base = 0
        self.sections: List[_Section] = []
        self.directories: Dict[int, Tuple[int, int]] = {}
        self.imports: List[Import] = []
        self.export_names: Dict[str, ExportEntry] = {}
        self.export_ordinals: Dict[int, ExportEntry] = {}
        self.company: Optional[str] = None
        self.product: Optional[str] = None
        self.version_info: Dict[str, str] = {}
        self.file_version: Optional[str] = None
        self.product_version: Optional[str] = None
        self.fixed_file_version: Optional[str] = None
        self._parse()

    # -- low-level bounds-checked access ---------------------------------
    def _fail(self, message: str) -> None:
        raise PEError(f"{self.path}: {message}")

    def _bytes_at(self, offset: int, size: int, what: str) -> bytes:
        if offset < 0 or size < 0 or offset + size > len(self.data):
            self._fail(
                f"{what} is outside the file (offset 0x{offset:x}, size 0x{size:x})"
            )
        return self.data[offset : offset + size]

    def _u16(self, offset: int, what: str) -> int:
        return struct.unpack("<H", self._bytes_at(offset, 2, what))[0]

    def _u32(self, offset: int, what: str) -> int:
        return struct.unpack("<I", self._bytes_at(offset, 4, what))[0]

    def _rva_bounds(self, rva: int, what: str) -> Tuple[int, int]:
        """Return (file offset, readable byte limit) for an RVA."""
        if rva < 0:
            self._fail(f"{what} has a negative RVA")
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                delta = rva - section.virtual_address
                if delta >= section.raw_size or section.raw_size == 0:
                    self._fail(f"{what} RVA 0x{rva:x} points into uninitialized data")
                offset = section.raw_pointer + delta
                limit = min(len(self.data), section.raw_pointer + section.raw_size)
                if offset >= limit:
                    self._fail(f"{what} RVA 0x{rva:x} is truncated")
                return offset, limit
        # A few images keep data before the first section (inside the headers).
        header_limit = min(len(self.data), self.size_of_headers)
        if rva < header_limit:
            return rva, header_limit
        self._fail(f"{what} RVA 0x{rva:x} is not inside any section")
        raise AssertionError("unreachable")

    def _read_rva(self, rva: int, size: int, what: str) -> bytes:
        if size == 0:
            return b""
        offset, limit = self._rva_bounds(rva, what)
        if offset + size > limit:
            self._fail(
                f"{what} at RVA 0x{rva:x} crosses a section or file boundary"
            )
        return self.data[offset : offset + size]

    def _cstr_rva(self, rva: int, what: str, max_length: int = 4096) -> str:
        offset, limit = self._rva_bounds(rva, what)
        end = self.data.find(b"\0", offset, min(limit, offset + max_length))
        if end < 0:
            self._fail(f"{what} at RVA 0x{rva:x} is not NUL-terminated")
        return self.data[offset:end].decode("latin-1")

    # -- PE headers ------------------------------------------------------
    def _parse(self) -> None:
        if len(self.data) < 0x40:
            self._fail("file is too short for a DOS header")
        if self.data[:2] != b"MZ":
            self._fail("missing MZ header")
        pe_offset = self._u32(0x3C, "e_lfanew")
        if pe_offset < 0x40 or pe_offset + 24 > len(self.data):
            self._fail(f"invalid PE header offset 0x{pe_offset:x}")
        if self.data[pe_offset : pe_offset + 4] != b"PE\0\0":
            self._fail("missing PE signature")

        coff = pe_offset + 4
        try:
            (
                machine,
                section_count,
                _timestamp,
                _symbol_table,
                _symbol_count,
                optional_size,
                _characteristics,
            ) = struct.unpack_from("<HHIIIHH", self.data, coff)
        except struct.error as exc:
            self._fail(f"truncated COFF header: {exc}")
        if section_count == 0:
            self._fail("image has no sections")

        optional = coff + 20
        if optional_size < 2 or optional + optional_size > len(self.data):
            self._fail("optional header is missing or truncated")
        magic = self._u16(optional, "optional header magic")
        if magic == 0x10B:
            self.bits = 32
            directory_offset = optional + 96
            self.size_of_headers = self._u32(optional + 60, "SizeOfHeaders")
            self.image_base = self._u32(optional + 28, "ImageBase")
            count_offset = optional + 92
        elif magic == 0x20B:
            self.bits = 64
            directory_offset = optional + 112
            self.size_of_headers = self._u32(optional + 60, "SizeOfHeaders")
            self.image_base = struct.unpack(
                "<Q", self._bytes_at(optional + 24, 8, "ImageBase")
            )[0]
            count_offset = optional + 108
        else:
            self._fail(f"unsupported optional header magic 0x{magic:x}")

        if directory_offset > optional + optional_size:
            self._fail("optional header is too short for data directories")
        directory_count = self._u32(count_offset, "NumberOfRvaAndSizes")
        available = (optional + optional_size - directory_offset) // 8
        usable = min(directory_count, available, 16)
        for index in range(usable):
            rva = self._u32(directory_offset + index * 8, f"data directory {index}")
            size = self._u32(
                directory_offset + index * 8 + 4, f"data directory {index} size"
            )
            self.directories[index] = (rva, size)

        section_table = optional + optional_size
        if section_table + section_count * 40 > len(self.data):
            self._fail("section table is truncated")
        for index in range(section_count):
            raw = self.data[section_table + index * 40 : section_table + (index + 1) * 40]
            name = raw[:8].split(b"\0", 1)[0].decode("latin-1")
            (
                virtual_size,
                virtual_address,
                raw_size,
                raw_pointer,
            ) = struct.unpack_from("<IIII", raw, 8)
            if raw_size and raw_pointer + raw_size > len(self.data):
                self._fail(f"section {name!r} extends past the end of the file")
            self.sections.append(
                _Section(name, virtual_size, virtual_address, raw_size, raw_pointer)
            )

        self._parse_exports()
        self._parse_imports()
        self._parse_delay_imports()
        self._parse_version_info()

    # -- imports ---------------------------------------------------------
    def _read_thunks(
        self, table_rva: int, module: str, what: str, delay: bool
    ) -> List[Import]:
        pointer_size = 4 if self.bits == 32 else 8
        ordinal_flag = 1 << (31 if self.bits == 32 else 63)
        imports: List[Import] = []
        # A hard cap turns corrupt zero-less tables into a clean error.
        for index in range(65536):
            raw = self._read_rva(
                table_rva + index * pointer_size, pointer_size, what
            )
            value = int.from_bytes(raw, "little")
            if value == 0:
                return imports
            if value & ordinal_flag:
                ordinal = value & 0xFFFF
                if ordinal == 0:
                    self._fail(f"{what} contains ordinal 0")
                imports.append(Import(module, ordinal=ordinal, delay=delay))
            else:
                name = self._cstr_rva(value + 2, f"{what} name")
                if not name:
                    self._fail(f"{what} contains an empty symbol name")
                imports.append(Import(module, name=name, delay=delay))
        self._fail(f"{what} is not terminated by a zero thunk")
        raise AssertionError("unreachable")

    def _parse_imports(self) -> None:
        rva, size = self.directories.get(1, (0, 0))
        if rva == 0:
            return
        # The directory size normally spans the descriptor array. Be tolerant
        # of linkers that leave it short or zero, but still bound the walk.
        max_descriptors = 4096
        if size:
            max_descriptors = max(1, min(max_descriptors, size // 20 + 1))
        for index in range(max_descriptors):
            offset = index * 20
            raw = self._read_rva(
                rva + offset,
                20,
                f"import descriptor {index}",
            )
            if raw == b"\0" * 20:
                return
            (
                original_first_thunk,
                _timestamp,
                _forwarder_chain,
                name_rva,
                first_thunk,
            ) = struct.unpack("<IIIII", raw)
            if name_rva == 0:
                self._fail(f"import descriptor {index} has no DLL name")
            module = self._cstr_rva(name_rva, f"import descriptor {index} name")
            if not module:
                self._fail(f"import descriptor {index} has an empty DLL name")
            table = original_first_thunk or first_thunk
            if table == 0:
                self._fail(f"import descriptor {index} ({module}) has no thunk table")
            self.imports.extend(
                self._read_thunks(
                    table, module, f"import table for {module}", delay=False
                )
            )
        self._fail("import descriptor table is not NUL-terminated")

    def _parse_delay_imports(self) -> None:
        rva, size = self.directories.get(13, (0, 0))
        if rva == 0:
            return
        max_descriptors = 4096
        if size:
            max_descriptors = max(1, min(max_descriptors, size // 32 + 1))
        for index in range(max_descriptors):
            raw = self._read_rva(
                rva + index * 32, 32, f"delay import descriptor {index}"
            )
            if raw == b"\0" * 32:
                return
            (
                attributes,
                name_value,
                _module_handle,
                _iat,
                int_value,
                _bound_iat,
                _unload_iat,
                _timestamp,
            ) = struct.unpack("<IIIIIIII", raw)
            if name_value == 0 or int_value == 0:
                self._fail(f"delay import descriptor {index} is incomplete")

            def to_rva(value: int) -> int:
                # Attributes bit 0 means the fields are RVAs. Older-style
                # descriptors store virtual addresses instead.
                if attributes & 1:
                    return value
                if value < self.image_base:
                    self._fail(
                        f"delay import descriptor {index} has an address below ImageBase"
                    )
                return value - self.image_base

            module = self._cstr_rva(
                to_rva(name_value), f"delay import descriptor {index} name"
            )
            if not module:
                self._fail(f"delay import descriptor {index} has an empty DLL name")
            self.imports.extend(
                self._read_thunks(
                    to_rva(int_value),
                    module,
                    f"delay import table for {module}",
                    delay=True,
                )
            )
        self._fail("delay import descriptor table is not NUL-terminated")

    # -- exports ---------------------------------------------------------
    def _export_entry(
        self, function_rva: int, directory_rva: int, directory_size: int
    ) -> Optional[ExportEntry]:
        if function_rva == 0:
            return None
        if directory_size and directory_rva <= function_rva < directory_rva + directory_size:
            forwarder = self._cstr_rva(function_rva, "export forwarder")
            if not forwarder:
                self._fail("export has an empty forwarder string")
            return ExportEntry(forwarder=forwarder)
        return ExportEntry(target_rva=function_rva)

    def _parse_exports(self) -> None:
        rva, size = self.directories.get(0, (0, 0))
        if rva == 0:
            return
        raw = self._read_rva(rva, 40, "export directory")
        (
            _characteristics,
            _timestamp,
            _major,
            _minor,
            _name_rva,
            base,
            function_count,
            name_count,
            functions_rva,
            names_rva,
            ordinals_rva,
        ) = struct.unpack("<IIHHIIIIIII", raw)
        if function_count > 1_000_000 or name_count > 1_000_000:
            self._fail("export table has an implausible entry count")
        if function_count and functions_rva == 0:
            self._fail("export functions pointer is null")
        if name_count and (names_rva == 0 or ordinals_rva == 0):
            self._fail("export names pointer is null")
        functions = (
            self._read_rva(functions_rva, function_count * 4, "export functions")
            if function_count
            else b""
        )
        names_raw = (
            self._read_rva(names_rva, name_count * 4, "export names")
            if name_count
            else b""
        )
        ordinals_raw = (
            self._read_rva(ordinals_rva, name_count * 2, "export name ordinals")
            if name_count
            else b""
        )

        ordinals: Dict[int, ExportEntry] = {}
        for index in range(function_count):
            if index * 4 + 4 > len(functions):
                break
            function_rva = struct.unpack_from("<I", functions, index * 4)[0]
            if function_rva == 0:
                continue
            entry = self._export_entry(function_rva, rva, size)
            if entry is not None:
                ordinals[base + index] = entry

        names: Dict[str, ExportEntry] = {}
        for index in range(name_count):
            name_rva = struct.unpack_from("<I", names_raw, index * 4)[0]
            ordinal_index = struct.unpack_from("<H", ordinals_raw, index * 2)[0]
            if ordinal_index >= function_count:
                self._fail("export name ordinal index is out of range")
            function_rva = struct.unpack_from("<I", functions, ordinal_index * 4)[0]
            if function_rva == 0:
                continue  # named slot without an address is not exported
            name = self._cstr_rva(name_rva, "export name")
            if not name:
                self._fail("export has an empty name")
            entry = self._export_entry(function_rva, rva, size)
            if entry is not None and name not in names:
                names[name] = entry

        self.export_ordinals = ordinals
        self.export_names = names

    # -- version resource ------------------------------------------------
    def _parse_version_info(self) -> None:
        rva, size = self.directories.get(2, (0, 0))
        if rva == 0 or size == 0:
            return
        try:
            blob = self._extract_version_blob(rva, size)
            if blob is None:
                return
            fields = self._version_strings(blob)
        except (PEError, struct.error, ValueError, IndexError):
            # Missing or malformed version metadata does not invalidate the
            # import check; it only leaves the provider unknown.
            return
        self.version_info = fields
        company = (fields.get("CompanyName") or "").strip()
        product = (fields.get("ProductName") or "").strip()
        self.company = company or None
        self.product = product or None
        file_version = (fields.get("FileVersion") or "").strip()
        product_version = (fields.get("ProductVersion") or "").strip()
        self.file_version = file_version or None
        self.product_version = product_version or None
        try:
            self.fixed_file_version = self._fixed_file_version(blob)
        except (struct.error, ValueError, IndexError):
            self.fixed_file_version = None

    @staticmethod
    def _fixed_file_version(blob: bytes) -> Optional[str]:
        """Read VS_FIXEDFILEINFO.dwFileVersion from the root version block."""
        if len(blob) < 6:
            return None
        length, value_length, _value_type = struct.unpack_from("<HHH", blob, 0)
        if length > len(blob):
            length = len(blob)
        key_start = 6
        cursor = key_start
        while cursor + 2 <= length:
            if blob[cursor : cursor + 2] == b"\0\0":
                break
            cursor += 2
        else:
            return None
        value_start = (cursor + 2 + 3) & ~3
        if value_length < 26 or value_start + 26 > len(blob):
            return None
        signature = struct.unpack_from("<I", blob, value_start)[0]
        if signature != 0xFEEF04BD:
            return None
        version_ms, version_ls = struct.unpack_from(
            "<II", blob, value_start + 8
        )
        return (
            f"{version_ms >> 16}.{version_ms & 0xFFFF}."
            f"{version_ls >> 16}.{version_ls & 0xFFFF}"
        )

    def _extract_version_blob(self, base: int, size: int) -> Optional[bytes]:
        limit = base + size

        def directory(relative: int) -> List[Tuple[int, int]]:
            if relative < 0 or base + relative + 16 > limit:
                self._fail("resource directory is out of bounds")
            raw = self._read_rva(base + relative, 16, "resource directory")
            _c, _t, _maj, _min, named, ids = struct.unpack("<IIHHHH", raw)
            total = named + ids
            if total > 4096:
                self._fail("resource directory has too many entries")
            table = self._read_rva(
                base + relative + 16, total * 8, "resource directory entries"
            )
            result = []
            for index in range(total):
                name, data = struct.unpack_from("<II", table, index * 8)
                result.append((name, data))
            return result

        def child(entry_value: int) -> Tuple[bool, int]:
            if entry_value & 0x80000000:
                return True, entry_value & 0x7FFFFFFF
            return False, entry_value

        # Root -> type 16 (RT_VERSION) -> name id 1 -> first language.
        root_entries = directory(0)
        version_dir = None
        for name, data in root_entries:
            if not (name & 0x80000000) and name == 16:
                is_dir, value = child(data)
                if is_dir:
                    version_dir = value
                break
        if version_dir is None:
            return None
        name_entries = directory(version_dir)
        name_dir = None
        for name, data in name_entries:
            if not (name & 0x80000000) and name == 1:
                is_dir, value = child(data)
                if is_dir:
                    name_dir = value
                break
        if name_dir is None:
            return None
        lang_entries = directory(name_dir)
        if not lang_entries:
            return None
        _name, data_value = lang_entries[0]
        is_dir, value = child(data_value)
        if is_dir:
            # Normally a language entry points at a data entry, not a directory.
            nested = directory(value)
            if not nested:
                return None
            _name, data_value = nested[0]
            is_dir, value = child(data_value)
            if is_dir:
                return None
        entry_raw = self._read_rva(
            base + value, 16, "resource data entry"
        )
        data_rva, data_size, _codepage, _reserved = struct.unpack("<IIII", entry_raw)
        if data_size > 1 << 20:
            return None
        return self._read_rva(data_rva, data_size, "version resource data")

    @staticmethod
    def _version_strings(blob: bytes) -> Dict[str, str]:
        fields: Dict[str, str] = {}

        def align4(offset: int) -> int:
            return (offset + 3) & ~3

        def read_key(offset: int, end: int) -> Tuple[str, int]:
            start = offset
            while offset + 2 <= end:
                if blob[offset : offset + 2] == b"\0\0":
                    text = blob[start:offset].decode("utf-16le", errors="replace")
                    return text, offset + 2
                offset += 2
            raise ValueError("unterminated version key")

        def walk(offset: int, end: int, parent: Optional[str]) -> int:
            if offset + 6 > end:
                raise ValueError("truncated version block")
            length, value_length, value_type = struct.unpack_from("<HHH", blob, offset)
            if length < 6 or offset + length > end:
                raise ValueError("invalid version block length")
            block_end = offset + length
            key, key_end = read_key(offset + 6, block_end)
            value_start = align4(key_end)
            if value_start > block_end:
                raise ValueError("version value starts outside its block")

            if key == "VS_VERSION_INFO":
                cursor = align4(value_start + value_length)
                kind = "root"
            elif key == "StringFileInfo":
                cursor = align4(value_start + value_length)
                kind = "StringFileInfo"
            elif key == "VarFileInfo":
                cursor = align4(value_start + value_length)
                kind = "VarFileInfo"
            elif parent == "StringFileInfo":
                # StringTable blocks are keyed by their language/codepage id.
                cursor = align4(value_start + value_length)
                kind = "StringTable"
            elif parent == "StringTable":
                byte_length = value_length * 2 if value_type == 1 else value_length
                raw = blob[value_start : value_start + byte_length]
                if len(raw) != byte_length:
                    raise ValueError("truncated version string")
                if value_type == 1:
                    fields[key] = raw.decode("utf-16le", errors="replace").split("\0", 1)[0]
                return block_end
            else:
                # VarFileInfo/Translation or any block we do not interpret.
                return block_end
            while cursor + 6 <= block_end:
                next_cursor = walk(cursor, block_end, kind)
                if next_cursor <= cursor:
                    break
                cursor = next_cursor
            return block_end

        walk(0, len(blob), None)
        return fields


def parse_pe(data: bytes, path: str = "<memory>") -> PEImage:
    return PEImage(data, path)


def lookup_export(
    image: PEImage, name: Optional[str] = None, ordinal: Optional[int] = None
) -> Optional[ExportEntry]:
    if name is not None:
        return image.export_names.get(name)
    if ordinal is not None:
        return image.export_ordinals.get(ordinal)
    return None
