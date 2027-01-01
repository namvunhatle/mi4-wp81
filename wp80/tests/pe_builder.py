"""Tiny synthetic PE image builder for the WP8.0 analyzer tests.

It emits valid PE32/PE32+ files with imports (named/ordinal), exports
(named/ordinal/forwarded), optional delay-load imports and optional
VS_VERSIONINFO CompanyName/ProductName metadata. No compiler or Windows SDK is
required.
"""

from __future__ import annotations

import struct
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

HEADER_SIZE = 0x400
TEXT_RVA = 0x1000
RDATA_RVA = 0x2000


def _align(value: int, boundary: int) -> int:
    return (value + boundary - 1) & ~(boundary - 1)


def _vs_block(
    key: str,
    value: bytes,
    value_length: int,
    value_type: int,
    children: Sequence[bytes],
) -> bytes:
    body = bytearray()
    body.extend(struct.pack("<HHH", 0, value_length, value_type))
    body.extend(key.encode("utf-16le") + b"\0\0")
    while len(body) % 4:
        body.append(0)
    body.extend(value)
    for child in children:
        while len(body) % 4:
            body.append(0)
        body.extend(child)
    struct.pack_into("<H", body, 0, len(body))
    return bytes(body)


def _version_blob(
    company: Optional[str],
    product: Optional[str],
    extra_fields: Optional[Dict[str, str]] = None,
) -> bytes:
    fields: List[Tuple[str, str]] = []
    if company is not None:
        fields.append(("CompanyName", company))
    if product is not None:
        fields.append(("ProductName", product))
    if extra_fields:
        for key in sorted(extra_fields):
            if key not in ("CompanyName", "ProductName"):
                fields.append((key, extra_fields[key]))
    string_blocks = []
    for key, value in fields:
        text = value.encode("utf-16le") + b"\0\0"
        string_blocks.append(_vs_block(key, text, len(value) + 1, 1, []))
    string_table = _vs_block("040904b0", b"", 0, 1, string_blocks)
    string_file_info = _vs_block("StringFileInfo", b"", 0, 1, [string_table])
    fixed = b"\0" * 52
    return _vs_block("VS_VERSION_INFO", fixed, 52, 0, [string_file_info])


def _resource_section(rsrc_rva: int, blob: bytes) -> bytes:
    def directory(entries: Sequence[Tuple[int, int]]) -> bytes:
        data = struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(entries))
        for name, value in entries:
            data += struct.pack("<II", name, value)
        return data

    root = directory([(16, 0x80000000 | 24)])
    type_dir = directory([(1, 0x80000000 | 48)])
    name_dir = directory([(0x409, 72)])
    data_entry = struct.pack("<IIII", rsrc_rva + 88, len(blob), 0, 0)
    return root + type_dir + name_dir + data_entry + blob


def build_pe(
    imports: Sequence[Tuple[str, Sequence[object]]] = (),
    exports: Sequence[Tuple[Optional[str], Optional[int], object]] = (),
    *,
    delay_imports: Sequence[Tuple[str, Sequence[object]]] = (),
    bits: int = 32,
    dll_name: str = "synthetic.dll",
    export_base: int = 1,
    company: Optional[str] = None,
    product: Optional[str] = None,
    version_fields: Optional[Dict[str, str]] = None,
) -> bytes:
    """Build a PE image.

    imports/delay_imports: (dll_name, symbols), symbol is str name or int ordinal.
    exports: (name_or_None, ordinal_or_None, target); target str is a forwarder
    string, None/int is a normal function address (default TEXT_RVA).
    """
    if bits not in (32, 64):
        raise ValueError("bits must be 32 or 64")
    pointer_size = 4 if bits == 32 else 8
    ordinal_flag = 1 << (31 if bits == 32 else 63)

    rdata = bytearray()
    data_dirs: Dict[int, Tuple[int, int]] = {}

    def alloc(size: int, boundary: int = 1) -> int:
        while len(rdata) % boundary:
            rdata.append(0)
        offset = len(rdata)
        rdata.extend(b"\0" * size)
        return offset

    def put_bytes(data: bytes, boundary: int = 1) -> int:
        offset = alloc(len(data), boundary)
        rdata[offset : offset + len(data)] = data
        return offset

    def put_cstr(text: str) -> int:
        return put_bytes(text.encode("latin-1") + b"\0")

    def rva_of(offset: int) -> int:
        return RDATA_RVA + offset

    # -- exports ---------------------------------------------------------
    normalized_exports = []
    next_ordinal = export_base
    used_ordinals = set()
    for name, ordinal, target in exports:
        if ordinal is None:
            while next_ordinal in used_ordinals:
                next_ordinal += 1
            ordinal = next_ordinal
            next_ordinal += 1
        if ordinal < export_base:
            raise ValueError("export ordinal is below export_base")
        if ordinal in used_ordinals:
            raise ValueError(f"duplicate export ordinal {ordinal}")
        used_ordinals.add(ordinal)
        normalized_exports.append((name, ordinal, target))

    if normalized_exports:
        directory_off = alloc(40, 4)
        max_index = max(ordinal - export_base for _, ordinal, _ in normalized_exports)
        function_count = max_index + 1
        functions_off = alloc(function_count * 4, 4)
        named = sorted(
            (
                (name, ordinal - export_base)
                for name, ordinal, _ in normalized_exports
                if name is not None
            ),
            key=lambda item: item[0],
        )
        names_off = alloc(len(named) * 4, 4) if named else 0
        ordinals_off = alloc(len(named) * 2, 2) if named else 0

        for name, ordinal, target in normalized_exports:
            index = ordinal - export_base
            if isinstance(target, str):
                forwarder_off = put_cstr(target)
                function_rva = rva_of(forwarder_off)
            elif target is None:
                function_rva = TEXT_RVA
            else:
                function_rva = int(target)
            struct.pack_into("<I", rdata, functions_off + index * 4, function_rva)

        for index, (name, function_index) in enumerate(named):
            name_off = put_cstr(name)
            struct.pack_into("<I", rdata, names_off + index * 4, rva_of(name_off))
            struct.pack_into("<H", rdata, ordinals_off + index * 2, function_index)

        module_name_off = put_cstr(dll_name)
        export_size = len(rdata) - directory_off
        struct.pack_into(
            "<IIHHIIIIIII",
            rdata,
            directory_off,
            0,
            0,
            0,
            0,
            rva_of(module_name_off),
            export_base,
            function_count,
            len(named),
            rva_of(functions_off),
            rva_of(names_off),
            rva_of(ordinals_off),
        )
        data_dirs[0] = (rva_of(directory_off), export_size)

    # -- imports ---------------------------------------------------------
    def build_imports(
        entries: Sequence[Tuple[str, Sequence[object]]], delay: bool
    ) -> Optional[Tuple[int, int]]:
        if not entries:
            return None
        descriptor_size = 32 if delay else 20
        descriptors_off = alloc((len(entries) + 1) * descriptor_size, 4)
        for index, (dll, symbols) in enumerate(entries):
            thunk_size = (len(symbols) + 1) * pointer_size
            int_off = alloc(thunk_size, pointer_size)
            iat_off = alloc(thunk_size, pointer_size)
            for symbol_index, symbol in enumerate(symbols):
                if isinstance(symbol, int):
                    value = ordinal_flag | symbol
                else:
                    name_off = alloc(2 + len(symbol.encode("latin-1")) + 1, 2)
                    rdata[name_off : name_off + 2] = struct.pack("<H", 0)
                    encoded = symbol.encode("latin-1") + b"\0"
                    rdata[name_off + 2 : name_off + 2 + len(encoded)] = encoded
                    value = rva_of(name_off)
                struct.pack_into(
                    "<I" if bits == 32 else "<Q",
                    rdata,
                    int_off + symbol_index * pointer_size,
                    value,
                )
                struct.pack_into(
                    "<I" if bits == 32 else "<Q",
                    rdata,
                    iat_off + symbol_index * pointer_size,
                    value,
                )
            dll_off = put_cstr(dll)
            desc_off = descriptors_off + index * descriptor_size
            if delay:
                struct.pack_into(
                    "<IIIIIIII",
                    rdata,
                    desc_off,
                    1,  # attributes: fields are RVAs
                    rva_of(dll_off),
                    0,
                    rva_of(iat_off),
                    rva_of(int_off),
                    0,
                    0,
                    0,
                )
            else:
                struct.pack_into(
                    "<IIIII",
                    rdata,
                    desc_off,
                    rva_of(int_off),
                    0,
                    0,
                    rva_of(dll_off),
                    rva_of(iat_off),
                )
        return rva_of(descriptors_off), (len(entries) + 1) * descriptor_size

    normal_import_dir = build_imports(imports, delay=False)
    if normal_import_dir is not None:
        data_dirs[1] = normal_import_dir
    delay_import_dir = build_imports(delay_imports, delay=True)
    if delay_import_dir is not None:
        data_dirs[13] = delay_import_dir

    # -- optional resource section with version metadata -----------------
    rdata_virtual_size = max(len(rdata), 1)
    rsrc_rva = _align(RDATA_RVA + rdata_virtual_size, 0x1000)
    rsrc_bytes = b""
    if company is not None or product is not None or version_fields:
        blob = _version_blob(company, product, version_fields)
        rsrc_bytes = _resource_section(rsrc_rva, blob)
        data_dirs[2] = (rsrc_rva, len(rsrc_bytes))

    # -- section table and file layout -----------------------------------
    text_raw = b"\x90" * 0x200
    rdata_raw = bytes(rdata) + b"\0" * (_align(len(rdata), 0x200) - len(rdata))
    if not rdata_raw:
        rdata_raw = b"\0" * 0x200
    rsrc_raw = (
        rsrc_bytes + b"\0" * (_align(len(rsrc_bytes), 0x200) - len(rsrc_bytes))
        if rsrc_bytes
        else b""
    )

    sections = [
        (".text", TEXT_RVA, len(text_raw), len(text_raw), 0x60000020, text_raw),
        (
            ".rdata",
            RDATA_RVA,
            rdata_virtual_size,
            len(rdata_raw),
            0x40000040,
            rdata_raw,
        ),
    ]
    if rsrc_raw:
        sections.append(
            (".rsrc", rsrc_rva, len(rsrc_bytes), len(rsrc_raw), 0x40000040, rsrc_raw)
        )

    raw_pointer = HEADER_SIZE
    raw_positions = []
    for name, va, virtual_size, raw_size, characteristics, raw in sections:
        raw_positions.append(raw_pointer)
        raw_pointer += len(raw)

    size_of_image = _align(
        max(va + max(virtual_size, 1) for _, va, virtual_size, _, _, _ in sections),
        0x1000,
    )

    if bits == 32:
        machine = 0x14C
        optional_size = 224
        magic = 0x10B
        image_base = 0x400000
        data_dir_base = 96
    else:
        machine = 0x8664
        optional_size = 240
        magic = 0x20B
        image_base = 0x140000000
        data_dir_base = 112

    opt = bytearray(optional_size)
    struct.pack_into("<H", opt, 0, magic)
    opt[2] = 14
    opt[3] = 0
    struct.pack_into("<I", opt, 4, len(text_raw))
    struct.pack_into(
        "<I", opt, 8, sum(len(raw) for *_, raw in sections[1:])
    )
    struct.pack_into("<I", opt, 16, 0)
    struct.pack_into("<I", opt, 20, TEXT_RVA)
    if bits == 32:
        struct.pack_into("<I", opt, 24, RDATA_RVA)
        struct.pack_into("<I", opt, 28, image_base)
    else:
        struct.pack_into("<Q", opt, 24, image_base)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x200)
    struct.pack_into("<HHHHHH", opt, 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<I", opt, 52, 0)
    struct.pack_into("<I", opt, 56, size_of_image)
    struct.pack_into("<I", opt, 60, HEADER_SIZE)
    struct.pack_into("<I", opt, 64, 0)
    struct.pack_into("<H", opt, 68, 1)
    struct.pack_into("<H", opt, 70, 0)
    if bits == 32:
        struct.pack_into("<IIII", opt, 72, 0x100000, 0x1000, 0x100000, 0x1000)
        struct.pack_into("<II", opt, 88, 0, 16)
    else:
        struct.pack_into(
            "<QQQQ", opt, 72, 0x100000, 0x1000, 0x100000, 0x1000
        )
        struct.pack_into("<II", opt, 104, 0, 16)
    for index in range(16):
        rva, size = data_dirs.get(index, (0, 0))
        struct.pack_into("<II", opt, data_dir_base + index * 8, rva, size)

    headers = bytearray(HEADER_SIZE)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    pe_offset = 0x80
    headers[pe_offset : pe_offset + 4] = b"PE\0\0"
    struct.pack_into(
        "<HHIIIHH",
        headers,
        pe_offset + 4,
        machine,
        len(sections),
        0,
        0,
        0,
        optional_size,
        0x0022,
    )
    opt_offset = pe_offset + 24
    headers[opt_offset : opt_offset + optional_size] = opt
    section_table = opt_offset + optional_size
    for index, (section, raw_position) in enumerate(zip(sections, raw_positions)):
        name, va, virtual_size, raw_size, characteristics, _raw = section
        raw_header = bytearray(40)
        encoded_name = name.encode("latin-1")[:8]
        raw_header[: len(encoded_name)] = encoded_name
        struct.pack_into(
            "<IIII",
            raw_header,
            8,
            virtual_size,
            va,
            raw_size,
            raw_position,
        )
        struct.pack_into("<I", raw_header, 36, characteristics)
        start = section_table + index * 40
        headers[start : start + 40] = raw_header

    image = bytearray(headers)
    for _name, _va, _virtual_size, _raw_size, _characteristics, raw in sections:
        image.extend(raw)
    return bytes(image)
