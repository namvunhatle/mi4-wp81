"""Small ACPI table/AML evidence reader.

Parses checksum-valid ACPI table headers from a raw ACPI blob and extracts
_HID/_CID identifiers with a deliberately limited AML scan. It is independent
of firmware layout: callers supply blobs extracted from a donor image once
the real location is verified.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any, Dict, List, Optional, Sequence, Tuple

ACPI_SIGNATURES = {
    b"RSD PTR ",
    b"FACP",
    b"APIC",
    b"DSDT",
    b"SSDT",
    b"MCFG",
    b"GTDT",
    b"IORT",
    b"BGST",
    b"SPCR",
    b"TPM2",
}


class ACPIError(Exception):
    pass


def checksum8(data: bytes) -> bool:
    return (sum(data) & 0xFF) == 0


def eisa_id_string(value: int) -> str:
    if value < 0 or value > 0xFFFFFFFF:
        raise ValueError("EISA ID must be a 32-bit value")
    letters = "".join(
        chr(((value >> shift) & 0x1F) + 0x40)
        for shift in (26, 21, 16)
    )
    digits = "".join(
        f"{(value >> shift) & 0xF:X}" for shift in (12, 8, 4, 0)
    )
    return letters + digits


def _parse_rsdp(blob: bytes, offset: int) -> Optional[Dict[str, Any]]:
    if offset + 20 > len(blob) or blob[offset : offset + 8] != b"RSD PTR ":
        return None
    length = 20
    revision = blob[offset + 15]
    if revision >= 2:
        if offset + 36 > len(blob):
            return None
        length = struct.unpack_from("<I", blob, offset + 20)[0]
        if length < 36 or offset + length > len(blob):
            return None
        if not (checksum8(blob[offset : offset + 20]) and checksum8(blob[offset : offset + length])):
            return None
    elif not checksum8(blob[offset : offset + 20]):
        return None
    return {
        "signature": "RSD PTR ",
        "offset": offset,
        "length": length,
        "revision": revision,
        "oem_id": blob[offset + 9 : offset + 15].decode("ascii", errors="replace"),
        "oem_table_id": "",
        "sha256": hashlib.sha256(blob[offset : offset + length]).hexdigest(),
        "checksum_valid": True,
    }


def _parse_table(blob: bytes, offset: int) -> Optional[Dict[str, Any]]:
    if offset + 36 > len(blob):
        return None
    signature = blob[offset : offset + 4]
    if signature not in ACPI_SIGNATURES or signature == b"RSD PTR ":
        return None
    length = struct.unpack_from("<I", blob, offset + 4)[0]
    if length < 36 or offset + length > len(blob):
        return None
    if not checksum8(blob[offset : offset + length]):
        return None
    oem_id = blob[offset + 10 : offset + 16].decode("ascii", errors="replace")
    oem_table_id = blob[offset + 16 : offset + 24].decode("ascii", errors="replace")
    revision = blob[offset + 8]
    creator_id = blob[offset + 28 : offset + 32].decode("ascii", errors="replace")
    return {
        "signature": signature.decode("ascii"),
        "offset": offset,
        "length": length,
        "revision": revision,
        "oem_id": oem_id,
        "oem_table_id": oem_table_id,
        "creator_id": creator_id,
        "sha256": hashlib.sha256(blob[offset : offset + length]).hexdigest(),
        "checksum_valid": True,
        "data": blob[offset : offset + length],
    }


def parse_acpi_blob(blob: bytes) -> Dict[str, Any]:
    tables: List[Dict[str, Any]] = []
    offset = 0
    while offset + 20 <= len(blob):
        parsed = _parse_rsdp(blob, offset)
        if parsed is None:
            parsed = _parse_table(blob, offset)
        if parsed is not None:
            length = parsed["length"]
            tables.append(parsed)
            offset += max(length, 1)
        else:
            offset += 1
    cleaned = []
    for table in tables:
        item = {key: value for key, value in table.items() if key != "data"}
        item["device_ids"] = (
            extract_device_ids(table["data"])
            if table["signature"] in ("DSDT", "SSDT")
            else []
        )
        cleaned.append(item)
    return {
        "table_count": len(cleaned),
        "tables": cleaned,
    }


def _read_aml_string(aml: bytes, offset: int) -> Optional[str]:
    if offset >= len(aml) or aml[offset] != 0x0D:
        return None
    if offset + 1 >= len(aml):
        return None
    length = aml[offset + 1]
    end = offset + 2 + length
    if end > len(aml):
        return None
    return aml[offset + 2 : end].rstrip(b"\0").decode("ascii", errors="replace")


def extract_device_ids(aml: bytes) -> List[Dict[str, Any]]:
    """Extract simple _HID/_CID Name values (string or EISA integer).

    This is not a full AML parser; it records what it can decode and does not
    claim to enumerate every ACPI device or method-provided ID.
    """
    ids: List[Dict[str, Any]] = []
    for name in (b"_HID", b"_CID"):
        start = 0
        while True:
            index = aml.find(name, start)
            if index < 0:
                break
            start = index + 4
            value_start = index + 4
            string = _read_aml_string(aml, value_start)
            if string:
                ids.append({"name": name.decode("ascii"), "value": string})
                continue
            if value_start < len(aml) and aml[value_start] in (0x0C, 0x0B, 0x0A):
                prefix = aml[value_start]
                width = {0x0C: 4, 0x0B: 2, 0x0A: 1}[prefix]
                if value_start + 1 + width <= len(aml):
                    raw = aml[value_start + 1 : value_start + 1 + width]
                    if width == 4:
                        value = eisa_id_string(int.from_bytes(raw, "big"))
                    else:
                        value = str(int.from_bytes(raw, "little"))
                    ids.append({"name": name.decode("ascii"), "value": value})
                    continue
            if value_start < len(aml) and aml[value_start] == 0x12:
                # PackageOp for _CID: scan a short following window for simple
                # string/EISA elements without claiming complete AML decoding.
                window = aml[value_start + 1 : value_start + 64]
                cursor = 0
                while cursor < len(window):
                    string = _read_aml_string(window, cursor)
                    if string:
                        ids.append({"name": name.decode("ascii"), "value": string})
                        cursor += 2 + window[cursor + 1]
                        continue
                    if window[cursor] == 0x0C and cursor + 5 <= len(window):
                        raw = window[cursor + 1 : cursor + 5]
                        ids.append(
                            {
                                "name": name.decode("ascii"),
                                "value": eisa_id_string(int.from_bytes(raw, "big")),
                            }
                        )
                        cursor += 5
                        continue
                    cursor += 1
    return ids


def _table_key(table: Dict[str, Any]) -> Tuple[str, str, int]:
    return (table["signature"], table.get("oem_table_id", ""), table["length"])


def compare_acpi_blobs(left: bytes, right: bytes) -> Dict[str, Any]:
    left_info = parse_acpi_blob(left)
    right_info = parse_acpi_blob(right)
    left_by_sig: Dict[str, List[Dict[str, Any]]] = {}
    right_by_sig: Dict[str, List[Dict[str, Any]]] = {}
    for table in left_info["tables"]:
        left_by_sig.setdefault(table["signature"], []).append(table)
    for table in right_info["tables"]:
        right_by_sig.setdefault(table["signature"], []).append(table)
    comparisons = []
    for signature in sorted(set(left_by_sig) | set(right_by_sig)):
        left_list = left_by_sig.get(signature, [])
        right_list = right_by_sig.get(signature, [])
        for index in range(max(len(left_list), len(right_list))):
            left_table = left_list[index] if index < len(left_list) else None
            right_table = right_list[index] if index < len(right_list) else None
            if left_table and right_table:
                left_ids = sorted(
                    {(item["name"], item["value"]) for item in left_table["device_ids"]}
                )
                right_ids = sorted(
                    {(item["name"], item["value"]) for item in right_table["device_ids"]}
                )
                comparisons.append(
                    {
                        "signature": signature,
                        "instance": index,
                        "left_sha256": left_table["sha256"],
                        "right_sha256": right_table["sha256"],
                        "byte_identical": left_table["sha256"] == right_table["sha256"],
                        "device_ids_left_only": sorted(
                            set(left_ids) - set(right_ids)
                        ),
                        "device_ids_right_only": sorted(
                            set(right_ids) - set(left_ids)
                        ),
                    }
                )
            elif left_table:
                comparisons.append(
                    {"signature": signature, "instance": index, "left_only": True}
                )
            else:
                comparisons.append(
                    {"signature": signature, "instance": index, "right_only": True}
                )
    return {
        "left": left_info,
        "right": right_info,
        "comparisons": comparisons,
        "limits": [
            "AML _HID/_CID extraction is a simple scan, not a complete AML parser",
            "table data location in an FFU/extracted tree must be supplied by the caller",
        ],
    }
