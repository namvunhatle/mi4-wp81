"""End-to-end synthetic FFU fixtures for inventory/extraction tests."""

from __future__ import annotations

import hashlib
from typing import Dict, Optional

from disk_builder import build_ffu, build_gpt_disk_with_guids
from fat_builder import build_fat12
from hive_builder import hive_bytes, software_hive, versions_values
from ntfs_builder import build_ntfs

EFIESP_TYPE = "e3c9e316-0b5c-4db8-817d-f92df00215ae"
MAINOS_TYPE = "a76b8ce2-0187-4c13-8fca-8651c9b0620a"
DATA_TYPE = "bd82d2ee-bef3-470f-8de3-ffa1f249f84b"


def synthetic_system_hive(build: str = "8.0.10521.155") -> bytes:
    return hive_bytes(
        {
            "name": "ROOT",
            "subkeys": {
                "ControlSet001": {
                    "subkeys": {
                        "Services": {
                            "subkeys": {
                                "TestSvc": {
                                    "values": {
                                        "ImagePath": r"\SystemRoot\System32\Drivers\test.sys",
                                        "Start": 0,
                                        "Type": 1,
                                    }
                                }
                            }
                        }
                    }
                },
                "Versions": {"values": versions_values(build)},
            },
        }
    )


def synthetic_main_os_files(
    build: str = "8.0.10521.155",
    *,
    include_system_hive: bool = True,
    include_software_hive: bool = True,
    include_drivers: bool = True,
) -> Dict[str, bytes]:
    files: Dict[str, bytes] = {
        "windows/system32/ntoskrnl.exe": b"NTKRNL" + b"\0" * 200,
    }
    if include_system_hive:
        files["windows/system32/config/system"] = synthetic_system_hive(build)
    if include_software_hive:
        # Real firmware SOFTWARE hives carry stale WinPE CurrentVersion data.
        files["windows/system32/config/software"] = software_hive(
            "6.0.6001.16437"
        )
    if include_drivers:
        files["windows/system32/drivers/test.sys"] = b"MZ" + b"\x90" * 300
    return files


def synthetic_ffu(
    build: str = "8.0.10521.155",
    *,
    manifest: Optional[str] = None,
    include_system_hive: bool = True,
    include_software_hive: bool = True,
    include_drivers: bool = True,
    main_files: Optional[Dict[str, bytes]] = None,
    efiesp_files: Optional[Dict[str, bytes]] = None,
    block_size_kb: int = 4,
) -> bytes:
    main_files = (
        main_files
        if main_files is not None
        else synthetic_main_os_files(
            build,
            include_system_hive=include_system_hive,
            include_software_hive=include_software_hive,
            include_drivers=include_drivers,
        )
    )
    main = build_ntfs(main_files)
    fat = build_fat12(
        efiesp_files
        if efiesp_files is not None
        else {"BOOT.NSH": b"boot\r\n", "BATT.PRV": b"battery" * 64}
    )
    data = b"DATA" * 64
    parts = [
        ("EFIESP", EFIESP_TYPE, "aaaaaaaa-1111-4111-8111-111111111111", fat),
        ("MainOS", MAINOS_TYPE, "bbbbbbbb-1111-4111-8111-111111111111", main),
        ("Data", DATA_TYPE, "cccccccc-1111-4111-8111-111111111111", data),
    ]
    disk = build_gpt_disk_with_guids(parts, first_lba=64, alignment=64)
    if manifest is None:
        manifest = f"OSVersion={build}\nPlatformId=Qualcomm MSM8974\n"
    return build_ffu(disk, block_size_kb=block_size_kb, manifest=manifest)


def sha1_hex(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()
