"""Input profiles, hashing and OS build metadata for the WP8.0 workflow."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from registry import RegistryError, RegistryHive

CURRENT_VERSION_KEY = r"Microsoft\Windows NT\CurrentVersion"
HASH_CHUNK = 1024 * 1024


@dataclass(frozen=True)
class InputProfile:
    name: str
    filename: str
    output_tree: str
    purpose: str
    required: bool = True
    expected_sha1: Optional[str] = None
    expected_build: Optional[Tuple[int, int, int, int]] = None
    expected_family: Optional[Tuple[int, int, int]] = None
    expected_build_text: str = ""
    provenance_note: str = ""

    def matches_build(self, build: Optional[Tuple[int, ...]]) -> Tuple[bool, str]:
        if not build:
            return False, "OS build metadata is missing"
        if self.expected_build is not None:
            if len(build) < len(self.expected_build):
                return False, (
                    f"expected build {self.expected_build_text}, "
                    f"found {format_build(build)}"
                )
            if tuple(build[: len(self.expected_build)]) != self.expected_build:
                return False, (
                    f"expected build {self.expected_build_text}, "
                    f"found {format_build(build)}"
                )
            return True, f"build {format_build(build)} matches {self.expected_build_text}"
        if self.expected_family is not None:
            major, minor, build_number = self.expected_family
            if (
                len(build) >= 3
                and build[0] == major
                and build[1] == minor
                and build[2] == build_number
            ):
                return True, (
                    f"build {format_build(build)} matches {self.expected_build_text}"
                )
            return (
                False,
                f"expected {self.expected_build_text}, found {format_build(build)}",
            )
        return True, f"no build restriction for {format_build(build)}"


PROFILES: Tuple[InputProfile, ...] = (
    InputProfile(
        name="mi4",
        filename="mi4.ffu",
        output_tree="t10",
        purpose="Xiaomi Mi 4 W10M 10586.63 hardware source",
        required=True,
        expected_sha1="22a175b4e6a48edd32b70e0f8ab06ee81d78805b",
        expected_build=(10, 0, 10586, 63),
        expected_build_text="10.0.10586.63",
    ),
    InputProfile(
        name="lumia930",
        filename="lumia930.ffu",
        output_tree="t81",
        purpose="Lumia 930 RM-1045 WP8.1 8.10.14219.341 control",
        required=True,
        expected_sha1="0519528ec2a9757f54946858afa3d2f248a60a41",
        expected_build=(8, 10, 14219, 341),
        expected_build_text="8.10.14219.341",
    ),
    InputProfile(
        name="icon",
        filename="icon.ffu",
        output_tree="t80",
        purpose="Lumia Icon RM-927 WP8.0 GDR3 candidate OS donor",
        required=True,
        expected_sha1=None,
        expected_build=None,
        expected_family=(8, 0, 10512),
        expected_build_text="8.0 GDR3 (8.0.10512.x)",
        provenance_note=(
            "No pinned hash; provenance is recorded by file hash and the "
            "WP8.0 GDR3 build must be verified from extracted registry metadata"
        ),
    ),
    InputProfile(
        name="lumia1520",
        filename="lumia1520.ffu",
        output_tree="t80-lumia1520",
        purpose="Lumia 1520 WP8.0 GDR3 alternate donor profile",
        required=False,
        expected_sha1=None,
        expected_build=None,
        expected_family=(8, 0, 10512),
        expected_build_text="8.0 GDR3 (8.0.10512.x)",
        provenance_note=(
            "Separate donor profile; board devices are not assumed identical "
            "to the Mi 4 or Lumia Icon"
        ),
    ),
)

PROFILE_BY_NAME = {profile.name: profile for profile in PROFILES}


def format_build(build: Optional[Tuple[int, ...]]) -> str:
    if not build:
        return "unknown"
    return ".".join(str(part) for part in build)


def parse_numeric_parts(value: Any) -> Tuple[int, ...]:
    if value is None:
        return ()
    if isinstance(value, int):
        return (value,)
    return tuple(int(part) for part in re.findall(r"\d+", str(value)))


def file_hashes(path: Union[str, Path]) -> Tuple[int, str, str]:
    """Return (size, sha1, sha256) using a streaming read."""
    file_path = Path(path)
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(HASH_CHUNK)
            if not chunk:
                break
            size += len(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return size, sha1.hexdigest(), sha256.hexdigest()


def extract_os_build(software_hive: Union[str, Path, bytes]) -> Dict[str, Any]:
    """Read build metadata from SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion."""
    result: Dict[str, Any] = {
        "registry_key_found": False,
        "registry_values": {},
        "build": None,
        "build_tuple": None,
        "error": None,
    }
    try:
        hive = RegistryHive(software_hive)
    except RegistryError as exc:
        result["error"] = str(exc)
        return result
    key = hive.get_key(CURRENT_VERSION_KEY)
    if key is None:
        result["error"] = f"missing registry key {CURRENT_VERSION_KEY}"
        return result
    result["registry_key_found"] = True
    value_names = (
        "CurrentVersion",
        "CurrentBuildNumber",
        "CurrentBuild",
        "BuildNumber",
        "UBR",
        "BuildLab",
        "BuildLabEx",
        "ProductName",
        "EditionID",
    )
    values: Dict[str, Any] = {}
    for name in value_names:
        value = key.value(name)
        if value is not None:
            text = value.as_text_or_int()
            if text is not None:
                values[name] = text
    result["registry_values"] = values

    current_version = values.get("CurrentVersion") or values.get("Version")
    parts: List[int] = list(parse_numeric_parts(current_version))
    build_number = values.get("CurrentBuildNumber") or values.get("CurrentBuild") or values.get("BuildNumber")
    ubr_value = values.get("UBR")
    ubr_parts = parse_numeric_parts(ubr_value)

    if len(parts) >= 4:
        parts = parts[:4]
    elif len(parts) == 3:
        if ubr_parts:
            parts.append(ubr_parts[0])
    elif len(parts) == 2:
        if build_number is not None:
            parts.extend(parse_numeric_parts(build_number)[:2])
        elif values.get("BuildLab") or values.get("BuildLabEx"):
            lab = values.get("BuildLab") or values.get("BuildLabEx") or ""
            lab_parts = parse_numeric_parts(lab)
            if lab_parts:
                parts.extend(lab_parts[:2])
        if ubr_parts and len(parts) == 3:
            parts.append(ubr_parts[0])
    elif len(parts) == 1:
        if build_number is not None:
            parts.extend(parse_numeric_parts(build_number)[:2])
        if ubr_parts and len(parts) == 3:
            parts.append(ubr_parts[0])

    if len(parts) >= 2:
        build_tuple = tuple(parts)
        result["build_tuple"] = build_tuple
        result["build"] = format_build(build_tuple)
    else:
        result["error"] = (
            "could not derive an OS build from "
            f"{CURRENT_VERSION_KEY} values {values!r}"
        )
    return result
