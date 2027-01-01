"""Input profiles, hashing and OS build metadata for the WP8.0 workflow."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from registry import RegistryError, RegistryHive

SYSTEM_VERSIONS_KEY = "Versions"
SYSTEM_VERSIONS_VALUE_NAMES = (
    "MajorVersion",
    "MinorVersion",
    "BuildNumber",
    "ParentBranchBuild",
    "QFELevel",
    "Label",
    "Builder",
    "TimeStamp",
)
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
    expected_disk_size_bytes: Optional[int] = None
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
        expected_disk_size_bytes=10737418240,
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
        purpose="Lumia Icon RM-927 WP8.0 GDR3 OS donor (Update 3)",
        required=True,
        expected_sha1=None,
        expected_build=(8, 0, 10521, 155),
        expected_build_text="8.0.10521.155",
        provenance_note=(
            "No pinned hash; provenance is recorded by file hash and the "
            "extracted SYSTEM\\Versions metadata must match the Icon GDR3 "
            "Update 3 build 8.0.10521.155 (not an arbitrary 8.0 build)"
        ),
    ),
    InputProfile(
        name="lumia1520",
        filename="lumia1520.ffu",
        output_tree="t80-lumia1520",
        purpose="Lumia 1520 WP8.0 GDR3 alternate donor profile",
        required=False,
        expected_sha1=None,
        expected_build=(8, 0, 10517, 150),
        expected_build_text="8.0.10517.150",
        provenance_note=(
            "Separate donor profile; extracted SYSTEM\\Versions must match the "
            "Lumia 1520 GDR3 Lumia Black build 8.0.10517.150; board devices "
            "are not assumed identical to the Mi 4 or Lumia Icon"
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


def _single_numeric_value(
    values: Dict[str, str], name: str
) -> Tuple[Optional[int], Optional[str]]:
    if name not in values:
        return None, f"missing {name}"
    parts = parse_numeric_parts(values.get(name))
    if len(parts) != 1:
        return None, f"{name} is not a single integer: {values.get(name)!r}"
    return parts[0], None


def extract_os_build(system_hive: Union[str, Path, bytes]) -> Dict[str, Any]:
    """Read the OS build from SYSTEM\\Versions.

    Real WP8.0 GDR3 and WP8.1 SYSTEM hives store the build as
    MajorVersion/MinorVersion/ParentBranchBuild/BuildNumber (for example
    8 / 00 / 10517 / 150 -> 8.0.10517.150), and WP10 uses the same layout.
    SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion in the same firmware can
    contain stale WinPE metadata (6.0.6001.16437) and is not the OS build.
    """
    result: Dict[str, Any] = {
        "registry_key_found": False,
        "registry_key": f"SYSTEM\\{SYSTEM_VERSIONS_KEY}",
        "registry_values": {},
        "build": None,
        "build_tuple": None,
        "error": None,
    }
    try:
        hive = RegistryHive(system_hive)
    except RegistryError as exc:
        result["error"] = str(exc)
        return result
    key = hive.get_key(SYSTEM_VERSIONS_KEY)
    if key is None:
        result["error"] = f"missing registry key SYSTEM\\{SYSTEM_VERSIONS_KEY}"
        return result
    result["registry_key_found"] = True
    values: Dict[str, str] = {}
    for name in SYSTEM_VERSIONS_VALUE_NAMES:
        value = key.value(name)
        if value is not None:
            text = value.as_text_or_int()
            if text is not None:
                values[name] = text
    result["registry_values"] = values

    errors: List[str] = []
    major, error = _single_numeric_value(values, "MajorVersion")
    if error:
        errors.append(error)
    minor, error = _single_numeric_value(values, "MinorVersion")
    if error:
        errors.append(error)
    parent_build, error = _single_numeric_value(values, "ParentBranchBuild")
    if error:
        errors.append(error)
    revision, error = _single_numeric_value(values, "BuildNumber")
    if error:
        errors.append(error)

    if errors:
        result["error"] = (
            f"could not derive an OS build from SYSTEM\\{SYSTEM_VERSIONS_KEY} "
            f"values {values!r}: " + "; ".join(errors)
        )
        return result
    build_tuple = (major, minor, parent_build, revision)
    result["build_tuple"] = build_tuple
    result["build"] = format_build(build_tuple)
    return result
