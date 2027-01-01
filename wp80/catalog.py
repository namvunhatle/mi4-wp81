"""Read-only catalog hash evidence helpers.

This intentionally provides hash matching only. It does not parse or verify
PKCS#7 signatures or certificate chains; every result says explicitly that
signature verification was not performed.
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple


class CatalogError(Exception):
    """A PE image cannot be hashed for catalog matching."""


def authenticode_hash(data: bytes, algorithm: str = "sha256") -> Tuple[bytes, bool]:
    """Return (digest, has_certificate_table) like scripts/catalog.py.

    Supports PE32 and PE32+ images. A non-empty security directory only means
    a certificate table is present; it is not a signature validation.
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise CatalogError("missing MZ header")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset < 0x40 or pe_offset + 24 > len(data):
        raise CatalogError("invalid PE header offset")
    if data[pe_offset : pe_offset + 4] != b"PE\0\0":
        raise CatalogError("missing PE signature")
    optional = pe_offset + 24
    if optional + 2 > len(data):
        raise CatalogError("truncated optional header")
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic == 0x10B:
        data_dirs = optional + 96
    elif magic == 0x20B:
        data_dirs = optional + 112
    else:
        raise CatalogError(f"unsupported optional header magic 0x{magic:x}")
    checksum_offset = optional + 64
    security_offset = data_dirs + 4 * 8
    if security_offset + 8 > len(data):
        raise CatalogError("security directory is outside the image")
    cert_offset, cert_size = struct.unpack_from("<II", data, security_offset)
    end = cert_offset if cert_offset else len(data)
    if end < 0 or end > len(data):
        raise CatalogError("certificate table offset is outside the image")
    if checksum_offset + 4 > security_offset or end < security_offset + 8:
        raise CatalogError("PE headers are too small for Authenticode hashing")
    hasher = hashlib.new(algorithm)
    hasher.update(data[:checksum_offset])
    hasher.update(data[checksum_offset + 4 : security_offset])
    hasher.update(data[security_offset + 8 : end])
    if not cert_offset and end % 8:
        hasher.update(b"\0" * (8 - end % 8))
    return hasher.digest(), bool(cert_offset or cert_size)


def file_hashes(data: bytes) -> Tuple[bytes, bytes]:
    return hashlib.sha1(data).digest(), hashlib.sha256(data).digest()


@dataclass
class CatalogIndex:
    sha1_hashes: Dict[bytes, Set[str]] = field(default_factory=dict)
    sha256_hashes: Dict[bytes, Set[str]] = field(default_factory=dict)
    catalog_files: List[Dict[str, str]] = field(default_factory=list)

    @classmethod
    def from_tree(cls, tree_root: str | Path) -> "CatalogIndex":
        root = Path(tree_root)
        index = cls()
        catroot = _find_ci(root, ["windows", "system32", "catroot"])
        if catroot is None or not catroot.is_dir():
            return index
        catalogs: List[Path] = []
        for directory, _dirs, files in os.walk(catroot):
            for name in sorted(files):
                if name.casefold().endswith(".cat"):
                    catalogs.append(Path(directory) / name)
        for path in sorted(catalogs, key=lambda item: str(item).casefold()):
            try:
                raw = path.read_bytes()
            except OSError:
                continue
            package = path.name.split("~", 1)[0]
            relative = path.relative_to(root).as_posix()
            index.catalog_files.append(
                {
                    "name": path.name,
                    "package": package,
                    "path": relative,
                    "sha256": hashlib.sha256(raw).hexdigest(),
                }
            )
            for match in re.finditer(rb"\x04\x20", raw):
                digest = raw[match.end() : match.end() + 32]
                if len(digest) == 32:
                    index.sha256_hashes.setdefault(digest, set()).add(package)
            for match in re.finditer(rb"\x04\x14", raw):
                digest = raw[match.end() : match.end() + 20]
                if len(digest) == 20:
                    index.sha1_hashes.setdefault(digest, set()).add(package)
        return index

    def match_bytes(self, data: bytes) -> Dict[str, object]:
        result: Dict[str, object] = {
            "matched": False,
            "matched_catalogs": [],
            "match_methods": [],
            "catalog_owner_evidence": "unknown",
            "signature_verified": False,
            "verification_status": "no-catalog-hash-match",
        }
        sha1, sha256 = file_hashes(data)
        matched_catalogs: Set[str] = set()
        methods: List[str] = []
        if sha256 in self.sha256_hashes:
            matched_catalogs |= self.sha256_hashes[sha256]
            methods.append("raw-sha256")
        if sha1 in self.sha1_hashes:
            matched_catalogs |= self.sha1_hashes[sha1]
            methods.append("raw-sha1")
        if data[:2] == b"MZ":
            for algorithm, methods_name in (("sha256", "authenticode-sha256"), ("sha1", "authenticode-sha1")):
                try:
                    digest, _has_cert = authenticode_hash(data, algorithm)
                except CatalogError:
                    continue
                table = self.sha256_hashes if algorithm == "sha256" else self.sha1_hashes
                if digest in table:
                    matched_catalogs |= table[digest]
                    methods.append(methods_name)
        if matched_catalogs:
            names = sorted(matched_catalogs, key=lambda item: (item.casefold(), item))
            result["matched"] = True
            result["matched_catalogs"] = names
            result["match_methods"] = sorted(set(methods))
            if any(not name.casefold().startswith("microsoft") for name in names):
                result["catalog_owner_evidence"] = "vendor"
            else:
                result["catalog_owner_evidence"] = "inbox"
            result["verification_status"] = "hash-match-unverified-signature"
        result["sha1"] = sha1.hex()
        result["sha256"] = sha256.hex()
        return result

    def match_file(self, path: str | Path) -> Dict[str, object]:
        raw = Path(path).read_bytes()
        result = self.match_bytes(raw)
        result["size"] = len(raw)
        return result


def _find_ci(root: Path, parts: Sequence[str]) -> Optional[Path]:
    current = root
    for part in parts:
        if not current.is_dir():
            return None
        try:
            matches = [
                entry
                for entry in current.iterdir()
                if entry.name.casefold() == part.casefold()
            ]
        except OSError:
            return None
        if not matches:
            return None
        current = matches[0]
    return current


def catalog_scan_summary(index: CatalogIndex) -> Dict[str, object]:
    return {
        "catalog_file_count": len(index.catalog_files),
        "sha256_hash_entries": len(index.sha256_hashes),
        "sha1_hash_entries": len(index.sha1_hashes),
        "signature_verification": "not-performed",
    }
