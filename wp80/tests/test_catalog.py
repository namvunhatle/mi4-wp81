import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
WP80_DIR = TESTS_DIR.parent
for directory in (str(WP80_DIR), str(TESTS_DIR)):
    if directory not in sys.path:
        sys.path.insert(0, directory)

from catalog import (  # noqa: E402
    CatalogError,
    CatalogIndex,
    authenticode_hash,
    catalog_scan_summary,
)
from pe_builder import build_pe  # noqa: E402


class CatalogTests(unittest.TestCase):
    def test_authenticode_hash_differs_from_raw_and_requires_pe(self):
        image = build_pe(exports=[("Foo", 1, None)])
        raw = hashlib.sha256(image).digest()
        auth, has_cert = authenticode_hash(image, "sha256")
        self.assertNotEqual(raw, auth)
        self.assertFalse(has_cert)
        with self.assertRaises(CatalogError):
            authenticode_hash(b"not pe", "sha256")

    def test_catalog_tree_hash_matches_are_not_signature_verification(self):
        inbox_pe = build_pe(exports=[("Inbox", 1, None)], company="Microsoft Corporation")
        vendor_pe = build_pe(exports=[("Vendor", 1, None)], company="Contoso")
        raw_sha256 = hashlib.sha256(inbox_pe).digest()
        auth_sha1, _ = authenticode_hash(inbox_pe, "sha1")
        vendor_auth_sha256, _ = authenticode_hash(vendor_pe, "sha256")
        catroot = Path("Windows/System32/catroot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / catroot).mkdir(parents=True)
            (root / catroot / "Microsoft-Windows-Inbox~abc.cat").write_bytes(
                b"\x30\x80" + b"\x04\x20" + raw_sha256 + b"\x04\x14" + auth_sha1
            )
            (root / catroot / "Contoso-Pkg~def.cat").write_bytes(
                b"\x30\x80" + b"\x04\x20" + vendor_auth_sha256
            )
            index = CatalogIndex.from_tree(root)
            summary = catalog_scan_summary(index)
            self.assertEqual(summary["catalog_file_count"], 2)
            self.assertEqual(summary["signature_verification"], "not-performed")

            inbox = index.match_bytes(inbox_pe)
            self.assertTrue(inbox["matched"])
            self.assertEqual(inbox["catalog_owner_evidence"], "inbox")
            self.assertIn("raw-sha256", inbox["match_methods"])
            self.assertIn("authenticode-sha1", inbox["match_methods"])
            self.assertFalse(inbox["signature_verified"])
            self.assertEqual(
                inbox["verification_status"], "hash-match-unverified-signature"
            )

            vendor = index.match_bytes(vendor_pe)
            self.assertTrue(vendor["matched"])
            self.assertEqual(vendor["catalog_owner_evidence"], "vendor")
            self.assertIn("authenticode-sha256", vendor["match_methods"])
            self.assertFalse(vendor["signature_verified"])

            unknown = index.match_bytes(b"unmatched bytes")
            self.assertFalse(unknown["matched"])
            self.assertEqual(unknown["catalog_owner_evidence"], "unknown")
            self.assertEqual(unknown["verification_status"], "no-catalog-hash-match")

    def test_missing_catroot_is_empty_not_crash(self):
        with tempfile.TemporaryDirectory() as temp:
            index = CatalogIndex.from_tree(temp)
            self.assertEqual(index.catalog_files, [])
            info = catalog_scan_summary(index)
            self.assertEqual(info["catalog_file_count"], 0)


if __name__ == "__main__":
    unittest.main()
