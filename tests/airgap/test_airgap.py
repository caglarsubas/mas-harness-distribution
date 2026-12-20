from __future__ import annotations

import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from planeon_distribution import airgap
from planeon_distribution.airgap import AirgapError, export_archive, import_archive
from planeon_distribution.canonical import decode
from tests.airgap.helpers import boundary_releases, evidence_map, measured_total, released_fixture, tenant_trust
from tests.signing.helpers import NOW


class AirgapRoundTripTests(unittest.TestCase):
    def test_two_zone_export_import_is_complete_and_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            released = released_fixture(root)
            evidence = evidence_map(root, released)
            first = root / "export-zone-one.tar"
            second = root / "export-zone-two.tar"
            first_result = export_archive(released, evidence, first, NOW)
            second_result = export_archive(released, evidence, second, NOW)
            self.assertEqual(first_result, second_result)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            imported = root / "import-zone"
            receipt = import_archive(first, first_result["archiveDigest"], imported, NOW, tenant_trust=tenant_trust(root))
            self.assertEqual(receipt["state"], "VERIFIED_IMPORT")
            self.assertTrue((imported / "payload/bundle/oci/index.json").is_file())
            self.assertTrue((imported / "evidence/license-policy.json").is_file())
            self.assertEqual(len(list((imported / "evidence/sbom").glob("*.spdx.json"))), 2)

    def test_wrong_out_of_band_archive_digest_blocks_before_import(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            released = released_fixture(root)
            archive = root / "transfer.tar"
            export_archive(released, evidence_map(root, released), archive, NOW)
            destination = root / "imported"
            with self.assertRaisesRegex(AirgapError, "ARCHIVE_DIGEST_MISMATCH"):
                import_archive(archive, "sha256:" + "0" * 64, destination, NOW, tenant_trust=tenant_trust(root))
            self.assertFalse(destination.exists())

    def test_missing_evidence_is_rejected_without_archive(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            released = released_fixture(root)
            evidence = evidence_map(root, released)
            evidence.pop("model-custody.json")
            destination = root / "transfer.tar"
            with self.assertRaisesRegex(AirgapError, "EVIDENCE_SET_INVALID"):
                export_archive(released, evidence, destination, NOW)
            self.assertFalse(destination.exists())


LIMIT = airgap.MAX_TOTAL_BYTES


def _manifest_of(archive: Path) -> tuple[int, int]:
    """(sum of the payload and evidence entries, length of transfer-manifest.json) of an exported archive."""
    with tarfile.open(archive, "r:") as members:
        data = members.extractfile("transfer-manifest.json").read()
    return sum(entry["size"] for entry in decode(data)["entries"]), len(data)


def _listing(folder: Path) -> list[str]:
    return sorted(path.name for path in folder.iterdir())


class ExportBoundaryTests(unittest.TestCase):
    """Issue 11 at the boundary itself, on real signed releases with the repository's own limit: one whose export
    counts exactly MAX_TOTAL_BYTES of members (transfer-manifest.json included) and one a single byte over."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls.directory.name)
        releases = boundary_releases(cls.root / "fixtures", (LIMIT, LIMIT + 1))
        cls.exact, cls.over = releases[LIMIT], releases[LIMIT + 1]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.directory.cleanup()

    def folder(self, name: str) -> Path:
        path = self.root / name
        path.mkdir()
        return path

    def test_export_and_import_at_exactly_the_limit(self) -> None:
        released, evidence, tenant = self.exact
        parent = self.folder("exact")
        archive = parent / "transfer.tar"
        exported = export_archive(released, evidence, archive, NOW)
        files, manifest = _manifest_of(archive)
        self.assertEqual(files + manifest, LIMIT)
        self.assertLessEqual(archive.stat().st_size, airgap.MAX_ARCHIVE_BYTES)
        receipt = import_archive(archive, exported["archiveDigest"], parent / "imported", NOW, tenant_trust=tenant)
        self.assertEqual(receipt["state"], "VERIFIED_IMPORT")

    def test_export_one_byte_over_is_refused_and_leaves_nothing(self) -> None:
        released, evidence, _ = self.over
        self.assertEqual(measured_total(released, evidence, self.folder("over-measured")), LIMIT + 1)
        parent = self.folder("over-export")
        destination = parent / "transfer.tar"
        with self.assertRaises(AirgapError) as caught:
            export_archive(released, evidence, destination, NOW)
        self.assertEqual(str(caught.exception), "ARCHIVE_LIMIT_EXCEEDED")
        self.assertFalse(destination.exists())
        self.assertEqual(_listing(parent), [])

    def test_import_one_byte_over_is_refused_and_leaves_nothing(self) -> None:
        released, evidence, tenant = self.over
        archive = self.folder("over-archive") / "transfer.tar"
        with mock.patch.object(airgap, "MAX_TOTAL_BYTES", LIMIT + 1):
            exported = export_archive(released, evidence, archive, NOW)
        files, manifest = _manifest_of(archive)
        self.assertEqual(files + manifest, LIMIT + 1)
        parent = self.folder("over-import")
        destination = parent / "imported"
        with self.assertRaises(AirgapError) as caught:
            import_archive(archive, exported["archiveDigest"], destination, NOW, tenant_trust=tenant)
        self.assertEqual(str(caught.exception), "ARCHIVE_LIMIT_EXCEEDED")
        self.assertFalse(destination.exists())
        self.assertEqual(_listing(parent), [])

    def test_boundary_cases_catch_off_by_one_guards(self) -> None:
        """The limit lowered by one acts as a guard that accepts only totals below the limit (>=): it refuses the exact
        release. The limit raised by one acts as a guard that accepts one byte over (> limit + 1): it takes the over
        release. So the two cases above fail under either guard."""
        exact, exact_evidence, _ = self.exact
        over, over_evidence, _ = self.over
        lowered = self.folder("guard-lowered") / "transfer.tar"
        with mock.patch.object(airgap, "MAX_TOTAL_BYTES", LIMIT - 1), self.assertRaises(AirgapError) as caught:
            export_archive(exact, exact_evidence, lowered, NOW)
        self.assertEqual(str(caught.exception), "ARCHIVE_LIMIT_EXCEEDED")
        raised = self.folder("guard-raised") / "transfer.tar"
        with mock.patch.object(airgap, "MAX_TOTAL_BYTES", LIMIT + 1):
            export_archive(over, over_evidence, raised, NOW)
        self.assertTrue(raised.is_file())

if __name__ == "__main__":
    unittest.main()
