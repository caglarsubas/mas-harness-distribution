from __future__ import annotations

import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from planeon_distribution import airgap
from planeon_distribution.airgap import AirgapError, export_archive, import_archive
from planeon_distribution.canonical import decode
from tests.airgap.helpers import evidence_map, large_release, released_fixture, tenant_trust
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


# Issue #11. Recorded deviation: no payload near 12 MiB is built here; one constant governs export and import.
# MAX_TOTAL_BYTES is the one limit both export_archive and the import's inspection read, so these cases lower it,
# for both sides at once, to lie between the payload with and without its manifest. A real payload could come near
# 12 MiB (each OCI blob is at most 1 MiB and the OCI layout at most 8 MiB, plus evidence files of up to 4 MiB each);
# the rule is the same.
LAYER_BYTES = 256 * 1024


def _manifest_of(archive: Path) -> tuple[int, int]:
    """(sum of the payload and evidence entries, length of transfer-manifest.json) of an exported archive."""
    with tarfile.open(archive, "r:") as members:
        data = members.extractfile("transfer-manifest.json").read()
    return sum(entry["size"] for entry in decode(data)["entries"]), len(data)


class ExportTotalTests(unittest.TestCase):
    def test_payload_under_the_total_only_without_its_manifest_is_refused_at_export(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "first"
            root.mkdir()
            released, evidence, _ = large_release(root, 1, LAYER_BYTES)
            measured = root / "measured.tar"
            export_archive(released, evidence, measured, NOW)
            files, manifest = _manifest_of(measured)
            limit = files + manifest // 2
            destination = root / "transfer.tar"
            with mock.patch.object(airgap, "MAX_TOTAL_BYTES", limit):
                self.assertLessEqual(files, airgap.MAX_TOTAL_BYTES)
                with self.assertRaisesRegex(AirgapError, "ARCHIVE_LIMIT_EXCEEDED"):
                    export_archive(released, evidence, destination, NOW)
            self.assertFalse(destination.exists())
            self.assertEqual([path.name for path in root.iterdir() if path.name.startswith(".planeon-")], [])

    def test_the_same_payload_one_manifest_smaller_exports_and_imports(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first"
            first.mkdir()
            released, evidence, _ = large_release(first, 1, LAYER_BYTES)
            measured = first / "measured.tar"
            export_archive(released, evidence, measured, NOW)
            files, manifest = _manifest_of(measured)
            limit = files + manifest // 2
            second = Path(directory) / "second"
            second.mkdir()
            smaller, smaller_evidence, tenant = large_release(second, 1, LAYER_BYTES - manifest)
            archive = second / "transfer.tar"
            with mock.patch.object(airgap, "MAX_TOTAL_BYTES", limit):
                exported = export_archive(smaller, smaller_evidence, archive, NOW)
                smaller_files, smaller_manifest = _manifest_of(archive)
                self.assertLessEqual(smaller_files + smaller_manifest, airgap.MAX_TOTAL_BYTES)
                receipt = import_archive(archive, exported["archiveDigest"], second / "imported", NOW, tenant_trust=tenant)
            self.assertEqual(receipt["state"], "VERIFIED_IMPORT")


if __name__ == "__main__":
    unittest.main()
