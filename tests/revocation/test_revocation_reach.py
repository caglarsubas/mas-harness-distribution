"""Revocation reach (DIST-005B, F-005A-1): an import, the verify command and promotion count a release's keys only when
the tenant's own current trust set holds them, unrevoked, with the same key behind the same id."""

from __future__ import annotations

import base64
import contextlib
import importlib.util
import io
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from planeon_distribution import signing
from planeon_distribution.airgap import export_archive, import_archive
from planeon_distribution.canonical import decode, encode
from planeon_distribution.promotion import PromotionError, promote
from planeon_distribution.signing import SigningError, load_trust, sign_candidate, verify_signed_release

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str, relative: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


helpers = _load("revocation_signing_helpers", "tests/signing/helpers.py")
airgap_helpers = _load("revocation_airgap_helpers", "tests/airgap/helpers.py")
VERIFY = _load("revocation_verify_command", "cmd/harness-bundlectl/verify.py")
NOW = helpers.NOW
BEFORE = "2026-09-01T00:00:00Z"
AFTER = "2026-09-20T00:00:00Z"
BACKDATED = "2026-09-01T12:00:00Z"
REASON = "sha256:" + "e" * 64

Key = tuple[str, Path, Path]


def record(key: Key, role: str, **changes: str) -> dict[str, object]:
    return helpers.trust_key(key[0], key[2], [role], **changes)


def approve(work: Path, bundle: Path, approval_key: Key, release_id: str, trust: dict[str, Any], name: str = "approval") -> tuple[Path, Path]:
    lock_bytes = (bundle / "bundle.lock.json").read_bytes()
    payload = {
        "approvalKeyId": approval_key[0],
        "authority": "release-board",
        "authorizedReleaseKeyIds": [release_id],
        "bundleLockDigest": helpers.sha(lock_bytes),
        "evidenceDigest": helpers.sha((bundle / "supply-chain.evidence.json").read_bytes()),
        "notAfter": "2026-10-01T00:00:00Z",
        "notBefore": "2026-09-01T00:00:00Z",
        "organizationId": "org-white-goods",
        "profileId": decode(lock_bytes)["profileId"],
        "schemaVersion": signing.APPROVAL_SCHEMA,
        "trustBundleDigest": trust["trustBundleDigest"],
    }
    path, bundle_path = work / f"{name}.json", work / f"{name}.sigstore.json"
    helpers.write(path, {**payload, "approvalDigest": helpers.sha(encode(payload))})
    signing.sign_blob(path, approval_key[1], bundle_path)
    return path, bundle_path


def build_release(work: Path, approval_key: Key, release_key: Key, *, trust: dict[str, Any] | None = None, verification_time: str = NOW) -> dict[str, Any]:
    """Approve, sign, promote (with the signer's own set) and export the fixture bundle with the given keys."""
    work.mkdir(parents=True)
    bundle = helpers.fixture_bundle(work)
    keys = {approval_key[0]: approval_key[2], release_key[0]: release_key[2]}
    if trust is None:
        trust = helpers.trust_document([record(approval_key, "RELEASE_APPROVAL"), record(release_key, "BUNDLE_RELEASE")])
    trust_path = work / "trust.json"
    helpers.write(trust_path, trust)
    approval_path, approval_bundle = approve(work, bundle, approval_key, release_key[0], trust)
    signed = work / "signed"
    signed_record = sign_candidate(bundle, approval_path, approval_bundle, trust_path, keys, release_key[0], release_key[1], signed, verification_time, minimum_sequence=trust["sequence"])
    own = helpers.tenant_set(work / "own-trust", trust, keys)
    releases = work / "releases"
    releases.mkdir()
    promote(bundle, signed, releases, verification_time, tenant_trust=own)
    released = releases / signed_record["releaseDigest"].removeprefix("sha256:")
    archive = work / "transfer.tar"
    exported = export_archive(released, airgap_helpers.evidence_map(work, released), archive, verification_time)
    return {
        "approvalBundle": approval_bundle,
        "approvalPath": approval_path,
        "archive": archive,
        "bundle": bundle,
        "digest": exported["archiveDigest"],
        "keys": keys,
        "signed": signed,
        "time": verification_time,
        "trust": trust,
        "trustPath": trust_path,
    }


def file_names(folder: Path) -> list[str]:
    return sorted(path.relative_to(folder).as_posix() for path in folder.rglob("*") if path.is_file())


def run_verify(argv: list[str]) -> tuple[int, bytes, str]:
    """Run the verify command's main in this process; returns its exit code, standard output and standard error."""
    output, errors = io.BytesIO(), io.StringIO()
    stdout = io.TextIOWrapper(output)
    with mock.patch.object(sys, "stdout", stdout), contextlib.redirect_stderr(errors):
        try:
            code = VERIFY.main(argv)
        except SystemExit as exc:
            code = exc.code
    stdout.flush()
    return code, output.getvalue(), errors.getvalue()


class RevocationReachTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        keys = root / "keys"
        keys.mkdir()
        cls.approval = helpers.keypair(keys, "approval")
        cls.release = helpers.keypair(keys, "release")
        cls.rotated = helpers.keypair(keys, "rotated")
        stranger_approval = helpers.keypair(keys, "stranger-approval")
        stranger_release = helpers.keypair(keys, "stranger-release")
        cls.ours = build_release(root / "ours", cls.approval, cls.release)
        cls.stranger = build_release(root / "stranger", stranger_approval, stranger_release)
        # The stranger's own keys under our keyIds: only the key behind the id differs.
        cls.impostor = build_release(root / "impostor", (cls.approval[0], *stranger_approval[1:]), (cls.release[0], *stranger_release[1:]))
        cls.our_tenant = helpers.tenant_set(root / "our-tenant", cls.ours["trust"], cls.ours["keys"])
        cls.count = 0

    @classmethod
    def tearDownClass(cls) -> None:
        cls.directory.cleanup()

    def work(self) -> Path:
        type(self).count += 1
        path = Path(self.directory.name) / f"case-{self.count}"
        path.mkdir()
        return path

    def tenant(self, records: list[dict[str, object]], files: dict[str, Path], revocations: list[dict[str, object]] | None = None, sequence: int = 1) -> Path:
        return helpers.tenant_set(self.work() / "tenant", helpers.trust_document(records, revocations, sequence), files)

    def our_records(self, **release_changes: str) -> list[dict[str, object]]:
        return [record(self.approval, "RELEASE_APPROVAL"), record(self.release, "BUNDLE_RELEASE", **release_changes)]

    def our_files(self) -> dict[str, Path]:
        return {self.approval[0]: self.approval[2], self.release[0]: self.release[2]}

    def revoking(self, key: Key, effective_at: str) -> Path:
        revocation = {"effectiveAt": effective_at, "keyId": key[0], "reasonDigest": REASON}
        return self.tenant(self.our_records(), self.our_files(), [revocation], sequence=2)

    def assert_import_refused(self, built: dict[str, Any], tenant_trust: Path, code: str) -> None:
        destination = self.work() / "imported"
        with self.assertRaises(SigningError) as caught:
            import_archive(built["archive"], built["digest"], destination, built["time"], tenant_trust=tenant_trust)
        self.assertEqual(str(caught.exception), code)
        self.assertFalse(destination.exists())
        self.assertEqual([path.name for path in destination.parent.iterdir() if path.name.startswith(".planeon-")], [])

    def assert_import_accepted(self, built: dict[str, Any], tenant_trust: Path) -> Path:
        destination = self.work() / "imported"
        receipt = import_archive(built["archive"], built["digest"], destination, built["time"], tenant_trust=tenant_trust)
        self.assertEqual(receipt["state"], "VERIFIED_IMPORT")
        return destination

    # (1)-(3) A revocation in the tenant's set counts whatever its date.
    def test_01_signing_key_revoked_at_or_before_verification_time_is_refused(self) -> None:
        for effective_at in (BEFORE, NOW):
            with self.subTest(effectiveAt=effective_at):
                self.assert_import_refused(self.ours, self.revoking(self.release, effective_at), "TRUST_KEY_REVOKED_BY_TENANT")

    def test_02_approval_key_revoked_at_or_before_verification_time_is_refused(self) -> None:
        for effective_at in (BEFORE, NOW):
            with self.subTest(effectiveAt=effective_at):
                self.assert_import_refused(self.ours, self.revoking(self.approval, effective_at), "TRUST_KEY_REVOKED_BY_TENANT")

    def test_03_revocation_effective_after_verification_time_is_refused(self) -> None:
        for key in (self.release, self.approval):
            with self.subTest(key=key[0]):
                self.assert_import_refused(self.ours, self.revoking(key, AFTER), "TRUST_KEY_REVOKED_BY_TENANT")

    # (4)-(5) The tenant's sequence against the embedded one.
    def test_04_older_embedded_set_after_a_rotation_without_revocation_is_accepted(self) -> None:
        records = [*self.our_records(state="RETIRING", not_after="2026-12-01T00:00:00Z"), record(self.rotated, "BUNDLE_RELEASE", not_before="2026-09-01T00:00:00Z")]
        self.assert_import_accepted(self.ours, self.tenant(records, {**self.our_files(), self.rotated[0]: self.rotated[2]}, sequence=3))

    def test_05_embedded_set_ahead_of_the_tenant_is_refused(self) -> None:
        ahead = build_release(self.work() / "ahead", self.approval, self.release, trust=helpers.trust_document(self.our_records(), sequence=2))
        self.assert_import_refused(ahead, self.our_tenant, "TRUST_SEQUENCE_AHEAD")

    # (6)-(7) The signing floor binds our own signer.
    def test_06_signing_with_a_set_below_the_minimum_sequence_is_refused(self) -> None:
        destination = self.work() / "signed"
        with self.assertRaises(SigningError) as caught:
            sign_candidate(self.ours["bundle"], self.ours["approvalPath"], self.ours["approvalBundle"], self.ours["trustPath"], self.ours["keys"], self.release[0], self.release[1], destination, NOW, minimum_sequence=2)
        self.assertEqual(str(caught.exception), "TRUST_SEQUENCE_INVALID")
        self.assertFalse(destination.exists())

    def test_07_signing_before_the_latest_revocation_is_refused(self) -> None:
        work = self.work()
        trust = helpers.trust_document(self.our_records(), [{"effectiveAt": AFTER, "keyId": self.release[0], "reasonDigest": REASON}], sequence=2)
        trust_path = work / "trust.json"
        helpers.write(trust_path, trust)
        approval_path, approval_bundle = approve(work, self.ours["bundle"], self.approval, self.release[0], trust)
        destination = work / "signed"
        with self.assertRaises(SigningError) as caught:
            sign_candidate(self.ours["bundle"], approval_path, approval_bundle, trust_path, self.ours["keys"], self.release[0], self.release[1], destination, NOW, minimum_sequence=2)
        self.assertEqual(str(caught.exception), "TRUST_VERIFICATION_TIME_BEFORE_REVOCATION")
        self.assertFalse(destination.exists())

    # (8) The happy path.
    def test_08_current_sequence_with_the_tenant_set_is_accepted_and_the_release_is_unchanged(self) -> None:
        imported = self.assert_import_accepted(self.ours, self.our_tenant)
        again = self.work() / "signed"
        sign_candidate(self.ours["bundle"], self.ours["approvalPath"], self.ours["approvalBundle"], self.ours["trustPath"], self.ours["keys"], self.release[0], self.release[1], again, NOW, minimum_sequence=1)
        evidence = decode((self.ours["bundle"] / "supply-chain.evidence.json").read_bytes())
        components = [item["artifactDigest"].removeprefix("sha256:") for item in evidence["components"]]
        expected = sorted([
            "approval.json", "approval.sigstore.json", "bundle.lock.json", "release-manifest.json", "release-manifest.sigstore.json",
            "signed-release.json", "supply-chain.evidence.json", "trust-bundle.json",
            *(f"public-keys/{key_id}.pub" for key_id in self.ours["keys"]),
            *(f"components/{name}{suffix}" for name in components for suffix in (".json", ".sigstore.json")),
        ])
        self.assertEqual(file_names(self.ours["signed"]), expected)
        self.assertEqual(file_names(again), expected)
        self.assertEqual(file_names(imported / "payload/release"), expected)
        # Signature bytes are not compared: the signatures and the two files that hold their digests.
        holding_signatures = {"release-manifest.json", "signed-release.json"}
        for name in expected:
            if name.endswith(".sigstore.json") or name in holding_signatures:
                continue
            with self.subTest(name=name):
                self.assertEqual((again / name).read_bytes(), (self.ours["signed"] / name).read_bytes())

    # (9)-(11) Keys the tenant does not hold, or holds as another key.
    def test_09_signing_key_absent_from_the_tenant_set_is_refused(self) -> None:
        tenant = self.tenant([record(self.approval, "RELEASE_APPROVAL")], {self.approval[0]: self.approval[2]})
        self.assert_import_refused(self.ours, tenant, "TRUST_KEY_NOT_IN_TENANT_SET")

    def test_10_approval_key_absent_from_the_tenant_set_is_refused(self) -> None:
        tenant = self.tenant([record(self.release, "BUNDLE_RELEASE")], {self.release[0]: self.release[2]})
        self.assert_import_refused(self.ours, tenant, "TRUST_KEY_NOT_IN_TENANT_SET")

    def test_11_signing_key_id_held_with_another_key_is_refused(self) -> None:
        other = (self.release[0], self.rotated[1], self.rotated[2])
        tenant = self.tenant([record(self.approval, "RELEASE_APPROVAL"), record(other, "BUNDLE_RELEASE")], {self.approval[0]: self.approval[2], self.release[0]: self.rotated[2]})
        self.assert_import_refused(self.ours, tenant, "TRUST_KEY_TENANT_DIGEST_MISMATCH")

    # (12)-(14) A stranger's release, whole and self-consistent.
    def test_12_stranger_release_passes_its_own_keys_and_is_refused_at_import(self) -> None:
        for built, code in ((self.stranger, "TRUST_KEY_NOT_IN_TENANT_SET"), (self.impostor, "TRUST_KEY_TENANT_DIGEST_MISMATCH")):
            with self.subTest(code=code):
                verify_signed_release(built["signed"], NOW)
                self.assert_import_refused(built, self.our_tenant, code)

    def test_13_verify_command_requires_the_tenant_set_and_applies_it(self) -> None:
        with mock.patch.object(VERIFY, "_read_verified_release") as read, mock.patch.object(VERIFY, "trust_set_inside") as inside:
            code, output, errors = run_verify(["signed-release", str(self.ours["signed"]), NOW])
        self.assertEqual((code, output), (2, b""))
        self.assertIn("--tenant-trust", errors)
        self.assertEqual((read.call_count, inside.call_count), (0, 0))
        for built, expected in ((self.stranger, "TRUST_KEY_NOT_IN_TENANT_SET"), (self.impostor, "TRUST_KEY_TENANT_DIGEST_MISMATCH")):
            with self.subTest(code=expected):
                code, output, errors = run_verify(["signed-release", str(built["signed"]), NOW, "--tenant-trust", str(self.our_tenant)])
                self.assertEqual((code, output, errors.strip()), (2, b"", expected))
        code, output, errors = run_verify(["signed-release", str(self.ours["signed"]), NOW, "--tenant-trust", str(self.our_tenant)])
        self.assertEqual((code, errors), (0, ""))
        self.assertEqual(output, encode(verify_signed_release(self.ours["signed"], NOW)))

    def test_14_promotion_of_a_stranger_release_with_our_set_is_refused(self) -> None:
        for built, code in ((self.stranger, "TRUST_KEY_NOT_IN_TENANT_SET"), (self.impostor, "TRUST_KEY_TENANT_DIGEST_MISMATCH")):
            with self.subTest(code=code):
                releases = self.work() / "releases"
                releases.mkdir()
                with self.assertRaises(PromotionError) as caught:
                    promote(built["bundle"], built["signed"], releases, NOW, tenant_trust=self.our_tenant)
                self.assertEqual(str(caught.exception), code)
                self.assertEqual(list(releases.iterdir()), [])

    # (15) Both of our keys, stolen, signing a back-dated release with the older trust set embedded.
    def test_15_backdated_release_with_both_known_keys_is_refused(self) -> None:
        backdated = build_release(self.work() / "backdated", self.approval, self.release, verification_time=BACKDATED)
        verify_signed_release(backdated["signed"], BACKDATED)
        revocations = [{"effectiveAt": NOW, "keyId": key[0], "reasonDigest": REASON} for key in (self.approval, self.release)]
        self.assert_import_refused(backdated, self.tenant(self.our_records(), self.our_files(), revocations, sequence=2), "TRUST_KEY_REVOKED_BY_TENANT")

    # (16)-(17) A tenant set taken from inside the release is refused before anything is read.
    def test_16_verify_command_refuses_a_tenant_set_inside_the_release(self) -> None:
        with mock.patch.object(VERIFY, "_read_verified_release") as read:
            code, output, errors = run_verify(["signed-release", str(self.ours["signed"]), NOW, "--tenant-trust", str(self.ours["signed"] / "trust-bundle.json")])
        self.assertEqual((code, output, errors.strip()), (2, b"", "TRUST_SET_INSIDE_RELEASE"))
        self.assertEqual(read.call_count, 0)

    def test_17_promotion_refuses_a_tenant_set_inside_the_release_or_bundle(self) -> None:
        for inside in (self.ours["signed"] / "trust-bundle.json", self.ours["bundle"] / "trust-bundle.json"):
            with self.subTest(inside=inside.parent.name):
                releases = self.work() / "releases"
                releases.mkdir()
                with mock.patch("planeon_distribution.promotion.verify_signed_release") as read:
                    with self.assertRaises(PromotionError) as caught:
                        promote(self.ours["bundle"], self.ours["signed"], releases, NOW, tenant_trust=inside)
                self.assertEqual(str(caught.exception), "TRUST_SET_INSIDE_RELEASE")
                self.assertEqual(read.call_count, 0)
                self.assertEqual(list(releases.iterdir()), [])

    # (18) The tenant check uses the values already read: a swap after the last read changes nothing.
    def test_18_verify_command_refuses_a_stranger_release_swapped_for_ours_after_the_last_read(self) -> None:
        folder = shutil.copytree(self.stranger["signed"], self.work() / "release", copy_function=shutil.copyfile)
        original = VERIFY._read_verified_release

        def read_then_swap(directory: Path, verification_time: str) -> Any:
            values = original(directory, verification_time)
            shutil.rmtree(folder)
            shutil.copytree(self.ours["signed"], folder, copy_function=shutil.copyfile)
            return values

        with mock.patch.object(VERIFY, "_read_verified_release", read_then_swap):
            code, output, errors = run_verify(["signed-release", str(folder), NOW, "--tenant-trust", str(self.our_tenant)])
        self.assertEqual((code, output, errors.strip()), (2, b"", "TRUST_KEY_NOT_IN_TENANT_SET"))
        self.assertEqual((folder / "signed-release.json").read_bytes(), (self.ours["signed"] / "signed-release.json").read_bytes())


def synthetic_key(seed: int, line_end: bytes = b"\n") -> bytes:
    body = base64.b64encode(bytes((seed + index) % 256 for index in range(91)))
    lines = [body[start:start + 64] for start in range(0, len(body), 64)]
    return line_end.join([b"-----BEGIN PUBLIC KEY-----", *lines, b"-----END PUBLIC KEY-----", b""])


class KeyIdentityTests(unittest.TestCase):
    """(19) One key, one role, one id, through load_trust (synthetic keys; no Cosign start)."""

    def load(self, root: Path, keys: list[tuple[str, bytes, list[str]]]) -> None:
        files: dict[str, Path] = {}
        records = []
        for key_id, data, roles in keys:
            path = root / f"public-keys/{key_id}.pub"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            files[key_id] = path
            records.append(helpers.trust_key(key_id, path, roles))
        trust_path = root / "trust-bundle.json"
        helpers.write(trust_path, helpers.trust_document(records))
        load_trust(trust_path, files, records[0]["roles"][0], keys[0][0], NOW)

    def test_19_a_key_with_two_roles_or_two_ids_is_refused(self) -> None:
        first, second = "key-" + "a" * 16, "key-" + "b" * 16
        cases = {
            "two roles": ([(first, synthetic_key(1), ["BUNDLE_RELEASE", "RELEASE_APPROVAL"])], "TRUST_ROLE_INVALID"),
            "two ids": ([(first, synthetic_key(1), ["BUNDLE_RELEASE"]), (second, synthetic_key(1), ["RELEASE_APPROVAL"])], "TRUST_KEY_DUPLICATE_OR_INVALID"),
            "two ids, other line ends": ([(first, synthetic_key(1), ["BUNDLE_RELEASE"]), (second, synthetic_key(1, b"\r\n"), ["RELEASE_APPROVAL"])], "TRUST_KEY_DUPLICATE_OR_INVALID"),
        }
        for name, (keys, code) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                with self.assertRaises(SigningError) as caught:
                    self.load(Path(directory), keys)
                self.assertEqual(str(caught.exception), code)
        with tempfile.TemporaryDirectory() as directory:
            # The control: two different keys, one role each, load.
            self.load(Path(directory), [(first, synthetic_key(1), ["BUNDLE_RELEASE"]), (second, synthetic_key(2), ["RELEASE_APPROVAL"])])


if __name__ == "__main__":
    unittest.main()
