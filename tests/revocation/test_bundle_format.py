"""Signature bundle format (DIST-005B): before Cosign starts, every bundle must be a Sigstore bundle v0.3 made with a key,
read once, and Cosign is given private copies of the checked bytes. Synthetic values only; no working attack."""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable
from unittest import mock

from planeon_distribution import signing
from planeon_distribution.canonical import decode, encode
from planeon_distribution.signing import SigningError

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("bundle_format_signing_helpers", ROOT / "tests/signing/helpers.py")
helpers = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helpers)

PAYLOAD = b'{"synthetic":"payload"}\n'
KEY = b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(bytes(range(91))) + b"\n-----END PUBLIC KEY-----\n"
SIGNATURE = base64.b64encode(bytes(range(64))).decode("ascii")
FORMAT = "SIGNATURE_BUNDLE_FORMAT_INVALID"
VERIFY_PREFIX = ".planeon-verify-"
INPUT = "SIGNATURE_INPUT_INVALID"


def b64_sha256(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


def well_formed(payload: bytes = PAYLOAD) -> dict[str, Any]:
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"publicKey": {"hint": "synthetic-hint"}},
        "messageSignature": {"messageDigest": {"algorithm": "SHA2_256", "digest": b64_sha256(payload)}, "signature": SIGNATURE},
    }


def as_bytes(value: Any) -> bytes:
    return json.dumps(value).encode("utf-8")


def changed(change: Callable[[dict[str, Any]], None]) -> bytes:
    value = copy.deepcopy(well_formed())
    change(value)
    return as_bytes(value)


# The old Cosign format, its certificate field holding a public key.
OLD_FORMAT = as_bytes({"base64Signature": SIGNATURE, "cert": base64.b64encode(KEY).decode("ascii"), "rekorBundle": None})


class StartRecorder:
    """Stands in for the process start (or wraps the real one) and records the bundle bytes of each start."""

    def __init__(self, real: Callable[..., Any] | None = None, returncode: int = 0) -> None:
        self.real, self.returncode, self.bundles = real, returncode, []

    def __call__(self, command: list[str], *args: Any, **kwargs: Any) -> Any:
        self.bundles.append(Path(command[command.index("--bundle") + 1]).read_bytes() if "--bundle" in command else None)
        if self.real is not None:
            return self.real(command, *args, **kwargs)
        return subprocess.CompletedProcess(command, self.returncode, b"", b"")

    @property
    def starts(self) -> int:
        return len(self.bundles)


def inputs(root: Path, bundle: bytes, payload: bytes = PAYLOAD, key: bytes = KEY) -> tuple[Path, Path, Path]:
    paths = (root / "payload.json", root / "key.pub", root / "bundle.sigstore.json")
    for path, data in zip(paths, (payload, key, bundle)):
        path.write_bytes(data)
    return paths


class FormatRefusalTests(unittest.TestCase):
    """F2-F16, F20-F22, F26: refused with a recorder in place of the process start, which counts zero starts."""

    def assert_refused(self, bundle: bytes, code: str = FORMAT, *, payload_sha256: str | None = None, public_key_sha256: str | None = None, link: bool = False) -> SigningError:
        recorder = StartRecorder()
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(signing.subprocess, "run", recorder):
            payload, key, bundle_path = inputs(Path(directory), bundle)
            if link:
                os.link(bundle_path, Path(directory) / "second-link.json")
            with self.assertRaises(SigningError) as caught:
                signing.verify_blob(payload, key, bundle_path, payload_sha256=payload_sha256 or helpers.sha(PAYLOAD), public_key_sha256=public_key_sha256 or helpers.sha(KEY))
        self.assertEqual(str(caught.exception), code)
        self.assertEqual(recorder.starts, 0)
        return caught.exception

    def test_f02_old_format_with_a_public_key_in_its_certificate_field(self) -> None:
        self.assert_refused(OLD_FORMAT)

    def test_f03_f04_f05_other_media_types(self) -> None:
        for media_type in ("application/vnd.dev.sigstore.bundle+json;version=0.1", "application/vnd.dev.sigstore.bundle+json;version=0.2", "application/vnd.dev.sigstore.bundle+json"):
            with self.subTest(mediaType=media_type):
                self.assert_refused(changed(lambda value: value.update(mediaType=media_type)))

    def test_f06_extra_member(self) -> None:
        for change in (lambda value: value.update(extra=1), lambda value: value["messageSignature"].update(extra=1), lambda value: value["verificationMaterial"]["publicKey"].update(extra=1)):
            with self.subTest():
                self.assert_refused(changed(change))

    def test_f07_missing_member(self) -> None:
        for change in (lambda value: value.pop("verificationMaterial"), lambda value: value["messageSignature"].pop("signature"), lambda value: value["messageSignature"]["messageDigest"].pop("algorithm")):
            with self.subTest():
                self.assert_refused(changed(change))

    def test_f08_duplicate_member(self) -> None:
        text = as_bytes(well_formed()).decode("utf-8")
        self.assert_refused(text.replace('{"mediaType": ', '{"mediaType": "x", "mediaType": ', 1).encode("utf-8"))

    def test_f09_certificate(self) -> None:
        self.assert_refused(changed(lambda value: value.update(verificationMaterial={"certificate": {"rawBytes": SIGNATURE}})))

    def test_f10_log_entry(self) -> None:
        self.assert_refused(changed(lambda value: value["verificationMaterial"].update(tlogEntries=[{"logIndex": "1"}])))

    def test_f11_attestation_envelope(self) -> None:
        def envelope(value: dict[str, Any]) -> None:
            value.pop("messageSignature")
            value["dsseEnvelope"] = {"payload": SIGNATURE, "payloadType": "application/vnd.in-toto+json", "signatures": [{"sig": SIGNATURE}]}

        self.assert_refused(changed(envelope))

    def test_f12_digest_of_another_payload(self) -> None:
        self.assert_refused(changed(lambda value: value["messageSignature"]["messageDigest"].update(digest=b64_sha256(b"another payload\n"))))

    def test_f13_file_over_four_kib(self) -> None:
        self.assert_refused(changed(lambda value: value["verificationMaterial"]["publicKey"].update(hint="h" * 5000)))

    def test_f14_invalid_utf8(self) -> None:
        self.assert_refused(as_bytes(well_formed()).replace(b'"synthetic-hint"', b'"synthetic-\xff"'))

    def test_f15_trailing_data(self) -> None:
        self.assert_refused(as_bytes(well_formed()) + b"\nx")

    def test_f16_very_deep_nesting(self) -> None:
        """2000 levels, within the 4 KiB cap, are refused on either path, whatever the interpreter's recursion limit:
        the decode's RecursionError branch (cause RecursionError), or, where the decode returns a list (the kit's
        3.12.14 does), the shape test after it (no cause). The next test drives the RecursionError branch directly."""
        refusal = self.assert_refused(b"[" * 2000 + b"]" * 2000)
        if not isinstance(refusal.__cause__, RecursionError):
            self.assertIsNone(refusal.__cause__)

    def test_f16_recursion_error_in_the_decode_is_a_format_refusal(self) -> None:
        """The decode's RecursionError branch, reached by a decode that raises it: refused, and no start."""
        with mock.patch.object(signing, "decode", side_effect=RecursionError):
            refusal = self.assert_refused(as_bytes(well_formed()))
        self.assertIsInstance(refusal.__cause__, RecursionError)

    def test_f20_line_break_inside_the_signature(self) -> None:
        self.assert_refused(changed(lambda value: value["messageSignature"].update(signature=SIGNATURE[:40] + "\n" + SIGNATURE[40:])))

    def test_f21_signature_with_unused_bits_not_zero(self) -> None:
        self.assert_refused(changed(lambda value: value["messageSignature"].update(signature="AB==")))

    def test_f22_member_name_with_another_case(self) -> None:
        self.assert_refused(changed(lambda value: value.update(MediaType=value.pop("mediaType"))))

    def test_f26_byte_order_mark(self) -> None:
        self.assert_refused(b"\xef\xbb\xbf" + as_bytes(well_formed()))

    # One read, and one link.
    def test_f23_payload_other_than_expected(self) -> None:
        self.assert_refused(as_bytes(well_formed()), INPUT, payload_sha256=helpers.sha(b"another payload\n"))

    def test_f24_public_key_other_than_expected(self) -> None:
        self.assert_refused(as_bytes(well_formed()), INPUT, public_key_sha256=helpers.sha(b"another key\n"))

    def test_f28_bundle_with_a_second_hard_link(self) -> None:
        self.assert_refused(as_bytes(well_formed()), INPUT, link=True)

    def test_well_formed_synthetic_bundle_reaches_the_process_start(self) -> None:
        """The control for the refusals above: the same bytes, unchanged, pass the check and start once."""
        recorder = StartRecorder()
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(signing, "verify_cosign_binary"), mock.patch.object(signing.subprocess, "run", recorder):
            payload, key, bundle_path = inputs(Path(directory), as_bytes(well_formed()))
            signing.verify_blob(payload, key, bundle_path, payload_sha256=helpers.sha(PAYLOAD), public_key_sha256=helpers.sha(KEY))
        self.assertEqual(recorder.bundles, [as_bytes(well_formed())])


class CopyRecorder(StartRecorder):
    """Also records, at the process start, the folder Cosign reads from, its mode, and the paths and bytes it is given."""

    def __init__(self, returncode: int = 0) -> None:
        super().__init__(returncode=returncode)
        self.seen: list[tuple[Path, int, list[Path], list[bytes]]] = []

    def __call__(self, command: list[str], *args: Any, **kwargs: Any) -> Any:
        named = [Path(command[command.index("--key") + 1]), Path(command[command.index("--bundle") + 1]), Path(command[-1])]
        folder = named[0].parent
        self.seen.append((folder, stat.S_IMODE(folder.stat().st_mode), named, [path.read_bytes() for path in named]))
        return super().__call__(command, *args, **kwargs)


def verify_entries() -> set[Path]:
    """The private verify folders in the temporary folder; other entries there belong to other processes."""
    return {entry for entry in Path(tempfile.gettempdir()).iterdir() if entry.name.startswith(VERIFY_PREFIX)}


class TemporaryFolderTests(unittest.TestCase):
    """F25: the private folder Cosign reads from is 0700, holds the copies Cosign is given (never the originals), and
    is gone after a success, a refusal and a Cosign failure; a refusal leaves nothing behind."""

    def test_f25_temporary_folder_is_removed_on_every_way_out(self) -> None:
        real_mkdtemp = tempfile.mkdtemp
        cases = {"success": (as_bytes(well_formed()), 0, None, 1), "refusal": (OLD_FORMAT, 0, FORMAT, 0), "cosign failure": (as_bytes(well_formed()), 1, "COSIGN_OPERATION_FAILED", 1)}
        for name, (bundle, returncode, code, created) in cases.items():
            folders: list[Path] = []

            def recording_mkdtemp(*args: Any, **kwargs: Any) -> str:
                path = real_mkdtemp(*args, **kwargs)
                if Path(path).name.startswith(VERIFY_PREFIX):
                    folders.append(Path(path))
                return path

            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                payload, key, bundle_path = inputs(Path(directory), bundle)
                verify_before = verify_entries()
                recorder = CopyRecorder(returncode=returncode)
                with mock.patch.object(signing, "verify_cosign_binary"), mock.patch.object(signing.subprocess, "run", recorder), mock.patch.object(signing.tempfile, "mkdtemp", recording_mkdtemp):
                    try:
                        signing.verify_blob(payload, key, bundle_path, payload_sha256=helpers.sha(PAYLOAD), public_key_sha256=helpers.sha(KEY))
                        observed = None
                    except SigningError as exc:
                        observed = str(exc)
                self.assertEqual(observed, code)
                self.assertEqual(len(folders), created)
                self.assertFalse(any(folder.exists() for folder in folders))
                self.assertEqual(verify_entries(), verify_before)
                self.assertEqual(sorted(entry.name for entry in Path(directory).iterdir()), sorted(path.name for path in (payload, key, bundle_path)))
                if created:
                    [(folder, mode, named, contents)] = recorder.seen
                    self.assertEqual(folder, folders[0])
                    self.assertEqual(mode, 0o700)
                    self.assertTrue(all(path.parent == folder for path in named))
                    self.assertFalse({path.resolve() for path in named} & {path.resolve() for path in (key, bundle_path, payload)})
                    self.assertEqual(contents, [KEY, bundle, PAYLOAD])
                else:
                    self.assertEqual(recorder.seen, [])


def signature_pairs(signed: Path) -> list[tuple[Path, Path]]:
    """(payload, bundle) for the approval, the root manifest and each component of a signed release."""
    pairs = [(signed / "approval.json", signed / "approval.sigstore.json"), (signed / "release-manifest.json", signed / "release-manifest.sigstore.json")]
    pairs += [(path.with_name(path.name.removesuffix(".sigstore.json") + ".json"), path) for path in sorted((signed / "components").glob("*.sigstore.json"))]
    return pairs


def reseal(signed: Path) -> None:
    value = decode((signed / "signed-release.json").read_bytes())
    payload = {name: item for name, item in value.items() if name != "releaseDigest"}
    payload["rootManifestDigest"] = helpers.sha((signed / "release-manifest.json").read_bytes())
    payload["rootSignatureBundleDigest"] = helpers.sha((signed / "release-manifest.sigstore.json").read_bytes())
    (signed / "signed-release.json").write_bytes(encode({**payload, "releaseDigest": helpers.sha(encode(payload))}))


class SignedFixtureTests(unittest.TestCase):
    """F1 and F17-F19, on one release our own signer makes (Cosign runs)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        cls.fixture = helpers.prepare(root)
        cls.signed = root / "signed"
        f = cls.fixture
        signing.sign_candidate(f["bundle"], f["approvalPath"], f["approvalBundle"], f["trustPath"], f["publicKeys"], f["releaseId"], f["releasePrivate"], cls.signed, helpers.NOW, minimum_sequence=1)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.directory.cleanup()

    def copy(self, name: str) -> Path:
        return shutil.copytree(self.signed, Path(self.directory.name) / name, copy_function=shutil.copyfile)

    def test_f01_our_own_approval_component_and_root_bundles_are_accepted(self) -> None:
        pairs = signature_pairs(self.signed)
        self.assertGreaterEqual(len(pairs), 3)
        for payload, bundle in pairs:
            with self.subTest(bundle=bundle.name):
                signing._check_bundle_format(bundle.read_bytes(), payload.read_bytes())

    def assert_wired(self, release: Path) -> None:
        recorder = StartRecorder(real=subprocess.run)
        with mock.patch.object(signing.subprocess, "run", recorder):
            with self.assertRaises(SigningError) as caught:
                signing.verify_signed_release(release, helpers.NOW)
        self.assertEqual(str(caught.exception), FORMAT)
        self.assertNotIn(OLD_FORMAT, recorder.bundles)

    def test_f17_old_format_in_place_of_the_approval_bundle(self) -> None:
        release = self.copy("f17")
        (release / "approval.sigstore.json").write_bytes(OLD_FORMAT)
        self.assert_wired(release)

    def test_f18_old_format_in_place_of_a_component_bundle(self) -> None:
        release = self.copy("f18")
        bundle = sorted((release / "components").glob("*.sigstore.json"))[0]
        bundle.write_bytes(OLD_FORMAT)
        manifest = decode((release / "release-manifest.json").read_bytes())
        for item in manifest["components"]:
            if item["artifactDigest"].removeprefix("sha256:") == bundle.name.removesuffix(".sigstore.json"):
                item["signatureBundleDigest"] = helpers.sha(OLD_FORMAT)
        (release / "release-manifest.json").write_bytes(encode(manifest))
        (release / "release-manifest.sigstore.json").unlink()
        signing.sign_blob(release / "release-manifest.json", self.fixture["releasePrivate"], release / "release-manifest.sigstore.json")
        reseal(release)
        self.assert_wired(release)

    def test_f19_old_format_in_place_of_the_root_bundle(self) -> None:
        release = self.copy("f19")
        (release / "release-manifest.sigstore.json").write_bytes(OLD_FORMAT)
        reseal(release)
        self.assert_wired(release)


class CosignTests(unittest.TestCase):
    """F27: Cosign itself, with each process start counted and not replaced."""

    def test_f27_digest_rewritten_to_another_file_passes_the_format_and_fails_in_cosign(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _, private_key, public_key = helpers.keypair(root, "f27")
            file_a, file_b = root / "a.json", root / "b.json"
            file_a.write_bytes(b'{"file":"A"}\n')
            file_b.write_bytes(b'{"file":"B"}\n')
            bundle_a = root / "a.sigstore.json"
            signing.sign_blob(file_a, private_key, bundle_a)
            rewritten = decode(bundle_a.read_bytes(), require_canonical=False)
            rewritten["messageSignature"]["messageDigest"]["digest"] = b64_sha256(file_b.read_bytes())
            bundle_b = root / "b.sigstore.json"
            bundle_b.write_bytes(json.dumps(rewritten).encode("utf-8"))
            signing._check_bundle_format(bundle_b.read_bytes(), file_b.read_bytes())
            recorder = StartRecorder(real=subprocess.run)
            with mock.patch.object(signing.subprocess, "run", recorder):
                with self.assertRaises(SigningError) as caught:
                    signing.verify_blob(file_b, public_key, bundle_b, payload_sha256=helpers.sha(file_b.read_bytes()), public_key_sha256=helpers.sha(public_key.read_bytes()))
            self.assertEqual(str(caught.exception), "COSIGN_OPERATION_FAILED")
            self.assertEqual(recorder.starts, 1)
            control = StartRecorder(real=subprocess.run)
            with mock.patch.object(signing.subprocess, "run", control):
                signing.verify_blob(file_a, public_key, bundle_a, payload_sha256=helpers.sha(file_a.read_bytes()), public_key_sha256=helpers.sha(public_key.read_bytes()))
            self.assertEqual(control.starts, 1)


if __name__ == "__main__":
    unittest.main()
