"""Immutable no-overwrite promotion of a fully verified signed bundle."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .canonical import encode
from .oci import LayoutError, layout_tree_digest, verify_layout
from .publication import publish_directory
from .signing import SigningError, _read_verified_release, check_tenant_trust, trust_set_inside, verify_signed_release

RECORD_SCHEMA = "harness.planeon.ai/released-bundle-record/v1alpha1"


class PromotionError(ValueError):
    pass


def _fail(code: str) -> None:
    raise PromotionError(code)


def _regular_tree(root: Path) -> None:
    if root.is_symlink() or not root.is_dir():
        _fail("PROMOTION_SOURCE_INVALID")
    for path in root.rglob("*"):
        if path.is_symlink() or (not path.is_dir() and not path.is_file()):
            _fail("PROMOTION_SOURCE_INVALID")
        if path.is_file() and path.stat().st_nlink != 1:
            _fail("PROMOTION_SOURCE_AMBIGUOUS")


def promote(bundle_directory: Path, signed_directory: Path, releases_root: Path, verification_time: str, *, tenant_trust: Path, fail_before_publish: bool = False) -> dict[str, Any]:
    """Promote a signed release. ``tenant_trust`` is the promoting organization's current trust-bundle.json, kept
    outside the signed directory; the release's own keys count only when that set holds them."""
    if trust_set_inside(tenant_trust, bundle_directory, signed_directory):
        _fail("TRUST_SET_INSIDE_RELEASE")
    _regular_tree(bundle_directory)
    _regular_tree(signed_directory)
    try:
        signed = verify_signed_release(signed_directory, verification_time)
    except SigningError as exc:
        raise PromotionError(str(exc)) from exc
    if (bundle_directory / "bundle.lock.json").read_bytes() != (signed_directory / "bundle.lock.json").read_bytes():
        _fail("PROMOTION_BUNDLE_MUTATED")
    if (bundle_directory / "supply-chain.evidence.json").read_bytes() != (signed_directory / "supply-chain.evidence.json").read_bytes():
        _fail("PROMOTION_EVIDENCE_MUTATED")
    root = releases_root.resolve(strict=True)
    destination = root / signed["releaseDigest"].removeprefix("sha256:")
    if destination.exists() or destination.is_symlink():
        _fail("RELEASE_DESTINATION_EXISTS")
    staging = Path(tempfile.mkdtemp(prefix=".planeon-release-", dir=root))
    staging.chmod(0o700)
    try:
        shutil.copytree(bundle_directory, staging / "bundle", copy_function=shutil.copyfile)
        shutil.copytree(signed_directory, staging / "release", copy_function=shutil.copyfile)
        _regular_tree(staging / "bundle")
        _regular_tree(staging / "release")
        try:
            verified, approval, embedded = _read_verified_release(staging / "release", verification_time)
            check_tenant_trust(verified, approval, embedded, tenant_trust, verification_time)
        except SigningError as exc:
            raise PromotionError(str(exc)) from exc
        if verified != signed or (staging / "bundle/bundle.lock.json").read_bytes() != (staging / "release/bundle.lock.json").read_bytes():
            _fail("PROMOTION_COPY_CHANGED")
        try:
            verify_layout(staging / "bundle/oci")
            layout_digest = layout_tree_digest(staging / "bundle/oci")
        except LayoutError as exc:
            raise PromotionError("PROMOTION_LAYOUT_INVALID") from exc
        if layout_digest != json.loads((staging / "bundle/bundle.lock.json").read_text(encoding="utf-8")).get("ociLayoutDigest"):
            _fail("PROMOTION_LAYOUT_MISMATCH")
        payload = {
            "organizationId": __import__("json").loads((staging / "release/release-manifest.json").read_text(encoding="utf-8"))["organizationId"],
            "promotedAt": verification_time,
            "releaseDigest": signed["releaseDigest"],
            "schemaVersion": RECORD_SCHEMA,
            "signedReleaseFileDigest": "sha256:" + hashlib.sha256((staging / "release/signed-release.json").read_bytes()).hexdigest(),
            "state": "RELEASED",
        }
        record = {**payload, "recordDigest": "sha256:" + hashlib.sha256(encode(payload)).hexdigest()}
        target = staging / "release.record.json"
        with target.open("xb") as stream:
            stream.write(encode(record))
            stream.flush()
            os.fsync(stream.fileno())
        if fail_before_publish:
            _fail("INJECTED_PROMOTION_FAILURE")
        publish_directory(staging, destination, "RELEASE_DESTINATION_EXISTS", PromotionError)
        return record
    finally:
        if staging.exists():
            shutil.rmtree(staging)
