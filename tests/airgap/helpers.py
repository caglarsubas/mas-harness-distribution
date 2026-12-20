from __future__ import annotations

import json
import shutil
import tarfile
from pathlib import Path
from typing import Any, Sequence
from unittest import mock

from planeon_distribution import airgap, signing
from planeon_distribution.airgap import export_archive
from planeon_distribution.builder import build_bundle
from planeon_distribution.canonical import decode, encode
from planeon_distribution.oci import MAX_FILE_BYTES as MAX_BLOB_BYTES, MAX_TOTAL_BYTES as MAX_LAYOUT_BYTES
from planeon_distribution.promotion import promote
from planeon_distribution.resolver import resolve_profile
from planeon_distribution.sbom import build_evidence, generate_spdx_bytes, load_inventory, publish_evidence
from planeon_distribution.signing import sign_candidate
from tests.signing.helpers import NOW, ROOT, SUPPLY, keypair, prepare, sha, tenant_set, trust_document, trust_key, write

LAYER_COUNT = 5
BOUNDARY_LAYERS = 7


def tenant_trust(root: Path) -> Path:
    """The tenant's own trust set that prepare(root) installs beside the fixture, outside every release folder."""
    return root / "tenant-trust/trust-bundle.json"


def released_fixture(root: Path) -> Path:
    fixture = prepare(root)
    signed = root / "signed"
    signed_record = sign_candidate(fixture["bundle"], fixture["approvalPath"], fixture["approvalBundle"], fixture["trustPath"], fixture["publicKeys"], fixture["releaseId"], fixture["releasePrivate"], signed, NOW, minimum_sequence=1)
    releases = root / "releases"
    releases.mkdir()
    promote(fixture["bundle"], signed, releases, NOW, tenant_trust=fixture["tenantTrust"])
    return releases / signed_record["releaseDigest"].removeprefix("sha256:")


def evidence_map(root: Path, released: Path) -> dict[str, Path]:
    evidence_root = root / "evidence-source"
    evidence_root.mkdir()
    mapping = {
        "license-policy.json": ROOT / "policies/license-policy.json",
        "vulnerability-policy.json": ROOT / "policies/vulnerability-policy.json",
        "vulnerability-db.json": SUPPLY / "vulnerability-db.json",
        "dispositions.json": SUPPLY / "dispositions.json",
        "model-custody.json": SUPPLY / "model-custody.json",
    }
    inventory, _, _ = load_inventory(released / "bundle/bundle.lock.json", SUPPLY / "component-inventory.json")
    import hashlib
    for component in inventory["components"]:
        data = generate_spdx_bytes(component)
        digest = hashlib.sha256(data).hexdigest()
        path = evidence_root / f"{digest}.spdx.json"
        path.write_bytes(data)
        mapping[f"sbom/{digest}.spdx.json"] = path
    return mapping


def large_source(root: Path, layer_count: int = LAYER_COUNT, layer_bytes: int = MAX_BLOB_BYTES, tail_bytes: int = 0) -> tuple[Path, Path, str]:
    """The fixture layout with extra layers (by default five of 1 MiB: a valid release whose transfer archive exceeds
    4 MiB); layer_bytes sets each extra layer's exact size, and tail_bytes, if set, adds one last layer of that size."""
    source = root / "large-layout"
    shutil.copytree(ROOT / "fixtures/oci-layout", source, copy_function=shutil.copyfile)
    blobs = source / "blobs/sha256"
    index = decode((source / "index.json").read_bytes())
    entry = index["manifests"][0]
    old_manifest = entry["digest"].removeprefix("sha256:")
    manifest = decode((blobs / old_manifest).read_bytes())
    for number, size in enumerate([layer_bytes] * layer_count + ([tail_bytes] if tail_bytes else [])):
        data = f"planeon-large-layer-{number}\n".encode().ljust(size, b"\0")
        (blobs / sha(data).removeprefix("sha256:")).write_bytes(data)
        manifest["layers"].append({"digest": sha(data), "mediaType": "application/vnd.oci.image.layer.v1.tar", "size": len(data)})
    manifest_bytes = encode(manifest)
    (blobs / old_manifest).unlink()
    (blobs / sha(manifest_bytes).removeprefix("sha256:")).write_bytes(manifest_bytes)
    old_image = entry["digest"]
    entry["digest"], entry["size"] = sha(manifest_bytes), len(manifest_bytes)
    (source / "index.json").write_bytes(encode(index))
    profile = decode((ROOT / "fixtures/profiles/minimal-arm64.json").read_bytes())
    for module in profile["modules"]:
        for artifact in module["artifacts"]:
            if artifact["digest"] == old_image:
                artifact["digest"], artifact["size"] = entry["digest"], entry["size"]
    payload = {key: value for key, value in profile.items() if key != "profileDigest"}
    profile["profileDigest"] = sha(encode(payload))
    profile_path = root / "large-profile.json"
    profile_path.write_bytes(encode(profile))
    return source, profile_path, old_image


def large_release(root: Path, layer_count: int = LAYER_COUNT, layer_bytes: int = MAX_BLOB_BYTES, *, tail_bytes: int = 0, database_bytes: int | None = None) -> tuple[Path, dict[str, Path], Path]:
    """Build, scan, sign and promote the large layout with the repository's own flow and fixture policies; returns the
    released folder, its evidence map and the tenant's own trust set (which holds this release's keys). With
    database_bytes, the vulnerability database is the fixture's padded to exactly that size (padded_database), and
    a policy of its own pins it; the repository's policy and database files are not changed."""
    source, profile, old_image = large_source(root, layer_count, layer_bytes, tail_bytes)
    vulnerability_policy, vulnerability_db = ROOT / "policies/vulnerability-policy.json", SUPPLY / "vulnerability-db.json"
    if database_bytes is not None:
        database = padded_database(database_bytes)
        policy = {**decode(vulnerability_policy.read_bytes()), "databaseDigest": database["databaseDigest"]}
        vulnerability_policy, vulnerability_db = root / "vulnerability-policy.json", root / "vulnerability-db.json"
        vulnerability_policy.write_bytes(encode(policy))
        vulnerability_db.write_bytes(encode(database))
    bundle = root / "bundle"
    build_bundle(resolve_profile(profile, source), source, bundle)
    lock_digest = sha((bundle / "bundle.lock.json").read_bytes())
    image = decode((bundle / "bundle.lock.json").read_bytes())
    new_image = next(item["digest"] for item in image["components"] if item["kind"] == "image")
    inventory = decode((SUPPLY / "component-inventory.json").read_bytes())
    inventory["bundleLockDigest"] = lock_digest
    for component in inventory["components"]:
        if component["artifactDigest"] == old_image:
            component["artifactDigest"] = new_image
            component["custodyEvidence"]["sourceCommit"] = new_image
            component["source"] = component["source"].replace(old_image, new_image)
    custody = {**decode((SUPPLY / "model-custody.json").read_bytes()), "bundleLockDigest": lock_digest}
    inventory_path, custody_path = root / "inventory.json", root / "model-custody.json"
    write(inventory_path, inventory)
    write(custody_path, custody)
    publish_evidence(build_evidence(bundle / "bundle.lock.json", inventory_path, ROOT / "policies/license-policy.json", vulnerability_policy, vulnerability_db, SUPPLY / "dispositions.json", custody_path), bundle / "supply-chain.evidence.json")
    approval_id, approval_private, approval_public = keypair(root, "approval")
    release_id, release_private, release_public = keypair(root, "release")
    trust = trust_document([trust_key(approval_id, approval_public, ["RELEASE_APPROVAL"]), trust_key(release_id, release_public, ["BUNDLE_RELEASE"])])
    write(root / "trust.json", trust)
    approval_payload = {
        "approvalKeyId": approval_id,
        "authority": "release-board",
        "authorizedReleaseKeyIds": [release_id],
        "bundleLockDigest": lock_digest,
        "evidenceDigest": sha((bundle / "supply-chain.evidence.json").read_bytes()),
        "notAfter": "2026-10-01T00:00:00Z",
        "notBefore": "2026-09-01T00:00:00Z",
        "organizationId": "org-white-goods",
        "profileId": image["profileId"],
        "schemaVersion": "harness.planeon.ai/release-approval/v1alpha1",
        "trustBundleDigest": trust["trustBundleDigest"],
    }
    write(root / "approval.json", {**approval_payload, "approvalDigest": sha(encode(approval_payload))})
    signing.sign_blob(root / "approval.json", approval_private, root / "approval.sigstore.json")
    keys = {approval_id: approval_public, release_id: release_public}
    record = signing.sign_candidate(bundle, root / "approval.json", root / "approval.sigstore.json", root / "trust.json", keys, release_id, release_private, root / "signed", NOW, minimum_sequence=1)
    tenant = tenant_set(root / "tenant-trust", trust, keys)
    releases = root / "releases"
    releases.mkdir()
    promote(bundle, root / "signed", releases, NOW, tenant_trust=tenant)
    released = releases / record["releaseDigest"].removeprefix("sha256:")
    evidence = {
        "license-policy.json": ROOT / "policies/license-policy.json",
        "vulnerability-policy.json": vulnerability_policy,
        "vulnerability-db.json": vulnerability_db,
        "dispositions.json": SUPPLY / "dispositions.json",
        "model-custody.json": custody_path,
    }
    loaded, _, _ = load_inventory(released / "bundle/bundle.lock.json", inventory_path)
    sboms = root / "sbom"
    sboms.mkdir()
    for component in loaded["components"]:
        data = generate_spdx_bytes(component)
        path = sboms / f"{sha(data).removeprefix('sha256:')}.spdx.json"
        path.write_bytes(data)
        evidence[f"sbom/{path.name}"] = path
    return released, evidence, tenant


def padded_database(target_bytes: int) -> dict[str, Any]:
    """The fixture's vulnerability database with padding advisories for packages in no inventory (they match no
    component, so they add no finding), encoding to exactly target_bytes; the last advisory's id carries the odd bytes."""
    base = decode((SUPPLY / "vulnerability-db.json").read_bytes())

    def build(count: int, extra: int) -> dict[str, Any]:
        padding = [
            {"descriptionDigest": "sha256:" + "0" * 64, "id": f"PAD-{number:06d}" + ("x" * extra if number == count else ""), "purl": f"pkg:generic/pad-{number:06d}", "severity": "LOW", "version": "0.0.0"}
            for number in range(count + 1)
        ]
        payload = {key: value for key, value in base.items() if key != "databaseDigest"}
        payload["advisories"] = base["advisories"] + padding
        return {**payload, "databaseDigest": sha(encode(payload))}

    smallest = len(encode(build(0, 0)))
    step = len(encode(build(1, 0))) - smallest
    count = (target_bytes - smallest) // step
    database = build(count, 0)
    database = build(count, target_bytes - len(encode(database)))
    if len(encode(database)) != target_bytes:
        raise AssertionError(f"padded database is {len(encode(database))} bytes, not {target_bytes}")
    return database


def _layout_bytes(oci: Path) -> int:
    return sum(path.stat().st_size for path in oci.rglob("*") if path.is_file())


def boundary_tail(root: Path) -> int:
    """The size of a last layer that puts a built bundle's OCI layout at exactly its cap (trial builds, no signing)."""
    tail = MAX_LAYOUT_BYTES - BOUNDARY_LAYERS * MAX_BLOB_BYTES - 8192
    for attempt in range(3):
        trial = root / f"layout-trial-{attempt}"
        trial.mkdir(parents=True)
        source, profile, _ = large_source(trial, BOUNDARY_LAYERS, MAX_BLOB_BYTES, tail)
        build_bundle(resolve_profile(profile, source), source, trial / "bundle")
        total = _layout_bytes(trial / "bundle/oci")
        if total == MAX_LAYOUT_BYTES:
            return tail
        tail += MAX_LAYOUT_BYTES - total
        if not 0 < tail <= MAX_BLOB_BYTES:
            break
    raise AssertionError("the OCI layout does not reach its cap")


def measured_total(released: Path, evidence: dict[str, Path], scratch: Path) -> int:
    """The bytes an export of the release counts against the total limit: every member, transfer-manifest.json
    included, read back from the archive's own manifest. The limit is raised for this export only, to a value of the
    same digit count, so the manifest (which records the limit) keeps its length."""
    archive = scratch / "measure.tar"
    with mock.patch.object(airgap, "MAX_TOTAL_BYTES", airgap.MAX_ARCHIVE_BYTES):
        export_archive(released, evidence, archive, NOW)
    with tarfile.open(archive, "r:") as members:
        manifest = members.extractfile("transfer-manifest.json").read()
    archive.unlink()
    return sum(entry["size"] for entry in decode(manifest)["entries"]) + len(manifest)


def boundary_releases(root: Path, totals: Sequence[int]) -> dict[int, tuple[Path, dict[str, Path], Path]]:
    """Real signed releases whose export counts exactly each requested total. The OCI layout sits at its cap and the
    padded vulnerability database closes the rest. A first release measures every other member: the database's size
    reaches them only through fixed-length digests, and its own size keeps seven digits. Each release is measured
    again; one that misses (a signature of another length) is rebuilt at most twice more, and then this fails."""
    root.mkdir(parents=True)
    tail = boundary_tail(root)
    guess = airgap.MAX_TOTAL_BYTES - MAX_LAYOUT_BYTES - 65536
    first = root / "measure"
    first.mkdir()
    released, evidence, _ = large_release(first, BOUNDARY_LAYERS, MAX_BLOB_BYTES, tail_bytes=tail, database_bytes=guess)
    others = measured_total(released, evidence, first) - guess
    result: dict[int, tuple[Path, dict[str, Path], Path]] = {}
    for total in totals:
        size = total - others
        if not 1_000_000 <= size <= airgap.MAX_FILE_BYTES:
            raise AssertionError(f"database size {size} for a total of {total} is outside 1,000,000..{airgap.MAX_FILE_BYTES}")
        for attempt in range(3):
            where = root / f"total-{total}-{attempt}"
            where.mkdir()
            built = large_release(where, BOUNDARY_LAYERS, MAX_BLOB_BYTES, tail_bytes=tail, database_bytes=size)
            if measured_total(built[0], built[1], where) == total:
                result[total] = built
                break
        else:
            raise AssertionError(f"no release reached a total of {total}")
    return result
