from __future__ import annotations

import json
import shutil
from pathlib import Path

from planeon_distribution import signing
from planeon_distribution.builder import build_bundle
from planeon_distribution.canonical import decode, encode
from planeon_distribution.oci import MAX_FILE_BYTES as MAX_BLOB_BYTES
from planeon_distribution.promotion import promote
from planeon_distribution.resolver import resolve_profile
from planeon_distribution.sbom import build_evidence, generate_spdx_bytes, load_inventory, publish_evidence
from planeon_distribution.signing import sign_candidate
from tests.signing.helpers import NOW, ROOT, SUPPLY, keypair, prepare, sha, tenant_set, trust_document, trust_key, write

LAYER_COUNT = 5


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


def large_source(root: Path, layer_count: int = LAYER_COUNT, layer_bytes: int = MAX_BLOB_BYTES) -> tuple[Path, Path, str]:
    """The fixture layout with extra layers (by default five of 1 MiB: a valid release whose transfer archive exceeds
    4 MiB); layer_bytes sets each extra layer's exact size."""
    source = root / "large-layout"
    shutil.copytree(ROOT / "fixtures/oci-layout", source, copy_function=shutil.copyfile)
    blobs = source / "blobs/sha256"
    index = decode((source / "index.json").read_bytes())
    entry = index["manifests"][0]
    old_manifest = entry["digest"].removeprefix("sha256:")
    manifest = decode((blobs / old_manifest).read_bytes())
    for number in range(layer_count):
        data = f"planeon-large-layer-{number}\n".encode().ljust(layer_bytes, b"\0")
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


def large_release(root: Path, layer_count: int = LAYER_COUNT, layer_bytes: int = MAX_BLOB_BYTES) -> tuple[Path, dict[str, Path], Path]:
    """Build, scan, sign and promote the large layout with the repository's own flow and fixture policies; returns the
    released folder, its evidence map and the tenant's own trust set (which holds this release's keys)."""
    source, profile, old_image = large_source(root, layer_count, layer_bytes)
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
    publish_evidence(build_evidence(bundle / "bundle.lock.json", inventory_path, ROOT / "policies/license-policy.json", ROOT / "policies/vulnerability-policy.json", SUPPLY / "vulnerability-db.json", SUPPLY / "dispositions.json", custody_path), bundle / "supply-chain.evidence.json")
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
        "vulnerability-policy.json": ROOT / "policies/vulnerability-policy.json",
        "vulnerability-db.json": SUPPLY / "vulnerability-db.json",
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
