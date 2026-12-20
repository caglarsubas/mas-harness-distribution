# Physical air-gap transfer

`DIST-AIR-001` exports one already immutable `RELEASED` directory and an exact
evidence-source map into a deterministic uncompressed POSIX ustar archive. The
archive contains the OCI layout, lock, signed release chain, public trust,
component SPDX documents, license and vulnerability policies, pinned advisory
snapshot, dispositions, and model custody manifest. Private material is denied.
Export refuses an archive whose files and `transfer-manifest.json` together
exceed the 12 MiB total (`ARCHIVE_LIMIT_EXCEEDED`), the same total import
counts.

The SHA-256 returned by export travels through a separate custody channel.
Import verifies that digest before parsing and then applies fixed entry, byte,
file, path, depth, type, metadata, and expansion bounds. It never calls generic
archive extraction: every regular file is read, checked against the canonical
transfer manifest, and created exclusively below a private destination. Full
release signatures, trust/revocation, supply-chain evidence, SPDX coverage,
model custody, and OCI closure are revalidated before atomic publication as
`VERIFIED_IMPORT`.

Import takes a required `tenant_trust` (`--tenant-trust`): the tenant's own
current `trust-bundle.json`, its `public-keys/` beside it, installed by the
tenant's custodian (docs/runbooks/key-revocation-drill.md, the custodian's
procedure). After the release passes against the trust set it carries, the
same values are checked against the tenant's set, without reading the
release again: a signing or approval key absent from it
(`TRUST_KEY_NOT_IN_TENANT_SET`), a shared keyId with another key
(`TRUST_KEY_TENANT_DIGEST_MISMATCH`), a key the tenant revokes, whatever the
dates (`TRUST_KEY_REVOKED_BY_TENANT`), and an embedded set ahead of the
tenant's (`TRUST_SEQUENCE_AHEAD`) are refused, as are a wrong role or
validity in the tenant's record. Every signature bundle must be a Sigstore
bundle v0.3 made with a key, at most 4 KiB, before Cosign starts
(`SIGNATURE_BUNDLE_FORMAT_INVALID`). Residual risks: a set copied out of a
release to another place passes; an older set than the tenant's current one
is not detected; nothing signs the set, so whoever can write it decides whom
the customer trusts.

Relocation copies only verified OCI bytes to a local digest-addressed target,
revalidates both trees, and emits a receipt proving the source and destination
OCI tree digests are identical. It does not log into, pull from, or push to a
registry and does not assert deployment, runtime, assurance, or tenant
acceptance.
