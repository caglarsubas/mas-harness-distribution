# Offline release ceremony

`DIST-003` separates release approval from bundle signing. A role-scoped
`RELEASE_APPROVAL` key signs a canonical approval that binds the exact unsigned
bundle lock, SCANNED supply-chain evidence, organization, profile, validity
window, trust bundle, and permitted `BUNDLE_RELEASE` keys. The selected release
key then signs every component attestation and the root release manifest.

The implementation invokes the exact root-installed Cosign 3.1.1 binary by
absolute path and digest. It disables network signing configuration and public
transparency-log upload. Verification is explicitly local-key/offline; therefore
it does not claim public-log inclusion. Public trust keys and Cosign bundles may
enter a release, but private keys remain in the external offline ceremony.
Before Cosign starts, every signature bundle must be a Sigstore bundle v0.3
of at most 4 KiB with exactly the members of a key-made signature (media
type, public-key hint, SHA2_256 message digest of the payload, strict base64
signature). Anything else is refused as `SIGNATURE_BUNDLE_FORMAT_INVALID`. The payload,
key and bundle are each read once and Cosign is given private copies of
those checked bytes, removed on every way out.

Successful signing creates a private sibling, immediately verifies the complete
signature chain, writes a self-digested `SIGNED` record, and performs one
no-overwrite atomic rename. Signing takes a required `minimum_sequence`
(`--minimum-sequence`), the current sequence of our own trust set kept apart
from the trust file. Promotion takes a required `tenant_trust`, the
promoting organization's current trust set kept outside the signed
directory, re-verifies after copying, checks the copy against that set, emits a
self-digested `RELEASED` record, and atomically publishes under the immutable
release digest. Neither state is deployment, runtime, assurance, or tenant
acceptance evidence.
