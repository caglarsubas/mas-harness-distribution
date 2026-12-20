# Key-revocation drill (DIST-005A, DIST-005B)

A revocation is an entry `{effectiveAt, keyId, reasonDigest}` in a new trust bundle whose `sequence` is higher
than the one it replaces. A revoked key is refused at or after `effectiveAt`, whatever its `ACTIVE` or
`RETIRING` state. In the tenant's own trust set (DIST-005B) a revocation counts whatever its `effectiveAt`.

## What the campaign drills

| Case | Situation | Refusal |
|---|---|---|
| `sign-revoked-release-key` | The release key is revoked in the trust set the approval names. | `TRUST_KEY_REVOKED` |
| `sign-revoked-approval-key` | The approval key is revoked. | `TRUST_KEY_REVOKED` |
| `sign-revocation-stripped` | The approval was issued under a trust set that revokes the release key; an attacker strips the revocation and recomputes the trust digest. | `RELEASE_APPROVAL_TRUST_MISMATCH` |
| `export-release-trust-revoked` | A released bundle's own trust set is replaced by one that revokes its signing key, effective at the release's `verificationTime`. | `TRUST_KEY_REVOKED` |
| `import-resealed-trust-revoked` | The same replacement on the transfer medium, with resealed checksums, effective at the release's `verificationTime`. | `TRUST_KEY_REVOKED` |

`make revocation-reach` drills the tenant's set (below). Trust-sequence rollback, validity windows and role widening
are covered by `make rotation-test`.

## Drill procedure

1. Issue the new trust bundle offline with the revocation and `sequence` + 1; record its digest and its `sequence`
   in the signing organization's own record, kept apart from the `--trust` file.
2. Re-issue the release approval under the new trust digest; when signing under the new trust set, an approval bound
   to the old trust set is refused.
3. Send the new set's public keys and revocations to each customer's custodian (procedure below).
4. Run `make supply-chain-security`, `make rotation-test` and `make revocation-reach`; all must pass.
5. Revoke faulty candidates and releases, and sign good releases again with a new key. No earlier trust set is ever
   restored: a sequence never goes back (docs/key-rotation.md).

## What is refused (F-005A-1)

Import, `harness-bundlectl verify signed-release` and promotion first check a release against the trust set embedded
in it, as before. That proves only that the release agrees with the keys it carries. Each then checks the same values,
without reading the release again, against the tenant's own current trust set, given as `--tenant-trust` (import and
verify) or `tenant_trust` (promotion, where it is the promoting organization's current set). They refuse:

| Situation | Refusal |
|---|---|
| The release's signing key or its approval key is not in the tenant's set. | `TRUST_KEY_NOT_IN_TENANT_SET` |
| A keyId held in both sets has another `publicKeyDigest`, whether the release used that key or not. | `TRUST_KEY_TENANT_DIGEST_MISMATCH` |
| The tenant's record of a used key lacks the role it was used in, or does not cover the release's `verificationTime`. | `TRUST_KEY_OR_ROLE_NOT_ADMITTED`, `TRUST_KEY_OUTSIDE_VALIDITY` |
| The tenant's set revokes either key, whatever `effectiveAt` and the release's `verificationTime`. | `TRUST_KEY_REVOKED_BY_TENANT` |
| The embedded set's `sequence` is above the tenant's. | `TRUST_SEQUENCE_AHEAD` |
| Verify command and promotion only (import has no such check): the tenant set's path lies inside the release folder (or, at promotion, the bundle folder). | `TRUST_SET_INSIDE_RELEASE` |

The signer chooses `verificationTime`, so no date can prove that a signature is older than a revocation. The price:
older good releases signed or approved with a revoked key cannot be imported, verified by the command or promoted
until we sign them again with a new key. Releases already imported are not touched. A rotation alone strands no older
release, as long as the old key's record stays in the tenant's set as `RETIRING`.

The verify command takes a required `--tenant-trust`: `harness-bundlectl verify signed-release DIRECTORY
VERIFICATION_TIME --tenant-trust TRUST_BUNDLE_JSON`. Without it the command exits 2 before it reads any file.

Our own signer: `harness-bundlectl sign` takes a required `--minimum-sequence`, the current `sequence` of our own
trust set, read from the record of step 1 and never from the `--trust` file, or it checks nothing. A trust set below
it is refused (`TRUST_SEQUENCE_INVALID`). The signer also refuses a `verification_time` earlier than the latest
`effectiveAt` in the trust set it is given (`TRUST_VERIFICATION_TIME_BEFORE_REVOCATION`). A new set is published when
its revocation takes effect, never earlier, or it blocks all signing until then.

Residual, not closed: a stolen key that nobody has revoked yet, used with a freely chosen time after the latest
revocation. This floor binds our own signer only; a thief is stopped by the tenant's revocation check.

## The custodian's procedure

1. Our public keys come from the key ceremony and reach the customer apart from any release, never inside one.
2. The customer's named custodian builds and installs the customer's own trust set from them. The custodian is not
   the person who imports.
3. Each new set's `sequence` is higher than the custodian's last one, and never below the `sequence` of our own trust
   set whose keys and revocations it has taken in.
4. Take in each new set of ours before the first release signed under it, even when it only adds a key; otherwise
   that release is refused (`TRUST_SEQUENCE_AHEAD`). Because the custodian may raise the number for reasons of their
   own, this check can miss such a release: it is a reminder, not a proof.
5. One key has one role and one id. The published trust schema does not say so, so a set that passes the schema can
   still be refused (`TRUST_ROLE_INVALID`, `TRUST_KEY_DUPLICATE_OR_INVALID`).
6. A revoked key counts whatever the date: keep the revocation and ask us to sign older good releases again.
7. Keep the old key's record as `RETIRING` after a rotation; removing it refuses every release that key signed.

Residual risks the code cannot close, kept by this procedure:

- A set copied out of a release to another place passes every check, because it may rightly hold the same keys; only
  a path inside the release folder is refused. The set must come from the custodian, never from a release or its
  transfer.
- Nothing remembers the last set used, so a set older than the tenant's current one is not detected.
- Nothing signs the set: whoever can write it decides whom the customer trusts. Who signs a revocation manifest is
  not recorded.

Merging DIST-005B does not lift the interim rule: no release from outside is accepted on a signature check alone,
and its archive digest comes from a trusted source by a separate route.
