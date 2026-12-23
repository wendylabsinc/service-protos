# reqsig conformance vectors (W2 — cert-bound request-signature proof)

Cross-implementation test vectors for the Wendy per-request signature format
(`reqsig`): JWS Compact Serialization over an RFC 8785 JCS descriptor, with the
signer's leaf certificate in the `x5c` header. Producer of record is pki-core's
`internal/reqsig`; these let a second implementation (e.g. wendy-auth's Swift
verifier) confirm it agrees **byte-for-byte**.

`signed-request-vectors-v1.json` covers the body envelope that operator-signed
RPCs use. `device-signed-request-vectors-v1.json` covers the same envelope
signed by a device (the device-signer profile below, WDY-3958).
`reqsig-vectors-v1.json` covers the JWS in its original header-carried form,
which servers refuse once WDY-3458 lands.

## SignedRequest envelope (WDY-3458)

Operator-signed RPCs carry their signature in the request body. The RPCs are the
ones marked `option (wendy.signed_request) = true` (`wendy/options.proto`); that
option is the only list. Device-signed RPCs (`RegisterDeviceEncryptionKey`,
`AckHead`) take the same envelope, signed with the device leaf, which must be
the mTLS peer; they are marked `option (wendy.device_signed_request) = true`
instead (WDY-3926) and never go to the operator verifier. Their input is `wendycloud.v2.SignedRequest`
(`wendycloud/v2/signed_request.proto`). Headers carry only the bearer token and
the DPoP proof. Client-streaming and bidirectional RPCs are not signed. A
server-streaming RPC still takes a single request message, so it can be signed;
`PKIAdminService.ListAuditLog` is.
Responses are unchanged.

| field | content |
|---|---|
| `payload` | the serialized request message. These exact bytes are what gets signed. |
| `payload_type` | fully-qualified request message name. Must equal the one named in the RPC's `Signed; payload_type "…"` comment. |
| `signature` | compact JWS (ASCII bytes), see below |
| `pki_management_request` | pki-core tier-3 operations only: the operator's `management-request+jws`, relayed verbatim as the fabric `Envelope.signed_artifact` |
| `channel`, `mcp_client_id`, `relay_session_id` | MCP channel marker and its audit fields (`docs/relay-mcp.md`). Not signed and not part of verification; vectors leave them unset. |

### JWS

- JWS Compact Serialization: three non-empty segments in canonical unpadded
  base64url. The signing input is the exact received `header.payload` bytes.
- Protected header: `alg` (`ML-DSA-65`, `ML-DSA-87`, `ES256`, `ES384`, `EdDSA`;
  never `none`; must match the leaf key) and exactly one signer reference.
  `crit` is rejected.
  - `x5c`: one entry, the operator **leaf**, standard-base64 DER.
  - `kid` (WDY-3463): `base64url(SHA-256(leaf DER))`, unpadded, 43 characters:
    the RFC 7515 `x5t#S256` value of the leaf. Saves the leaf's size on every
    call.
  - Both or neither is rejected.
- `OperatorSessionService.RegisterOperatorLeaf` (signed with `x5c`) checks the
  leaf once at session start and returns its `kid`. It is optional: the broker
  resolves any `kid` through pki-core on a cache miss.

### Claims (JCS, RFC 8785)

| claim | rule |
|---|---|
| `operation` | fully-qualified method, e.g. `wendycloud.v2.AssetService/CreateAsset`. Must equal the called method. |
| `target` | `{tenant, ca?, resource}`. `tenant` = the signer's pki tenant UUID. `resource` follows Cloud's per-method signing rules; the ones pinned here are the resource sections below. |
| `body_sha256` | `base64url(SHA-256(payload))`, unpadded, computed over the `payload` bytes exactly as carried. Never re-serialize them. |
| `nonce` | fresh and unpredictable, at most 256 bytes, single use per audience across all replicas. A request that fails any other check does not consume it. The server keeps it until the request can no longer be accepted: `min(iat + 60 s, expiry + 60 s)`. |
| `iat` / `expiry` | Unix seconds. `iat` within ±60 s of the server clock. `expiry` passes until 60 s after it (the signer's clock may be 60 s off): expired when `now >= expiry + 60 s`. |
| `aud` | the verifier's audience (cloud broker default `https://cloud.wendy.sh/broker`) |
| `correlation_id` | 1–64 bytes of `[A-Za-z0-9._-]`. Minted once at the origin, normally a lower-case UUID. The server adopts this value, and an `x-correlation-id` header that differs from it rejects the request. It propagates unchanged to fabric envelopes and audit. |

There is no `jti` claim; `nonce` serves that purpose. `pki_management_request`
carries its own `jti`, which pki-core enforces as single use, so every retry
needs a fresh nonce and a fresh management request.

`iat`/`expiry` bound the call to cloud only. A device applying a
postbox-relayed request (`PostboxEntry.request_jws`) checks neither `expiry`
nor the ±60 s `iat` window: the payload's own validity (`valid_until`, or
`DeviceAssignment.expires_at`) governs it there
(`conformance/postbox-entry/README.md`, WDY-4015).

### Verification (one generic gate, before the handler)

1. Parse the JWS and check the size cap, `alg` and the absence of `crit`.
2. Get pki-core's verdict on the leaf (fail closed):
   `ValidateOperatorCertificate` with `certificate = x5c[0]`, or with
   `leaf_sha256 = kid`, which also returns the leaf DER. Check `alg` against the
   leaf key family, then verify the signature. The broker may cache a valid
   verdict by `kid`, for minutes and never past `not_after`. It drops every
   cached leaf whose serial matches the `x509_serial` of a pki-core x509
   `credential-change` SET (`conformance/set/README.md`). The serial is enough,
   so the SET carries no `kid`. The per-call authority checks still run.
3. Check the principal kind and the tenant (principal = `target.tenant` = the
   organization's tenant = the token's tenant).
4. Check `operation`, `aud`, `iat`/`expiry`, `body_sha256` and `correlation_id`.
5. Check `payload_type` against the method, then decode `payload` as that
   message.
6. Claim the nonce last, then call the handler with the decoded message.
7. For tier-3 methods, `pki_management_request` is required, and its `x5c` leaf
   must be byte-equal to the `signature` leaf (the resolved one, for `kid`). Cloud does not verify its
   signature; it relays it byte for byte and pki-core verifies it.

Every rejection is one generic `PERMISSION_DENIED`, and the reason is only
logged. That includes an unknown, revoked or expired `kid`. The one exception
is a `kid` whose leaf the broker does not hold (cloud keeps the leaf it
received with `x5c` in its session cache keyed by `kid`; pki-core stores no
leaf DER and answers a `kid` with a verdict only, WDY-3647), or whose
operator leaf pki-core minted before it recorded the key algorithm (WDY-3648,
one operator leaf lifetime after that deploy): the broker answers
`FAILED_PRECONDITION` "leaf not stored; present the certificate". The client retries the call once, signed
with `x5c` (fresh nonce), and fails loudly if that is refused too. A method whose
input is `SignedRequest` is always verified, whether or not it carries an
option. Each consumer should test that the input is `SignedRequest` exactly
when the method carries one of the two options, and never both.

### What is signed, by whom, how the key is referenced

| artifact | signer | key reference | carried in |
|---|---|---|---|
| `SignedRequest.signature` | operator leaf | `x5c` or `kid`; `kid` → `FAILED_PRECONDITION` "leaf not stored" means retry once with `x5c`, then fail loudly | request body |
| `SignedRequest.signature` on `RegisterOperatorLeaf` and the postbox-relayed `DeploymentService.CreateDeployment` / `ControlContainer` / `AssignDevice` / `UnassignDevice` / `DetachDevice` (and the deprecated `ArtifactRegistryService.AssignDevice` / `UnassignDevice`), including each one in `DeleteAppRequest.device_removals` and `device_detachments`, which passes the full gate as an `UnassignDevice` or `DetachDevice` call (operation, resource, its own nonce claimed, iat/expiry at receipt) | operator leaf | `x5c` only; `kid` is refused (the postbox JWS is forwarded verbatim to devices in `PostboxEntry.request_jws`) | request body, then the postbox |
| `SignedRequest.signature` on `ArtifactRegistryService.SetSecret` (WDY-4374) | operator leaf | `x5c` only; `kid` is refused (the request is served back verbatim to other operator clients in `SignedSecretVersion.set_request`, which they verify) | request body, then `GetMyWraps` |
| `SignedRequest.signature` on the `wendy.device_signed_request` methods (`KeyDirectoryService.RegisterDeviceEncryptionKey`, `DevicePostboxService.AckHead`) | device leaf | `x5c` only, and it must be the mTLS peer | request body |
| `SignedRequest.pki_management_request` (tier-3) | the same operator leaf | `x5c`, byte-equal to the resolved signature leaf | request body |
| enrollment, over-duration request/approval/pickup JWS | operator leaf | its own format, verified by pki-core | a field of the signed payload |
| device-originated calls (`CreateNotificationV2`) | device | the devices-mTLS leaf; nothing signed per request | TLS. `x-wendy-device-{uri,certificate-serial,timestamp,signature}` are retired with no replacement (WDY-3464) |

No signature travels in a header. `x-wendy-request-signature` and
`x-wendy-pki-management-request` are retired too.

### Vectors: `signed-request-vectors-v1.json`

`{version, contract, generation, root_cert_der_b64, vectors[]}`. Each vector
gives `method`, `verify_at` (the clock to verify at), `expected_tenant`,
`expect`, and `signed_request_b64` (the serialized `SignedRequest`, which is
what a server receives). Producers and consumers must both pass all three:

| name | expect |
|---|---|
| `mldsa65-create-asset-valid` | valid. Also broken out: `payload_b64`, `claims`, `claims_jcs`, `jws_compact`, `leaf_cert_der_b64`. A producer given the same inputs and keys must reproduce `claims_jcs` and `payload_b64`. |
| `tampered-payload-invalid` | invalid: the signature verifies but `body_sha256` does not match |
| `payload-type-mismatch-invalid` | invalid: the signature verifies but `payload_type` is not the method's request message |

The file is fully deterministic. Its keys are ML-DSA-65 from
`hexseed = SHA-256(<seed label>)` (`openssl genpkey -pkeyopt hexseed:…`), and
the certificates and JWS were signed with OpenSSL `deterministic:1`. Rebuilding
from the labels in `generation` with OpenSSL ≥ 3.5 and `buf convert` reproduces
it byte for byte. **The labels are test private keys.** Real producers sign
hedged (randomized), and verifiers cannot tell the difference.

### Assignment resource

For `DeploymentService/AssignDevice` and the deprecated
`ArtifactRegistryService/AssignDevice`, `target.resource` is
`org/<organization_id>/deployment/<deployment_id>/device/<device_uuid>`.
UUIDs are lower-case. The device UUID comes from `DeviceAssignment.device`'s
SPIFFE URI. This is Cloud's existing
[assignment gate](https://github.com/wendylabsinc/cloud/blob/f00f3436a3f60773bfabb35ef8efe1c5dce2b1b8/swift/Sources/GRPCServices/DeviceStatements.swift#L978),
also documented in its former `RequestSigning.md`. The
`conformance/postbox-entry` vectors pin it and reject missing or mismatched
device/deployment components.

### LTE intent resource (WDY-4690)

For `LteModemService/SetLteIntent` (payload `LteModemIntent`) and
`LteModemService/RemoveLteIntent` (payload `LteModemRemoval`),
`target.resource` is
`org/<organization_id>/device/<device_uuid>/lte/<intent_id>`, built from the
payload: UUIDs lower-case, the device UUID from its `device` SPIFFE URI. The
operation names the method, so one resource serves both. Cloud refuses any
other resource at accept. The device rebuilds it from the payload and its own
identity, compares byte for byte and refuses a mismatch (`REJECTED_TARGET`);
it never trusts a resource it did not build. Vectors:
`conformance/lte` `resource_vectors`.

### SetSecret resource (WDY-4391)

For `ArtifactRegistryService/SetSecret`, `target.resource` is
`org/<organization_id>/app/<value.app_id>`, built from the payload
(`SetSecretRequest.organization_id` and `SetSecretRequest.value.app_id`).
`organization_id` is a canonical lower-case UUID. The app id is exact text, for
example `com.example.app`: never parsed as a UUID, never case-folded (a legacy
id may hold upper case). This is the convention of Cloud's
`DeploymentService/CreateAppRelease`; the `operation` tells the two apart.
`aud` is the broker audience configured for the environment the client calls
(Cloud's `REQUEST_SIGNATURE_AUDIENCE`), never a value Cloud serves with the
secret.

Cloud refuses any other resource or audience at accept. An operator client
checks both again on readback (`SignedSecretVersion`): it rebuilds the
resource, takes the audience from its own configuration, compares byte for
byte and refuses a mismatch. Stored requests keep their signed `aud`, so
changing an environment's audience makes its existing secret versions
unusable until they are set again. Vectors: `conformance/postbox-entry`
`secret_readback_vectors`.

`ArtifactRegistryService/RemoveSecret` uses the same resource,
`org/<organization_id>/app/<app_id>`, built from `RemoveSecretRequest`, with
the same id and audience rules at accept. It is not served back, so it has no
readback check.

## Device-signer profile (WDY-3958)

The methods marked `wendy.device_signed_request`
(`KeyDirectoryService.RegisterDeviceEncryptionKey`,
`DevicePostboxService.AckHead`) take the same `SignedRequest` and JWS as
above, signed by the calling device. The differences:

| rule | device-signed |
|---|---|
| algorithm | Fixed twice, never by the request or the header. (1) By the device's **tier**, which the server takes from its own device record (class C comes from the operator-signed os label at first enrollment): tier A/B = `ML-DSA-65`, tier C (wendy-lite) = `ES256`. An unknown or absent tier is refused. (2) By the **issuing CA** of the leaf, on the server and in every client check of a stored request: a leaf under the ML-DSA Device Identity CA signs `ML-DSA-65` only, a leaf under the P-256 Lite Device CA signs `ES256` only, and a tier C device must chain through the Lite Device CA. Any other combination is refused, including `ES256` from a tier A/B device that still holds a P-256 leaf under the Device Identity CA (its key moves to ML-DSA-65 at renewal, sem 2026-10-20 21:29; until then it cannot call these methods). No fallback (HARD rule 1). |
| signer reference | `x5c` only, exactly one entry: the device leaf. `kid` is refused. |
| leaf binding | `x5c[0]` must be byte-equal to the mTLS peer certificate of the same call. The chain is the one the mTLS handshake already validated (device leaf → Device Identity CA or its Lite sibling → tenant intermediate → platform root); it is not repeated in `x5c`. |
| `target` | `{tenant, resource}`: `tenant` = the tenant of the leaf's SPIFFE URI, `resource` = that SPIFFE URI (`spiffe://wendy.sh/tenant/<tenant>/device/<uuid>`). No `ca`. A request naming another device is refused. |
| `operation`, `aud`, `body_sha256`, `correlation_id` | as above. `aud` = the same broker audience. |
| `nonce`, `iat`, `expiry` | as above: `iat` within ±60 s, `expiry` passed until 60 s after it, nonce single use and claimed last. |
| principal check | the principal kind is `device`; the device's identity comes from the leaf, never from the payload. |

Every refusal is the same generic `PERMISSION_DENIED`. There is no
`FAILED_PRECONDITION` retry path (no `kid`).

Keys a device registers are later verified by operator clients as
`RecipientKey` (`wendycloud/v2/registry.proto`): the JWS against its `x5c` leaf,
that leaf through `chain_der` to the client's **pinned** platform root at the
JWS's signed `iat` (not the current time), the algorithm against the issuing CA
as above, the leaf identity against `principal` and its tenant against
`organization_id`, then `key_id = SHA-256(public_key)` recomputed locally. In
the vectors the issuing CA is told apart by its key (the Device Identity CA is
ML-DSA, its Lite sibling P-256).

### Vectors: `device-signed-request-vectors-v1.json`

`{version, contract, generation, root_cert_der_b64, device_ca_cert_der_b64, aud,
vectors[], recipient_key_vectors[], head_ack_read_vectors[], todo[]}`. A `vectors[]` entry gives
`method`, `verify_at`, `expected_tenant`, `device_tier` (the verifier's
recorded tier for the device), `mtls_peer_cert_der_b64`, `signed_request_b64`
and `expect`. Run them in file order with one nonce store:

| name | expect |
|---|---|
| `mldsa65-ack-head-valid` | valid. Broken out like the operator vector (`payload_b64`, `claims`, `claims_jcs`, `jws_compact`, `leaf_cert_der_b64`, `spiffe_san`). |
| `mldsa65-register-device-encryption-key-valid` | valid. Its `public_key` is the `hybrid_kem` key of `conformance/registry`. |
| `replayed-nonce-invalid` | invalid: byte-identical to the first vector, nonce already claimed |
| `es256-tier-ab-invalid` | invalid: tier A/B device signing `ES256` (signature and chain are valid) |
| `kid-instead-of-x5c-invalid` | invalid: `kid` header (it names the right leaf; the signature verifies) |
| `x5c-not-mtls-peer-invalid` | invalid: `x5c` is the real signer's leaf (device A, `7c1d…`) and the signature verifies with a fresh nonce, but the mTLS peer is device B (`3f8e…`) |
| `expired-invalid` | invalid: `verify_at` is 61 s after `expiry` (`iat` is then also outside ±60 s) |
| `expired-within-allowance-valid` | valid: `iat` = `expiry`, `verify_at` = `expiry` + 59 s, fresh nonce |
| `expired-at-allowance-edge-invalid` | invalid: `iat` = `expiry`, `verify_at` = `expiry` + 60 s: `iat` is still inside ±60 s, so only the `expiry` check fails |
| `target-not-signer-invalid` | invalid: `target.resource` names another device |

`recipient_key_vectors[]` give `organization_id`, `principal`,
`recipient_key_b64` (a serialized `RecipientKey`) and `expect`; the pinned root
is `root_cert_der_b64`, and the chain is checked at the registration's signed
`iat`:

| name | expect |
|---|---|
| `recipient-key-valid` | valid; `expected_key_id` |
| `recipient-key-chain-missing-invalid` | invalid: empty `chain_der` |
| `recipient-key-wrong-principal-invalid` | invalid: `principal` is not the leaf identity |
| `recipient-key-unpinned-root-invalid` | invalid: the served chain ends in a root other than the pinned one |
| `recipient-key-substituted-key-invalid` | invalid: `public_key` replaced after signing |
| `recipient-key-es256-under-device-ca-invalid` | invalid: an `ES256` registration whose P-256 leaf chains to the ML-DSA Device Identity CA (signature and chain are valid) |

`head_ack_read_vectors[]` cover the operator read of a device's last signed
ack (`PostboxAckService.GetLastHeadAck`, `wendycloud/v2/postbox.proto`): each
gives `organization_id`, `device` and `response_b64` (a serialized
`GetLastHeadAckResponse`), and optionally `last_seen` (`entry_id`,
`observed_at`, optionally `entry_hash_b64`: what the client already accepted
for this device).

### Head-ack read: client rule (WDY-4014)

The client refuses the response at the first failing step:

1. `ack` unset: never acked. The console shows "never acked", never "fresh".
2. `ack` verified exactly like a `RecipientKey` registration: `chain_der`
   non-empty; the `x5c` leaf chains through it to the **pinned** root at the
   signed `iat`; the issuing CA fixes the algorithm; the leaf's tenant equals
   `organization_id` and its SPIFFE URI equals `device`; payload_type
   `wendycloud.v2.PostboxHeadAck`; operation
   `wendycloud.v2.DevicePostboxService/AckHead`, `aud`, `body_sha256`.
3. Entry hash: the signed `PostboxHeadAck.entry_hash` is byte-equal to
   `acked_entry_hash` (the hash cloud holds at the signed `entry_id`). Absent is
   a refusal. `acked_entry_hash` and `postbox_head_entry_hash` are
   cloud-asserted: steps 3 and 4 catch cloud's own store disagreeing with what
   the device acked, and a third party substituting either side. They do not
   catch a lying cloud, which copies the signed hash. The signed `entry_hash`
   is the authority.
4. Head: `postbox_head_entry_id` is not below the signed `entry_id`; when equal,
   `postbox_head_entry_hash` is byte-equal to the signed `entry_hash`.
   Above it, both are display hints (how far the device is behind), like
   `received_at`.
5. Monotonicity, per device: neither the signed `entry_id` nor the signed
   `observed_at` is lower than the highest the client has accepted for that
   device. A lower value is a refusal, never a display. An equal `entry_id`
   with the kept signed `entry_hash` is the same ack served again; an equal
   `entry_id` with a different signed `entry_hash` is a refusal (equivocation:
   the device acked two different entries at one id, so the postbox forked).
   On success the client keeps the new `entry_id`, `entry_hash` and
   `observed_at`, persisted per device. A client that lost them is at first
   contact: an older ack then passes, and only the `observed_at` staleness
   alarm covers it.

The staleness alarm runs on the signed `observed_at` only. The `refusal` codes
below are vector labels for the failing check, not wire values; every refusal
reads the same to the user.

| name | expect (`refusal`) |
|---|---|
| `last-head-ack-valid` | valid; `expected_entry_id` 42, `expected_observed_at` |
| `substituted-entry-hash-invalid` | `entry_hash_mismatch`: `acked_entry_hash` differs from the signed hash |
| `head-hash-mismatch-invalid` | `head_hash_mismatch`: head id = acked id, head hash differs |
| `entry-id-regressed-invalid` | `entry_id_regressed`: `last_seen.entry_id` 43 > signed 42 |
| `observed-at-regressed-invalid` | `observed_at_regressed`: `last_seen.observed_at` newer than the signed one |
| `entry-hash-equivocation-invalid` | `entry_hash_equivocation`: `last_seen.entry_id` 42 = signed, `last_seen.entry_hash_b64` differs from the signed hash |
| `wrong-signer-invalid` | `wrong_signer`: device B's valid ack served for device A |
| `other-tenant-ca-invalid` | `wrong_tenant`: a valid ack of another tenant's device under that tenant's Device Identity CA (chains to the pinned root) |
| `chain-missing-invalid` | `chain_missing`: empty `chain_der` |
| `unpinned-root-invalid` | `unpinned_root`: leaf and chain under a root other than the pinned one |
| `leaf-expired-at-iat-invalid` | `leaf_expired_at_iat`: the leaf expired before the signed `iat` |
| `wrong-payload-type-invalid` | `wrong_payload_type`: the device's stored RegisterDeviceEncryptionKey request served as the ack |
| `body-digest-mismatch-invalid` | `body_digest_mismatch`: payload replaced (entry 43) under the JWS over entry 42 |
| `es256-under-device-ca-invalid` | `algorithm_not_issuer`: `ES256` ack by a P-256 leaf under the ML-DSA Device Identity CA |
| `never-acked-invalid` | `never_acked`: empty response |
| `head-below-ack-invalid` | `head_below_ack`: `postbox_head_entry_id` 41 < signed 42 |

The other-tenant vector refuses on the leaf's tenant. A leaf naming tenant T
under tenant T′'s CA waits on the same todo as
`recipient-key-foreign-tenant-ca-invalid`.

`todo[]` lists the vectors that wait on a ruling (a tier C valid vector, a
foreign-tenant-CA vector).

Generation: `go run conformance/registry/generate.go conformance` (Go 1.27,
standard library). ML-DSA keys come from `SHA-256(<label>)` and the ML-DSA
certificates and signatures are deterministic; ES256 and HPKE are randomized, so
verify those bytes and do not regenerate to match. **The labels are test private
keys.** `go run conformance/registry/verify.go conformance` checks every vector
against its `expect`.

## v1 vectors: header-carried descriptor (pki-core producer)

Contract: pki-core `docs/integration/cloud-request-signing.md` (v1 descriptor
schema) + `docs/reference/request-signing.md` (envelope/algorithms).

**Provenance:** generated from pki-core `main` commit `2cd507f` (PR #45) with
`go1.27rc2`, via `internal/reqsig/conformance_vectors_test.go`. Signatures are a
fresh snapshot per generation (ECDSA/ML-DSA are randomized) — verify these
bytes, don't regenerate to match.

### File

`reqsig-vectors-v1.json` — `{version, go_toolchain, notes, algorithms, vectors[]}`.

Each `vectors[]` entry has `name`, `kind`, `expect`, and kind-specific fields:

- **`kind: "cert_bound"`** — a full JWS proof.
  - `jws_compact` — the envelope to verify (`b64url(header).b64url(payload).b64url(sig)`).
  - `leaf_cert_der_b64` / `root_cert_der_b64` — standard-base64 DER. The `x5c`
    header carries the leaf, leaf-first; anchor the chain to the root and require
    `ExpectedTenant == tenant_uuid`.
  - `descriptor` — the v1 request descriptor (informational; the JWS payload is
    its JCS form).
  - `canonical_jcs_hex` — the exact JCS bytes = the JWS payload. Verify your JCS
    of `descriptor` reproduces these.
  - `body_b64` — preimage of `descriptor.body_sha256`; confirm
    `base64url(SHA-256(body_b64)) == descriptor.body_sha256`.
  - `expect: "valid"` must verify; `expect: "invalid"` must be rejected
    (`invalid_reason` says why).
- **`kind: "canonicalization"`** — JCS only: `canonical_jcs_utf8` /
  `canonical_jcs_hex` are the required RFC 8785 output for the described input.

### Coverage (v1)

| name | what it pins |
|---|---|
| `es256-cert-bound-valid` | ES256 (`r‖s`, not DER), full CertChain anchoring |
| `mldsa65-cert-bound-valid` | ML-DSA-65 (RFC 9964, pure/empty-context), incl. a sample ML-DSA-65 leaf SPKI |
| `tampered-payload-invalid` | signature must not verify over a swapped payload |
| `jcs-edge-key-ordering-nonascii-int` | JCS key sorting, bare integers, raw-UTF-8 non-ASCII value, nested/`null`/`bool` |

### Notes / limitations

- **Signatures are a fresh snapshot per generation run** (ECDSA and ML-DSA are
  randomized). Verify these bytes; do not regenerate to match. The
  `canonical_jcs_hex` values are the deterministic anchor.
- **ML-DSA-65 cert-bound anchoring requires Go 1.27+** on the pki-core side
  (stdlib `crypto/x509` ML-DSA support). Generated with `go1.27rc2`.
- `x5c` is standard-base64 DER, leaf-first. `typ` is ignored; a **populated
  `crit`** header is rejected.
- Freshness/replay (`nonce`/`iat`/`expiry`) is each side's own concern — not
  covered here.

### Regenerating

From the pki-core repo (needs Go 1.27+):

```
REQSIG_VECTORS_OUT=<this-dir>/reqsig-vectors-v1.json \
  go test ./internal/reqsig/ -run TestConformanceVectors
```
