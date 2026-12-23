# Postbox entry: operator CA and instruction validity (WDY-4015 items 1, 3)

How a device resolves the CA behind an operator-signed postbox entry, and how
long an entry stays valid. Rulings: sem 2026-10-23 22:27 (both), corrected
22:30 (operator CA). `PostboxEntry` is unchanged.

## Operator CA on request (item 1)

An entry's `request_jws` carries only the operator leaf in `x5c`. The leaf is
issued by the tenant's Operator Authority CA, a sibling of the Device Identity
CA under the tenant CA. The device holds the tenant CA from enrollment but not
necessarily the Operator CA. Nothing is attached to the entry (a chain is too
heavy for Lite devices).

1. The device asks `DevicePostboxService.GetOrgCAs` (`wendycloud/v2/postbox.proto`)
   with `issuer` = the leaf's DER issuer Name, or empty for every CA its tenant
   CA has issued. pki-core's ML-DSA leaves carry no authority key identifier
   (`buildManualLeafExts`, pki-core `e5db2982`), so the name is the lookup key.
2. The answer is cloud-asserted. The device caches a returned certificate only
   if it is a CA (`not_a_ca`) issued directly by the tenant CA it already
   holds and valid now (`not_under_org_ca`). A refused certificate is not
   cached.
3. The device then chains the leaf through the cached CA to its tenant CA at
   the entry's signed `iat`, as before.
4. A non-empty `issuer` that matches no CA is `NOT_FOUND`. An entry whose
   issuer the device cannot resolve is **held, not consumed**: not applied,
   not acked, not refused, and the high-water mark does not pass it. The
   device asks again on its next pull. Cloud can stall a device this way, but
   it can withhold the entry anyway.

Ways A (pki-core: a device with a valid cert fetches its org's CAs, WDY-4016)
and B (cloud sends the org CAs at enrollment and on rotation, WDY-4017) fill
the same cache.

## Instruction validity (item 3)

Devices can be offline for weeks, so the 30 s request-signing `expiry` cannot
be an instruction's lifetime. Each postbox-relayed request carries its own
validity, set by the signing operator client inside the signed payload:

| request | field |
|---|---|
| `DeploymentService.CreateDeployment` | `CreateDeploymentRequest.valid_until` (8) |
| `DeploymentService.ControlContainer` | `ControlContainerRequest.valid_until` (5) |
| `DeploymentService.AssignDevice`, and the deprecated `ArtifactRegistryService.AssignDevice` | `DeviceAssignment.expires_at` (10), which already existed and cloud already requires |
| `DeploymentService.UnassignDevice`, and the deprecated `ArtifactRegistryService.UnassignDevice` | `UnassignDeviceRequest.valid_until` (4) |
| `DeploymentService.DetachDevice` (only inside `DeleteAppRequest.device_detachments`) | `DetachDeviceRequest.valid_until` (5) |

AssignDevice and UnassignDevice moved to `DeploymentService` (ruling D2,
2026-11-12) and keep their payload types. The JWS `operation` claim names the
called method, so the same statement can carry either name. Until the
deprecated methods are removed, a device accepts both names for the same
`payload_type` and nothing else. CreateDeploymentV2 and Update, Rollback and
RemoveDeployment are never relayed and never on the device's list.

Roll order (hard requirement): an agent that knows only the old names refuses
an entry signed for the new ones and consumes it, so the statement is lost.
(1) The agent first: both names, `config_json`, `revision`, `replaces_*` and
the ordering rules on `DeviceAssignment` (registry.proto), and
`DetachDevice` with its payload type `DetachDeviceRequest`, listed in
`PullChangesRequest.accepted_operations`. (2) Then cloud:
re-pin, the new RPCs, the old ones kept. (3) Then the clients.

Detach (`DetachDeviceRequest`, registry.proto) is a third terminal statement
alongside the removals below. It ends the deployment on the device at the
maximum removal mark, but keeps the app there as a direct run. Whichever of a
detach and a terminal removal the device applies first wins; the later one is
a duplicate that deletes nothing.

An agent lists the relayed operations it accepts in
`PullChangesRequest.accepted_operations`. Cloud holds an accepted detach and
delivers it only once the device's pull lists `DetachDevice`
(`DETACH_STATE_WAITING_FOR_AGENT` until then: held, not refused). It does not
re-send: an old agent moves past an entry it refuses and never asks for it
again, so a detach is never delivered to one. Until delivery, or the end of
the detach's validity, the device keeps the app as a deployment. A delivered
detach that the device refuses is final (`DETACH_STATE_REFUSED`).

Named limits:
- A detach that expires or is refused before the device applies it leaves the
  device holding the deleted deployment, which blocks a new app with the same
  id there. The device owner removes the app locally or resets the device.
- A compromised cloud can mark a device the caller can reach as `KIND_DETACH`,
  so the operator signs a detach for that named device.
- When a removal and a detach were both signed for one device, a compromised
  cloud picks which arrives first.

Removals come in two kinds (`UnassignDeviceRequest.revision`):

- **Terminal** (RemoveDeployment, DeleteApp): the deployment itself ends. The
  statement carries the maximum revision, 2147483647. The device's mark for
  that deployment becomes the maximum, so it refuses every later assignment
  for it, whatever cloud claims about revisions. Deployment ids are never
  reused, so nothing is lost. No assignment may carry the maximum, so the
  equal-revision rule cannot revive the deployment.
- **Non-terminal** (an update that takes the device out, the old side of a
  move): the deployment lives on and may take the device back later, so the
  statement carries the deployment's current revision when it is signed (a
  superseded removal that was never sent is re-signed at the current revision;
  for a move it travels as `DeviceAssignment.replaces_revision`). Cloud keeps
  such a device in the deployment until the removal is received. Here the
  revision comes from cloud: a cloud that lies about the current revision can set the
  mark too low to block a withheld older assignment. This is a named limit.

**Why the payload and not a JWS claim:** the JWS claims are the call to cloud.
They are shared by every verifier of the generic gate, and `expiry` already
lives there. An instruction validity next to it would invite the confusion the
ruling removes, and a new claim would touch every reqsig producer and verifier.
The payload is the instruction the device decodes and applies, it is already
under the signature (`body_sha256`), and a field there is additive per message.
`PostboxEntry` has no operator-signed body of its own.

Rules:

- **Caps.** Platform cap 1 year (365 days, 31 536 000 s). Tenant cap: default
  2 months (60 days, 5 184 000 s), configurable per tenant in the cloud
  dashboard, never above the platform cap. Both are measured as
  `valid_until − iat` (the signed `iat`). The operator client defaults
  `valid_until` to `iat` + the tenant cap, or to `iat` + the deployment's
  validity for a DeviceAssignment.
- **Removals and detaches** (`UnassignDeviceRequest`, including DeleteApp's
  `device_removals`, and `DetachDeviceRequest`): the client defaults
  `valid_until` to `iat` + the platform cap, and the tenant cap does not apply.
  Only the platform cap does: a removal can only take something away, and a
  detach removes nothing and grants nothing, so a long validity is the safe
  direction. A device offline for longer than the platform cap misses the
  statement and keeps the app as a deployment: a named limit of the
  contract.
- **Cloud, at accept** (on top of the generic gate, whose 30 s `expiry`
  stays): refuse when `valid_until` is absent (`validity_missing`; enforced
  once the CLI and console set it, see the contract ledger), above the
  platform cap (`above_platform_cap`) or above the tenant cap
  (`above_tenant_cap`). A cap equal to `valid_until − iat` passes.
- **Cloud, queue.** A queued entry is kept until the device is deleted.
- **Device.** Checks, after the chain and signature: `valid_until` present
  (`validity_missing`), `valid_until − iat` within the platform cap
  (`above_platform_cap`, so a cloud that skipped the accept check gains
  nothing), and trusted now `< valid_until` + 60 s (`stale`; `valid_until` is the operator's clock, the device's may be 60 s off).
  The device tolerates 5 minutes (300 s) over the platform cap; Cloud does not.
  Trusted now is the TSA/checkpoint time when present, else the device clock.
- **The device does not check the request `expiry` or the ±60 s `iat` window
  on a postbox entry.** Its former 10-minute `expiry − iat` cap is gone.
- A `stale` entry is refused and consumed (reported `REJECTED_STALE`); a held
  entry (item 1) is not.

## Vectors: `postbox-entry-vectors-v1.json`

`{version, contract, generation, organization_id, device, aud,
org_ca_cert_der_b64, verify_at, org_ca_vectors[], operator_ca_cert_der_b64,
platform_cap_seconds, device_cap_tolerance_seconds, default_tenant_cap_seconds,
validity_vectors[], assign_resource, secret_material, secret_vectors[],
platform_root_cert_der_b64, secret_readback_vectors[]}`. The
device holds `org_ca_cert_der_b64` (its tenant CA). Each invalid vector names
the one check that must fail in `refusal`; the codes are vector labels, not
wire values.

`org_ca_vectors[]`: `request_b64` (a serialized `GetOrgCAsRequest`), then
`response_b64` (a serialized `GetOrgCAsResponse`) or `status`, checked at
`verify_at`:

| name | expect (`refusal`) |
|---|---|
| `operator-ca-valid` | valid: the Operator CA, issued by the tenant CA; cached |
| `other-tenant-ca-invalid` | `not_under_org_ca`: another tenant's Operator CA under the same platform root |
| `not-a-ca-invalid` | `not_a_ca`: a leaf issued directly by the tenant CA |
| `unknown-issuer-not-found-hold` | hold: `NOT_FOUND`; the entry is kept |

`validity_vectors[]`: `signed_request_b64` (a serialized `SignedRequest` for
`ControlContainer`, operator leaf under `operator_ca_cert_der_b64`, `iat`
1790000000, `expiry` `iat` + 30) and `stage`. At `device`, `trusted_now` is the
device's trusted time; at `accept`, `tenant_cap_seconds` is the tenant's cap.

| name | stage | expect (`refusal`) |
|---|---|---|
| `control-container-valid` | device | valid: `valid_until` = `iat` + 60 days, trusted now `iat` + 10 s |
| `call-expiry-ignored-valid` | device | valid: the same entry 14 days later, long past the 30 s `expiry` |
| `past-valid-until-within-allowance-valid` | device | valid: trusted now = `valid_until` + 59 s |
| `past-valid-until-invalid` | device | `stale`: trusted now = `valid_until` + 61 s |
| `valid-until-missing-invalid` | device | `validity_missing` |
| `platform-cap-tolerance-boundary-device-valid` | device | valid: `valid_until` = `iat` + 365 days + 5 min |
| `above-platform-cap-device-invalid` | device | `above_platform_cap`: `valid_until` = `iat` + 365 days + 5 min + 1 s |
| `tenant-cap-boundary-accept-valid` | accept | valid: `valid_until − iat` = the 60-day tenant cap |
| `above-tenant-cap-accept-invalid` | accept | `above_tenant_cap`: 61 days against the 60-day cap |
| `above-platform-cap-accept-invalid` | accept | `above_platform_cap`: 365 days + 1 s, tenant cap at the platform cap |

`secret_vectors[]` (WDY-4374, app secrets): `signed_request_b64` is a
`DeploymentService.AssignDevice` whose `DeviceAssignment` carries one
`DeviceSecret` in `secrets` (15). The JWS `target.resource` is
`assign_resource`, which is
`org/<organization_id>/deployment/<deployment_id>/device/<device_uuid>`.
UUIDs are lower-case; `device_uuid` is the UUID in `DeviceAssignment.device`,
not the full SPIFFE URI. This matches Cloud's
[assignment gate at f00f3436](https://github.com/wendylabsinc/cloud/blob/f00f3436a3f60773bfabb35ef8efe1c5dce2b1b8/swift/Sources/GRPCServices/DeviceStatements.swift#L978).
The verifier reconstructs the resource from the assignment and the receiving
device's identity. It does not trust the fixture's `assign_resource` as the
expected binding. `secret_material` holds the device's KEM seed
(`device_kem_ikm_hex`, a test private key), its `device_key_id`, and the
committed wraps with the keys they wrap. The device checks the JWS as above,
then opens each secret: its `device_wrap` (HPKE, wrap info with scope kind 3
and scope id `<app_id>/<name>/<version>`) gives the secret key, which opens the
`SealedSecret` under the secret seal AAD (both layouts:
`conformance/registry/README.md`).

| name | stage | expect (`refusal`) |
|---|---|---|
| `assign-with-secret-valid` | device | valid: the signature holds and the secret opens to `expected_secrets` |
| `assign-with-multiline-secret-valid` | device | valid: CRLF, LF, leading/trailing whitespace and no final newline survive decryption byte for byte |
| `secret-ciphertext-tampered-invalid` | device | `body_sha256`: one bit of the sealed value flipped after signing |
| `assign-resource-missing-device-invalid` | device | `resource`: valid signature, but the resource names only the deployment |
| `assign-resource-wrong-device-invalid` | device | `resource`: valid signature, but the resource names another device |
| `assign-resource-wrong-deployment-invalid` | device | `resource`: valid signature, but the resource names another deployment |

The plaintext in `expected_secrets[].value` is the exact content of
`/run/secrets/<name>`, without trimming, newline conversion or an appended
newline. The multiline case uses synthetic PEM-shaped text, not a real key.
The agent delivers these files through a private, read-only tmpfs mount as
specified on `DeviceAssignment.secrets`. No environment variable is created
automatically. An app may explicitly use an entrypoint adapter if it needs
the value in its process environment. These vectors verify the signed
assignment and decrypted bytes; container mount isolation, permissions and
cleanup require agent runtime tests.

`secret_readback_vectors[]` (WDY-4374): the operator client's check of a
`SignedSecretVersion` (`wendycloud/v2/registry.proto`) from `GetMyWraps`,
before it wraps the secret key onward or places the value in a
`DeviceAssignment`. Each gives `secret_version_b64` (a serialized
`SignedSecretVersion`), the requested `scope` and `scope_key_id`, and
`opened_key_hex`, the key the caller's own wrap opened to (the wrap itself is
covered by the `key_wrap` vectors). The client pins
`platform_root_cert_der_b64`; its tenant CA is `org_ca_cert_der_b64`.
Checks, in order: the
JWS with its `x5c` leaf, payload type and operation; `aud` is the caller's
environment's broker audience, here the file's `aud` (`audience`);
`body_sha256`; the leaf
through `chain_der` to the pinned root at the signed `iat` (`chain`); the
tenant CA, leaf tenant, `target.tenant` and `organization_id` are the caller's
(`tenant`); the signed `SealedSecret`
names the requested app, name and version (`scope`); its `secret_key_id`
equals `scope_key_id` and SHA-256 of the opened key (`key_id`);
`target.resource` is `org/<organization_id>/app/<value.app_id>`, rebuilt by the
client with the exact `app_id` text and compared byte for byte (`resource`); the value opens
under the secret seal AAD (`ciphertext`). A valid vector's
`expected_sealed_secret_b64` is the value placed in the assignment, byte-equal
to the signed one (for `secret-readback-valid`, also to
`assign-with-secret-valid`'s). The resource
and audience rule:
[SetSecret resource](../reqsig/README.md#setsecret-resource-wdy-4391).

| name | expect (`refusal`) |
|---|---|
| `secret-readback-valid` | valid |
| `secret-readback-unpinned-root-invalid` | `chain`: Cloud planted the version, signing as the real operator under a CA and root it made |
| `secret-readback-other-tenant-invalid` | `tenant`: a real operator of another tenant |
| `secret-readback-setter-left-valid` | valid: the setter has since left the tenant; their leaf was valid at the signed `iat`, and the secret stays usable |
| `secret-readback-wrong-name-invalid` | `scope`: a real signed request for another secret name |
| `secret-readback-key-mismatch-invalid` | `key_id`: the caller's wrap opens to a key Cloud chose |
| `secret-readback-ciphertext-tampered-invalid` | `body_sha256`: one bit of the signed ciphertext flipped |
| `secret-readback-wrong-audience-invalid` | `audience`: valid signature, but for another environment's broker |
| `secret-readback-resource-missing-app-invalid` | `resource`: valid signature, but the resource names only the organization |
| `secret-readback-resource-wrong-app-invalid` | `resource`: valid signature, but the resource names another app |
| `secret-readback-resource-wrong-organization-invalid` | `resource`: valid signature, but the resource names another organization |
| `secret-readback-resource-upper-case-organization-invalid` | `resource`: valid signature and the right ids, but the organization UUID is in upper case |
| `secret-readback-app-id-text-valid` | valid: the app id is `com.example.app`, not a UUID |
| `secret-readback-app-id-legacy-case-valid` | valid: a legacy app id with upper case, `com.Example.App`, signed as it is |
| `secret-readback-app-id-case-folded-invalid` | `resource`: valid signature, but the resource carries that app id folded to lower case |

Generation: `go run conformance/postbox-entry/generate.go conformance` (Go 1.27,
standard library). Every key is ML-DSA-65 from `SHA-256(<label>)` and every
signature is deterministic. HPKE encapsulation is randomized, so the generator
keeps the committed wraps in `secret_material` while their inputs are unchanged;
a rerun is byte-identical. **The labels are test private keys.** `go run conformance/postbox-entry/verify.go conformance` checks
each vector's outcome and refusal code.
