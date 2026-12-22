# SET conformance vectors (WDY-2335 — SSF/CAEP security event tokens)

Cross-implementation test vectors for the Wendy Security Event Token (SET) wire
contract: RFC 8417 SETs pushed over the fabric as `wendyauth.v1.Envelope` messages.
**Producer of record is wendy-auth's `SETBuilder`** (the transmitter owns the payload
bytes); receivers (pki-core's `internal/ssf` verifier, cloud's SET receiver) should
assert their verifier accepts a JWS-signed form of exactly these payloads.

Contract provenance: WDY-2335 cross-repo proposal (per-receiver subject shape /
OQ-B resolution, pinned audiences, exp semantics) — see the issue for sign-off state.

## File

`set-vectors-v1.json` — `{version, generated_by, notes, vectors[]}`.

Each `vectors[]` entry:

- `name` — vector id.
- `inputs` — the fixed SET inputs: `issuer`, `audience`, `event_uri`, `subject`,
  `reason`, `jti`, `iat`, `exp`, and (pki-core-bound shapes only) `sub_id_uri`.
- `canonical_payload_hex` / `canonical_payload_utf8` — the **exact canonical payload
  bytes** wendy-auth signs. Deterministic: JSON with lexicographically sorted keys
  (Foundation `JSONSerialization .sortedKeys`; note forward slashes are escaped as
  `\/`, which is valid JSON and canonical for THESE bytes). Receivers verify the
  signed bytes as-is — do not re-serialize and compare structurally.
- `expect` (optional) — `accept` or `reject` for the receiver's verification gate.
  Absent ⇒ `accept` (the v1 payload-determinism vectors). `reject_reason` accompanies
  a `reject`. Used by the tenant-lifecycle rule (see below).

## Wire contract pinned by these vectors

- **Envelope constants:** `msg_type = "ssf.security_event"`,
  `signed_artifact.kind = "set+jwt"`, JWS `typ = "secevent+jwt"`.
- **JWS alg: `ES256`** — pinned regardless of wendy-auth's platform signing posture
  (default ML-DSA-65): pki-core's realm-trust SET verifier resolves keys ES256-only
  (`internal/ssf/verify.go` hardcodes `reqsig.AlgES256`, and its go-jose cannot
  materialize AKP/ML-DSA JWKS entries), so a PQ-signed SET is rejected at key
  resolution. Revisit when pki-core's `Verifier` adopts the alg-agnostic
  `EntryByKID` path its `CloudVerifier` already uses.
- **Audiences:** pki-core `https://pki.wendy.sh/fabric/ssf`,
  cloud `https://cloud.wendy.sh/fabric/ssf`.
- **`exp = iat + 300`** — deliberate deviation from RFC 8417 §2.2 (which discourages
  `exp` in SETs): pki-core's `verifySpine` uses it as the replay/freshness bound
  (now ∈ [iat−60 s, exp+60 s], the one 60 s clock rule) and reaps `ssf_replay` rows at `exp` + 60 s (a SET is accepted until then, so the `jti` must be remembered until then).
- **Subject shape, per receiver:**
  - cloud-bound: per-event `subject: {format:"iss_sub", iss, sub}`, no top-level
    `sub_id`.
  - pki-core-bound (RISC account-disabled/purged, CAEP session-revoked): additionally
    top-level
    `sub_id: {format:"uri", uri:"spiffe://wendy.sh/tenant/<tenant_uuid>/<kind>/<sub>"}`
    with `<kind>` ∈ {`operator`, `service`} — byte-matching the SAN pki-core mints
    via `spiffeid.BuildTenantURI`.
- **pki-core effect, per event-type:** account-disabled / account-purged disable the
  principal and revoke its live certificates. session-revoked (WDY-3448) is **audit
  only**: one `ssf.session_revoked` row, no disable, no revocation — a session revoke
  is not a certificate revoke. All three are verified the same way (realm-bound
  issuer, system realm rejected).

## Tenant-lifecycle events (WDY-3177)

Event-type `https://schemas.wendy.sh/secevent/tenant-deleted` — the **first
Wendy-minted (non-standard) SSF event type**; no RISC/CAEP type fits tenant
deletion. Signals that a tenant/realm was purged in wendy-auth so cloud and
pki-core run offboarding. Fan-out = **[cloud, pki-core]** (both are direct
receivers, one aud-specific vector each).

These are the **first realm-scoped SETs** (subject is the tenant, not a
principal). Shape difference from principal events:

- **Issuer = the `system` realm** (`iss = https://auth.wendy.sh/realms/system`),
  NOT the tenant realm. The purge deletes the tenant realm's signing keys, so a
  receiver fetching that realm's JWKS post-purge (async delivery may arrive after
  purge) could never verify — the system realm's JWKS persists (it is mechanically
  undeletable). Signed at emit time with the system-realm key.
- **Subject = top-level `sub_id: {format:"uri", uri:"spiffe://wendy.sh/tenant/<tenant_uuid>"}`**
  — the tenant URI with no `<kind>/<sub>` suffix (realm-scoped truncation of the
  principal SPIFFE form). There is **no per-event `iss_sub` subject** (no principal).
  `<tenant_uuid>` is the stable/global UUID (== cloud `organizations.id` since
  WDY-2808), never the reclaimable slug.
- Event body carries only `event_timestamp` and `reason_admin`.

### Receiver verification rule (tenant-lifecycle only)

**Net gate — the cross-realm exemption is bidirectional, not a one-way relaxation.**
The exemption alone would let *any* tenant realm emit a `tenant-deleted` for another
tenant, or let the system realm act on a principal event. So the rule is an
`iss ⇔ event-type` binding, verified in both directions:

- **`iss == system` AND event-type ∈ {tenant-lifecycle}** → accept. For this class
  ONLY: verify the JWS against the **system realm** JWKS, and **do NOT** gate on
  subject-realm == issuer (the `sub_id` tenant belongs to the purged realm, not the
  system issuer). Then map `sub_id` `<tenant_uuid>` → the receiver's own tenant/org
  record and run **tenant offboarding** (cloud: org offboard; pki-core:
  `OffboardTenant`), idempotent on the SET `jti`; ack `accepted=true` on already-seen
  or unknown/never-provisioned tenant.
- **tenant-lifecycle event-type REQUIRES `iss == system`** → a `tenant-deleted`
  signed by a *tenant* realm MUST be **rejected**. (A tenant realm cannot delete
  itself or another tenant via this channel.)
- **`iss == system` with a principal/subject event-type** → **rejected**. The system
  realm's authority is scoped to tenant-lifecycle types only.
- **all other (principal/subject) event-types** stay realm-bound: issuer MUST equal
  the subject's realm (`iss->realm`), exactly as before.

The `expect` field on each vector pins this: `accept` / `reject` (absent ⇒ `accept`,
for the v1 payload-determinism vectors); `reject_reason` states why. Pinned cases:

| vector | iss | event-type | expect |
|---|---|---|---|
| `{cloud,pki}-tenant-deleted-sub-id` | system | tenant-deleted | accept |
| `cloud-tenant-deleted-wrong-issuer-reject` | tenant realm | tenant-deleted | reject |
| `pki-account-purged-system-issuer-reject` | system | account-purged (principal) | reject |

**Receiver authority.** The system-signed SET is the **sole authority** for the
offboard — there is no operator signature in this path (the cloud-initiated
`DeleteOrganization` is retired; wendy-auth is the initiator, cloud/pki-core are
notified-only per AAA §5.9). pki-core offboards directly on its own SET copy, no
cloud in the loop (wendy-self-hosted no-SaaS-dependency rule).

### tenant-disabled / tenant-enabled (WDY-3543)

Event-types `https://schemas.wendy.sh/secevent/tenant-disabled` and
`https://schemas.wendy.sh/secevent/tenant-enabled`: the realm was disabled or
re-enabled in wendy-auth. Realm IS tenant. They are tenant-lifecycle types, so
everything above holds for them: `iss == system`, bare tenant `sub_id`, the
bidirectional binding, body `event_timestamp` + `reason_admin`. Fan-out =
**[pki-core]**; cloud does not consume them.

- **pki-core effect.** disabled: the tenant can no longer obtain anything new
  (ACME, EST, operator and every other issuance, and renewals); certificates,
  CAs and CRLs are untouched, and revocation keeps working. enabled: reverses a
  disable. tenant-deleted stays the purge and is terminal: enabled never
  reactivates a deleted tenant, and disabled/enabled for a deleted tenant change
  nothing.
- **Ordering.** `event_timestamp` is required on these two. The emitter MUST make
  it strictly increase per tenant across disable/enable: when the next event would
  carry the same second (or an earlier one), it uses the last value + 1. The
  receiver applies one only when its `event_timestamp` is not older than the last
  disable/enable it applied for that tenant, so a retried older event cannot undo
  a newer one. The receiver refuses (does not ack) a SET whose `event_timestamp` is
  later than its `iat` + 60 s: a future-dated
  event would make every real one after it stale. tenant-deleted is not ordered:
  it always wins.
- **Ack.** Replayed `jti`, unknown or never-provisioned tenant, deleted tenant,
  stale event: `accepted=true`, no change, one audit row.
- **Grant direction.** enabled is the one tenant-lifecycle event that restores
  something. It restores only what disabled took away; principal disables,
  revocations and the purge are never undone by it.

The tenant-disabled/enabled vectors are hand-built to the SETBuilder canonical
form above (same inputs as `pki-tenant-deleted-sub-id`, only the event-type and
`reason_admin` differ). wendy-auth's generator must reproduce them byte for byte
when it starts emitting.

| vector | iss | event-type | expect |
|---|---|---|---|
| `pki-tenant-disabled-sub-id` | system | tenant-disabled | accept |
| `pki-tenant-enabled-sub-id` | system | tenant-enabled | accept |
| `pki-tenant-disabled-wrong-issuer-reject` | tenant realm | tenant-disabled | reject |

### tenant-renamed (WDY-3876)

Event-type `https://schemas.wendy.sh/secevent/tenant-renamed`: the realm's slug
(the issuer path segment) was renamed in wendy-auth (WDY-3870). Realm IS tenant:
the tenant UUID in `sub_id` is the identity and does not change; only its name
does. A tenant-lifecycle type, so `iss == system`, bare tenant `sub_id` and the
bidirectional binding above all hold (a tenant realm cannot rename itself or
another tenant). Fan-out = **[cloud, pki-core]** (one aud-specific vector each).

- **Body:** `{alias_expires_at, event_timestamp, new_slug, old_slug, reason_admin}`.
  `old_slug` / `new_slug` are the slugs before and after (both valid slugs, never
  `system`, never equal). `alias_expires_at` (unix seconds, later than
  `event_timestamp`) is when wendy-auth stops redirecting `old_slug`.
- **pki-core effect.** The tenant's slug becomes `new_slug`, so SETs whose `iss`
  names `new_slug` resolve to the tenant. SETs whose `iss` names `old_slug`
  keep resolving to the same tenant until `alias_expires_at`, then are refused
  as an unknown realm. A live tenant's own slug always wins over another
  tenant's alias. Every other check is unchanged: a principal SET must still
  name a principal of the issuer's tenant.
- **cloud effect.** cloud rewrites the tenant's issuer-keyed identity to the
  new issuer in one transaction: the organization's issuer, its users'
  identities (`iss`), and the issuer prefix of its group grants (WDY-3875).
- **Ordering.** `event_timestamp` is required and orders renames per tenant on
  their own clock (never against disable/enable). The emitter MUST make it
  strictly increase per tenant across renames (last value + 1 when the next
  would carry the same second or an earlier one). A rename applies only when its
  `event_timestamp` is later than the last rename applied; an equal or older
  one is a late delivery, changes no slug, but still keeps its `old_slug`
  resolving until its `alias_expires_at`. An alias is never recorded for a slug
  another tenant holds live, never shortens a later alias and never takes
  another tenant's unexpired one. Same future-dated refusal as disable/enable.
- **Delivery order (emitter).** pki-core refuses a SET from `new_slug`'s issuer
  as an unknown realm until it has applied the rename, so wendy-auth must deliver
  tenant-renamed to each receiver before any SET that the renamed realm signs
  (per-realm FIFO: the realm's later SETs wait behind an unacked rename).
- **Re-delivery (emitter).** Each delivery attempt is signed afresh: new `jti`,
  `iat` and `exp`, the same event body (same `event_timestamp`). A SET's `exp`
  is minutes, so resending the first attempt's bytes would be refused once it
  expires. pki-core treats a re-signed copy of a rename it already applied as a
  late delivery: no slug moves, the `old_slug` alias is kept, one audit row.
- **Ack.** Replayed `jti`, unknown or offboarded tenant: `accepted=true`, no
  change, one audit row. pki-core's ack of every tenant-renamed it processed
  echoes the SET's `jti`. An ack with an empty `jti` comes from a pki-core fabric
  that predates this type and dropped it, so the emitter counts it as not
  delivered and retries it.
- **Refusals.** A `new_slug` another live pki tenant holds: `Aborted`, nothing
  written, retried (that tenant may still rename away). Never applicable, so
  terminal with one `tenant.rename_refused` audit row: `old_slug` is neither the
  tenant's slug nor one of its unexpired aliases, or `new_slug` names an
  offboarded tenant or another tenant's unexpired alias (`FailedPrecondition`).
  The emitter retries `Unavailable`, `ResourceExhausted`, `Aborted`,
  `DeadlineExceeded` and `Internal` with backoff. Every other code, and a
  retryable one after the outbox's attempt limit, is dead-lettered (audited),
  which releases the realm's FIFO so its later SETs (disable, delete) still
  arrive.
- **Roll order (pki-core).** Engine first, then fabric, both on a release that
  knows tenant-renamed before wendy-auth emits it. A new fabric in front of an old
  engine is refused `InvalidArgument` (terminal: the rename is dead-lettered and
  lost). An old fabric drops it with an empty-`jti` ack (see Ack).

Hand-built to the SETBuilder canonical form (same inputs as
`pki-tenant-disabled-sub-id`; event-type, body and `reason_admin` differ).
wendy-auth's generator must reproduce them byte for byte when it starts emitting.

| vector | iss | event-type | expect |
|---|---|---|---|
| `cloud-tenant-renamed-sub-id` | system | tenant-renamed | accept |
| `pki-tenant-renamed-sub-id` | system | tenant-renamed | accept |
| `pki-tenant-renamed-wrong-issuer-reject` | tenant realm | tenant-renamed | reject |

## Certificate-revoked events (WDY-3409)

Event-type CAEP `https://schemas.openid.net/secevent/caep/event-type/credential-change`
with `credential_type: "x509"`, `change_type: "revoke"`. **Transmitter = pki-core**,
not wendy-auth. Cloud already receives `credential-change` from wendy-auth for realm
credentials; the issuer and `credential_type` keep the two apart at dispatch.

- **Issuer** = pki-core's public hostname per env: dev `https://dev.pki.wendy.sh`,
  prod `https://pki.wendy.dev`. pki-core publishes the JWKS on that host.
- **Signing key** = a dedicated ML-DSA-65 event-signing key, never a CA key.
- **Binding** is bidirectional, like tenant-lifecycle: an x509 `credential-change`
  REQUIRES `iss == pki-core`, and a pki-core issuer is rejected for any other
  event-type or `credential_type`. Realm SETs keep the `iss->realm` rule.
- **Audience** cloud `https://cloud.wendy.sh/fabric/ssf`, the same cloud fabric aud
  wendy-auth uses. wendy-auth and devices join when they have a receiver (WDY-3403);
  each gets its own aud-specific SET.
- **One SET per revoked serial.** A by-principal revoke of N leaves emits N SETs.
- **Subject** top-level `sub_id: {format:"uri", uri:<leaf SPIFFE principal>}`; for a
  leaf with no SPIFFE SAN, the tenant URI `spiffe://wendy.sh/tenant/<tenant_uuid>`.
  No per-event `iss_sub` (pki-core holds no realm subject).
- **Event body** `{event_timestamp, credential_type, change_type, ca_id, x509_serial,
  reason}`: `x509_serial` is the CAEP claim, lowercase hex without separators;
  `ca_id` (the issuing CA, as in `CertMetadata.ca_id`) and `reason` (the RFC 5280
  reason code) are Wendy extension claims.
- `exp = iat + 300`, as above. The SET is a notification; CRL/OCSP stay the
  revocation authority for relying parties.

- **JWKS** at `<iss>/.well-known/ssf-jwks.json` (AKP keys, `alg: ML-DSA-65`). The SET
  header is `{alg: "ML-DSA-65", kid, typ: "secevent+jwt"}`; unlike the realm SETs above,
  this type is never ES256.
- `jti` (== `txn`) is stable across delivery retries; each retry is re-signed with a fresh
  `iat`/`exp`. Receivers dedup on `jti`.
- `x509_serial` is the hex of the certificate serial's big-endian integer bytes (Go
  `big.Int.Bytes()`), so it can start with `0`.

Vectors for this type come from the producer (pki-core) with WDY-3410, the same way
wendy-auth owns the payload bytes for its types. They carry `"producer": "pki-core"`.
Their canonical bytes are Go `encoding/json` (sorted keys, compact, no HTML escaping), so
forward slashes are **not** escaped. As above, verify the signed bytes as-is.

## Membership refresh hint (WDY-3545)

Event-type `https://schemas.wendy.sh/secevent/membership-changed`, a Wendy-minted type: "the
membership of (realm, sub) changed". **Transmitter = wendy-auth, receiver = cloud only.**

- **A principal event**, verified like the RISC/CAEP ones: issuer = the member's realm
  (`iss->realm`, subject realm == issuer), never the `system` realm. Per-event subject
  `{format:"iss_sub", iss, sub}`, no `sub_id`. `sub` is the global account sub.
- **Body** = `event_timestamp` and `reason_admin` only. `reason_admin` is audit text; a receiver
  never dispatches on it.
- **It carries no state and grants nothing.** The receiver dedups on `jti`, then re-reads the
  member through `wendyauth.v1.AuthFabric/ListRealmMembers` (`tenant_uuid` = `Envelope.tenant`,
  `sub`) and converges its own mirror from that answer: absent there means removed. It must not
  grant, remove or change anything from the SET content itself. Replays, reordering and duplicates
  are therefore harmless (the last read wins).
- A receiver that does not know the type acks it and ignores it. The read is advertised through
  `GetCapabilities`; a caller that does not see it there does not call it.
- **Emission is off by default** in wendy-auth (`WENDY_AUTH_SET_MEMBERSHIP_CHANGED`) and is switched
  on only once cloud on prod handles the hint (expand → migrate → contract; see
  `docs/contract-ledger.md`).

| vector | iss | expect |
|---|---|---|
| `cloud-membership-changed-iss-sub` | member realm | accept |
| `cloud-membership-changed-system-issuer-reject` | system | reject |

## Group membership removal (WDY-4292)

Event-type `https://schemas.wendy.sh/secevent/group-membership-removed`, a Wendy-minted type: "(realm, sub) left group <group>". **Transmitter = wendy-auth, receiver = cloud only.**

- **A principal event**, verified like the RISC/CAEP ones: issuer = the member's realm (`iss->realm`, subject realm == issuer), never the `system` realm. Per-event subject `{format:"iss_sub", iss, sub}`, no `sub_id`. `sub` is the global account sub.
- **Body** = `event_timestamp`, `reason_admin` (audit text, `group_member_removed`; a receiver never dispatches on it), `group` (the name exactly as the realm's `groups` token claim carries it) and `seq` (integer; the same on every re-send of one removal; increasing per (tenant, sub, group) in commit order).
- **It removes and never grants** (AAA §6 unchanged). The receiver removes `group` from the member's record for `Envelope.tenant` and records `event_timestamp` as that group's last removal. A receiver adds a group only from the member's own verified token, and only when the token's `iat` is greater than the last removal's `event_timestamp` for that group. `event_timestamp` is taken after the removal committed, on the clock that stamps `iat`.
- Replays, duplicates and late copies only remove again. A receiver that does not know the type acks it without echoing the jti, and wendy-auth keeps re-sending it until a receiver that knows it accepts it.
- **Emission is off by default** in wendy-auth (`WENDY_AUTH_SET_GROUP_MEMBERSHIP`). It is switched on once cloud on that environment handles the type.

| vector | iss | expect |
|---|---|---|
| `cloud-group-membership-removed-iss-sub` | member realm | accept |
| `cloud-group-membership-removed-system-issuer-reject` | system | reject |

Pending: the bytes for these two vectors come from wendy-auth and are not in
`set-vectors-v1.json` yet.

## Product service account created (WDY-4638)

Event-type `https://schemas.wendy.sh/secevent/product-service-account-created`, a Wendy-minted type: "wendy-auth created, or reuses, the service account of a product in this tenant, for one consent attempt". **Transmitter = wendy-auth, receiver = cloud only.** The browser legs around it are `docs/product-consent-v1.md`.

- **A principal event**, verified like the RISC/CAEP ones: issuer = the tenant realm (`iss->realm`, subject realm == issuer), never the `system` realm. Per-event subject `{format:"iss_sub", iss, sub}` = the product's service account; no `sub_id`. The receiver does not parse `sub`. `Envelope.tenant` must be the organization of the signing realm, as for group-membership-removed; otherwise the SET is refused.
- **Body** = `event_timestamp`, `reason_admin` (`product_consent`, audit text, never dispatched on) and:
  - `product`: the product's registry id in wendy-auth, `[a-z0-9-]{1,63}`;
  - `product_name`: its display name, for the connect page only;
  - `manifest_version`: integer >= 1, the manifest version the user consented to;
  - `cloud_role`: the name of the built-in cloud role the manifest names (`viewer`, `member`, ...), never `owner`;
  - `consent_id`: the attempt, `[A-Za-z0-9_-]{16,64}`, the same value as in the browser legs;
  - `consented_by`: the `sub` of the user who pressed Allow, in the same realm (`iss`);
  - `consent_kind`: `first` or `reconsent`. `reconsent` only when the service account is connected now (enabled, with a recorded consent not removed); never connected, or removed on the Connected products page, is `first`.
- **One per attempt.** A first consent, a retry of one that did not finish, and a re-consent to a wider manifest each send one with a new `consent_id`.
- **It grants nothing.** cloud makes sure of the member row of `(iss, sub)` in `Envelope.tenant`, then records the consent under `consent_id` (a repeat changes nothing; a later `event_timestamp` for the same member replaces earlier consents):
  - `first`: a new row, or an existing row reset before anything else, has role source `none`, no role and **no binding of any kind**: not the organization default role, not the device-role binding that cloud's `organization_members` trigger adds on every join (`default_device_role_id`, migration 000124), not the first-call member. A removed and re-added product so loses what it held before.
  - `reconsent`: the row keeps its role and bindings until the matching activation SET arrives.

  The user's signed `UpdateMemberRole` binds `product_consent_id` to this event. Cloud confirms the
  staged assignment through `AuthFabric.ConfirmProductConsent`. Neither operation changes rights.
  See `docs/product-consent-v1.md` for retries and re-consent.
- A `cloud_role` that is not a built-in role, or is `owner`: nothing recorded, `accepted=false`, one audit row.
- A receiver that does not know the type acks it and ignores it, and the connect page then never finds the consent. So the switch is wendy-auth's **product registry**, not a flag: WDY-4639 ships it empty, and with no registered product there is no consent screen and no event. Each product is registered by its own later PR, only once Cloud handles both consent events and both services support the confirmation RPC.

Hand-built to the SETBuilder canonical form (the script that built them first reproduced `cloud-membership-changed-iss-sub` byte for byte). wendy-auth's generator must reproduce them byte for byte when it starts emitting; body values: `product` `wendy-data`, `product_name` `Wendy Data`, `manifest_version` 1, `cloud_role` `viewer`, `consent_id` `consent-fixed-0001`, `consent_kind` `first`, `consented_by` `u-1`, subject `product-wendy-data`.

| vector | iss | expect |
|---|---|---|
| `cloud-product-service-account-created-iss-sub` | tenant realm | accept |
| `cloud-product-service-account-created-system-issuer-reject` | system | reject |

## Product consent activated (WDY-4638)

`https://schemas.wendy.sh/secevent/product-consent-activated` completes a signed, staged role
assignment. Wendy-auth queues it for Cloud only in the transaction that activates the product
after the confirmed callback. It is a tenant-realm principal event with the same issuer,
audience, `Envelope.tenant`, per-event `iss_sub` and body layout as
`product-service-account-created`. Reject a system issuer. The identifiers and consent data
must match the original attempt, including `consent_id`, `consent_kind`, `consented_by`,
`product`, `product_name`, `cloud_role` and `manifest_version`. `reason_admin` is audit text.
Use a new `jti` and stamp `event_timestamp` at activation. A delivery retry keeps that timestamp
and signs the same event data again with fresh `jti`, `iat` and `exp`.

Run these stateful cases using the tenant creation vector above and a corresponding activation
from wendy-auth's SETBuilder. Repeat for `reconsent` with an existing role. Validate the
effective role and bindings at every step.

| Case | Expected Cloud behavior |
|---|---|
| Creation, signed staging and Fabric confirmation only | First consent has no role. Re-consent retains all previous access. |
| Browser closes or callback fails | No activation is queued. Effective rights stay unchanged. |
| Activation without matching staging | No assignment, even after a later creation event. |
| Successful callback and matching live activation | Apply the exact pending role and mark applied atomically. |
| Changed issuer, tenant, subject, consenter, attempt, product, role, version or kind | No access change. |
| Superseded, stale or removed connection | No access change. A fresh delivery time cannot revive an earlier attempt. |
| Role transaction rolls back | No effective change or applied marker. Retry the delivery. |
| Acknowledgment lost after commit | A repeat with the same or a new `jti` has no second effect. |
| Delayed duplicate after an unrelated role change | Neither creation nor activation can undo the later change. |

Exercise retry through the existing outbox. Count an echoed activation `jti` on a successful
acknowledgment as delivery. An unavailable receiver or a receiver that ignores the new event
cannot complete the attempt. See `docs/product-consent-v1.md` for the callback and delivery rules.

## Entitlements refresh hint (WDY-4587)

Event-type `https://schemas.wendy.sh/secevent/entitlements-changed`, a Wendy-minted type: "the limits
or feature switches of <tenant> changed". **Transmitter = wendy-auth, receiver = cloud only.**

- **A tenant-lifecycle type** (the tenant is the subject, Wendy staff set the values): issuer = the
  `system` realm, subject = the bare tenant `sub_id` `spiffe://wendy.sh/tenant/<tenant_uuid>`, no
  `iss_sub`. The bidirectional binding above holds: one signed by a tenant realm is rejected.
- **Body** = `event_timestamp` and `reason_admin` only. `reason_admin` is audit text; a receiver
  never dispatches on it.
- **It carries no state and grants nothing.** The receiver dedups on `jti`, then re-reads the tenant
  through `wendyauth.v1.AuthFabric/GetTenantEntitlements` (`tenant_uuid` from `sub_id`) and converges
  its mirror from that answer, applying it only when its `as_of_unix_micros` is newer than the one it
  holds. It must not raise, lower, switch or change anything from the SET content itself. Replays,
  reordering and duplicates are therefore harmless (the newest read wins), so the event is not ordered.
- A receiver that does not know the type does **not** ack it: today's cloud refuses a system-signed
  SET of an unknown lifecycle type with `INVALID_ARGUMENT`, and wendy-auth dead-letters it. Emission
  therefore stays off until cloud handles the type (below). Unknown or never-provisioned tenant:
  `accepted=true`, no change. The read is advertised through `GetCapabilities`; a caller that does not
  see it there does not call it.
- **Emission is off by default** in wendy-auth (`WENDY_AUTH_SET_ENTITLEMENTS_CHANGED`) and is switched
  on once cloud on that environment handles the hint.

| vector | iss | expect |
|---|---|---|
| `cloud-entitlements-changed-sub-id` | system | accept |
| `cloud-entitlements-changed-wrong-issuer-reject` | tenant realm | reject |

Pending: the bytes for these two vectors come from wendy-auth and are not in
`set-vectors-v1.json` yet.

## Coverage (v1)

| name | what it pins |
|---|---|
| `cloud-session-revoked-iss-sub` | CAEP session-revoked, cloud shape (no sub_id) |
| `cloud-token-claims-change-iss-sub` | CAEP token-claims-change, cloud shape |
| `cloud-credential-change-iss-sub` | CAEP credential-change, cloud shape |
| `cloud-account-disabled-iss-sub` | RISC account-disabled as cloud sees it |
| `pki-account-disabled-operator-sub-id` | RISC account-disabled, top-level SPIFFE sub_id, kind `operator` |
| `pki-account-purged-service-sub-id` | RISC account-purged, kind `service` |
| `pki-session-revoked-operator-sub-id` | CAEP session-revoked, kind `operator`, pki aud (accept; audit only, no revoke) |
| `cloud-tenant-deleted-sub-id` | tenant-deleted, system-realm iss, tenant sub_id, cloud aud (accept) |
| `pki-tenant-deleted-sub-id` | tenant-deleted, system-realm iss, tenant sub_id, pki aud (accept) |
| `cloud-tenant-deleted-wrong-issuer-reject` | tenant-deleted signed by a tenant realm — MUST reject |
| `pki-account-purged-system-issuer-reject` | principal event signed by system realm — MUST reject |
| `cloud-x509-revoke-spiffe-sub-id` | pki-core x509 credential-change, leaf SPIFFE sub_id, cloud aud (accept) |
| `cloud-x509-revoke-tenant-sub-id` | same, leaf without a SPIFFE SAN: tenant URI sub_id (accept) |
| `cloud-x509-revoke-realm-issuer-reject` | x509 credential-change from a realm issuer — MUST reject |
| `cloud-pki-issuer-session-revoked-reject` | pki-core issuer on a non-x509 event — MUST reject |
| `cloud-membership-changed-iss-sub` | membership-changed refresh hint, cloud shape (accept) |
| `cloud-membership-changed-system-issuer-reject` | membership-changed signed by the system realm — MUST reject |
| `cloud-group-membership-removed-iss-sub` | group-membership-removed, cloud shape (accept). Pending: bytes from wendy-auth |
| `cloud-group-membership-removed-system-issuer-reject` | group-membership-removed signed by the system realm — MUST reject. Pending: bytes from wendy-auth |
| `cloud-product-service-account-created-iss-sub` | product-service-account-created, cloud shape, consent body (accept) |
| `cloud-product-service-account-created-system-issuer-reject` | product-service-account-created signed by the system realm — MUST reject |
| `pki-tenant-disabled-sub-id` | tenant-disabled, system-realm iss, tenant sub_id, pki aud (accept) |
| `pki-tenant-enabled-sub-id` | tenant-enabled, system-realm iss, tenant sub_id, pki aud (accept) |
| `pki-tenant-disabled-wrong-issuer-reject` | tenant-disabled signed by a tenant realm — MUST reject |
| `cloud-entitlements-changed-sub-id` | entitlements-changed refresh hint, system-realm iss, tenant sub_id, cloud aud (accept). Pending: bytes from wendy-auth |
| `cloud-entitlements-changed-wrong-issuer-reject` | entitlements-changed signed by a tenant realm — MUST reject. Pending: bytes from wendy-auth |

## Notes / limitations

- **No signatures in v1** — signing/verification is covered by the existing reqsig
  vectors (`conformance/reqsig/`); the deterministic anchor here is the payload bytes.
- Freshness windows and replay storage are receiver-side concerns; the vectors pin
  claim VALUES, not verifier clock behavior.

## Regenerating

wendy-auth: `WENDY_AUTH_GENERATE_SET_VECTORS=<out.json> swift test --filter SETVectorGeneration`
(then verify determinism by generating twice and diffing).
pki-core (the `producer: pki-core` vectors): `PKICORE_GENERATE_SET_VECTORS=<out.json> go test
-run TestSETVectors_MatchServiceProtos ./internal/ca/`. Without the variable, that test checks
pki-core's bytes against this file. Regeneration is only
legitimate when the CONTRACT changes — receivers conform to the committed bytes.
