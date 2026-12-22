# Product consent v1 (WDY-4638)

A tenant user connects a Wendy product with one Allow in wendy-auth. wendy-auth creates the
product's service account (SA) in the tenant realm, bound to the product's registered key, and
tells cloud over the existing security-event channel. The browser then goes to cloud, where the
user's signed request stages the manifest's role. Cloud confirms the pending assignment to
wendy-auth. When the browser returns, wendy-auth completes the attempt and queues the signed
activation event in one transaction. Cloud applies the staged role on receipt of that event.
The flow needs just one Allow.

WDY-4639 implements the wendy-auth side and WDY-4640 implements the Cloud side. The wire
contracts are in `conformance/set/README.md`, `wendycloud/v2/product_consent.proto`,
`wendycloud/v2/organizations.proto` and `wendyauth/v1/auth_service.proto`.

```
auth consent screen (Allow)
  -> auth: create a disabled SA or retain the existing connection, queue creation SET
  -> SET product-service-account-created (auth -> cloud)
       cloud: record the attempt, preserve the current role on re-consent
  -> leg A: browser auth -> cloud  /connect-product
       cloud page: GetProductConsent, user signs UpdateMemberRole
       cloud: commit the pending assignment without changing effective access
  -> AuthFabric.ConfirmProductConsent (cloud -> auth)
  -> leg B: browser cloud -> auth  <iss>/product-consent/callback
       auth: on confirmed success, activate the manifest and queue the activation SET
       browser: return to the product with the result
  -> SET product-consent-activated (auth -> cloud, asynchronous)
       cloud: apply the matching pending assignment once
```

## Invariant

A first consent grants no usable access until it succeeds. A failed re-consent preserves the
previously approved rights.

- **Fixed targets.** No leg carries a URL. wendy-auth sends the browser to the cloud console
  origin in its own configuration, and to the product's return address in its product registry.
  cloud sends it to the callback under the issuer of the event it verified
  (`ProductConsent.callback_url`).
- **One-time state per attempt.** Only the consenting user's browser holds `state`; wendy-auth
  acts on a callback only with it, once.
- **Callbacks carry no authority.** The consenting user signs the role change. Cloud confirms
  that exact assignment to wendy-auth on the authenticated Fabric connection. The browser can
  neither supply that confirmation nor choose which assignment counts.
- **Disabled until success.** A first consent requires both a stored confirmation and the matching
  `granted` callback. A retry can reuse a disabled account. No background job enables it.
- **No provisional access.** Neither staging nor confirmation changes effective Cloud rights.
  A closed browser, failed confirmation or rejected callback leaves the prior role intact on
  re-consent. A first connection has no Cloud role until activation.
- **The product gets a result, never a token.** It gets its tokens itself, with its own key (RFC
  7523), once connected.

## Values

| name | made by | form | where it travels |
|---|---|---|---|
| `consent_id` | wendy-auth, per attempt | `[A-Za-z0-9_-]{16,64}`; auth makes 128 random bits, base64url | both events, both browser legs, signed role change and Fabric confirmation |
| `state` | wendy-auth, per attempt | 256 random bits, base64url (43 chars) | leg A, leg B only; never in the event, never stored or logged by cloud |
| `organization_id` | | the tenant UUID (== cloud `organizations.id`, == `Envelope.tenant`) | leg A, both event envelopes, signed role change and Fabric confirmation |

wendy-auth stores `state` hashed with: realm, `consent_id`, the consenting user's sub, the
browser session that pressed Allow, an expiry of **15 minutes** from issue, and used/unused.

An attempt is one press of Allow: a first consent, a retry of one that did not finish, or a
re-consent to a wider manifest version. It is a **re-consent** only when the SA is connected now
(enabled, with a recorded consent not removed); an SA never connected, or removed on the
Connected products page, makes a **first** consent. Both events carry `consent_kind`. A new attempt gets its own
`consent_id`, `state` and creation SET. Only successful completion queues an activation SET.

## Leg A: wendy-auth -> cloud

```
GET <cloud console origin>/connect-product?organization_id=<tenant uuid>&consent_id=<consent_id>&state=<state>
```

`<cloud console origin>` comes from wendy-auth's configuration. wendy-auth sends it only after the
event is committed to its outbox; the event may still land after the browser.

The cloud page:

1. Needs the user signed in to the console for `organization_id` (the console's normal sign-in).
   GetProductConsent answers only a caller whose identity `(iss, sub)` equals the event's
   `(iss, consented_by)`.
2. Calls `ProductConsentService.GetProductConsent(organization_id, consent_id)`. On `NOT_FOUND` it
   retries every 2 seconds for up to 30 seconds. Still `NOT_FOUND`, or `FAILED_PRECONDITION` (replaced, or expired: a pending consent lives
   15 minutes from the event's `event_timestamp`, as long as wendy-auth's `state`): it
   shows its own error ("start again from Wendy Auth") and does not redirect, since it has no
   callback address. The attempt expires unused. A first SA stays disabled and a connected SA keeps its rights.
3. Signs `OrganizationService.UpdateMemberRole` immediately using the returned
   `organization_id`, `member_user_id` as `user_id`, `role_id` and `consent_id` as
   `product_consent_id`. The console displays progress while Cloud stages and confirms the
   role. The only Allow or Deny appears in wendy-auth.
4. Sends leg B with the result below. The page treats `state` as opaque and passes it on as is.

| result | when |
|---|---|
| `granted` | Cloud committed the pending assignment and wendy-auth acknowledged the confirmation |
| `forbidden` | `UpdateMemberRole` answered `PERMISSION_DENIED` |
| `error` | any other failure after step 2 |

## Staging and confirming the assignment

A normal role change omits `product_consent_id` and leaves all consent attempts untouched.
A present field must contain a valid attempt ID. Cloud applies the usual signature,
`member:set-role` and role permission checks. Before staging the role it also checks the
latest unexpired event for that tenant and member. The authenticated signer must match
`(iss, consented_by)`, the member must match the service account, and the explicit `role_id`
must resolve to the event's built-in role. A mismatch fails without staging or confirming.

Cloud durably associates the exact signed assignment with this attempt. It keeps the effective
role and bindings unchanged. An identical retry can resume confirmation of the same pending
assignment. Any different assignment needs a new attempt. A successful response for the
consent path acknowledges staging and confirmation only.

Only after commit, the Cloud runtime calls `wendyauth.v1.AuthFabric/ConfirmProductConsent`
on the existing authenticated Fabric connection. Use the capability advertised by
`GetCapabilities`. If unavailable, fail closed. The browser never calls this method.

| Field | Source |
|---|---|
| `correlation_id` | The request trace ID |
| `realm`, `tenant_uuid` | The verified issuer's realm slug and its immutable tenant UUID |
| `consent_id`, `product`, `manifest_version` | The verified event for the signed attempt |
| `service_account_sub` | Event subject matching the staged member |
| `consented_by` | Event consenter matching the authenticated signer |
| `cloud_role` | Built-in role name matching the staged assignment and manifest |

Wendy-auth admits only the Cloud runtime for that tenant. It verifies the realm and tenant
together, excludes the system realm, and matches all consent fields to the latest unused,
unexpired attempt and its registered manifest. It records confirmation atomically and returns
OK only after commit. This records no browser state and does not activate or consume the
attempt. An unknown, mismatched, superseded, used or expired attempt cannot be confirmed.

After a timeout Cloud may retry the same confirmation while the attempt and assignment
remain current. A duplicate for the same pending assignment returns OK without a second
effect. The trace ID is for diagnostics. Never reapply an old role to retry confirmation.
Cloud reports success only after acknowledgment. If confirmation fails, report an error
and preserve previous access on re-consent. A lost reply alone cannot authorize activation.

## Leg B: cloud -> wendy-auth

```
GET <callback_url>?consent_id=<consent_id>&state=<state>&result=<result>[&missing_permission=<cloud permission id>]
```

`callback_url` is `<iss>/product-consent/callback`, `<iss>` being the realm issuer of the event
(e.g. `https://auth.wendy.sh/realms/acme/product-consent/callback`). `missing_permission` is
optional, display only, sent with `forbidden` when the page knows which permission was missing.

wendy-auth:

1. Finds `state`: unused, unexpired, same `consent_id`, same browser session, and the signed-in
   user is the consenting user. Anything else: an error page, nothing changes, the state is not
   consumed.
2. Checks the latest attempt under lock. A `granted` result also requires the stored Fabric
   confirmation for that exact attempt and a new check of the consenter's required rights.
   Missing confirmation or lost rights produce an error. A browser result alone can never
   enable an account or update a connected product.
3. Consumes the matching state and applies the outcome in one transaction. Only on confirmed
   success does it also enqueue `product-consent-activated` in the same transaction, using the
   existing Cloud SET outbox. If the enqueue fails, activation and state consumption roll back
   together. An unsuccessful or abandoned callback produces no activation event.

| Outcome | First consent | Re-consent |
|---|---|---|
| Confirmed `granted` | Enable the SA and record consent | Apply the new manifest version |
| `forbidden` | Delete the pending SA and show the missing permission | Keep the prior version |
| Error, unconfirmed `granted` or unknown result | Leave the SA disabled for retry | Keep the prior version |

After confirmed success, wendy-auth redirects immediately to the product. The redirect
acknowledges the Auth transaction. The new Cloud role may still be pending while the outbox
delivers the activation event. Other outcomes show a screen with a link back.

## Back to the product

```
GET <product return address>?result=<connected|denied|error>&tenant=<tenant uuid>&issuer=<realm issuer>&subject=<SA sub>[&state=<the product's state>]
```

The return address is the product's, from wendy-auth's product registry. `denied` covers
`forbidden`, and a Deny on the wendy-auth screen (no SA, no event, no leg A). `state` is echoed only when the product passed one when it opened the
consent screen (that entry is wendy-auth's, WDY-4639). No code, no token: the product does its own
RFC 7523 grant at `issuer`'s token endpoint with `sub = subject`. A result is not proof; the grant
is.

## Recording the creation event in Cloud

`https://schemas.wendy.sh/secevent/product-service-account-created`, specified with its vectors in
`conformance/set/README.md`. cloud verifies it like any principal SET, then:

- requires `Envelope.tenant` to be the organization of the signing realm (`iss`);
- on `first`: creates the member row of identity `(iss, sub)` in organization `Envelope.tenant`,
  or resets an existing one before anything else, to `role_source` `none`, no role and no
  binding of any kind, including the device-role binding cloud's `organization_members` trigger
  adds on every join (`default_device_role_id`, migration 000124);
- on `reconsent`: the existing row keeps its role and bindings until activation;
- records the consent under `consent_id` (once; a repeat changes nothing). A consent with a later
  `event_timestamp` for the same `(organization, sub)` replaces the earlier ones, which then
  answer `FAILED_PRECONDITION`; so does a consent 15 minutes after its `event_timestamp`, so a
  reopened leg-A URL cannot sign a grant for an attempt wendy-auth has dropped.

A first-consent SA remains without role or binding through staging and confirmation. Neither
the organization's default role, the default device role nor the built-in member role on the
first call (`RealmMembershipProvisioner`) applies while it waits.

## Applying the activation event in Cloud

`https://schemas.wendy.sh/secevent/product-consent-activated` is a tenant-realm principal
SET addressed only to Cloud. It uses the creation event's body layout and the same tenant,
issuer, service account subject, product and display name, manifest version, built-in role,
consenter, consent kind and `consent_id`. Auth stamps the callback's activation time in
`event_timestamp` and issues a new SET `jti`. The creation time still determines attempt
ordering and the 15-minute callback deadline.

1. Verify the signed SET, its audience, tenant and subject as for creation. Check the activation
   timestamp against the original attempt window. Re-signing a delivery cannot extend it.
2. Lock the current attempt and its exact staged assignment. Match the event fields above to
   the attempt and the signed assignment. Require the same live tenant, member and role.
   An event cannot create a missing attempt, stage a role, replace the signed role or revive
   a disabled or removed connection.
3. Apply the staged role and mark the attempt applied in one transaction. Acknowledge only
   after commit. A duplicate delivery has no second effect, even if a different SET `jti`
   arrives after another role change. A stale, superseded or mismatched activation changes
   no rights. A delayed creation event cannot clear an applied role.

The outbox retries transient failures and lost acknowledgments without another Allow.
Each delivery signs the original activation data again with a fresh `jti`, `iat` and `exp`.
Preserve the activation timestamp and attempt identity. Cloud deduplicates both SET deliveries
and application of the staged assignment. A retry after rollback can still apply it once.
An undelivered activation leaves the Cloud role unchanged. Use the existing outbox failure
and redelivery procedures for persistent delivery errors.

Removing a product on the Connected products page disables the SA in wendy-auth and sends
the existing account-disabled event. Any outstanding activation for the removed connection
can no longer grant access.
