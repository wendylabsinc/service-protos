# Product consent v1 (WDY-4638)

A tenant user connects a Wendy product with one Allow in wendy-auth. wendy-auth creates the
product's service account (SA) in the tenant realm, bound to the product's registered key, and
tells cloud over the existing security-event channel. The browser then goes to cloud, where the
user's own signed request grants the role the product's manifest names. Cloud confirms the
committed assignment directly to wendy-auth. The browser returns to wendy-auth to complete the
attempt and receive the product redirect. No second user decision is required.

WDY-4639 implements the wendy-auth side and WDY-4640 implements the Cloud side. The wire
contracts are in `conformance/set/README.md`, `wendycloud/v2/product_consent.proto`,
`wendycloud/v2/organizations.proto` and `wendyauth/v1/auth_service.proto`.

```
auth consent screen (Allow)
  -> auth: SA created DISABLED, event queued in the same transaction
  -> SET product-service-account-created  (auth -> cloud, back channel)
       cloud: member row with NO role, pending consent recorded
  -> leg A: browser auth -> cloud  /connect-product
       cloud page: GetProductConsent, user signs UpdateMemberRole
  -> AuthFabric.ConfirmProductConsent (cloud -> auth after role assignment commits)
  -> leg B: browser cloud -> auth  <iss>/product-consent/callback
       auth: state checked and consumed, first SA enabled only on confirmed success
  -> browser auth -> product return address: a result, never a token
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
- **The product gets a result, never a token.** It gets its tokens itself, with its own key (RFC
  7523), once connected.

## Values

| name | made by | form | where it travels |
|---|---|---|---|
| `consent_id` | wendy-auth, per attempt | `[A-Za-z0-9_-]{16,64}`; auth makes 128 random bits, base64url | the event, both browser legs, signed role change and Fabric confirmation |
| `state` | wendy-auth, per attempt | 256 random bits, base64url (43 chars) | leg A, leg B only; never in the event, never stored or logged by cloud |
| `organization_id` | | the tenant UUID (== cloud `organizations.id`, == `Envelope.tenant`) | leg A, the event's envelope, signed role change and Fabric confirmation |

wendy-auth stores `state` hashed with: realm, `consent_id`, the consenting user's sub, the
browser session that pressed Allow, an expiry of **15 minutes** from issue, and used/unused.

An attempt is one press of Allow: a first consent, a retry of one that did not finish, or a
re-consent to a wider manifest version. It is a **re-consent** only when the SA is connected now
(enabled, with a recorded consent not removed); an SA never connected, or removed on the
Connected products page, makes a **first** consent. The event carries which (`consent_kind`). Each attempt has a new `consent_id`, a new `state` and
a new event.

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
   `product_consent_id`. The console displays progress while Cloud assigns and confirms the
   role. The only Allow or Deny appears in wendy-auth.
4. Sends leg B with the result below. The page treats `state` as opaque and passes it on as is.

| result | when |
|---|---|
| `granted` | Cloud committed the role and wendy-auth acknowledged the confirmation |
| `forbidden` | `UpdateMemberRole` answered `PERMISSION_DENIED` |
| `error` | any other failure after step 2 |

## Confirming the assignment

A normal role change omits `product_consent_id` and leaves all consent attempts untouched.
A present field must contain a valid attempt ID. Cloud applies the usual signature,
`member:set-role` and role permission checks. Before changing the role it also checks the
latest unexpired event for that tenant and member. The authenticated signer must match
`(iss, consented_by)`, the member must match the service account, and the explicit `role_id`
must resolve to the event's built-in role. A mismatch fails without assigning or confirming.

Only after commit, the Cloud runtime calls `wendyauth.v1.AuthFabric/ConfirmProductConsent`
on the existing authenticated Fabric connection. Use the capability advertised by
`GetCapabilities`. If unavailable, fail closed. The browser never calls this method.

| Field | Source |
|---|---|
| `correlation_id` | The request trace ID |
| `realm`, `tenant_uuid` | The verified issuer's realm slug and its immutable tenant UUID |
| `consent_id`, `product`, `manifest_version` | The verified event for the signed attempt |
| `service_account_sub` | Event subject matching the assigned member |
| `consented_by` | Event consenter matching the authenticated signer |
| `cloud_role` | Built-in role name matching the committed assignment and manifest |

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
3. Consumes the matching state and applies the outcome in one transaction.

| Outcome | First consent | Re-consent |
|---|---|---|
| Confirmed `granted` | Enable the SA and record consent | Apply the new manifest version |
| `forbidden` | Delete the pending SA and show the missing permission | Keep the prior version |
| Error, unconfirmed `granted` or unknown result | Leave the SA disabled for retry | Keep the prior version |

After confirmed success, wendy-auth redirects immediately to the product. Other outcomes
show a screen with a link back.

## Back to the product

```
GET <product return address>?result=<connected|denied|error>&tenant=<tenant uuid>&issuer=<realm issuer>&subject=<SA sub>[&state=<the product's state>]
```

The return address is the product's, from wendy-auth's product registry. `denied` covers
`forbidden`, and a Deny on the wendy-auth screen (no SA, no event, no leg A). `state` is echoed only when the product passed one when it opened the
consent screen (that entry is wendy-auth's, WDY-4639). No code, no token: the product does its own
RFC 7523 grant at `issuer`'s token endpoint with `sub = subject`. A result is not proof; the grant
is.

## The event, cloud's side

`https://schemas.wendy.sh/secevent/product-service-account-created`, specified with its vectors in
`conformance/set/README.md`. cloud verifies it like any principal SET, then:

- requires `Envelope.tenant` to be the organization of the signing realm (`iss`);
- on `first`: creates the member row of identity `(iss, sub)` in organization `Envelope.tenant`,
  or resets an existing one before anything else, to `role_source` `none`, no role and no
  binding of any kind, including the device-role binding cloud's `organization_members` trigger
  adds on every join (`default_device_role_id`, migration 000124);
- on `reconsent`: the existing row keeps its role and bindings until the new grant;
- records the consent under `consent_id` (once; a repeat changes nothing). A consent with a later
  `event_timestamp` for the same `(organization, sub)` replaces the earlier ones, which then
  answer `FAILED_PRECONDITION`; so does a consent 15 minutes after its `event_timestamp`, so a
  reopened leg-A URL cannot sign a grant for an attempt wendy-auth has dropped.

It grants nothing. The only grant of any kind is the signed `UpdateMemberRole`. Until then a
first-consent SA holds no cloud role and no binding by any path: not the organization's default
role, not the default device role, and not the built-in member that a new SA gets on its first
call today (`RealmMembershipProvisioner`).

Removing a product on the Connected products page disables the SA in wendy-auth; that sends the
existing account-disabled event. Nothing new.
