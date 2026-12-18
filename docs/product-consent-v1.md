# Product consent v1 (WDY-4638)

A tenant user connects a Wendy product with one Allow in wendy-auth. wendy-auth creates the
product's service account (SA) in the tenant realm, bound to the product's registered key, and
tells cloud over the existing security-event channel. The browser then goes to cloud, where the
user's own signed request grants the role the product's manifest names, and comes back to
wendy-auth, which finishes and sends the browser to the product with a result.

wendy-auth builds its half from WDY-4639, cloud from WDY-4640. This file, the security event
(`conformance/set/README.md`) and `wendycloud/v2/product_consent.proto` are the whole contract.

```
auth consent screen (Allow)
  -> auth: SA created DISABLED, event queued in the same transaction
  -> SET product-service-account-created  (auth -> cloud, back channel)
       cloud: member row with NO role, pending consent recorded
  -> leg A: browser auth -> cloud  /connect-product
       cloud page: GetProductConsent, user signs UpdateMemberRole
  -> leg B: browser cloud -> auth  <iss>/product-consent/callback
       auth: state checked and consumed, SA enabled (granted) or deleted (refused)
  -> browser auth -> product return address: a result, never a token
```

## Invariant

Any failure or forged redirect leaves the product with no access.

- **Fixed targets.** No leg carries a URL. wendy-auth sends the browser to the cloud console
  origin in its own configuration, and to the product's return address in its product registry.
  cloud sends it to the callback under the issuer of the event it verified
  (`ProductConsent.callback_url`).
- **One-time state per attempt.** Only the consenting user's browser holds `state`; wendy-auth
  acts on a callback only with it, once.
- **Callbacks carry no authority.** Neither leg can grant anything. cloud's role is granted only by
  the user's signed `UpdateMemberRole`; the role and the member come from the signed event, never
  from leg A. wendy-auth's half was granted by the user's Allow in wendy-auth; leg B only says
  when to switch the SA on.
- **Disabled until success.** The SA cannot get a token before the callback says `granted`. There
  is no sweeper: a retry reuses the disabled SA.
- **The product gets a result, never a token.** It gets its tokens itself, with its own key (RFC
  7523), once connected.

## Values

| name | made by | form | where it travels |
|---|---|---|---|
| `consent_id` | wendy-auth, per attempt | `[A-Za-z0-9_-]{16,64}`; auth makes 128 random bits, base64url | the event, leg A, leg B |
| `state` | wendy-auth, per attempt | 256 random bits, base64url (43 chars) | leg A, leg B only; never in the event, never stored or logged by cloud |
| `organization_id` | | the tenant UUID (== cloud `organizations.id`, == `Envelope.tenant`) | leg A, the event's envelope |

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
   callback address. wendy-auth's state then expires unused; the SA stays disabled.
3. Without asking again (the one Allow, on the wendy-auth screen, covers the cloud role), at once
   sends a signed `OrganizationService.UpdateMemberRole` with
   `{organization_id, user_id: member_user_id, role_id}` from the answer of step 2. cloud checks it
   like any other call (member:set-role, and the signer holds every permission of the role). The
   page shows progress only; it may name `product_name` and `role_name` in it. There is no Allow,
   Cancel or Deny on cloud: the only Deny is on the wendy-auth screen, before any SA exists.
4. Sends leg B with the result below. The page treats `state` as opaque and passes it on as is.

| result | when |
|---|---|
| `granted` | `UpdateMemberRole` succeeded |
| `forbidden` | `UpdateMemberRole` answered `PERMISSION_DENIED` |
| `error` | any other failure after step 2 |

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
2. Marks it used in the same transaction as the effect below.
3. Acts on `result`:

| result | first consent | re-consent (the SA is already connected) |
|---|---|---|
| `granted` | enable the SA, record the consent | record the consent: the SA takes the new manifest version's rights |
| `forbidden` | delete the SA; show the no-permission screen | the SA keeps the version it was connected with |
| `error`, or any other value | the SA stays disabled; a retry reuses it | the SA keeps its version |

Then the browser goes to the product (below): at once for `granted`, from a link on the screen
otherwise.

`granted` is the browser's word, not cloud's: a consenting user who skips the cloud page and
forges it gets an enabled SA with the wendy-auth rights they were allowed to give at Allow, and no
cloud role or binding, so no cloud access. That holds after a remove and re-add too: the re-add is
a first consent, and cloud resets the member row on it.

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
