# Tunnel v1 wire conformance

The authoritative contract is
[`wendycloud/tunnel/v1/tunnel.proto`](../../wendycloud/tunnel/v1/tunnel.proto).
It fixes the identity-blind broker boundary, canonical proof inputs, ephemeral
principal request, pki-core attestation, HPKE envelope, session admission, and
presence ownership rules.

`wendycloud.tunnel.v2` carries the same contract with a string target identity;
see [Tunnel v2 wire conformance](#tunnel-v2-wire-conformance) at the end of this
document. Everything between here and there is the v1 contract, and v2 inherits
all of it.

Implementations must test these invariants before enabling the v1 services:

- `tunnel.proto` in the repository root remains the unchanged legacy API.
- The principal's existing §4.1 cert-bound request signature covers the complete
  request body, including target, symbolic service, and ephemeral caller key.
  Cloud submits both to pki-core; neither crosses the broker boundary. Pki-core
  returns a short-lived identity-free attestation over the exact request and key
  bindings. The broker independently verifies that signature and Cloud's KMS
  session-grant signature and requires their audience/request/key bindings to
  agree. Thus Cloud cannot fabricate principal authority. Other broker-facing
  messages and signed grants contain no user, organization, asset, service,
  hostname, port, `sub`, certificate, or Wendy identity.
- The signed §4.1 descriptor `nonce` is pki-core's sole single-use replay key;
  first use consumes it and an identical duplicate is rejected. The body's
  16-byte `request_id` is only an opaque caller request/idempotency identifier,
  never a second replay key. Replay state is retained through descriptor expiry
  plus 60 seconds of verifier clock skew and then reaped.
- Pki-core derives the request verifier and algorithm from the validated leaf
  and extracts its tenant from the Wendy SPIFFE SAN. Tunnel v1 permits only
  RFC 9964 ML-DSA-44/65/87 (default ML-DSA-65); ES256 is not authorized for
  this purpose. Header/leaf algorithm substitution and downgrade fail closed.
- Every P-256 SPKI uses one canonical strict-DER form: `id-ecPublicKey`, named
  `prime256v1`, and an uncompressed point. Ingress parse/re-serialize equality
  is mandatory and bindings hash only those canonical bytes.
- Agent signing and HPKE key-agreement SPKIs are distinct P-256 keys. Presence
  open supplies the signing SPKI whose exact DER hash is lease-bound; a proven
  route retains it for agent-role join proofs. Caller join proofs use the SPKI
  supplied to CreateSession after both pki attestation and Cloud grant bind it.
- HPKE is RFC 9180 base mode
  `DHKEM(P-256,HKDF-SHA256)+HKDF-SHA256+AES-128-GCM`; envelope info, AAD,
  encapsulated key, and ciphertext reproduce GrantKit's exact canonical tuple
  and grant binding hash. AAD contains session/request context only; service
  data exists only inside the bound HPKE plaintext and Cloud audit.
- HPKE base mode is not Cloud sender authentication. Before decrypt or dial,
  the agent independently resolves the grant `kid` through Cloud's rotating,
  issuer-pinned JWKS and verifies Cloud KMS signature, exact issuer/current
  boot audience/session/routing/presence/key bindings, time bounds, canonical
  envelope hash, and HPKE context. Any failure performs no decrypt and no dial.
- Broker audiences are 256-bit CSPRNG boot-incarnation identifiers, never
  persisted or reused. Cloud selects only a current live incarnation; restart
  makes every old grant/attestation fail audience even if still unexpired.
- HPKE info/AAD exactly match typed GrantKit `TunnelHPKEContext`: session and
  opaque route plus raw SHA-256 of the agent key-agreement SPKI DER in info;
  session plus raw SHA-256 of the exact decoded caller payload in AAD. GrantKit
  reconstructs and verifies that context rather than accepting caller bytes.
- Canonical `DialInstruction` plaintext is exactly 4096 bytes using a final
  random authenticated padding field; HPKE ciphertext plus GCM tag is exactly
  4112 bytes. Receivers validate AEAD, exact size, and canonical/semantic fields
  before ignoring padding.
- DATAGRAM `RequestTunnelResponse` exposes 1..32 opaque destination ids to the
  caller without ports, hosts, agent, or target details. Cloud verifies that
  their unique set exactly equals the encrypted instruction's authorized
  destination-id set before broker session creation and before responding. The
  broker never receives this Cloud-to-caller list; TCP responses keep it empty.
- Presence and join proof preimages use the documented domain strings and
  32-bit big-endian length prefixes. Roles, exact artifact bytes, audience,
  opaque handles, and one-use challenge bytes are covered by signatures.
- Presence reconnect creates a fresh challenge and never steals an active
  owner. Renewal preserves route/key bindings while rotating lease `jti`.
- Logical session offers have stable opaque offer/session ids and at-least-once
  delivery across presence reconnects until admission expiry. Acknowledgement
  is idempotent receipt only and never consumes the session grant `jti`.
- CreateSession consumes the pki-core attestation `jti` and exact attestation
  hash when it first reserves the session. Only a byte-identical full request is
  an idempotent retry; conflicting attestation, grant, caller key, or envelope
  reuse is rejected. Session grant `jti` is consumed only by the atomic
  active-pair transition. Admission ends at `exp` and an active relay ends at
  `relay_exp`, which is no more than 3600 seconds after `iat`.
- Dial/frame compatibility covers TCP byte streams plus the legacy DATAGRAM
  UDP-flow and agent ICMP echo modes with transport-specific field limits.
  DATAGRAM ports occur only in up to 32 encrypted Cloud-authorized destination
  mappings; frames carry opaque destination ids. Sessions allow 64 live flows,
  16 new flows per rolling second, and expire flows after 2 minutes idle.

## Vector file

[`blind-attestation-vectors-v1.json`](blind-attestation-vectors-v1.json) is the
authoritative cross-language golden fixture. It pins the full two-signer path:
a complete protobuf request body and cert-bound request signature, the mandatory
audited Cloud-to-pki Envelope, an identity-free pki-core attestation, a Cloud KMS
session grant, a real HPKE seal, role proofs, attestation consumption/retry, and
negative cases that prove neither signer can substitute for the other.
The pki-core attestation is a compact JWS whose protected `alg` is exactly
`ML-DSA-65` (RFC 9964 pure, empty context) and whose protected `typ` is exactly
`tunnel-principal-attestation+jwt`; the Cloud session grant is a compact JWS
whose protected `typ` is exactly `tunnel-session-grant+jws` and whose `alg`
remains `ES256`. The attestation signer is a dedicated pki-core key that is
purpose-separated from both the Cloud signing key and the principal's request
key; in production its public half is published through
`CAEngine.GetTunnelAttestationJWKS`.

The authoritative blind-attestation fixture is organized as:

- `keys`: fixed test-only P-256 private scalars plus two ML-DSA-65 keys — the
  pinned principal key, and the pki-core attestation key given as its 32-byte
  `seed_hex` with the `public_jwk` served by the attestation JWKS — with DER
  SubjectPublicKeyInfo values and the raw-hex plus unpadded-base64url SHA-256
  SPKI bindings. Signing, key-agreement, Cloud signing, and HPKE sender keys are
  distinct. The attestation seed is SHA-256 of the ASCII `kid`, so the key pair
  is reproducible from the file alone.
- `principal_request`: the complete policy-bearing protobuf body, cert-bound
  request descriptor, root/leaf test chain, exact protected header and ML-DSA-65
  signature, request/key hashes, and the boundary marking runtime certificate
  status as authoritative. The cert-bound descriptor's `target` object has
  exactly two members, `{asset_id, service}` — `asset_id` is the body's
  `target_asset_id` (int in v1, the lowercase-uuid string in v2) and `service`
  is the body's `service`, with no `tenant` member — and its `body_sha256` is
  unpadded base64url(SHA-256()) over the canonical strict proto3 encoding of
  `TunnelPrincipalRequestBody` (ascending fields, minimal varints, omitted
  proto3 defaults, no unknown/duplicate/non-ascending fields), the same strict
  decode/re-encode rule verification step 1 applies to every payload.
- `cloud_to_pki_envelope` and `pki_attestation`: the exact audited Envelope,
  principal request in `signed_artifact`, payload bytes, dedicated ML-DSA-65 pki
  signing key, identity-free claims, and alternate valid attestation signature.
  Both attestation signatures are minted by pki-core's own serializer; this
  repository does not hand-mint them.
- `dial_instruction`: the exact 4096-byte canonical protobuf plaintext,
  authenticated padding from one fixed, one-time CSPRNG sample (never a
  repeated-byte pattern), two ordered authorized DATAGRAM mappings, and the
  exact caller-visible opaque destination-id list.
- `hpke_envelope`: exact info and AAD, a valid fixed P-256 encapsulated key, a
  real RFC 9180 base-mode 4112-byte seal, component digests, and the canonical
  envelope-preimage length/hash. Every preimage byte is reconstructable from
  the listed components. `alternate_valid` is a second real seal used by the
  conflicting-envelope case.
- `cloud_artifacts`: exact sorted-key presence/session JSON, protected JOSE
  headers, pinned valid Cloud ES256 compact JWS values, and the exact JWKS that
  verifies them. Alternate valid grant signatures distinguish exact bytes from
  equivalent claims. The alternate-envelope grant retains the same `jti` and
  `session_id` while binding the second valid envelope.
- `proofs`: presence, caller-join, and agent-join domains, roles, challenges,
  exact canonical preimages/digests, and valid raw P-256 signatures.
- `principal_request_replay_cases`: first use consumes the signed descriptor
  nonce and an identical duplicate is rejected without changing replay state;
  the body `request_id` remains the same opaque idempotency identifier in both.
- `malformed_protobuf_cases`: compact deterministic mutation recipes against
  the canonical dial fixture, covering invalid padding size, string/control/descriptor bounds, and
  transport/destination semantic violations. Except for the dedicated size
  failure, each dial recipe rebalances padding from the fixed sample to remain
  exactly 4096 bytes and declares the precise semantic rule it must reach.
- `create_session_cases` and `reference_replay_cases`: first reservation,
  exact retry, attestation consumption, conflicting grant/attestation/key/
  envelope reuse, a valid second session rejected by the broker-global
  attestation replay index, plus exhaustive
  typed reference events for acknowledgement, failed/partial proofs,
  disconnects, fingerprint-aware exact create retry versus conflicting create,
  atomic ACTIVE consumption, replay rejection, retention, unknown events, and
  invalid transitions. Every agent proof attempt requires prior offer
  acknowledgement. Exact fingerprint retries return the current reservation
  unchanged in both WAITING and ACTIVE; conflicting fingerprints return
  `ALREADY_EXISTS` unchanged in both states. The replay model is a process-local
  conformance oracle, not the broker's runtime persistence implementation.
- `negative_cases`: named header, claim, Envelope-kind, target/body semantic, expiry,
  audience, signer, request/key/attestation/envelope binding, HPKE context,
  proof, and attestation-replay substitutions.
- `clock_allowance_cases`: the one clock rule (a time written by another machine
  may be up to 60 s off, either direction). The `negative_cases` time recipes
  `now_at_expiry_plus_61` (verifier time 61 s after the artifact's `exp`) and
  `grant_window_back_61` (the session grant's `iat`, `exp` and `relay_exp` all
  moved 61 s earlier, so its `iat` is 61 s before the attestation's and it still
  has a 60 s lifetime and `relay_exp - iat` = 3600) must be refused with
  `REJECT_TIME`. The matching `_59` recipes here must be accepted
  (`ACCEPT_TIME`: the time checks pass; every other check is as in the base
  artifact). For a tunnel principal request, PKI checks the descriptor window
  with `iat <= now + 60` and `now < expiry + 60`. This recipe covers that
  window alone. The grant recipes move the whole window, not `iat` alone, so
  neither case trips the 60 s grant lifetime or the 3600 s `relay_exp` cap. The exact 60 s boundary second is not pinned. The grant's
  `exp <= attestation exp` cap has no allowance (`session-outlives-attestation`).

Standard-base64 fields end in `_b64`; unpadded base64url fields say `_b64url`.
Large plaintext/ciphertext values, both envelope preimages, and the fixed
padding sample are stored in full, not as illustrative prefixes. Malformed
protobuf values are represented as recipes to avoid duplicating the 4096-byte
fixture for every negative case.

## Verification requirements

Consumers must load this checked-in JSON and reconstruct values with their
production protobuf, JOSE, P-256, SHA-256, HPKE, and canonical proof-input
implementations. Comparing duplicated constants without parsing, hashing, or
signature verification is not conformance. In particular, a receiver should:

1. Strictly decode and re-encode both protobuf payloads byte-for-byte, including
   omitted proto3 defaults and the final authenticated padding field. Reject
   unknown fields, duplicate/nonascending fields, explicit defaults, overlong
   varints, and every named semantic violation by reconstructing the malformed
   recipes. Confirm that every semantic mutation other than the dedicated size
   failure is still exactly 4096 bytes and reaches its declared rule.
2. Derive classical public keys from fixed scalars, derive the attestation
   ML-DSA-65 key pair from its seed and confirm it reproduces the published
   `public_jwk`, parse the ML-DSA leaf, reproduce each SPKI binding, and verify
   the principal request, pki attestation, Cloud artifacts, and join
   signatures,
   including every `alternate_valid*` signature over its declared payload or
   claims.
3. Rebuild HPKE info/AAD and every explicit envelope preimage, verify their
   lengths and hashes, then open every real seal to its exact 4096-byte
   plaintext.
4. Enforce exact protected headers, validated-leaf request keys, certificate
   tenant/Envelope tenant equality, exact issuer/audience/type, claim windows,
   request/key/envelope bindings, role/challenge separation, and every named
   negative.
5. Drive every typed reference replay event and invalid transition, failing
   unknown events closed, distinguishing a byte-identical fingerprint retry
   from conflicting reuse, requiring acknowledgement before every agent proof
   attempt, preserving state/fingerprint after every rejected event, and
   checking retry/conflict behavior before and after ACTIVE consumption.
6. Consume the pki-core attestation `jti` and exact attestation hash on initial
   reservation. Treat only byte-identical grant, attestation, caller key, and
   envelope input as an exact retry; preserve the original reservation on every
   conflicting reuse. Enforce both replay indexes broker-wide, including across
   distinct otherwise-valid session/grant ids. Consume the Cloud session-grant
   `jti` only at the atomic verified caller+agent ACTIVE transition.

Certificate-chain and signature checks are reproducible offline. Certificate
status/revocation is intentionally not: implementations must obtain an
authoritative status result from pki-core's runtime trust path and must not treat
the fixture's status recipe as evidence of current certificate validity.

ECDSA and ML-DSA signing are randomized, so pinned signatures are snapshots to verify, not
bytes to reproduce by re-signing. The canonical payloads, bindings, proof
preimages, HPKE seal (fixed test sender scalar), and all hashes are deterministic.
Regenerate only for an intentional wire-contract revision, generate twice to
confirm all non-ECDSA bytes are stable, and have at least one independent
implementation verify the proposed replacement before committing it.

All private test material represented by the JSON is public fixture data. It MUST NOT be used
for production, development credentials, examples that might be copied into a
deployment, or any purpose beyond conformance testing.

## Tunnel v2 wire conformance

The authoritative contract is
[`wendycloud/tunnel/v2/tunnel.proto`](../../wendycloud/tunnel/v2/tunnel.proto).
The original v2 admission contract differs from v1 in the package and
the target identity type.

```
string target_asset_id = 1;   // was int64
```

`assets.id` has been a `uuid` since Cloud migration 000073. A uuid does not fit
in an int64 and no truncation preserves identity, so v1's field could not be
filled at all. All other admission messages, field numbers, rules, and domain
strings above continue to apply to v2.

### What v2 does not change

The HPKE and proof domain-separation strings keep their `wendycloud.tunnel.v1/`
spelling in v2:

- `wendycloud.tunnel.v1/hpke-info/1`
- `wendycloud.tunnel.v1/hpke-aad/1`
- `wendycloud.tunnel.v1/hpke-envelope/1`
- `wendycloud.tunnel.v1/presence-proof/1`
- `wendycloud.tunnel.v1/join-proof/1`

These are frozen GrantKit constants, not package names. Re-spelling them would
be a separate, breaking change to every signer and verifier in the fabric, and
it is deliberately not part of the identity flip.

### Target identity rule

v1's `target_asset_id` rule was "positive". For v2 the equivalent rule over a
string identity is:

- present — a non-empty string; proto3 omits the field at its default, so an
  absent field and an empty string are the same rejection;
- well-formed — the 8-4-4-4-12 hyphenated form, hex digits only;
- canonically spelled — **lowercase**. Postgres renders `uuid` lowercase and
  Swift's `uuidString` renders it uppercase, so the canonical spelling is
  pinned here rather than left to whichever side serializes last. An uppercase
  but otherwise valid uuid is a rejection, not a normalization;
- equal to the signed descriptor's `target.asset_id`, byte for byte, exactly as
  v1 required the integers to be equal.

### Vector file

[`blind-attestation-vectors-v2.json`](blind-attestation-vectors-v2.json) is the
authoritative cross-language golden fixture for v2. Its organization, field
naming, base64 conventions, and every section are identical to
[`blind-attestation-vectors-v1.json`](blind-attestation-vectors-v1.json); read
the v1 sections above for the layout. The verification requirements are the same
list, plus the target identity rule.

The two identity-shaped negative cases are restated for a string:

- `principal-request-target-asset` mutates the descriptor's `target.asset_id` to
  a different, equally well-formed uuid (was `descriptor_asset_id_to_43`);
- `principal-request-body-nonpositive-target` is replaced by three cases —
  `principal-request-body-empty-target`,
  `principal-request-body-malformed-uuid-target` (a truncated uuid), and
  `principal-request-body-uppercase-uuid-target` — each of which must reach the
  `target_asset_id` rule.

Everything else in `negative_cases` and every `malformed_protobuf_cases` recipe
is carried across unchanged; the dial-instruction fixture is byte-identical to
v1's, so all 18 dial recipes and the 4096/4112-byte sizes are untouched.

### What necessarily moved, and what did not

`target_asset_id` sits inside the protobuf body that the §4.1 signature covers,
so the flip propagates: body bytes -> `canonical_body_sha256` -> descriptor ->
`request_hash` -> the ML-DSA-65 principal signature -> the audited Envelope ->
the pki attestation -> its hash -> the HPKE AAD (it binds `request_hash`) -> a
new seal -> `dial_instruction_hash` -> the Cloud session grants -> the two join
proofs (they bind the session-grant bytes). Bit-identical to v1: every private
scalar, the presence lease and its proof, the 4096-byte dial plaintext with its
padding sample, the HPKE `info`, and all five domain strings.

### ML-DSA test material

The ML-DSA-65 principal key and its test chain — root, leaf, and the
swapped-key leaf used by `principal-request-swapped-leaf-signing-key` — are
freshly minted for this set. The v1 private key was never checked in, so no v2
signature could be produced under it. The new chain mirrors v1's exactly: same
subjects, same SPIFFE SAN (and therefore the same tenant as the audited
Envelope), same serials, same validity windows, same extensions, and DER
lengths identical to v1's. This costs nothing in coverage, because these
vectors are verified against the `x5c` and root the file itself carries, as
v1's always were.

All private test material represented by the JSON is public fixture data. It
MUST NOT be used for production, development credentials, examples that might be
copied into a deployment, or any purpose beyond conformance testing.

## Offer refusal (tunnel v2)

`wendycloud.tunnel.v2` lets an agent refuse a session offer with a reason
(`PresenceOfferRefusal`, `SessionRefused`); `wendycloud.tunnel.v1` has no such
message. No vector covers it, because no signed or hashed input changes.
Implementations must test these invariants before sending or serving it:

- An agent sends a refusal only on a presence stream whose `PresenceAccepted`
  set `offer_refusal_supported`. A broker without the message closes the stream
  on it, so a missing flag means "do not send", never "try".
- The broker accepts a refusal only from the proven owner of the session's
  route, with the offer's exact `offer_id` and `session_id`, while the session
  is `WAITING_FOR_ENDPOINTS`. Every other refusal is ignored and leaves the
  stream open.
- A refused session is `TERMINAL`: it is not redelivered, never becomes
  `ACTIVE`, and its grant `jti` stays unconsumed.
- The broker sends `SessionRefused` only to a caller whose `JoinProof` it has
  verified, as the last message, and then ends the stream with
  `FAILED_PRECONDITION`. It never sends it to the agent role.
- The reason is one `SessionRefusalReason` value. Nothing else about the agent,
  the target or the service crosses the broker, and an unknown value reads as
  `SESSION_REFUSAL_REASON_UNSPECIFIED`.
- A refusal grants nothing. A caller treats a refused session as one that was
  never admitted.

## Operator certificate revocation (tunnel v2)

[`withdrawal.proto`](../../wendycloud/tunnel/v2/withdrawal.proto) defines the
private Cloud-to-broker grant withdrawal service. Implementations must test
these cases before enabling either producer or receiver:

- The public relay listener exposes neither withdrawal method. Private access
  requires the allowlisted Cloud API workload identity on each method and the
  configured transport audience. A relay/API-shared identity, server-auth TLS
  alone, a different service, or stale or wrong-audience credentials fail
  closed. The withdrawal request additionally needs its purpose-specific signed
  artifact. Missing capability, an incompatible version, or `UNIMPLEMENTED`
  leaves the pending cutoff undelivered. Enable production sending only after
  the authorized private receiver is live in production.
- Build the Envelope through production serialization. Reject a populated
  tenant or payload, missing or wrong protocol version/message type/artifact
  kind, and a missing, noncanonical or signed-claim-mismatched correlation UUID.
  Reject malformed/oversize JWS, changed signature, wrong Cloud `iss` or `kid`,
  unexpected claims (such as `sub` or a certificate), duplicate JSON members,
  or an old boot `aud`. Re-sign wrong-type specimens with the same test key to
  check that a valid admission token cannot withdraw and a withdrawal cannot
  admit. Test exact skew, lifetime and relay-deadline boundaries and overflow.
- Derive the target binding from `cloud_artifacts.session.compact_jws` in the
  v2 vector above. `grant_sha256` must be
  `i6rnRGTde2z3xyWl99JdMZCtzRv14y650pjKRJRNKY4`. The distinct valid signature
  in `alternate_valid_compact_jws_same_claims` must produce
  `J9V36MeaJR5IGD4__aF-P3q25XxKPZEcVmjkG2buppE` and fail to withdraw a
  reservation for the first encoding. The ES256 fixture supplies exact grant
  bytes for hashing. Use distinct test ML-DSA-65 signing material for valid
  withdrawal specimens and run signature checks through the production verifier.
- Race withdrawal with the first reservation, a parked endpoint and the
  second proof's activation. When withdrawal wins before reservation, a late
  valid `CreateSession` for the same grant creates no offer, session or replay
  consumption. When the reservation wins, the broker terminates that session,
  preserves its existing replay entries and reports `TERMINAL` for an otherwise
  valid exact create retry. Reject conflicting grant and attestation reuse as
  before. An unrelated valid v2 grant, v1 session or Lite session is unaffected.
- With both relay directions active, block local writers and queue frames.
  `APPLIED` follows local cutoff in both directions. No pending queue drains
  after application. Account separately for bytes previously given to gRPC and
  endpoint effects completed before cutoff. A late join or outstanding offer
  cannot activate the withdrawn grant.
- Drop an acknowledgement. Resend the exact artifact, then refresh `iat` and
  `exp` under the same withdrawal `jti`. Each live retry yields `APPLIED`
  without a repeated cutoff. A concurrent duplicate waits for local shutdown.
  Reusing the withdrawal `jti` with another binding fails without mutation.
  Fill the bounded withdrawal store, verify safe refusal without eviction,
  then cross the retention boundary and check `EXPIRED` without a new barrier.
  Restart the broker and verify that the old artifacts fail audience validation.
- Deliver a verified revocation on one Cloud replica before another records
  the binding and verify `CreateSession` is suppressed. Reverse the order while
  `CreateSession` is in flight and verify durable withdrawal and retry after a
  lost delivery. Match only the exact verified operator leaf, including its
  tenant binding. An unrelated operator leaf, a device
  or service-account leaf, and an unverified revocation trigger no withdrawal.
  Check that request metadata, broker status and audit contain only approved
  opaque references and never raw grants, revocation reasons or credentials.
