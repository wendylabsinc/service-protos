# LTE modem conformance vectors (WDY-4690)

Byte layouts and rule vectors for `wendycloud/v2/lte.proto` (Cloud, operator
clients, the device's Cloud calls) and `wendy/agent/apps/v1/lte_modem.proto`
(the agent's private handoff to the LTE service). Rulings: sem 2026-12-21.
`lp(x)` is as in `conformance/registry/README.md`: a uint16 big-endian byte
length, then the UTF-8 bytes.

## Pinned

| item | rule | vectors |
|---|---|---|
| wraps | The registry's key wrap (`conformance/registry/README.md`), HPKE base mode, `MLKEM768-X25519`. Scope kind 4 = `lte_credential`, scope id `<device_uuid>/<intent_id>/<sequence>` (sequence in decimal), recipient kind USER (2). Scope kind 5 = `lte_factory`, scope id `<device_uuid>/<intent_id>/<revision>`, recipient kind DEVICE (1). Never a CUSTODIAN (3) at either scope; `AddWraps` refuses both scopes. UUIDs lower-case; `device_uuid` is the UUID in the device's SPIFFE URI. Plaintext = the 32-byte key whose SHA-256 is the scope's `key_id`. | `factory_vectors`, `credential_vectors` |
| factory seal | AES-256-GCM under a fresh 32-byte key, 12-byte random nonce in `LteSealedPassword.nonce`. `AAD = "wendy-lte-factory-v1" ‖ lp(organization_id) ‖ lp(device SPIFFE URI) ‖ lp(intent_id) ‖ lp(revision in decimal) ‖ lp(key_id)`. Plaintext = the factory password, 1..256 bytes of UTF-8 without NUL. | `factory_vectors` |
| credential seal | As the factory seal with the label `"wendy-lte-credential-v1"` and the report's `sequence` in place of the revision. Plaintext = the last confirmed rotated password, never the factory password. A fresh key and nonce per report. | `credential_vectors` |

The label is a bare prefix, as in the registry seals; the two labels differ,
so a factory seal never opens as a credential seal
(`credential-seal-as-factory-invalid`).

## Files

`writeback-vectors-v1.json` models the ordinary app-secret recovery path.
Each event script starts with a fresh device. `scope` and `password` are
synthetic labels for a version/key pair and a confirmed value. `ordinary`
and `recover` return the label only for a matching eligible wrap. The scripts
cover secret and app deletion after binding removal, denied reads and writes,
and re-publication after a reader change even when the previous write was
acknowledged. The previous recovery version stays readable to its eligible
holders until a replacement commits. `queued` shows the grant revision,
confirmed value and recipient set that the device will publish.

`lte-vectors-v1.json`: `{version, contract, generation, material,
factory_vectors[], credential_vectors[], cloud_report_vectors[],
device_intent_vectors[], resource_vectors[], rotation_vectors[],
modem_selection_vectors[]}`.
`material` holds the device's and a reader's KEM seeds and key ids. **They
are test private keys.**

`factory_vectors[]` are opened with the device key, `credential_vectors[]`
with the reader key. Each gives the binding it is opened under
(`wrap_binding`, `seal_binding`), the `enc_hex` and `wrap_ciphertext_hex` of
the wrap, and the sealed `nonce_hex` and `ciphertext_hex`. `wrap_info_hex` and
`aad_hex` are those bindings' bytes, for checking a layout; a consumer
rebuilds them from the bindings. `expect`: `valid` (opens to `password`),
`unwrap` (the wrap does not open, or opens to a key whose SHA-256 is not
`key_id`) or `seal` (the password does not open). Each invalid case changes
one field: another revision, intent, sequence, device, scope kind, recipient
kind or seal label. `sealed_wrap_info_hex` is what the wrap was made under.

The rule vectors are event scripts, run in order against one fresh state;
each step's `expect` is the outcome of that step.

- `cloud_report_vectors[]`: `SetLteIntent` (`set`), `RemoveLteIntent`
  (`remove`) and `ReportLteModem` (`report`) as Cloud decides them for one
  device. `expect` is the status: `ok`, `invalid`, `precondition`,
  `aborted`, `denied`, `not_found`. Covers: a report at any revision but the
  current one (`aborted`), including one queued before a reader change or an
  explicit replacement; stale sequences (`precondition`); a retried
  identical report (`ok`); queued and old-binding reports after removal
  (`denied`); intent_id reuse; one binding per device; revision order; a
  factory password required on revision 1 and not on reader-only revisions;
  reader bounds 1..32; inventory fields up to 128 bytes
  (`inventory_max_bytes`); one wrap per reader, none without a credential; a
  report without a credential after one of the binding carried one
  (`invalid`), across an explicit replacement too. `read` steps give what
  `GetLteModem` serves one caller (`report`, `recovery_report` by payload,
  `""` = unset; `chain` = `chain_der` non-empty). The caller is `key` (its
  `recipient_key_id`), with or without `device:lte-credential-read`
  (`permission`) and a live approved session (`approved`). A report is
  served only with both and a wrap to `key` in it: a report without a
  credential has no wraps and is never served, to anyone. A `set` step's
  `reader_keys` names its readers (absent: `k1`..`kN`). The last sealed
  password received stays recoverable, as `recovery_report`, after removal
  and while a later binding reports without one, to its own readers only;
  the next report with a credential replaces it. No chain without a served
  report. `view` steps give what a caller holding only `device:read` sees
  (`device_read` false: no permission, `denied`): `modem_state` and
  `observed_at` of the last accepted report (set on `report` steps as
  `state`, `observed_at`), only while that report is of the current binding,
  also before any credential (`""` = unset). Never the report itself.
- `device_intent_vectors[]`: the device applying intents and removals after
  the postbox checks. `factory` is `none` (unset), `opens` or `fails`.
  `expect` is the entry outcome: `applied`, `duplicate`, `rejected_unwrap`,
  `rejected_stale`, `rejected_target`. Covers a reader-only revision with no
  factory password held (refused) and the recovery by a later revision that
  carries one.
- `resource_vectors[]`: the signed `target.resource` of `SetLteIntent` and
  `RemoveLteIntent` (`conformance/reqsig`, LTE intent resource), with the
  `operation` and `payload_type` each method uses. The receiving device
  rebuilds `org/<organization_id>/device/<device_uuid>/lte/<intent_id>` from
  `organization_id`, `device` and `intent_id`, checks `device` is
  `receiving_device`, and compares: `valid` or `resource` (a missing, other
  or upper-case component, another shape, another device).
- `rotation_vectors[]`: the agent's store under the handoff writes (`learn`,
  `begin`, `finish`, `report_state`) and the events `restart`,
  `explicit_replace` and `remove`. The store's factory password is
  `FACTORY`. `after`, when present, is the store after the step. Covers: no
  second pending rotation while one is unresolved, retries of begin and
  finish, a delayed begin that cannot reopen any rotation finished in the
  modem generation (committed or abandoned, after later rotations of either
  outcome and restarts; an earlier generation's is fenced), a finish refused unless its fresh login reached
  the learned modem (`logged_in_modem`, as the WendyOS store's `loggedIn`), a stale finish that cannot confirm
  a later rotation, a restart
  with a pending rotation, a different modem attached before finish,
  fencing by modem_generation after a replacement, FACTORY refused while a
  rotation is pending, and rotation passwords distinct from the factory and
  rotated ones. FACTORY_PASSWORD_REJECTED is accepted before learning
  (generation 0), with a rotation pending and after an explicit
  replacement, and changes no credentials. A `rotated` report restores
  the status after a fresh login to the learned modem with the existing
  rotated password. It requires the current generation, matching
  `logged_in_modem` and no pending rotation. Where present, `modem_state`
  is the state after the step and `changed` indicates whether that step
  caused a new report. Repeating the current state is a no-op.
- `modem_selection_vectors[]`: which passwords the LTE service may present to
  a modem it found, in order (`attempts`), from the learned identity, the
  found one (`""` = could not identify), the generations of the held
  passwords and whether it replaces automatically. A managed password is
  never presented to a modem other than the learned one, nor across
  generations.

Not covered here: the device-signed `ReportLteModem` JWS, which is the
device-signer profile of `conformance/reqsig` with operation
`wendycloud.v2.DeviceLteService/ReportLteModem`; the operator-signed relayed
statements, which follow `conformance/postbox-entry`; and the per-app
local socket through which the Wendy-signed LTE service app reaches the
handoff, with how the agent verifies that app before granting it, which are
WendyOS's, outside this contract (`lte_modem.proto`).

Rulings of sem 2026-12-21 reflected here: inventory is signed in clear and
visible to device viewers, passwords stay sealed; the agent remembers every
finished rotation_id of a modem generation, with no counter or cap.

Generation: `go run conformance/lte/generate.go conformance` (Go 1.27,
standard library). Keys come from `SHA-256(<label>)`; nonces are fixed for
the vectors only. HPKE encapsulation is randomized, so the generator keeps
the committed wraps while their inputs are unchanged and a rerun is
byte-identical. `go run conformance/lte/verify.go conformance` opens every
crypto vector and runs the rule vectors against a reference implementation
of the LTE and registry rules.
