//go:build ignore

// Generates conformance/lte/lte-vectors-v1.json (WDY-4690).
// Go standard library only (Go 1.27+: crypto/hpke).
// Run: go run conformance/lte/generate.go conformance
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	tenant     = "2558fd76-afc7-466e-9613-6b715296a526"
	deviceUUID = "7c1d3e5f-2a4b-4c6d-8e9f-0a1b2c3d4e5f"
	reader     = "spiffe://wendy.sh/tenant/" + tenant + "/operator/op-lte-reader"
	intentA    = "0f8b6c1e-4d2a-4e7b-9c3f-1a2b3c4d5e6f"
	intentB    = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"

	kindDevice, kindUser          = 1, 2 // RecipientKind
	scopeCredential, scopeFactory = 4, 5 // wrap info scope kind
)

var device = "spiffe://wendy.sh/tenant/" + tenant + "/device/" + deviceUUID

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func seed(label string) []byte { s := sha256.Sum256([]byte(label)); return s[:] }
func hexs(b []byte) string     { return hex.EncodeToString(b) }
func keyID(b []byte) string    { s := sha256.Sum256(b); return hexs(s[:]) }

func lp(b []byte, fields ...string) []byte {
	for _, f := range fields {
		b = append(binary.BigEndian.AppendUint16(b, uint16(len(f))), f...)
	}
	return b
}

// The registry's wrap info (conformance/registry/README.md, key wrap).
func wrapInfo(org string, scopeKind byte, scopeID, keyID string, recipientKind byte, recipient, recipientKeyID string) []byte {
	b := append(lp([]byte("wendy-registry-wrap-v1"), org), scopeKind)
	b = append(lp(b, scopeID, keyID), recipientKind)
	return lp(b, recipient, recipientKeyID)
}

// factory: counter = revision; credential: counter = sequence.
func sealAAD(label, org, dev, intent string, counter int, kid string) []byte {
	return lp([]byte(label), org, dev, intent, strconv.Itoa(counter), kid)
}

type binding struct {
	OrganizationID string `json:"organization_id"`
	ScopeKind      byte   `json:"scope_kind"`
	ScopeID        string `json:"scope_id"`
	KeyID          string `json:"key_id"`
	RecipientKind  byte   `json:"recipient_kind"`
	Recipient      string `json:"recipient"`
	RecipientKeyID string `json:"recipient_key_id"`
}

type sealBinding struct {
	Label          string `json:"label"`
	OrganizationID string `json:"organization_id"`
	Device         string `json:"device"`
	IntentID       string `json:"intent_id"`
	Counter        int    `json:"counter"`
	KeyID          string `json:"key_id"`
}

func main() {
	out := filepath.Join(os.Args[1], "lte", "lte-vectors-v1.json")
	var prev map[string]any
	if raw, err := os.ReadFile(out); err == nil {
		_ = json.Unmarshal(raw, &prev)
	}

	kem := hpke.MLKEM768X25519()
	kdf, aead := hpke.HKDFSHA256(), hpke.AES256GCM()
	devIKM, readerIKM := seed("wendy-lte-vector-device-kem-2026-12"), seed("wendy-lte-vector-reader-kem-2026-12")
	devKEM, readerKEM := must(kem.DeriveKeyPair(devIKM)), must(kem.DeriveKeyPair(readerIKM))
	devKeyID, readerKeyID := keyID(devKEM.PublicKey().Bytes()), keyID(readerKEM.PublicKey().Bytes())

	vector := func(section, name, expect, password string, key []byte, wrapTo hpke.PublicKey, wrapB, openWrap binding, sealB, openSeal sealBinding) map[string]any {
		info := wrapInfo(wrapB.OrganizationID, wrapB.ScopeKind, wrapB.ScopeID, wrapB.KeyID, wrapB.RecipientKind, wrapB.Recipient, wrapB.RecipientKeyID)
		var enc, ct []byte
		openInfo := wrapInfo(openWrap.OrganizationID, openWrap.ScopeKind, openWrap.ScopeID, openWrap.KeyID, openWrap.RecipientKind, openWrap.Recipient, openWrap.RecipientKeyID)
		// HPKE encapsulation is randomized: keep the committed one while its
		// inputs are unchanged, so a rerun is byte-identical.
		if old := named(prev, section, name); old != nil && old["wrap_info_hex"] == hexs(openInfo) && old["key_hex"] == hexs(key) && old["sealed_wrap_info_hex"] == hexs(info) {
			enc, ct = must(hex.DecodeString(old["enc_hex"].(string))), must(hex.DecodeString(old["wrap_ciphertext_hex"].(string)))
		} else {
			e, s, err := hpke.NewSender(wrapTo, kdf, aead, info)
			if err != nil {
				panic(err)
			}
			enc, ct = e, must(s.Seal(nil, key))
		}
		nonce := seed("wendy-lte-vector-nonce " + section + " " + name)[:12] // vectors only; a real seal uses a fresh random nonce
		aad := sealAAD(sealB.Label, sealB.OrganizationID, sealB.Device, sealB.IntentID, sealB.Counter, sealB.KeyID)
		sealed := must(cipher.NewGCM(must(aes.NewCipher(key)))).Seal(nil, nonce, []byte(password), aad)
		v := map[string]any{"name": name, "expect": expect, "wrap_binding": openWrap, "wrap_info_hex": hexs(openInfo),
			"sealed_wrap_info_hex": hexs(info), "enc_hex": hexs(enc), "wrap_ciphertext_hex": hexs(ct), "key_hex": hexs(key),
			"seal_binding": openSeal, "aad_hex": hexs(sealAAD(openSeal.Label, openSeal.OrganizationID, openSeal.Device, openSeal.IntentID, openSeal.Counter, openSeal.KeyID)),
			"nonce_hex": hexs(nonce), "ciphertext_hex": hexs(sealed)}
		if expect == "valid" {
			v["password"] = password
		}
		return v
	}

	// ---------- factory delivery: operator client -> device ----------
	fKey := seed("wendy-lte-vector-factory-key-2026-12")
	fKID := keyID(fKey)
	fScope := deviceUUID + "/" + intentA + "/2"
	fw := binding{tenant, scopeFactory, fScope, fKID, kindDevice, device, devKeyID}
	fs := sealBinding{"wendy-lte-factory-v1", tenant, device, intentA, 2, fKID}
	factoryPassword := "F4ctory-Pa55 word" // synthetic
	var factory []map[string]any
	add := func(name, expect string, w binding, s sealBinding) {
		factory = append(factory, vector("factory_vectors", name, expect, factoryPassword, fKey, devKEM.PublicKey(), fw, w, fs, s))
	}
	add("factory-valid", "valid", fw, fs)
	w := fw
	w.ScopeKind = scopeCredential
	add("factory-scope-kind-invalid", "unwrap", w, fs)
	w = fw
	w.ScopeID = deviceUUID + "/" + intentA + "/1"
	add("factory-wrap-other-revision-invalid", "unwrap", w, fs)
	w = fw
	w.Recipient = "spiffe://wendy.sh/tenant/" + tenant + "/device/00000000-0000-4000-8000-000000000001"
	add("factory-wrap-other-device-invalid", "unwrap", w, fs)
	s := fs
	s.Counter = 1
	add("factory-seal-other-revision-invalid", "seal", fw, s)
	s = fs
	s.IntentID = intentB
	add("factory-seal-other-intent-invalid", "seal", fw, s)

	// ---------- reported credential: device -> reader ----------
	cKey := seed("wendy-lte-vector-credential-key-2026-12")
	cKID := keyID(cKey)
	cw := binding{tenant, scopeCredential, deviceUUID + "/" + intentA + "/7", cKID, kindUser, reader, readerKeyID}
	cs := sealBinding{"wendy-lte-credential-v1", tenant, device, intentA, 7, cKID}
	rotated := "r0tated:9f2c41d07be3" // synthetic
	var cred []map[string]any
	addC := func(name, expect string, w binding, s sealBinding) {
		cred = append(cred, vector("credential_vectors", name, expect, rotated, cKey, readerKEM.PublicKey(), cw, w, cs, s))
	}
	addC("credential-valid", "valid", cw, cs)
	w = cw
	w.ScopeID = deviceUUID + "/" + intentA + "/8"
	addC("credential-wrap-other-sequence-invalid", "unwrap", w, cs)
	w = cw
	w.ScopeKind = scopeFactory
	addC("credential-scope-kind-invalid", "unwrap", w, cs)
	w = cw
	w.RecipientKind = 3 // custodian: never at an LTE scope
	w.Recipient = ""
	addC("credential-as-custodian-invalid", "unwrap", w, cs)
	s = cs
	s.Counter = 8
	addC("credential-seal-replayed-sequence-invalid", "seal", cw, s)
	s = cs
	s.IntentID = intentB
	addC("credential-seal-other-intent-invalid", "seal", cw, s)
	s = cs
	s.Label = "wendy-lte-factory-v1"
	addC("credential-seal-as-factory-invalid", "seal", cw, s)

	doc := map[string]any{
		"version": 1, "contract": "wendycloud/v2/lte.proto, wendy/agent/apps/v1/lte_modem.proto (WDY-4690)",
		"generation": "go run conformance/lte/generate.go conformance",
		"material": map[string]any{
			"device_kem_ikm_hex": hexs(devIKM), "device_key_id": devKeyID, "device": device,
			"reader_kem_ikm_hex": hexs(readerIKM), "reader_key_id": readerKeyID, "reader": reader,
			"note": "test private keys; never use outside these vectors",
		},
		"factory_vectors":         factory,
		"credential_vectors":      cred,
		"cloud_report_vectors":    cloudVectors(),
		"device_intent_vectors":   deviceVectors(),
		"resource_vectors":        resourceVectors(),
		"rotation_vectors":        rotationVectors(),
		"modem_selection_vectors": selectionVectors(),
	}
	raw := must(json.MarshalIndent(doc, "", "  "))
	if err := os.WriteFile(out, append(raw, '\n'), 0o644); err != nil {
		panic(err)
	}
}

func named(prev map[string]any, section, name string) map[string]any {
	list, _ := prev[section].([]any)
	for _, x := range list {
		if m, _ := x.(map[string]any); m != nil && m["name"] == name {
			return m
		}
	}
	return nil
}

// Cloud's binding and report rules, as event scripts run in order against
// one device's state. expect per step is a gRPC status: ok, invalid
// (INVALID_ARGUMENT), precondition (FAILED_PRECONDITION), aborted, denied
// (PERMISSION_DENIED), not_found. readers: how many the intent lists;
// factory: it carries a factory password; wraps: how many credential wraps
// the report carries; inventory_max_bytes, when given, the longest
// inventory field (absent = 0).
type step map[string]any

func set(intent string, rev int, factory, replace bool, readers int, expect string) step {
	return step{"op": "set", "intent_id": intent, "revision": rev, "factory": factory, "replace_modem": replace, "readers": readers, "expect": expect}
}
func report(intent string, rev, seq int, payload string, credential bool, wraps int, expect string) step {
	return step{"op": "report", "intent_id": intent, "intent_revision": rev, "sequence": seq, "payload": payload,
		"credential": credential, "wraps": wraps, "expect": expect}
}

// inv sets the longest inventory field of a report, in bytes.
func inv(s step, n int) step { s["inventory_max_bytes"] = n; return s }

// status sets a report's modem state and observed_at (any label).
func status(s step, state, observed string) step {
	s["state"], s["observed_at"] = state, observed
	return s
}

// view: what GetLteModem projects to a caller holding only device:read
// (deviceRead false: no permission at all, PERMISSION_DENIED): the last
// accepted report's modem_state and observed_at, only when that report is
// of the current binding ("" = unset). Nothing else of the report.
func view(deviceRead bool, state, observed string) step {
	expect := "ok"
	if !deviceRead {
		expect = "denied"
	}
	return step{"op": "view", "device_read": deviceRead, "modem_state": state, "observed_at": observed, "expect": expect}
}

// keys names the reader session keys of a set step. Absent: k1..kN for its
// readers count.
func keys(s step, k ...string) step { s["reader_keys"] = k; return s }

// read: what GetLteModem serves one caller now. permission: it holds
// device:lte-credential-read; approved: recipient_key_id is a live approved
// session of the caller; key: that recipient_key_id. report and
// recovery_report by payload ("" = unset); chain: chain_der is non-empty.
// A report is served only to a caller with the permission, approved, whose
// key the report carries a wrap to, so a report without a credential (no
// wraps) is never served.
func read(key string, permission, approved bool, report, recovery string) step {
	return step{"op": "read", "key": key, "permission": permission, "approved": approved,
		"report": report, "recovery_report": recovery, "chain": report != "" || recovery != "", "expect": "ok"}
}

// qualified is a caller with the permission on an approved session holding key.
func qualified(key, report, recovery string) step { return read(key, true, true, report, recovery) }

func remove(intent, expect string) step {
	return step{"op": "remove", "intent_id": intent, "expect": expect}
}

func cloudVectors() []map[string]any {
	v := func(name string, steps ...step) map[string]any { return map[string]any{"name": name, "steps": steps} }
	a1 := set(intentA, 1, true, false, 1, "ok")
	return []map[string]any{
		v("reports-in-order", a1, report(intentA, 1, 1, "p1", false, 0, "ok"), report(intentA, 1, 2, "p2", true, 1, "ok")),
		v("older-report-after-newer-is-stale", a1, report(intentA, 1, 2, "p2", true, 1, "ok"), report(intentA, 1, 1, "p1", false, 0, "precondition")),
		v("retried-identical-report-accepted", a1, report(intentA, 1, 3, "p3", true, 1, "ok"), report(intentA, 1, 3, "p3", true, 1, "ok")),
		v("same-sequence-other-payload-is-stale", a1, report(intentA, 1, 3, "p3", true, 1, "ok"), report(intentA, 1, 3, "p3x", true, 1, "precondition")),
		v("queued-report-after-removal-denied", a1, report(intentA, 1, 1, "p1", true, 1, "ok"), remove(intentA, "ok"), report(intentA, 1, 2, "p2", true, 1, "denied")),
		v("old-binding-reports-denied-after-new-binding", a1, report(intentA, 1, 5, "p5", true, 1, "ok"), remove(intentA, "ok"),
			set(intentB, 1, true, false, 1, "ok"), report(intentA, 1, 6, "old", true, 1, "denied"), report(intentB, 1, 1, "new", false, 0, "ok")),
		v("removed-intent-id-never-reused", a1, remove(intentA, "ok"), set(intentA, 2, true, false, 1, "precondition")),
		v("second-binding-while-current-refused", a1, set(intentB, 1, true, false, 1, "precondition")),
		v("revision-must-be-next", a1, set(intentA, 3, false, false, 1, "aborted"), set(intentA, 2, false, false, 1, "ok")),
		v("factory-required-on-first-revision", set(intentA, 1, false, false, 1, "invalid")),
		v("replace-modem-on-first-revision-invalid", set(intentA, 1, true, true, 1, "invalid")),
		v("no-readers-invalid", set(intentA, 1, true, false, 0, "invalid")),
		v("too-many-readers-invalid", set(intentA, 1, true, false, 33, "invalid")),
		v("reader-change-without-factory", a1, set(intentA, 2, false, false, 2, "ok"), report(intentA, 2, 1, "p1", true, 2, "ok")),
		v("queued-report-at-old-revision-after-reader-change-aborted", a1, report(intentA, 1, 1, "p1", true, 1, "ok"),
			set(intentA, 2, false, false, 2, "ok"), report(intentA, 1, 2, "queued", true, 1, "aborted"), report(intentA, 2, 3, "resealed", true, 2, "ok")),
		v("queued-report-after-explicit-replacement-aborted", a1, report(intentA, 1, 4, "old-modem", true, 1, "ok"),
			set(intentA, 2, true, true, 1, "ok"), report(intentA, 1, 5, "queued", true, 1, "aborted"), report(intentA, 2, 6, "new-generation", true, 1, "ok"),
			report(intentA, 2, 4, "old-modem", true, 1, "precondition")),
		v("report-revision-above-current-aborted", a1, report(intentA, 2, 1, "p1", false, 0, "aborted")),
		v("wrap-count-must-match-readers", set(intentA, 1, true, false, 2, "ok"), report(intentA, 1, 1, "p1", true, 1, "invalid")),
		v("status-only-after-credential-invalid", a1, report(intentA, 1, 2, "confirmed", true, 1, "ok"),
			report(intentA, 1, 3, "status-only", false, 0, "invalid"), report(intentA, 1, 3, "status-with-credential", true, 1, "ok")),
		v("credential-survives-explicit-replacement", a1, report(intentA, 1, 2, "confirmed", true, 1, "ok"),
			set(intentA, 2, true, true, 1, "ok"), report(intentA, 2, 3, "replaced-no-credential", false, 0, "invalid"),
			report(intentA, 2, 3, "replaced-keeps-credential", true, 1, "ok")),
		v("removal-keeps-last-password", a1, report(intentA, 1, 2, "a-confirmed", true, 1, "ok"), remove(intentA, "ok"),
			qualified("k1", "a-confirmed", ""),
			read("k1", false, true, "", ""), read("k1", true, false, "", ""), qualified("kx", "", "")),
		v("new-binding-status-only-keeps-recovery", a1, report(intentA, 1, 2, "a-confirmed", true, 1, "ok"), remove(intentA, "ok"),
			keys(set(intentB, 1, true, false, 1, "ok"), "kb"), report(intentB, 1, 1, "b-status", false, 0, "ok"),
			qualified("k1", "", "a-confirmed"), qualified("kb", "", ""),
			read("k1", false, true, "", ""), read("k1", true, false, "", ""), qualified("kx", "", ""),
			report(intentB, 1, 2, "b-status-2", false, 0, "ok"),
			qualified("k1", "", "a-confirmed")),
		v("new-binding-password-replaces-recovery", a1, report(intentA, 1, 2, "a-confirmed", true, 1, "ok"), remove(intentA, "ok"),
			keys(set(intentB, 1, true, false, 1, "ok"), "kb"), report(intentB, 1, 1, "b-status", false, 0, "ok"),
			report(intentB, 1, 2, "b-confirmed", true, 1, "ok"),
			qualified("kb", "b-confirmed", ""), qualified("k1", "", ""), read("kb", false, true, "", "")),
		v("no-password-ever-no-recovery", a1, report(intentA, 1, 1, "a-status", false, 0, "ok"), remove(intentA, "ok"),
			keys(set(intentB, 1, true, false, 1, "ok"), "kb"), report(intentB, 1, 1, "b-status", false, 0, "ok"),
			qualified("k1", "", ""), qualified("kb", "", "")),
		v("status-before-credential-visible-to-viewers", a1,
			view(true, "", ""),
			status(report(intentA, 1, 1, "rejected", false, 0, "ok"), "factory_password_rejected", "t1"),
			view(true, "factory_password_rejected", "t1"), view(false, "", ""),
			qualified("k1", "", "")),
		v("status-follows-last-accepted-report", a1,
			status(report(intentA, 1, 2, "found", false, 0, "ok"), "factory", "t2"),
			status(report(intentA, 1, 1, "older", false, 0, "precondition"), "factory_password_rejected", "t1"),
			view(true, "factory", "t2"),
			status(report(intentA, 1, 3, "rotated", true, 1, "ok"), "rotated", "t3"),
			view(true, "rotated", "t3")),
		v("status-not-from-removed-binding", a1,
			status(report(intentA, 1, 1, "rejected", false, 0, "ok"), "factory_password_rejected", "t1"),
			remove(intentA, "ok"), view(true, "", ""),
			keys(set(intentB, 1, true, false, 1, "ok"), "kb"), view(true, "", ""),
			status(report(intentA, 1, 2, "late", false, 0, "denied"), "factory", "t2"), view(true, "", ""),
			status(report(intentB, 1, 1, "b-found", false, 0, "ok"), "factory", "t3"), view(true, "factory", "t3")),
		v("inventory-field-at-limit", a1, inv(report(intentA, 1, 1, "p1", false, 0, "ok"), 128)),
		v("inventory-field-over-limit-invalid", a1, inv(report(intentA, 1, 1, "p1", false, 0, "invalid"), 129)),
		v("wraps-without-credential-invalid", a1, report(intentA, 1, 1, "p1", false, 1, "invalid")),
		v("report-without-binding-denied", report(intentA, 1, 1, "p1", false, 0, "denied")),
		v("remove-unknown-binding-not-found", a1, remove(intentB, "not_found")),
	}
}

// The device's apply rules for LteModemIntent and LteModemRemoval (after the
// postbox checks), as event scripts. factory: "none" (unset), "opens", or
// "fails" (does not open). expect: the entry outcome: applied, duplicate,
// rejected_unwrap, rejected_stale, rejected_target.
func deviceVectors() []map[string]any {
	v := func(name string, steps ...step) map[string]any { return map[string]any{"name": name, "steps": steps} }
	apply := func(intent string, rev int, factory string, readers int, expect string) step {
		return step{"op": "apply", "intent_id": intent, "revision": rev, "factory": factory, "readers": readers, "duplicate_reader": false, "expect": expect}
	}
	rm := func(intent, expect string) step { return step{"op": "remove", "intent_id": intent, "expect": expect} }
	dup := apply(intentA, 1, "opens", 2, "rejected_unwrap")
	dup["duplicate_reader"] = true
	return []map[string]any{
		v("readers-only-revision", apply(intentA, 1, "opens", 1, "applied"), apply(intentA, 2, "none", 2, "applied")),
		v("first-revision-expired-readers-only-refused-then-recovered",
			apply(intentA, 2, "none", 1, "rejected_unwrap"), apply(intentA, 3, "opens", 1, "applied"), apply(intentA, 4, "none", 1, "applied")),
		v("factory-did-not-open-then-recovered",
			apply(intentA, 1, "fails", 1, "rejected_unwrap"), apply(intentA, 2, "none", 1, "rejected_unwrap"), apply(intentA, 3, "opens", 1, "applied")),
		v("equal-revision-duplicate-lower-stale",
			apply(intentA, 1, "opens", 1, "applied"), apply(intentA, 2, "none", 1, "applied"),
			apply(intentA, 2, "none", 1, "duplicate"), apply(intentA, 1, "opens", 1, "rejected_stale")),
		v("other-intent-while-current", apply(intentA, 1, "opens", 1, "applied"), apply(intentB, 1, "opens", 1, "rejected_target")),
		v("removed-intent-never-again", apply(intentA, 1, "opens", 1, "applied"), rm(intentA, "applied"),
			apply(intentA, 2, "opens", 1, "rejected_stale"), apply(intentB, 1, "opens", 1, "applied")),
		v("removal-of-unknown-intent-recorded", rm(intentB, "applied"), apply(intentB, 1, "opens", 1, "rejected_stale")),
		v("reader-bounds", apply(intentA, 1, "opens", 0, "rejected_unwrap"), apply(intentA, 1, "opens", 33, "rejected_unwrap"), dup,
			apply(intentA, 1, "opens", 32, "applied")),
	}
}

// The signed target.resource of SetLteIntent and RemoveLteIntent, checked by
// the receiving device against the one it builds from the payload and its
// own identity (conformance/reqsig, LTE intent resource). expect: valid or
// resource.
func resourceVectors() []map[string]any {
	good := "org/" + tenant + "/device/" + deviceUUID + "/lte/" + intentA
	v := func(name, op, resource, expect string) map[string]any {
		return map[string]any{"name": name, "operation": "wendycloud.v2.LteModemService/" + op,
			"payload_type":    map[string]string{"SetLteIntent": "wendycloud.v2.LteModemIntent", "RemoveLteIntent": "wendycloud.v2.LteModemRemoval"}[op],
			"organization_id": tenant, "device": device, "intent_id": intentA, "receiving_device": device,
			"resource": resource, "expect": expect}
	}
	other := v("other-receiving-device-invalid", "SetLteIntent", good, "resource")
	other["receiving_device"] = "spiffe://wendy.sh/tenant/" + tenant + "/device/00000000-0000-4000-8000-000000000001"
	return []map[string]any{
		v("set-intent-valid", "SetLteIntent", good, "valid"),
		v("remove-intent-valid", "RemoveLteIntent", good, "valid"),
		v("missing-intent-invalid", "SetLteIntent", "org/"+tenant+"/device/"+deviceUUID, "resource"),
		v("other-intent-invalid", "RemoveLteIntent", "org/"+tenant+"/device/"+deviceUUID+"/lte/"+intentB, "resource"),
		v("other-device-invalid", "SetLteIntent", "org/"+tenant+"/device/00000000-0000-4000-8000-000000000001/lte/"+intentA, "resource"),
		v("other-organization-invalid", "SetLteIntent", "org/00000000-0000-4000-8000-000000000002/device/"+deviceUUID+"/lte/"+intentA, "resource"),
		v("upper-case-uuid-invalid", "SetLteIntent", "org/"+tenant+"/device/"+strings.ToUpper(deviceUUID)+"/lte/"+intentA, "resource"),
		v("assignment-shaped-invalid", "SetLteIntent", "org/"+tenant+"/deployment/"+intentA+"/device/"+deviceUUID, "resource"),
		other,
	}
}

// The agent's store under the handoff writes (lte_modem.proto), as event
// scripts. Every write but explicit_replace, restart and remove carries
// intent_id (always intentA here) and generation. after, when given, is the
// store after the step: generation, learned, rotated (password or ""),
// rotated_generation, pending (rotation_id or "").
func rotationVectors() []map[string]any {
	v := func(name string, steps ...step) map[string]any { return map[string]any{"name": name, "steps": steps} }
	learn := func(modem string, gen int, replace bool, expect string) step {
		return step{"op": "learn", "modem": modem, "generation": gen, "replace": replace, "expect": expect}
	}
	begin := func(id, pw string, gen int, expect string) step {
		return step{"op": "begin", "rotation_id": id, "password": pw, "generation": gen, "expect": expect}
	}
	finish := func(id, outcome string, gen int, loggedIn, expect string) step {
		return step{"op": "finish", "rotation_id": id, "outcome": outcome, "generation": gen, "logged_in_modem": loggedIn, "expect": expect}
	}
	confirm := func(gen int, loggedIn, expect, state string, changed bool) step {
		return step{"op": "report_state", "state": "rotated", "generation": gen, "logged_in_modem": loggedIn,
			"expect": expect, "modem_state": state, "changed": changed}
	}
	st := func(s step, gen int, learned, rotated string, rotGen int, pending string) step {
		s["after"] = map[string]any{"generation": gen, "learned": learned, "rotated": rotated, "rotated_generation": rotGen, "pending": pending}
		return s
	}
	restart := func() step { return step{"op": "restart", "expect": "ok"} }
	return []map[string]any{
		v("rotate",
			st(learn("A", 0, false, "ok"), 1, "A", "", 0, ""),
			begin("r1", "P1", 1, "ok"),
			st(finish("r1", "committed", 1, "A", "ok"), 1, "A", "P1", 1, "")),
		v("reconnect-with-confirmed-password",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), finish("r1", "committed", 1, "A", "ok"),
			confirm(1, "A", "ok", "rotated", false),
			step{"op": "report_state", "state": "not_found", "generation": 1, "expect": "ok", "modem_state": "not_found", "changed": true},
			restart(),
			step{"op": "report_state", "state": "not_found", "generation": 1, "expect": "ok", "modem_state": "not_found", "changed": false},
			confirm(0, "A", "precondition", "not_found", false),
			confirm(1, "", "precondition", "not_found", false),
			confirm(1, "B", "precondition", "not_found", false),
			st(confirm(1, "A", "ok", "rotated", true), 1, "A", "P1", 1, ""),
			restart(),
			confirm(1, "A", "ok", "rotated", false),
			confirm(1, "B", "precondition", "rotated", false)),
		v("reconnect-needs-confirmed-password-in-current-generation",
			confirm(0, "", "precondition", "not_found", false),
			learn("A", 0, false, "ok"),
			confirm(1, "A", "precondition", "factory", false),
			begin("r1", "P1", 1, "ok"), finish("r1", "committed", 1, "A", "ok"),
			begin("r2", "P2", 1, "ok"),
			st(confirm(1, "A", "precondition", "rotated", false), 1, "A", "P1", 1, "r2"),
			finish("r2", "abandoned", 1, "A", "ok"),
			confirm(1, "A", "ok", "rotated", false),
			learn("B", 1, true, "ok"),
			confirm(1, "A", "precondition", "replaced", false),
			st(confirm(2, "B", "precondition", "replaced", false), 2, "B", "P1", 1, "")),
		v("begin-refused-while-pending-unresolved",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"),
			st(begin("r2", "P2", 1, "precondition"), 1, "A", "", 0, "r1")),
		v("begin-retry",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), begin("r1", "P1", 1, "ok"),
			st(begin("r1", "P2", 1, "invalid"), 1, "A", "", 0, "r1")),
		v("stale-finish-cannot-confirm-later-rotation",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), finish("r1", "abandoned", 1, "A", "ok"),
			begin("r2", "P2", 1, "ok"),
			finish("r1", "committed", 1, "A", "precondition"),
			st(finish("r1", "abandoned", 1, "A", "ok"), 1, "A", "", 0, "r2"),
			st(finish("r2", "committed", 1, "A", "ok"), 1, "A", "P2", 1, "")),
		v("begin-cannot-reopen-abandoned",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), finish("r1", "abandoned", 1, "A", "ok"),
			st(begin("r1", "P1", 1, "invalid"), 1, "A", "", 0, ""),
			st(finish("r1", "abandoned", 1, "A", "ok"), 1, "A", "", 0, "")),
		v("begin-cannot-reopen-committed",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), finish("r1", "committed", 1, "A", "ok"),
			st(begin("r1", "P9", 1, "invalid"), 1, "A", "P1", 1, "")),
		v("abandoned-not-reopened-after-later-abandon-and-restart",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), finish("r1", "abandoned", 1, "A", "ok"),
			begin("r2", "P2", 1, "ok"), finish("r2", "abandoned", 1, "A", "ok"), restart(),
			st(begin("r1", "P1", 1, "invalid"), 1, "A", "", 0, ""),
			st(begin("r2", "P2", 1, "invalid"), 1, "A", "", 0, "")),
		v("abandoned-not-reopened-after-later-commit-and-restart",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), finish("r1", "abandoned", 1, "A", "ok"),
			begin("r2", "P2", 1, "ok"), finish("r2", "committed", 1, "A", "ok"), restart(),
			st(begin("r1", "P1", 1, "invalid"), 1, "A", "P2", 1, ""),
			st(begin("r3", "P3", 1, "ok"), 1, "A", "P2", 1, "r3")),
		v("committed-not-reopened-after-later-rotation-and-restart",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), finish("r1", "committed", 1, "A", "ok"),
			begin("r2", "P2", 1, "ok"), finish("r2", "abandoned", 1, "A", "ok"), restart(),
			st(begin("r1", "P1", 1, "invalid"), 1, "A", "P1", 1, "")),
		v("committed-not-reopened-after-later-commit-and-restart",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), finish("r1", "committed", 1, "A", "ok"),
			begin("r2", "P2", 1, "ok"), finish("r2", "committed", 1, "A", "ok"), restart(),
			st(begin("r1", "P9", 1, "invalid"), 1, "A", "P2", 1, "")),
		v("earlier-generation-begin-fenced",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), finish("r1", "abandoned", 1, "A", "ok"),
			learn("B", 1, true, "ok"),
			st(begin("r1", "P1", 1, "precondition"), 2, "B", "", 0, "")),
		v("finish-needs-login-to-learned-modem",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"),
			finish("r1", "committed", 1, "B", "precondition"),
			st(finish("r1", "committed", 1, "", "precondition"), 1, "A", "", 0, "r1"),
			st(finish("r1", "committed", 1, "A", "ok"), 1, "A", "P1", 1, "")),
		v("finish-retry",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), finish("r1", "committed", 1, "A", "ok"),
			st(finish("r1", "committed", 1, "A", "ok"), 1, "A", "P1", 1, "")),
		v("restart-keeps-pending",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"),
			st(restart(), 1, "A", "", 0, "r1"),
			st(finish("r1", "committed", 1, "A", "ok"), 1, "A", "P1", 1, "")),
		v("modem-changed-before-finish-then-back",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), restart(),
			st(step{"op": "report_state", "state": "mismatch", "generation": 1, "expect": "ok"}, 1, "A", "", 0, "r1"),
			finish("r1", "committed", 1, "B", "precondition"),
			st(finish("r1", "committed", 1, "A", "ok"), 1, "A", "P1", 1, "")),
		v("automatic-replacement-fences-pending",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), finish("r1", "committed", 1, "A", "ok"),
			begin("r2", "P2", 1, "ok"), restart(),
			st(learn("B", 1, true, "ok"), 2, "B", "P1", 1, ""),
			finish("r2", "committed", 1, "B", "precondition"),
			learn("B", 2, true, "precondition"),
			st(begin("r3", "P3", 2, "ok"), 2, "B", "P1", 1, "r3")),
		v("explicit-replacement",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), finish("r1", "committed", 1, "A", "ok"),
			st(step{"op": "explicit_replace", "expect": "ok"}, 2, "", "P1", 1, ""),
			begin("r2", "P2", 2, "precondition"),
			learn("B", 1, false, "precondition"),
			st(learn("B", 2, false, "ok"), 2, "B", "P1", 1, ""),
			st(begin("r2", "P2", 2, "ok"), 2, "B", "P1", 1, "r2")),
		v("learn-twice-refused",
			learn("A", 0, false, "ok"), learn("B", 1, false, "precondition"), learn("A", 1, true, "precondition")),
		v("factory-password-rejected-before-learning",
			st(step{"op": "report_state", "state": "factory_password_rejected", "generation": 0, "expect": "ok"}, 0, "", "", 0, ""),
			st(learn("A", 0, false, "ok"), 1, "A", "", 0, "")),
		v("factory-password-rejected-changes-nothing",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), finish("r1", "committed", 1, "A", "ok"), begin("r2", "P2", 1, "ok"),
			st(step{"op": "report_state", "state": "factory_password_rejected", "generation": 1, "expect": "ok"}, 1, "A", "P1", 1, "r2"),
			step{"op": "report_state", "state": "factory_password_rejected", "generation": 0, "expect": "precondition"}),
		v("factory-password-rejected-after-explicit-replacement",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), finish("r1", "committed", 1, "A", "ok"),
			step{"op": "explicit_replace", "expect": "ok"},
			st(step{"op": "report_state", "state": "factory_password_rejected", "generation": 2, "expect": "ok"}, 2, "", "P1", 1, "")),
		v("factory-reset-keeps-last-confirmed",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"), finish("r1", "committed", 1, "A", "ok"), begin("r2", "P2", 1, "ok"),
			st(step{"op": "report_state", "state": "factory", "generation": 1, "expect": "precondition"}, 1, "A", "P1", 1, "r2"),
			finish("r2", "abandoned", 1, "A", "ok"),
			st(step{"op": "report_state", "state": "factory", "generation": 1, "expect": "ok"}, 1, "A", "P1", 1, "")),
		v("rotation-password-distinct",
			learn("A", 0, false, "ok"), begin("r1", "FACTORY", 1, "invalid"), begin("r1", "P1", 1, "ok"), finish("r1", "committed", 1, "A", "ok"),
			st(begin("r2", "P1", 1, "invalid"), 1, "A", "P1", 1, "")),
		v("removal-drops-everything",
			learn("A", 0, false, "ok"), begin("r1", "P1", 1, "ok"),
			st(step{"op": "remove", "expect": "ok"}, 0, "", "", 0, ""),
			finish("r1", "committed", 1, "A", "precondition"), learn("A", 0, false, "precondition")),
	}
}

// What the LTE service may present to a modem it found, in order. learned:
// the learned identity ("" = none in this generation). found: what the modem
// identifies as ("" = could not identify). rotated_generation and
// pending_generation: of the held passwords (0 = none). auto_replace: the LTE
// service takes a different modem that accepts the factory password.
func selectionVectors() []map[string]any {
	v := func(name, learned, found string, gen, rotGen, pendGen int, auto bool, attempts ...string) map[string]any {
		if attempts == nil {
			attempts = []string{}
		}
		return map[string]any{"name": name, "learned": learned, "found": found, "generation": gen,
			"rotated_generation": rotGen, "pending_generation": pendGen, "auto_replace": auto, "attempts": attempts}
	}
	return []map[string]any{
		v("first-discovery", "", "A", 0, 0, 0, false, "factory"),
		v("same-modem-rotated", "A", "A", 1, 1, 0, false, "rotated", "factory"),
		v("same-modem-mid-rotation", "A", "A", 1, 1, 1, false, "rotated", "pending", "factory"),
		v("different-modem-no-auto", "A", "B", 1, 1, 1, false),
		v("different-modem-auto", "A", "B", 1, 1, 1, true, "factory"),
		v("unidentified-modem-no-auto", "A", "", 1, 1, 0, false),
		v("unidentified-modem-auto", "A", "", 1, 1, 0, true, "factory"),
		v("after-explicit-replacement-old-modem", "", "A", 2, 1, 0, false, "factory"),
		v("after-replacement-old-password-withheld", "B", "B", 2, 1, 0, false, "factory"),
		v("after-replacement-old-modem-back", "B", "A", 2, 1, 0, false),
	}
}
