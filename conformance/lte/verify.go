//go:build ignore

// Checks the LTE conformance vectors (WDY-4690): every crypto vector
// opens or fails as labeled, and a reference implementation of the rules in
// wendycloud/v2/lte.proto and wendy/agent/apps/v1/lte_modem.proto produces
// every expected outcome. Go standard library only (Go 1.27+).
// Run: go run conformance/lte/verify.go conformance
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

const factoryPassword = "FACTORY" // the rotation_vectors store's factory password

var failures int

func check(ok bool, format string, a ...any) {
	if !ok {
		failures++
		fmt.Printf("FAIL "+format+"\n", a...)
	}
}

func unhex(v any) []byte {
	b, err := hex.DecodeString(v.(string))
	if err != nil {
		panic(err)
	}
	return b
}

func lp(b []byte, fields ...string) []byte {
	for _, f := range fields {
		b = append(binary.BigEndian.AppendUint16(b, uint16(len(f))), f...)
	}
	return b
}

func num(v any) int { return int(v.(float64)) }
func str(v any) string {
	s, _ := v.(string)
	return s
}

func main() {
	raw, err := os.ReadFile(filepath.Join(os.Args[1], "lte", "lte-vectors-v1.json"))
	if err != nil {
		panic(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		panic(err)
	}
	crypto(doc)
	n := 0
	for _, section := range []struct {
		name string
		run  func(map[string]any) int
	}{{"cloud_report_vectors", cloud}, {"device_intent_vectors", deviceApply}, {"rotation_vectors", rotation}} {
		for _, x := range doc[section.name].([]any) {
			n += section.run(x.(map[string]any))
		}
	}
	for _, x := range doc["resource_vectors"].([]any) {
		v := x.(map[string]any)
		got := "valid"
		// The payload must target the receiving device; the resource is
		// rebuilt from the payload, never taken from the vector.
		if v["device"] != v["receiving_device"] || v["resource"] != lteResource(str(v["organization_id"]), str(v["device"]), str(v["intent_id"])) {
			got = "resource"
		}
		check(got == v["expect"], "resource %s: %s, want %s", v["name"], got, v["expect"])
		n++
	}
	for _, x := range doc["modem_selection_vectors"].([]any) {
		v := x.(map[string]any)
		want := []string{}
		for _, a := range v["attempts"].([]any) {
			want = append(want, a.(string))
		}
		got := selectPasswords(str(v["learned"]), str(v["found"]), num(v["generation"]), num(v["rotated_generation"]), num(v["pending_generation"]), v["auto_replace"].(bool))
		check(reflect.DeepEqual(got, want), "%s: attempts %v, want %v", v["name"], got, want)
		n++
	}
	var writeback []map[string]any
	raw = must(os.ReadFile(filepath.Join(os.Args[1], "lte", "writeback-vectors-v1.json")))
	if err := json.Unmarshal(raw, &writeback); err != nil {
		panic(err)
	}
	for _, vec := range writeback {
		n += secretWriteback(vec)
	}
	if failures > 0 {
		fmt.Printf("%d failures\n", failures)
		os.Exit(1)
	}
	fmt.Printf("ok: crypto vectors and %d rule steps\n", n)
}

func secretWriteback(vec map[string]any) int {
	type version struct {
		password string
		readers  []string
	}
	var active bool
	var revision, queued int
	var confirmed, recoveryScope string
	var readers []string
	var retained version
	ordinary := map[string]version{}
	revoked := map[string]bool{}
	removed := map[[2]string]bool{}
	steps := vec["steps"].([]any)
	for i, raw := range steps {
		s := raw.(map[string]any)
		op, scope, key := str(s["op"]), str(s["scope"]), str(s["key"])
		got := "ok"
		switch op {
		case "intent":
			next := strings.Fields(str(s["readers"]))
			slices.Sort(next)
			active, revision = true, num(s["revision"])
			if confirmed != "" && (queued != 0 || !slices.Equal(readers, next)) {
				queued = revision
			}
			readers = next
		case "confirm":
			confirmed, queued = str(s["password"]), revision
		case "queued":
			got = ""
			if queued != 0 {
				got = fmt.Sprintf("%d %s %s", queued, confirmed, strings.Join(readers, " "))
			}
		case "write":
			wraps := strings.Fields(str(s["wraps"]))
			slices.Sort(wraps)
			switch {
			case !active:
				got = "denied"
			case revision != num(s["revision"]):
				got = "aborted"
			case !slices.Equal(wraps, readers):
				got = "invalid"
			default:
				retained = version{str(s["password"]), wraps}
				ordinary[scope], recoveryScope = retained, scope
			}
		case "ack":
			if queued == num(s["revision"]) {
				queued = 0
			}
		case "remove":
			active, queued, confirmed = false, 0, ""
		case "delete_secret", "delete_app":
			clear(ordinary) // each fixture has one app and secret name
		case "revoke_key":
			revoked[key] = true
		case "remove_wrap":
			removed[[2]string{scope, key}] = true
		case "ordinary", "recover":
			got = ""
			v := ordinary[scope]
			if op == "recover" {
				v = version{}
				if scope == recoveryScope {
					v = retained
				}
			}
			if s["deny_read"] != true && !revoked[key] && !removed[[2]string{scope, key}] && slices.Contains(v.readers, key) {
				got = v.password
			}
		default:
			panic("unknown writeback vector operation: " + op)
		}
		check(got == s["expect"], "writeback %s step %d (%s): %q, want %q", vec["name"], i, op, got, s["expect"])
	}
	return len(steps)
}

// ---------- crypto ----------

func crypto(doc map[string]any) {
	m := doc["material"].(map[string]any)
	kem := hpke.MLKEM768X25519()
	keys := map[string]hpke.PrivateKey{}
	for _, who := range []string{"device", "reader"} {
		k, err := kem.DeriveKeyPair(unhex(m[who+"_kem_ikm_hex"]))
		if err != nil {
			panic(err)
		}
		id := sha256.Sum256(k.PublicKey().Bytes())
		check(hex.EncodeToString(id[:]) == m[who+"_key_id"], "%s key id", who)
		keys[who] = k
	}
	for section, who := range map[string]string{"factory_vectors": "device", "credential_vectors": "reader"} {
		for _, x := range doc[section].([]any) {
			v := x.(map[string]any)
			outcome, pw := open(v, keys[who])
			check(outcome == v["expect"], "%s %s: %s, want %s", section, v["name"], outcome, v["expect"])
			if outcome == "valid" {
				check(pw == v["password"], "%s %s: password", section, v["name"])
			}
		}
	}
}

// open rebuilds the wrap info and AAD from the vector's bindings (never from
// its hex copies), then opens: "unwrap" if the wrap refuses, "seal" if the
// password refuses, else "valid".
func open(v map[string]any, key hpke.PrivateKey) (string, string) {
	w := v["wrap_binding"].(map[string]any)
	if w["scope_kind"].(float64) != 4 && w["scope_kind"].(float64) != 5 || w["recipient_kind"].(float64) == 3 {
		return "unwrap", "" // only LTE scopes, never a custodian
	}
	info := append(lp([]byte("wendy-registry-wrap-v1"), str(w["organization_id"])), byte(num(w["scope_kind"])))
	info = append(lp(info, str(w["scope_id"]), str(w["key_id"])), byte(num(w["recipient_kind"])))
	info = lp(info, str(w["recipient"]), str(w["recipient_key_id"]))
	check(hex.EncodeToString(info) == v["wrap_info_hex"], "%s: wrap info layout", v["name"])
	r, err := hpke.NewRecipient(unhex(v["enc_hex"]), key, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return "unwrap", ""
	}
	k, err := r.Open(nil, unhex(v["wrap_ciphertext_hex"]))
	if err != nil {
		return "unwrap", ""
	}
	if id := sha256.Sum256(k); hex.EncodeToString(id[:]) != w["key_id"] {
		return "unwrap", ""
	}
	s := v["seal_binding"].(map[string]any)
	aad := lp([]byte(str(s["label"])), str(s["organization_id"]), str(s["device"]), str(s["intent_id"]), strconv.Itoa(num(s["counter"])), str(s["key_id"]))
	check(hex.EncodeToString(aad) == v["aad_hex"], "%s: aad layout", v["name"])
	g, _ := cipher.NewGCM(must(aes.NewCipher(k)))
	pt, err := g.Open(nil, unhex(v["nonce_hex"]), unhex(v["ciphertext_hex"]), aad)
	if err != nil {
		return "seal", ""
	}
	return "valid", string(pt)
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// ---------- Cloud: SetLteIntent, RemoveLteIntent, ReportLteModem ----------

func cloud(vec map[string]any) int {
	type binding struct {
		intent   string
		revision int
		readers  int
		keys     []string // reader session keys of the current revision
		seq      int
		payload  string
		hasCred  bool // an accepted report of this binding carried a credential
	}
	var cur *binding
	// Per device, across bindings: the last accepted report and, while it
	// carries no credential, the last one that did.
	var last, lastCred string
	var lastHasCred bool
	var lastWraps, lastCredWraps []string // keys each report carries a wrap to
	// The last accepted report's binding, modem state and observed_at: what
	// device viewers see, only while that binding is current.
	var lastIntent, lastState, lastObserved string
	seen := map[string]bool{}
	steps := vec["steps"].([]any)
	for i, x := range steps {
		s := x.(map[string]any)
		intent := str(s["intent_id"])
		var got string
		switch s["op"] {
		case "set":
			rev, readers := num(s["revision"]), num(s["readers"])
			switch {
			case rev == 1 && !s["factory"].(bool), rev == 1 && s["replace_modem"].(bool), readers < 1 || readers > 32:
				got = "invalid"
			case cur != nil && cur.intent != intent, cur == nil && seen[intent]:
				got = "precondition"
			case cur == nil && rev != 1, cur != nil && rev != cur.revision+1:
				got = "aborted"
			default:
				got = "ok"
				if cur == nil {
					cur = &binding{intent: intent}
					seen[intent] = true
				}
				cur.revision, cur.readers, cur.keys = rev, readers, nil
				if k, ok := s["reader_keys"].([]any); ok {
					for _, x := range k {
						cur.keys = append(cur.keys, x.(string))
					}
				} else {
					for j := 1; j <= readers; j++ {
						cur.keys = append(cur.keys, "k"+strconv.Itoa(j))
					}
				}
			}
		case "remove":
			if cur == nil || cur.intent != intent {
				got = "not_found"
			} else {
				got, cur = "ok", nil
			}
		case "report":
			seq, payload := num(s["sequence"]), str(s["payload"])
			cred, wraps := s["credential"].(bool), num(s["wraps"])
			switch {
			case cur == nil || cur.intent != intent:
				got = "denied"
			case num(s["intent_revision"]) != cur.revision:
				got = "aborted"
			case seq < cur.seq, seq == cur.seq && payload != cur.payload:
				got = "precondition"
			case cred && wraps != cur.readers, !cred && wraps != 0, !cred && cur.hasCred,
				s["inventory_max_bytes"] != nil && num(s["inventory_max_bytes"]) > 128:
				got = "invalid"
			default:
				got = "ok"
				cur.seq, cur.payload = seq, payload
				cur.hasCred = cur.hasCred || cred
				last, lastHasCred, lastWraps = payload, cred, nil
				lastIntent, lastState, lastObserved = intent, str(s["state"]), str(s["observed_at"])
				if cred {
					lastWraps = cur.keys // one wrap per reader of the revision
					lastCred, lastCredWraps = payload, lastWraps
				}
			}
		}
		if s["op"] == "view" {
			got = "denied"
			if s["device_read"].(bool) {
				got = "ok"
				state, observed := "", ""
				if cur != nil && lastIntent == cur.intent {
					state, observed = lastState, lastObserved
				}
				check(state == s["modem_state"] && observed == s["observed_at"], "cloud %s step %d (view): %q %q, want %q %q",
					vec["name"], i, state, observed, s["modem_state"], s["observed_at"])
			}
		}
		if s["op"] == "read" {
			// Served only to a caller with the permission, on a live approved
			// session, to whose key the report carries a wrap. A report
			// without a credential carries no wraps, so it is never served.
			serve := func(payload string, wraps []string) string {
				if payload == "" || !s["permission"].(bool) || !s["approved"].(bool) || !slices.Contains(wraps, str(s["key"])) {
					return ""
				}
				return payload
			}
			report := serve(last, lastWraps)
			recovery := ""
			if !lastHasCred {
				recovery = serve(lastCred, lastCredWraps)
			}
			chain := report != "" || recovery != ""
			got = "ok"
			check(report == s["report"] && recovery == s["recovery_report"] && chain == s["chain"],
				"cloud %s step %d (read): report %q recovery %q chain %v, want %q %q %v",
				vec["name"], i, report, recovery, chain, s["report"], s["recovery_report"], s["chain"])
		}
		check(got == s["expect"], "cloud %s step %d (%s): %s, want %s", vec["name"], i, s["op"], got, s["expect"])
	}
	return len(steps)
}

// ---------- Device: apply LteModemIntent and LteModemRemoval ----------

func deviceApply(vec map[string]any) int {
	current, applied, hasFactory := "", 0, false
	removed := map[string]bool{}
	steps := vec["steps"].([]any)
	for i, x := range steps {
		s := x.(map[string]any)
		intent := str(s["intent_id"])
		var got string
		if s["op"] == "remove" {
			if intent == current {
				current, applied, hasFactory = "", 0, false
			}
			removed[intent], got = true, "applied"
		} else {
			rev, factory, readers := num(s["revision"]), str(s["factory"]), num(s["readers"])
			switch {
			case removed[intent]:
				got = "rejected_stale"
			case current != "" && current != intent:
				got = "rejected_target"
			case current == intent && rev == applied:
				got = "duplicate"
			case current == intent && rev < applied:
				got = "rejected_stale"
			case factory == "fails", factory == "none" && !(current == intent && hasFactory),
				readers < 1 || readers > 32, s["duplicate_reader"].(bool):
				got = "rejected_unwrap"
			default:
				got = "applied"
				current, applied = intent, rev
				hasFactory = hasFactory || factory == "opens"
			}
		}
		check(got == s["expect"], "device %s step %d: %s, want %s", vec["name"], i, got, s["expect"])
	}
	return len(steps)
}

// ---------- Agent store: the handoff writes ----------

type pending struct{ id, password string }

type store struct {
	live       bool
	learned    string
	generation int
	rotated    string
	rotatedGen int
	modemState string
	changes    int
	pend       *pending
	// The last finished rotation and its outcome: a retried finish of it is
	// a no-op.
	finishedID, finishedOutcome string
	// Every rotation_id finished in this modem generation, with no counter
	// or cap: a begin of any of them is refused. Cleared when the generation
	// changes.
	finished map[string]bool
}

func rotation(vec map[string]any) int {
	st := &store{live: true, modemState: "not_found"}
	steps := vec["steps"].([]any)
	for i, x := range steps {
		s := x.(map[string]any)
		before := st.changes
		got := st.do(s)
		if want, ok := s["modem_state"].(string); ok {
			check(st.modemState == want, "rotation %s step %d: modem state %q, want %q", vec["name"], i, st.modemState, want)
		}
		if changed, ok := s["changed"].(bool); ok {
			want := before
			if changed {
				want++
			}
			check(st.changes == want, "rotation %s step %d: changes %d, want %d", vec["name"], i, st.changes, want)
		}
		check(got == s["expect"], "rotation %s step %d (%s): %s, want %s", vec["name"], i, s["op"], got, s["expect"])
		if want, ok := s["after"].(map[string]any); ok {
			p := ""
			if st.pend != nil {
				p = st.pend.id
			}
			have := map[string]any{"generation": float64(st.generation), "learned": st.learned, "rotated": st.rotated,
				"rotated_generation": float64(st.rotatedGen), "pending": p}
			check(reflect.DeepEqual(have, want), "rotation %s step %d: state %v, want %v", vec["name"], i, have, want)
		}
	}
	return len(steps)
}

func (st *store) do(s map[string]any) string {
	switch s["op"] {
	case "restart":
		return "ok" // the store is durable: nothing changes
	case "remove":
		*st = store{}
		return "ok"
	case "explicit_replace":
		st.learned = ""
		st.modemState = "not_found"
		st.newGeneration()
		return "ok"
	}
	if !st.live || num(s["generation"]) != st.generation {
		return "precondition" // fence: intent_id and modem_generation
	}
	switch s["op"] {
	case "learn":
		modem := str(s["modem"])
		if !s["replace"].(bool) {
			if st.learned != "" {
				return "precondition"
			}
			if st.generation == 0 {
				st.generation = 1
			}
		} else {
			if st.learned == "" || modem == st.learned {
				return "precondition"
			}
			st.newGeneration()
		}
		st.learned = modem
		st.modemState = "factory"
		if st.generation > 1 {
			st.modemState = "replaced"
		}
	case "begin":
		id, pw := str(s["rotation_id"]), str(s["password"])
		switch {
		case st.learned == "":
			return "precondition"
		case st.pend != nil && st.pend.id == id:
			if st.pend.password == pw {
				return "ok" // a retry
			}
			return "invalid"
		case st.pend != nil:
			return "precondition"
		case st.finished[id], pw == factoryPassword, pw == st.rotated:
			return "invalid" // never reopen a finished rotation
		}
		st.pend = &pending{id, pw}
	case "finish":
		id, outcome, loggedIn := str(s["rotation_id"]), str(s["outcome"]), str(s["logged_in_modem"])
		switch {
		case id == st.finishedID && outcome == st.finishedOutcome:
			return "ok" // a retry
		case st.pend == nil || st.pend.id != id:
			return "precondition"
		case loggedIn == "" || loggedIn != st.learned:
			return "precondition" // the fresh login did not reach the learned modem
		}
		if outcome == "committed" {
			st.rotated, st.rotatedGen = st.pend.password, st.generation
			st.modemState = "rotated"
		}
		st.finishedID, st.finishedOutcome, st.pend = id, outcome, nil
		if st.finished == nil {
			st.finished = map[string]bool{}
		}
		st.finished[id] = true
	case "report_state":
		state := str(s["state"])
		switch state {
		case "rotated":
			if st.learned == "" || str(s["logged_in_modem"]) != st.learned ||
				st.rotated == "" || st.rotatedGen != st.generation || st.pend != nil {
				return "precondition"
			}
		case "factory":
			if st.learned == "" || st.pend != nil {
				return "precondition"
			}
		case "not_found", "mismatch", "factory_password_rejected":
		default:
			return "invalid"
		}
		if st.modemState != state {
			st.modemState = state
			st.changes++
		}
	}
	return "ok"
}

// newGeneration: the learned modem changed or was cleared. Its pending and
// finished rotations go with it; begins of them are fenced by generation.
func (st *store) newGeneration() {
	st.generation++
	st.pend, st.finished, st.finishedID, st.finishedOutcome = nil, nil, "", ""
}

// lteResource is the target.resource of SetLteIntent and RemoveLteIntent.
func lteResource(org, device, intent string) string {
	return "org/" + strings.ToLower(org) + "/device/" + strings.ToLower(device[strings.LastIndex(device, "/")+1:]) + "/lte/" + strings.ToLower(intent)
}

// ---------- LTE service: which passwords a modem may see ----------

func selectPasswords(learned, found string, gen, rotGen, pendGen int, auto bool) []string {
	out := []string{}
	switch {
	case learned == "":
		out = append(out, "factory")
	case found != "" && found == learned:
		if rotGen > 0 && rotGen == gen {
			out = append(out, "rotated")
		}
		if pendGen > 0 && pendGen == gen {
			out = append(out, "pending")
		}
		out = append(out, "factory")
	case auto:
		out = append(out, "factory")
	}
	return out
}
