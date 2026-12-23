//go:build ignore

// Run from the repository root with Go 1.27 or newer:
// go run conformance/tunnel/verify-direct.go
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

type object map[string]any

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func check(ok bool, label string) {
	if !ok {
		panic(label)
	}
}

func field[T any](obj object, name string) T { return obj[name].(T) }
func child(obj object, name string) object   { return field[map[string]any](obj, name) }
func unhex(obj object, name string) []byte   { return must(hex.DecodeString(field[string](obj, name))) }
func unbase64(obj object, name string) []byte {
	return must(base64.StdEncoding.DecodeString(field[string](obj, name)))
}

func load(name string) object {
	input := must(os.ReadFile(filepath.Join("conformance", "tunnel", name)))
	var doc object
	check(json.Unmarshal(input, &doc) == nil, name)
	return doc
}

func digest(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func canonical(parts ...[]byte) []byte {
	var result []byte
	for _, part := range parts {
		result = binary.BigEndian.AppendUint32(result, uint32(len(part)))
		result = append(result, part...)
	}
	return result
}

func bytesField(number uint64, body []byte) []byte {
	field := binary.AppendUvarint(nil, number<<3|2)
	field = binary.AppendUvarint(field, uint64(len(body)))
	return append(field, body...)
}

func intField(number, value uint64) []byte {
	return binary.AppendUvarint(binary.AppendUvarint(nil, number<<3), value)
}

func checkAuthorization(v object, grant, alternateGrant []byte) {
	jws := field[string](v, "direct_authorization_jws")
	parts := strings.Split(jws, ".")
	check(len(parts) == 3 && len(jws) <= 8192, "direct authorization JWS size")
	decode := base64.RawURLEncoding.DecodeString
	header := must(decode(parts[0]))
	check(string(header) == `{"alg":"ML-DSA-65","kid":"direct-cloud-fixture","typ":"tunnel-direct-authorization+jws"}`, "direct authorization header")
	public := must(mldsa.NewPublicKey(mldsa.MLDSA65(), unbase64(v, "cloud_public_key_b64")))
	sig := must(decode(parts[2]))
	signed := []byte(parts[0] + "." + parts[1])
	check(mldsa.Verify(public, signed, sig, nil) == nil, "Cloud direct authorization signature")
	grantPayload := func(grant []byte) string {
		return `{"grant_hash":"` + base64.RawURLEncoding.EncodeToString(digest(grant)) + `"}`
	}
	claims := string(must(decode(parts[1])))
	check(claims == grantPayload(grant) && claims != grantPayload(alternateGrant), "direct authority binds exact compact grant")
}

func stunPacket(kind uint16, tx, attrs, key []byte) []byte {
	header := binary.BigEndian.AppendUint16(nil, kind)
	length := len(attrs)
	if key != nil {
		length += 36
	}
	header = binary.BigEndian.AppendUint16(header, uint16(length))
	header = binary.BigEndian.AppendUint32(header, 0x2112a442)
	packet := append(append(header, tx...), attrs...)
	if key != nil {
		mac := hmac.New(sha256.New, key)
		mac.Write(packet)
		packet = append(append(packet, 0, 0x1c, 0, 32), mac.Sum(nil)...)
	}
	return packet
}

func stunSuccess(tx, secret []byte, addr netip.Addr, port uint16) []byte {
	ip := addr.AsSlice()
	xorMask := append([]byte{0x21, 0x12, 0xa4, 0x42}, tx...)
	family := byte(1)
	if addr.Is6() {
		family = 2
	}
	attrs := []byte{0, 0x20, 0, byte(4 + len(ip)), 0, family}
	attrs = binary.BigEndian.AppendUint16(attrs, port^0x2112)
	for i, octet := range ip {
		attrs = append(attrs, octet^xorMask[i])
	}
	return stunPacket(0x101, tx, attrs, secret)
}

func openPeer(role object, secret *ecdh.PrivateKey, info, aad []byte) ([]byte, error) {
	enc := unhex(role, "hpke_encapsulated_key_hex")
	sealed := unhex(role, "hpke_ciphertext_hex")
	key := must(hpke.NewDHKEMPrivateKey(secret))
	receiver := must(hpke.NewRecipient(enc, key, hpke.HKDFSHA256(), hpke.AES128GCM(), info))
	return receiver.Open(aad, sealed)
}

func checkTiming(v object) {
	cases := child(v, "timing_cases")
	blocked := child(cases, "staggered_acceptances_with_blocked_udp")
	admitted := field[float64](blocked, "pair_admitted_at_ms")
	verified := max(field[float64](blocked, "caller_proof_verified_at_ms"), field[float64](blocked, "agent_proof_verified_at_ms"))
	callerSend := field[float64](blocked, "caller_acceptance_send_started_at_ms")
	agentSend := field[float64](blocked, "agent_acceptance_send_started_at_ms")
	callerAccept := field[float64](blocked, "caller_acceptance_delivered_at_ms")
	agentAccept := field[float64](blocked, "agent_acceptance_delivered_at_ms")
	check(verified <= admitted && admitted < min(callerSend, agentSend), "proofs gate admission and the timer starts before either acceptance is sent")
	check(callerSend <= callerAccept && agentSend <= agentAccept, "acceptances are sent before delivery")
	check(admitted == field[float64](blocked, "credential_active_from_ms"), "credentials activate at admission")
	check(admitted+1000 == field[float64](blocked, "stun_cutoff_at_ms"), "STUN cutoff measured from attempt start")
	decision := admitted + 3000
	check(decision < field[float64](blocked, "signed_relay_exp_at_ms"), "session still open at fallback deadline")
	check(decision == field[float64](blocked, "expected_route_commit_at_ms") && field[string](blocked, "expected_route") == "relay", "blocked UDP selects relay at the attempt deadline")
	check(max(decision, callerAccept) == field[float64](blocked, "expected_caller_decision_at_ms"), "caller receives relay decision without waiting for agent writer")
	check(max(decision, agentAccept) == field[float64](blocked, "expected_agent_decision_at_ms"), "agent receives the relay decision after its acceptance")

	expiry := child(cases, "direct_expires_before_join_closure")
	signedExpiry := field[float64](expiry, "signed_relay_exp_at_ms")
	joinClosed := field[float64](expiry, "join_closure_observed_at_ms")
	check(signedExpiry < joinClosed && joinClosed < signedExpiry+field[float64](expiry, "grant_verification_tolerance_ms"), "join closure delayed within verifier tolerance")
	quicClosed := min(signedExpiry, joinClosed)
	check(quicClosed == field[float64](expiry, "expected_quic_closed_at_ms"), "QUIC closes at the signed expiry independently of join closure")
	selected := field[float64](expiry, "quic_selected_at_ms")
	for _, value := range field[[]any](expiry, "frames") {
		frame := object(value.(map[string]any))
		at := field[float64](frame, "at_ms")
		check((selected <= at && at < quicClosed) == field[bool](frame, "expected_forwarded"), "direct forwarding at signed expiry boundary")
	}
}

func main() {
	v := load("direct-vectors-v1.json")
	checkTiming(v)
	base := load(field[string](v, "session_grant_fixture"))
	session := child(child(base, "cloud_artifacts"), "session")
	claims := child(session, "claims")
	audience := []byte(field[string](claims, "aud"))
	sessionID := []byte(field[string](claims, "session_id"))
	grant := []byte(field[string](session, "compact_jws"))
	grantHash := digest(grant)
	attempt := unhex(v, "attempt_id_hex")
	checkAuthorization(v, grant, []byte(field[string](session, "alternate_valid_compact_jws_same_claims")))
	check(bytes.Equal(grantHash, unhex(v, "grant_hash_hex")), "grant hash")
	check(bytes.Equal(canonical(audience, sessionID, attempt, grantHash), unhex(v, "quic_exporter_context_hex")), "QUIC exporter context")
	startID := bytesField(1, attempt)
	ready := append(bytes.Clone(startID), bytesField(2, unhex(v, "example_quic_exporter_hex"))...)
	failed := append(bytes.Clone(startID), intField(3, 1)...)
	check(bytes.Equal(bytesField(16, ready), unhex(v, "ready_request_hex")), "ready request")
	check(bytes.Equal(bytesField(16, failed), unhex(v, "failure_request_hex")), "failure request")
	for i, route := range []string{"relay", "quic"} {
		selection := append(bytes.Clone(startID), intField(2, uint64(i+1))...)
		check(bytes.Equal(bytesField(18, selection), unhex(child(v, "route_response_hex"), route)), route+" route response")
	}
	server := child(v, "stun_server")
	serverIP := must(netip.ParseAddr(field[string](server, "ip")))
	serverEndpoint := append(bytesField(1, serverIP.AsSlice()), intField(2, uint64(field[float64](server, "port")))...)
	roles := child(v, "roles")
	keys := child(base, "keys")
	proofs := field[[]any](base, "proofs")
	var observations []byte
	for i, name := range []string{"caller", "agent"} {
		role := child(roles, name)
		ordinary := object(proofs[i+1].(map[string]any))
		agreement := must(ecdh.P256().NewPrivateKey(unhex(role, "agreement_private_scalar_hex")))
		spki := must(x509.MarshalPKIXPublicKey(agreement.PublicKey()))
		if name == "agent" {
			agentAgreement := child(keys, "agent_key_agreement")
			check(bytes.Equal(spki, unbase64(agentAgreement, "public_spki_der_b64")), "agent uses the presence agreement key")
		}
		preimage := canonical([]byte("wendycloud.tunnel.v2/direct-join-proof/1"), unbase64(ordinary, "canonical_preimage_b64"), spki)
		check(bytes.Equal(preimage, unhex(role, "direct_proof_input_hex")), name+" direct proof input")
		signingKey := child(keys, []string{"caller_ephemeral", "agent_signing"}[i])
		signing := must(x509.ParsePKIXPublicKey(unbase64(signingKey, "public_spki_der_b64"))).(*ecdsa.PublicKey)
		sig := unhex(role, "direct_proof_signature_hex")
		check(len(sig) == 64 && ecdsa.Verify(signing, digest(preimage), new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])), name+" direct proof signature")
		direct := append(bytesField(1, spki), bytesField(2, sig)...)
		proof := bytesField(1, unhex(ordinary, "challenge_id_hex"))
		proof = append(proof, bytesField(2, must(base64.RawURLEncoding.DecodeString(field[string](ordinary, "signature_raw_b64url"))))...)
		proof = append(proof, bytesField(16, direct)...)
		check(bytes.Equal(bytesField(2, proof), unbase64(role, "join_proof_request_b64")), name+" join proof request")
		info := canonical([]byte("wendycloud.tunnel.v2/direct-peer-info/1"), audience, sessionID, attempt, []byte(name), digest(spki))
		aad := canonical([]byte("wendycloud.tunnel.v2/direct-peer-aad/1"), grantHash, attempt, []byte(name))
		check(bytes.Equal(info, unhex(role, "hpke_info_hex")) && bytes.Equal(aad, unhex(role, "hpke_aad_hex")), name+" HPKE context")
		check(bytes.Equal(must(openPeer(role, agreement, info, aad)), unhex(v, "peer_endpoints_hex")), name+" HPKE open")
		otherRole := child(roles, []string{"agent", "caller"}[i])
		otherKey := must(ecdh.P256().NewPrivateKey(unhex(otherRole, "agreement_private_scalar_hex")))
		_, err := openPeer(role, otherKey, info, aad)
		check(err != nil, name+" HPKE rejects other recipient")
		aad[len(aad)-1] ^= 1
		_, err = openPeer(role, agreement, info, aad)
		check(err != nil, name+" HPKE rejects rebound AAD")
		envelope := append(bytes.Clone(startID), intField(2, 1)...)
		envelope = append(envelope, bytesField(3, unhex(role, "hpke_encapsulated_key_hex"))...)
		envelope = append(envelope, bytesField(4, unhex(role, "hpke_ciphertext_hex"))...)
		check(bytes.Equal(bytesField(17, envelope), unbase64(role, "peer_response_b64")), name+" peer envelope response")
		marker := append(append([]byte{byte(i + 1)}, attempt...), grantHash...)
		check(bytes.Equal(marker, unhex(role, "quic_marker_hex")), name+" QUIC marker")

		tx := unhex(role, "stun_transaction_id_hex")
		secret := unhex(role, "stun_password_hex")
		user := unhex(role, "stun_username_hex")
		start := append(bytes.Clone(startID), bytesField(2, serverEndpoint)...)
		start = append(start, bytesField(3, user)...)
		start = append(start, bytesField(4, secret)...)
		accepted := intField(1, uint64(i+1))
		accepted = append(accepted, bytesField(2, intField(1, uint64(field[float64](claims, "relay_exp"))))...)
		accepted = append(accepted, bytesField(16, start)...)
		check(bytes.Equal(bytesField(2, accepted), unbase64(role, "join_accepted_response_b64")), name+" join acceptance")
		username := base64.RawURLEncoding.EncodeToString(user)
		attrs := append(append([]byte{0, 6, 0, 22}, username...), 0, 0)
		check(bytes.Equal(stunPacket(1, tx, attrs, secret), unhex(role, "stun_request_hex")), name+" STUN request")
		observe := child(role, "observed_endpoint")
		ip := must(netip.ParseAddr(field[string](observe, "ip")))
		port := uint16(field[float64](observe, "port"))
		check(bytes.Equal(stunSuccess(tx, secret, ip, port), unhex(role, "stun_response_hex")), name+" STUN success")
		if i == 0 {
			check(bytes.Equal(stunPacket(0x11, tx, nil, nil), unhex(v, "stun_punch_hex")), "STUN punch")
			check(bytes.Equal(stunSuccess(tx, secret, netip.MustParseAddr("2001:db8::102:304"), port), unhex(v, "stun_ipv6_success_hex")), "IPv6 STUN success")
		}
		endpoint := binary.AppendUvarint(append(bytesField(1, ip.AsSlice()), 16), uint64(port))
		observations = append(observations, bytesField(uint64(i+1), endpoint)...)
	}
	check(bytes.Equal(observations, unhex(v, "peer_endpoints_hex")), "caller/agent observation order")
	udp := child(v, "max_udp_record")
	flow := binary.AppendUvarint([]byte{8}, uint64(field[float64](udp, "flow_id")))
	flow = binary.AppendUvarint(append(flow, 16), uint64(field[float64](udp, "destination_id")))
	payload := bytes.Repeat(unhex(udp, "payload_byte_hex"), int(field[float64](udp, "payload_length")))
	frame := bytesField(3, append(flow, bytesField(3, payload)...))
	record := append(binary.BigEndian.AppendUint32(nil, uint32(len(frame))), frame...)
	check(len(frame) == int(field[float64](udp, "frame_length")) && bytes.Equal(digest(record), unhex(udp, "record_sha256_hex")), "max UDP record")
	fmt.Println("Verified direct authorization, both proof/envelope encodings, STUN, QUIC binding inputs, max UDP record, and timing cases")
}
