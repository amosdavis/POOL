package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

type hs2VectorsFile struct {
	Ed25519 []struct {
		PK  string `json:"pk"`
		Msg string `json:"msg"`
		Sig string `json:"sig"`
	} `json:"ed25519_rfc8032"`
	Identity struct {
		AID  string `json:"aid"`
		Addr string `json:"addr"`
		SN   uint64 `json:"sn"`
		Tip  string `json:"tip"`
		Next string `json:"next"`
		KEL  string `json:"kel"`
	} `json:"identity"`
	Cert struct {
		HSPub string `json:"hs_pub"`
		SN    uint64 `json:"sn"`
		Sig   string `json:"sig"`
	} `json:"cert"`
	Handshake struct {
		EC         string `json:"e_c"`
		C          string `json:"c"`
		AddrC      string `json:"addr_c"`
		TS         string `json:"ts"`
		Epoch      uint32 `json:"epoch"`
		Difficulty uint16 `json:"difficulty"`
		SessionID  string `json:"session_id"`
		Init       string `json:"init"`
		Seed       string `json:"seed"`
		Th0        string `json:"th0"`
		ES         string `json:"es"`
		KSeal      string `json:"k_seal"`
		Sealed     string `json:"sealed"`
		Nonce      string `json:"nonce"`
		Th1        string `json:"th1"`
		SS         string `json:"ss"`
		Proof      string `json:"proof"`
		EE         string `json:"ee"`
		SE         string `json:"se"`
		Th2        string `json:"th2"`
		Master     string `json:"master"`
		Confirm    string `json:"confirm"`
		Challenge  string `json:"challenge"`
		Response   string `json:"response"`
		Ack        string `json:"ack"`
	} `json:"handshake"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

func TestHS2VectorsAndIdentity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "vectors", "hs2-vectors.json"))
	if err != nil {
		t.Fatalf("read hs2-vectors.json: %v", err)
	}
	var v hs2VectorsFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse hs2-vectors.json: %v", err)
	}

	if err := ensureEd25519SelfTest(); err != nil {
		t.Fatalf("ed25519 self-test: %v", err)
	}

	kel := mustHex(t, v.Identity.KEL)
	st, err := VerifyKEL(kel)
	if err != nil {
		t.Fatalf("VerifyKEL: %v", err)
	}
	if !bytes.Equal(st.AID, mustHex(t, v.Identity.AID)) {
		t.Fatalf("AID mismatch: got %x want %s", st.AID, v.Identity.AID)
	}
	if !bytes.Equal(st.Addr, mustHex(t, v.Identity.Addr)) {
		t.Fatalf("Addr mismatch: got %x want %s", st.Addr, v.Identity.Addr)
	}
	if st.SN != v.Identity.SN {
		t.Fatalf("SN mismatch: got %d want %d", st.SN, v.Identity.SN)
	}
	if !bytes.Equal(st.Tip, mustHex(t, v.Identity.Tip)) {
		t.Fatalf("Tip mismatch: got %x want %s", st.Tip, v.Identity.Tip)
	}
	if !bytes.Equal(st.Next, mustHex(t, v.Identity.Next)) {
		t.Fatalf("Next mismatch: got %x want %s", st.Next, v.Identity.Next)
	}

	okCert, err := VerifyHSCert(st, v.Cert.SN, mustHex(t, v.Cert.HSPub), mustHex(t, v.Cert.Sig))
	if err != nil || !okCert {
		t.Fatalf("VerifyHSCert failed: ok=%v err=%v", okCert, err)
	}

	c := mustHex(t, v.Handshake.C)
	eC := mustHex(t, v.Handshake.EC)
	addrC := EphemeralAddress(c)
	if !bytes.Equal(addrC, mustHex(t, v.Handshake.AddrC)) {
		t.Fatalf("EphemeralAddress mismatch: got %x want %s", addrC, v.Handshake.AddrC)
	}

	initPkt, err := EncodeInitV2(eC, c, addrC, 0, PoolHS2InitMin)
	if err != nil {
		t.Fatalf("EncodeInitV2: %v", err)
	}
	if !bytes.Equal(initPkt, mustHex(t, v.Handshake.Init)) {
		t.Fatalf("INIT mismatch")
	}

	chal, err := DecodeChallengeV2(mustHex(t, v.Handshake.Challenge))
	if err != nil {
		t.Fatalf("DecodeChallengeV2: %v", err)
	}

	ts, err := strconv.ParseUint(v.Handshake.TS, 10, 64)
	if err != nil {
		t.Fatalf("parse ts: %v", err)
	}
	th0 := HS2Th0(eC, c, addrC, ts, chal.S, chal.AddrS, chal.CertSN, chal.CertSig, chal.Difficulty, chal.Epoch, chal.ClientIP)
	if !bytes.Equal(th0, mustHex(t, v.Handshake.Th0)) {
		t.Fatalf("th0 mismatch: got %x want %s", th0, v.Handshake.Th0)
	}

	es := mustHex(t, v.Handshake.ES)
	kSeal, err := HS2SealKey(th0, es)
	if err != nil {
		t.Fatalf("HS2SealKey: %v", err)
	}
	if !bytes.Equal(kSeal, mustHex(t, v.Handshake.KSeal)) {
		t.Fatalf("kSeal mismatch: got %x want %s", kSeal, v.Handshake.KSeal)
	}

	seed, err := aeadDecrypt(kSeal, hs2SealNonce, chal.Sealed, th0)
	if err != nil {
		t.Fatalf("aeadDecrypt sealed seed: %v", err)
	}
	if !bytes.Equal(seed, mustHex(t, v.Handshake.Seed)) {
		t.Fatalf("seed mismatch: got %x want %s", seed, v.Handshake.Seed)
	}

	nonce, err := strconv.ParseUint(v.Handshake.Nonce, 10, 64)
	if err != nil {
		t.Fatalf("parse nonce: %v", err)
	}
	if !PuzzleOK(seed, nonce, chal.Difficulty) {
		t.Fatalf("PuzzleOK returned false for valid vector nonce")
	}

	th1 := HS2Th1(th0, seed, nonce)
	if !bytes.Equal(th1, mustHex(t, v.Handshake.Th1)) {
		t.Fatalf("th1 mismatch: got %x want %s", th1, v.Handshake.Th1)
	}

	ss := mustHex(t, v.Handshake.SS)
	proof, err := HS2ClientProof(th1, es, ss)
	if err != nil {
		t.Fatalf("HS2ClientProof: %v", err)
	}
	if !bytes.Equal(proof, mustHex(t, v.Handshake.Proof)) {
		t.Fatalf("proof mismatch: got %x want %s", proof, v.Handshake.Proof)
	}

	resp := EncodeResponseV2(eC, c, addrC, ts, chal.Epoch, chal.Difficulty, nonce, proof)
	if !bytes.Equal(resp, mustHex(t, v.Handshake.Response)) {
		t.Fatalf("response mismatch: got %x want %s", resp, v.Handshake.Response)
	}

	eS, confirm, err := DecodeAckV2(mustHex(t, v.Handshake.Ack))
	if err != nil {
		t.Fatalf("DecodeAckV2: %v", err)
	}
	th2 := HS2Th2(th1, proof, eS, mustHex(t, v.Handshake.SessionID))
	if !bytes.Equal(th2, mustHex(t, v.Handshake.Th2)) {
		t.Fatalf("th2 mismatch: got %x want %s", th2, v.Handshake.Th2)
	}

	master, err := HS2Master(th2, es, ss, mustHex(t, v.Handshake.EE), mustHex(t, v.Handshake.SE))
	if err != nil {
		t.Fatalf("HS2Master: %v", err)
	}
	if !bytes.Equal(master, mustHex(t, v.Handshake.Master)) {
		t.Fatalf("master mismatch: got %x want %s", master, v.Handshake.Master)
	}

	gotConfirm, err := HS2Confirm(th2, master)
	if err != nil {
		t.Fatalf("HS2Confirm: %v", err)
	}
	if !bytes.Equal(gotConfirm, confirm) {
		t.Fatalf("confirm mismatch: got %x want %x", gotConfirm, confirm)
	}
}
