package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	PoolVersion         = 2
	PoolKeySize         = 32
	PoolNonceSize       = 12
	PoolTagSize         = 16
	PoolHMACSize        = 32
	PoolSessionIDSize   = 16
	PoolAddrSize        = 32
	PoolHeaderSize      = 80
	PoolMaxPayload      = 65535
	PoolDefaultMTU      = 1400
	PoolHeartbeatSec    = 5
	PoolListenPort      = 9253
	PoolFragHeaderSize  = 8
	PoolMaxFrags        = 256
	PoolFragTimeout     = 5 * time.Second
	PoolReplayWindow    = 64
	PoolHandshakeTimout = 30 * time.Second

	PoolPktInit      = 0x0
	PoolPktChallenge = 0x1
	PoolPktResponse  = 0x2
	PoolPktData      = 0x3
	PoolPktAck       = 0x4
	PoolPktHeartbeat = 0x5
	PoolPktRekey     = 0x6
	PoolPktClose     = 0x7
	PoolPktConfig    = 0x8
	PoolPktRollback  = 0x9
	PoolPktDiscover  = 0xa
	PoolPktJournal   = 0xb
	PoolPktIntegrity = 0xc

	PoolFlagEncrypted  = 1 << 0
	PoolFlagFragment   = 1 << 3
	PoolFlagLastFrag   = 1 << 4
	PoolFlagTelemetry  = 1 << 6

	PoolErrAuthFail        = 0x01
	PoolErrOverload        = 0x09
	PoolErrVersionMismatch = 0x0a

	PoolHS2DiffMin     = 16
	PoolHS2DiffMax     = 24
	PoolHS2InitMin     = 224
	PoolHS2InitFirst   = 1200
	PoolHS2ChalFixed   = 220
	PoolHS2RespBase    = 152
	PoolHS2AckLen      = 64
	PoolHS2SealedLen   = 48
	PoolTelemetrySize  = 56
	PoolHSMaxRounds    = 8
	PoolMaxSafeSeq     = uint64(1) << 52
	PoolMaxFragMsgSize = 60000

	PoolAddrFormat        = 0x02
	PoolAddrTypeNode      = 0x01
	PoolAddrTypeEphemeral = 0x02
	PoolAddrSecMax        = 3

	PoolKELBodyLen   = 148
	PoolKELSigLen    = 64
	PoolKELEventLen  = 212
	PoolKELMaxEvents = 64
	PoolKELMaxLen    = PoolKELEventLen * PoolKELMaxEvents
	PoolKELKindICP   = 1
	PoolKELKindROT   = 2
	PoolKELVersion   = 1
)

const (
	StateIdle        = 0
	StateInitSent    = 1
	StateChallenged  = 2
	StateEstablished = 3
	StateRekeying    = 4
	StateClosing     = 5
)

var (
	lblEvent   = []byte("pool-v2-event")
	lblNext    = []byte("pool-v2-next")
	lblSec     = []byte("pool-v2-sec")
	lblNodeID  = []byte("pool-v2-node-id")
	lblEphID   = []byte("pool-v2-eph-id")
	lblKEL     = []byte("pool-v2-kel")
	lblHSCert  = []byte("pool-v2-hscert")
	lblTh0     = []byte("pool-v2-th0")
	lblSeal    = []byte("pool-v2-seal")
	lblTh1     = []byte("pool-v2-th1")
	lblClient  = []byte("pool-v2-client")
	lblTh2     = []byte("pool-v2-th2")
	lblMaster  = []byte("pool-v2-master")
	lblConfirm = []byte("pool-v2-confirm")

	lblSessionKey = []byte("pool-session-key")
	lblHMACKey    = []byte("pool-hmac-key")
	lblSeqKey     = []byte("pool-seq-key")

	hs2SealNonce = make([]byte, PoolNonceSize)

	ed25519SelfTestOnce sync.Once
	ed25519SelfTestErr  error
)

func ensureEd25519SelfTest() error {
	ed25519SelfTestOnce.Do(func() {
		pk, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
		sig, _ := hex.DecodeString("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
		flipped := append([]byte(nil), sig...)
		flipped[0] ^= 1
		if !ed25519.Verify(ed25519.PublicKey(pk), []byte{}, sig) || ed25519.Verify(ed25519.PublicKey(pk), []byte{}, flipped) {
			ed25519SelfTestErr = errors.New("Ed25519 self-test failed (RFC 8032 test 1)")
		}
	})
	return ed25519SelfTestErr
}

func sha256Parts(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func hkdfExpand(secret, salt, info []byte, length int) ([]byte, error) {
	r := hkdf.New(sha256.New, secret, salt, info)
	out := make([]byte, length)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

func aeadNonce(hmacKey []byte, seq uint64) []byte {
	nonce := make([]byte, PoolNonceSize)
	copy(nonce[:4], hmacKey[:4])
	binary.BigEndian.PutUint64(nonce[4:], seq)
	return nonce
}

func aeadEncrypt(key, nonce, plaintext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

func aeadDecrypt(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, aad)
}

func deriveKeys(master []byte) (sessionKey, hmacKey, seqKey []byte, err error) {
	if len(master) != PoolKeySize {
		return nil, nil, nil, errors.New("bad master secret size")
	}
	zeroSalt := make([]byte, 32)
	sessionKey, err = hkdfExpand(master, zeroSalt, lblSessionKey, PoolKeySize)
	if err != nil {
		return nil, nil, nil, err
	}
	hmacKey, err = hkdfExpand(master, zeroSalt, lblHMACKey, PoolKeySize)
	if err != nil {
		zeroize(sessionKey)
		return nil, nil, nil, err
	}
	seqKey, err = hkdfExpand(master, zeroSalt, lblSeqKey, PoolKeySize)
	if err != nil {
		zeroize(sessionKey, hmacKey)
		return nil, nil, nil, err
	}
	return sessionKey, hmacKey, seqKey, nil
}

func x25519Shared(priv *ecdh.PrivateKey, peerPub []byte) ([]byte, error) {
	if len(peerPub) != PoolKeySize {
		return nil, errors.New("bad peer pubkey size")
	}
	pub, err := ecdh.X25519().NewPublicKey(peerPub)
	if err != nil {
		return nil, fmt.Errorf("invalid X25519 peer pubkey: %w", err)
	}
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("X25519 key agreement failed: %w", err)
	}
	var acc byte
	for _, b := range secret {
		acc |= b
	}
	if acc == 0 {
		return nil, errors.New("X25519 key agreement failed: low-order peer key")
	}
	return secret, nil
}

func zeroize(bufs ...[]byte) {
	for _, b := range bufs {
		for i := range b {
			b[i] = 0
		}
	}
}

func isZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

func leadingZeroBitsOK(h []byte, bits int) bool {
	full := bits >> 3
	for i := 0; i < full; i++ {
		if h[i] != 0 {
			return false
		}
	}
	rem := bits & 7
	if rem != 0 {
		mask := byte(0xff << (8 - rem))
		if (h[full] & mask) != 0 {
			return false
		}
	}
	return true
}

func secOK(aid []byte, sec uint8) bool {
	if sec > PoolAddrSecMax {
		return false
	}
	if sec == 0 {
		return true
	}
	return leadingZeroBitsOK(sha256Parts(lblSec, aid), 16*int(sec))
}

func finishAddr(a []byte) []byte {
	binary.BigEndian.PutUint32(a[28:32], crc32.ChecksumIEEE(a[:28]))
	return a
}

func NodeAddress(aid []byte, sec uint8, org, segment uint64) []byte {
	a := make([]byte, PoolAddrSize)
	a[0] = PoolAddrTypeNode
	a[1] = PoolAddrFormat
	a[2] = sec
	binary.BigEndian.PutUint64(a[4:12], org)
	binary.BigEndian.PutUint64(a[12:20], segment)
	copy(a[20:28], sha256Parts(lblNodeID, aid)[:8])
	return finishAddr(a)
}

func EphemeralAddress(clientPub []byte) []byte {
	a := make([]byte, PoolAddrSize)
	a[0] = PoolAddrTypeEphemeral
	a[1] = PoolAddrFormat
	copy(a[20:28], sha256Parts(lblEphID, clientPub)[:8])
	return finishAddr(a)
}

func AddrCheck(a []byte) bool {
	if len(a) != PoolAddrSize || a[1] != PoolAddrFormat || a[3] != 0 {
		return false
	}
	if binary.BigEndian.Uint32(a[28:32]) != crc32.ChecksumIEEE(a[:28]) {
		return false
	}
	switch a[0] {
	case PoolAddrTypeNode:
		return a[2] <= PoolAddrSecMax
	case PoolAddrTypeEphemeral:
		return a[2] == 0 && isZero(a[4:20])
	default:
		return false
	}
}

func ParseAddress(text string) ([]byte, error) {
	cleaned := strings.ToLower(strings.NewReplacer(":", "", " ", "", "\t", "", "\r", "", "\n", "").Replace(text))
	if len(cleaned) != 64 {
		return nil, errors.New("a POOL address is 64 hex digits")
	}
	raw, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, errors.New("a POOL address must be valid hex")
	}
	if !AddrCheck(raw) {
		return nil, errors.New("POOL address checksum does not match")
	}
	if raw[0] != PoolAddrTypeNode {
		return nil, errors.New("not a POOL node address")
	}
	return raw, nil
}

type KELState struct {
	AID     []byte
	Addr    []byte
	Key     []byte
	Next    []byte
	Tip     []byte
	SN      uint64
	Org     uint64
	Segment uint64
	Sec     uint8
}

func VerifyKEL(kel []byte) (*KELState, error) {
	if err := ensureEd25519SelfTest(); err != nil {
		return nil, err
	}
	if len(kel) == 0 || len(kel)%PoolKELEventLen != 0 {
		return nil, errors.New("key event log length is not whole events")
	}
	count := len(kel) / PoolKELEventLen
	if count > PoolKELMaxEvents {
		return nil, errors.New("key event log is too long")
	}

	st := &KELState{}
	for i := 0; i < count; i++ {
		ev := kel[i*PoolKELEventLen : (i+1)*PoolKELEventLen]
		if ev[1] != PoolKELVersion || ev[3] != 0 || !isZero(ev[140:148]) {
			return nil, fmt.Errorf("event %d is malformed", i)
		}
		if binary.BigEndian.Uint64(ev[4:12]) != uint64(i) {
			return nil, fmt.Errorf("event %d has the wrong sequence number", i)
		}
		if i == 0 {
			if ev[0] != PoolKELKindICP || ev[2] > PoolAddrSecMax || !isZero(ev[12:44]) {
				return nil, errors.New("event 0 is not an inception event")
			}
		} else {
			if ev[0] != PoolKELKindROT || ev[2] != 0 || !isZero(ev[108:140]) {
				return nil, fmt.Errorf("event %d is not a rotation event", i)
			}
			if subtle.ConstantTimeCompare(ev[12:44], st.Tip) != 1 {
				return nil, fmt.Errorf("event %d is not chained to the event before it", i)
			}
			nextCom := sha256Parts(lblNext, ev[44:76])
			if subtle.ConstantTimeCompare(nextCom, st.Next) != 1 {
				return nil, fmt.Errorf("event %d key was not pre-committed", i)
			}
		}
		body := ev[:PoolKELBodyLen]
		sig := ev[PoolKELBodyLen:]
		msg := make([]byte, len(lblKEL)+len(body))
		copy(msg, lblKEL)
		copy(msg[len(lblKEL):], body)
		if !ed25519.Verify(ed25519.PublicKey(ev[44:76]), msg, sig) {
			return nil, fmt.Errorf("event %d signature is invalid", i)
		}
		digest := sha256Parts(lblEvent, body)
		if i == 0 {
			st.AID = digest
			st.Sec = ev[2]
			st.Org = binary.BigEndian.Uint64(ev[108:116])
			st.Segment = binary.BigEndian.Uint64(ev[116:124])
		}
		st.Tip = digest
		st.Key = append([]byte(nil), ev[44:76]...)
		st.Next = append([]byte(nil), ev[76:108]...)
		st.SN = uint64(i)
	}
	if !secOK(st.AID, st.Sec) {
		return nil, errors.New("identifier does not meet its sec level")
	}
	st.Addr = NodeAddress(st.AID, st.Sec, st.Org, st.Segment)
	return st, nil
}

func VerifyHSCert(st *KELState, sn uint64, hsPub, sig []byte) (bool, error) {
	if err := ensureEd25519SelfTest(); err != nil {
		return false, err
	}
	if sn != st.SN || len(st.Key) != 32 || len(hsPub) != 32 || len(sig) != 64 {
		return false, nil
	}
	var snBuf [8]byte
	binary.BigEndian.PutUint64(snBuf[:], st.SN)
	msg := make([]byte, len(lblHSCert)+len(st.AID)+8+len(hsPub))
	off := 0
	off += copy(msg[off:], lblHSCert)
	off += copy(msg[off:], st.AID)
	off += copy(msg[off:], snBuf[:])
	copy(msg[off:], hsPub)
	return ed25519.Verify(ed25519.PublicKey(st.Key), msg, sig), nil
}

type Header struct {
	Version    uint8
	Type       uint8
	Flags      uint16
	Seq        uint64
	Ack        uint64
	SessionID  [PoolSessionIDSize]byte
	Timestamp  uint64
	PayloadLen uint16
	Channel    uint8
	HMAC       [PoolHMACSize]byte
}

func EncodeHeader(h Header) []byte {
	out := make([]byte, PoolHeaderSize)
	out[0] = ((h.Version & 0x0f) << 4) | (h.Type & 0x0f)
	binary.BigEndian.PutUint16(out[2:4], h.Flags)
	binary.BigEndian.PutUint64(out[4:12], h.Seq)
	binary.BigEndian.PutUint64(out[12:20], h.Ack)
	copy(out[20:36], h.SessionID[:])
	binary.BigEndian.PutUint64(out[36:44], h.Timestamp)
	binary.BigEndian.PutUint16(out[44:46], h.PayloadLen)
	out[46] = h.Channel
	copy(out[48:80], h.HMAC[:])
	return out
}

func DecodeHeader(buf []byte) (Header, error) {
	if len(buf) < PoolHeaderSize {
		return Header{}, fmt.Errorf("short header: %d", len(buf))
	}
	var h Header
	h.Version = (buf[0] >> 4) & 0x0f
	h.Type = buf[0] & 0x0f
	h.Flags = binary.BigEndian.Uint16(buf[2:4])
	h.Seq = binary.BigEndian.Uint64(buf[4:12])
	h.Ack = binary.BigEndian.Uint64(buf[12:20])
	copy(h.SessionID[:], buf[20:36])
	h.Timestamp = binary.BigEndian.Uint64(buf[36:44])
	h.PayloadLen = binary.BigEndian.Uint16(buf[44:46])
	h.Channel = buf[46]
	copy(h.HMAC[:], buf[48:80])
	return h, nil
}

func EncodeInitV2(eC, c, addrC []byte, kelOffset uint32, totalLen int) ([]byte, error) {
	if totalLen < PoolHS2InitMin || totalLen > PoolMaxPayload {
		return nil, fmt.Errorf("bad INIT length: %d", totalLen)
	}
	p := make([]byte, totalLen)
	copy(p[0:32], eC)
	copy(p[32:64], c)
	copy(p[64:96], addrC)
	binary.BigEndian.PutUint32(p[96:100], kelOffset)
	return p, nil
}

type ChallengeV2 struct {
	S          []byte
	AddrS      []byte
	CertSN     uint64
	CertSig    []byte
	Difficulty uint16
	Epoch      uint32
	ClientIP   []byte
	Sealed     []byte
	KELTotal   uint32
	KELOffset  uint32
	Chunk      []byte
}

func DecodeChallengeV2(p []byte) (*ChallengeV2, error) {
	if len(p) < PoolHS2ChalFixed {
		return nil, errors.New("short CHALLENGE payload")
	}
	if p[138] != 0 || p[139] != 0 || p[218] != 0 || p[219] != 0 {
		return nil, errors.New("CHALLENGE reserved bytes must be zero")
	}
	chunkLen := int(binary.BigEndian.Uint16(p[216:218]))
	if chunkLen != len(p)-PoolHS2ChalFixed {
		return nil, errors.New("CHALLENGE chunk length mismatch")
	}
	kelTotal := binary.BigEndian.Uint32(p[208:212])
	kelOffset := binary.BigEndian.Uint32(p[212:216])
	if kelOffset+uint32(chunkLen) > kelTotal {
		return nil, errors.New("CHALLENGE chunk past the end of the KEL")
	}
	return &ChallengeV2{
		S:          append([]byte(nil), p[0:32]...),
		AddrS:      append([]byte(nil), p[32:64]...),
		CertSN:     binary.BigEndian.Uint64(p[64:72]),
		CertSig:    append([]byte(nil), p[72:136]...),
		Difficulty: binary.BigEndian.Uint16(p[136:138]),
		Epoch:      binary.BigEndian.Uint32(p[140:144]),
		ClientIP:   append([]byte(nil), p[144:160]...),
		Sealed:     append([]byte(nil), p[160:160+PoolHS2SealedLen]...),
		KELTotal:   kelTotal,
		KELOffset:  kelOffset,
		Chunk:      append([]byte(nil), p[PoolHS2ChalFixed:]...),
	}, nil
}

func EncodeResponseV2(eC, c, addrC []byte, ts uint64, epoch uint32, difficulty uint16, nonce uint64, proof []byte) []byte {
	p := make([]byte, PoolHS2RespBase)
	copy(p[0:32], eC)
	copy(p[32:64], c)
	copy(p[64:96], addrC)
	binary.BigEndian.PutUint64(p[96:104], ts)
	binary.BigEndian.PutUint32(p[104:108], epoch)
	binary.BigEndian.PutUint16(p[108:110], difficulty)
	binary.BigEndian.PutUint64(p[112:120], nonce)
	copy(p[120:152], proof)
	return p
}

func DecodeAckV2(p []byte) (eS, confirm []byte, err error) {
	if len(p) != PoolHS2AckLen {
		return nil, nil, fmt.Errorf("ACK must be %d bytes", PoolHS2AckLen)
	}
	return append([]byte(nil), p[0:32]...), append([]byte(nil), p[32:64]...), nil
}

func HS2Th0(eC, c, addrC []byte, ts uint64, s, addrS []byte, certSN uint64, certSig []byte, difficulty uint16, epoch uint32, clientIP []byte) []byte {
	var tsBuf, snBuf [8]byte
	var diffBuf [2]byte
	var epochBuf [4]byte
	binary.BigEndian.PutUint64(tsBuf[:], ts)
	binary.BigEndian.PutUint64(snBuf[:], certSN)
	binary.BigEndian.PutUint16(diffBuf[:], difficulty)
	binary.BigEndian.PutUint32(epochBuf[:], epoch)
	return sha256Parts(lblTh0, eC, c, addrC, tsBuf[:], s, addrS, snBuf[:], certSig, diffBuf[:], epochBuf[:], clientIP)
}

func HS2SealKey(th0, es []byte) ([]byte, error) {
	return hkdfExpand(es, th0, lblSeal, PoolKeySize)
}

func HS2Th1(th0, seed []byte, nonce uint64) []byte {
	var nonceBuf [8]byte
	binary.BigEndian.PutUint64(nonceBuf[:], nonce)
	return sha256Parts(lblTh1, th0, seed, nonceBuf[:])
}

func HS2ClientProof(th1, es, ss []byte) ([]byte, error) {
	esSS := make([]byte, len(es)+len(ss))
	copy(esSS, es)
	copy(esSS[len(es):], ss)
	defer zeroize(esSS)
	k, err := hkdfExpand(esSS, th1, lblClient, PoolKeySize)
	if err != nil {
		return nil, err
	}
	defer zeroize(k)
	return hmacSHA256(k, th1), nil
}

func HS2Th2(th1, proof, eS, sessionID []byte) []byte {
	return sha256Parts(lblTh2, th1, proof, eS, sessionID)
}

func HS2Master(th2, es, ss, ee, se []byte) ([]byte, error) {
	ikm := make([]byte, 0, len(es)+len(ss)+len(ee)+len(se))
	ikm = append(ikm, es...)
	ikm = append(ikm, ss...)
	ikm = append(ikm, ee...)
	ikm = append(ikm, se...)
	defer zeroize(ikm)
	return hkdfExpand(ikm, th2, lblMaster, PoolKeySize)
}

func HS2Confirm(th2, master []byte) ([]byte, error) {
	k, err := hkdfExpand(master, th2, lblConfirm, PoolKeySize)
	if err != nil {
		return nil, err
	}
	defer zeroize(k)
	return hmacSHA256(k, th2), nil
}

func PuzzleOK(seed []byte, nonce uint64, difficulty uint16) bool {
	if len(seed) != 32 || difficulty < 1 || difficulty > 32 {
		return false
	}
	var buf [40]byte
	copy(buf[:32], seed)
	binary.BigEndian.PutUint64(buf[32:40], nonce)
	sum := sha256.Sum256(buf[:])
	return leadingZeroBitsOK(sum[:], int(difficulty))
}

func SolvePuzzle(ctx context.Context, seed []byte, difficulty uint16) (uint64, error) {
	if len(seed) != 32 {
		return 0, errors.New("bad puzzle seed size")
	}
	if difficulty < PoolHS2DiffMin || difficulty > PoolHS2DiffMax {
		return 0, fmt.Errorf("puzzle difficulty out of range: %d", difficulty)
	}
	var buf [40]byte
	copy(buf[:32], seed)
	for n := uint64(0); n < (1 << 30); n++ {
		if n&0xffff == 0 && ctx.Err() != nil {
			return 0, ctx.Err()
		}
		binary.BigEndian.PutUint64(buf[32:40], n)
		sum := sha256.Sum256(buf[:])
		if leadingZeroBitsOK(sum[:], int(difficulty)) {
			return n, nil
		}
	}
	return 0, errors.New("puzzle unsolved")
}

func encodeTelemetry(rttNs uint64, lossRatePPM uint32, uptimeNs uint64, rekeyCount uint32) []byte {
	out := make([]byte, PoolTelemetrySize)
	binary.BigEndian.PutUint64(out[0:8], rttNs)
	binary.BigEndian.PutUint32(out[16:20], lossRatePPM)
	binary.BigEndian.PutUint16(out[24:26], PoolDefaultMTU)
	binary.BigEndian.PutUint64(out[28:36], uptimeNs)
	binary.BigEndian.PutUint32(out[36:40], rekeyCount)
	return out
}

func stateValidPkt(state int, pktType uint8) bool {
	switch state {
	case StateIdle:
		return pktType == PoolPktInit
	case StateInitSent:
		return pktType == PoolPktChallenge
	case StateChallenged:
		return pktType == PoolPktResponse || pktType == PoolPktAck
	case StateEstablished:
		switch pktType {
		case PoolPktData, PoolPktAck, PoolPktHeartbeat, PoolPktRekey, PoolPktClose,
			PoolPktConfig, PoolPktRollback, PoolPktDiscover, PoolPktJournal, PoolPktIntegrity:
			return true
		}
	case StateRekeying:
		return pktType == PoolPktRekey || pktType == PoolPktAck || pktType == PoolPktClose
	case StateClosing:
		return pktType == PoolPktClose || pktType == PoolPktAck
	}
	return false
}

type PinEntry struct {
	Addr string `json:"addr"`
	User bool   `json:"user"`
}

type pinData struct {
	Pins   map[string]PinEntry `json:"poolPins"`
	Floors map[string]uint64   `json:"poolKelFloors"`
}

type PinStore struct {
	path string
	mu   sync.Mutex
}

func DefaultPinStorePath() string {
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "POOL", "pins.json")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".pool", "pins.json")
}

func NewPinStore(path string) *PinStore {
	return &PinStore{path: path}
}

func (ps *PinStore) loadLocked() (*pinData, error) {
	d := &pinData{
		Pins:   map[string]PinEntry{},
		Floors: map[string]uint64{},
	}
	raw, err := os.ReadFile(ps.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return d, nil
		}
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return d, nil
	}
	if err := json.Unmarshal(raw, d); err != nil {
		return nil, err
	}
	if d.Pins == nil {
		d.Pins = map[string]PinEntry{}
	}
	if d.Floors == nil {
		d.Floors = map[string]uint64{}
	}
	return d, nil
}

func (ps *PinStore) saveLocked(d *pinData) error {
	if err := os.MkdirAll(filepath.Dir(ps.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	tmp := ps.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, ps.path)
}

func (ps *PinStore) CheckAndRecord(gateway string, peer *PeerIdentity, expectAddr []byte) (pinnedStatus string, err error) {
	ps.mu.Lock()
	defer ps.mu.Unlock()

	d, err := ps.loadLocked()
	if err != nil {
		return "", err
	}
	if len(expectAddr) > 0 && subtle.ConstantTimeCompare(expectAddr, peer.Addr) != 1 {
		return "", fmt.Errorf("gateway proved POOL address %s, not expected %s", peer.AddrHex, hex.EncodeToString(expectAddr))
	}
	if pin, ok := d.Pins[gateway]; ok {
		if !strings.EqualFold(pin.Addr, peer.AddrHex) {
			kind := "first use"
			if pin.User {
				kind = "user pin"
			}
			return "", fmt.Errorf("gateway proved POOL address %s, but %s is pinned to %s (%s); remove entry in %s only if gateway intentionally changed identity",
				peer.AddrHex, gateway, pin.Addr, kind, ps.path)
		}
		if pin.User {
			pinnedStatus = "user-pinned"
		} else {
			pinnedStatus = "pinned"
		}
	} else {
		d.Pins[gateway] = PinEntry{Addr: peer.AddrHex, User: false}
		pinnedStatus = "pinned-on-first-use"
	}

	if seen, ok := d.Floors[peer.AIDHex]; ok && peer.SN < seen {
		return "", fmt.Errorf("gateway showed key event %d, older than seen floor %d", peer.SN, seen)
	}
	if seen, ok := d.Floors[peer.AIDHex]; !ok || peer.SN > seen {
		d.Floors[peer.AIDHex] = peer.SN
	}

	if err := ps.saveLocked(d); err != nil {
		return "", err
	}
	return pinnedStatus, nil
}

type PeerIdentity struct {
	Addr    []byte
	AID     []byte
	SN      uint64
	AddrHex string
	AIDHex  string
}

type DialOptions struct {
	ExpectAddr []byte
	PinStore   *PinStore
	GatewayKey string
	Channel    uint8
}

type fragAssembly struct {
	buf      []byte
	received int
	deadline time.Time
}

type Session struct {
	conn net.Conn
	peer *PeerIdentity

	pinStatus string
	channel   uint8

	ecdhKey    *ecdh.PrivateKey
	sessionKey []byte
	hmacKey    []byte
	seqKey     []byte
	sessionID  [PoolSessionIDSize]byte

	sendMu            sync.Mutex
	state             int
	localSeq          uint64
	remoteSeq         uint64
	expectedRemoteSeq uint64
	rxSeenSeqs        map[uint64]struct{}
	rxReassembly      map[uint32]*fragAssembly
	nextMsgID         uint32

	packetsSent uint64
	packetsRecv uint64
	packetsLost uint64
	rekeyCount  uint32
	lastSendTs  uint64
	rttNs       uint64
	established time.Time

	dataCh   chan []byte
	doneCh   chan struct{}
	closeErr error
	closeOnce sync.Once
}

func randomNonZeroSeq() (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint64(b[:]) % PoolMaxSafeSeq
	if v == 0 {
		v = 1
	}
	return v, nil
}

func readRawPacket(conn net.Conn) (Header, []byte, []byte, error) {
	hdrBytes := make([]byte, PoolHeaderSize)
	if _, err := io.ReadFull(conn, hdrBytes); err != nil {
		return Header{}, nil, nil, err
	}
	hdr, err := DecodeHeader(hdrBytes)
	if err != nil {
		return Header{}, nil, nil, err
	}
	payload := make([]byte, hdr.PayloadLen)
	if hdr.PayloadLen > 0 {
		if _, err := io.ReadFull(conn, payload); err != nil {
			return Header{}, nil, nil, err
		}
	}
	raw := make([]byte, PoolHeaderSize+len(payload))
	copy(raw[:PoolHeaderSize], hdrBytes)
	copy(raw[PoolHeaderSize:], payload)
	return hdr, payload, raw, nil
}

func sendPlain(conn net.Conn, pktType uint8, payload []byte, ts uint64) error {
	hdr := EncodeHeader(Header{
		Version:    PoolVersion,
		Type:       pktType,
		Timestamp:  ts,
		PayloadLen: uint16(len(payload)),
	})
	wire := make([]byte, len(hdr)+len(payload))
	copy(wire[:PoolHeaderSize], hdr)
	copy(wire[PoolHeaderSize:], payload)
	_, err := conn.Write(wire)
	return err
}

func handshakeCloseError(payload []byte) error {
	if len(payload) == 0 {
		return errors.New("gateway reset the handshake")
	}
	switch payload[0] {
	case PoolErrOverload:
		return errors.New("gateway is busy, try again later")
	case PoolErrVersionMismatch:
		return fmt.Errorf("gateway refused protocol version %d", PoolVersion)
	case PoolErrAuthFail:
		return errors.New("gateway refused the handshake (authentication failed)")
	default:
		return fmt.Errorf("gateway closed handshake (code 0x%02x)", payload[0])
	}
}

func DialPOOLv2(ctx context.Context, remoteAddr string, opts DialOptions) (*Session, error) {
	if err := ensureEd25519SelfTest(); err != nil {
		return nil, err
	}
	eCPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	cPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	eCPub := eCPriv.PublicKey().Bytes()
	cPub := cPriv.PublicKey().Bytes()
	addrC := EphemeralAddress(cPub)

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", remoteAddr)
	if err != nil {
		return nil, err
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	deadline := time.Now().Add(PoolHandshakeTimout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = conn.Close()
		}
	}()

	var first, chal *ChallengeV2
	var kel []byte
	var got uint32
	var initTs uint64
	initLen := PoolHS2InitFirst

	for round := 0; ; round++ {
		if round >= PoolHSMaxRounds {
			return nil, errors.New("handshake: too many rounds fetching the key event log")
		}
		initTs = uint64(time.Now().UnixNano())
		initPl, err := EncodeInitV2(eCPub, cPub, addrC, got, initLen)
		if err != nil {
			return nil, err
		}
		if err := sendPlain(conn, PoolPktInit, initPl, initTs); err != nil {
			return nil, err
		}

		hdr, pl, _, err := readRawPacket(conn)
		if err != nil {
			return nil, err
		}
		if hdr.Version != PoolVersion {
			return nil, fmt.Errorf("gateway speaks POOL version %d, expected %d", hdr.Version, PoolVersion)
		}
		if hdr.Type == PoolPktClose {
			return nil, handshakeCloseError(pl)
		}
		if hdr.Type != PoolPktChallenge {
			return nil, fmt.Errorf("handshake: expected CHALLENGE (1), got %d", hdr.Type)
		}

		chal, err = DecodeChallengeV2(pl)
		if err != nil {
			return nil, err
		}
		if chal.KELOffset != got {
			return nil, errors.New("handshake: CHALLENGE answers wrong key event log offset")
		}
		if first == nil {
			if chal.KELTotal == 0 || chal.KELTotal%PoolKELEventLen != 0 || chal.KELTotal > PoolKELMaxLen {
				return nil, fmt.Errorf("handshake: bad key event log size %d", chal.KELTotal)
			}
			if len(opts.ExpectAddr) > 0 && subtle.ConstantTimeCompare(opts.ExpectAddr, chal.AddrS) != 1 {
				return nil, fmt.Errorf("gateway claims POOL address %s, not expected %s",
					hex.EncodeToString(chal.AddrS), hex.EncodeToString(opts.ExpectAddr))
			}
			first = chal
			kel = make([]byte, chal.KELTotal)
		} else {
			if subtle.ConstantTimeCompare(first.S, chal.S) != 1 ||
				subtle.ConstantTimeCompare(first.AddrS, chal.AddrS) != 1 ||
				first.CertSN != chal.CertSN ||
				subtle.ConstantTimeCompare(first.CertSig, chal.CertSig) != 1 ||
				first.KELTotal != chal.KELTotal {
				return nil, errors.New("handshake: gateway changed identity between rounds")
			}
		}

		copy(kel[got:], chal.Chunk)
		got += uint32(len(chal.Chunk))
		if got >= chal.KELTotal {
			break
		}
		if len(chal.Chunk) == 0 {
			return nil, errors.New("handshake: gateway sent empty key event log chunk")
		}
		rem := int(chal.KELTotal - got)
		initLen = PoolHS2ChalFixed + rem
		if initLen < PoolHS2InitMin {
			initLen = PoolHS2InitMin
		}
	}

	st, err := VerifyKEL(kel)
	if err != nil {
		return nil, fmt.Errorf("gateway key event log rejected: %w", err)
	}
	if subtle.ConstantTimeCompare(st.Addr, chal.AddrS) != 1 {
		return nil, errors.New("gateway key event log does not prove its address")
	}
	if chal.CertSN != st.SN {
		return nil, errors.New("gateway certificate is not for its current key event")
	}
	okCert, err := VerifyHSCert(st, chal.CertSN, chal.S, chal.CertSig)
	if err != nil || !okCert {
		return nil, errors.New("gateway handshake key is not certified by its identity")
	}

	peer := &PeerIdentity{
		Addr:    st.Addr,
		AID:     st.AID,
		SN:      st.SN,
		AddrHex: hex.EncodeToString(st.Addr),
		AIDHex:  hex.EncodeToString(st.AID),
	}

	pinStatus := "unpinned"
	if opts.PinStore != nil {
		gwKey := opts.GatewayKey
		if gwKey == "" {
			gwKey = remoteAddr
		}
		pinStatus, err = opts.PinStore.CheckAndRecord(gwKey, peer, opts.ExpectAddr)
		if err != nil {
			return nil, err
		}
	} else if len(opts.ExpectAddr) > 0 && subtle.ConstantTimeCompare(opts.ExpectAddr, peer.Addr) != 1 {
		return nil, fmt.Errorf("gateway proved POOL address %s, not expected %s", peer.AddrHex, hex.EncodeToString(opts.ExpectAddr))
	}

	es, err := x25519Shared(eCPriv, chal.S)
	if err != nil {
		return nil, err
	}
	th0 := HS2Th0(eCPub, cPub, addrC, initTs, chal.S, chal.AddrS, chal.CertSN, chal.CertSig, chal.Difficulty, chal.Epoch, chal.ClientIP)
	kSeal, err := HS2SealKey(th0, es)
	if err != nil {
		zeroize(es)
		return nil, err
	}
	seed, err := aeadDecrypt(kSeal, hs2SealNonce, chal.Sealed, th0)
	zeroize(kSeal)
	if err != nil {
		zeroize(es)
		return nil, errors.New("gateway puzzle seal does not open: not the certified handshake key")
	}

	nonce, err := SolvePuzzle(ctx, seed, chal.Difficulty)
	if err != nil {
		zeroize(es, seed)
		return nil, err
	}
	ss, err := x25519Shared(cPriv, chal.S)
	if err != nil {
		zeroize(es, seed)
		return nil, err
	}
	th1 := HS2Th1(th0, seed, nonce)
	zeroize(seed)
	proof, err := HS2ClientProof(th1, es, ss)
	if err != nil {
		zeroize(es, ss)
		return nil, err
	}
	respPl := EncodeResponseV2(eCPub, cPub, addrC, initTs, chal.Epoch, chal.Difficulty, nonce, proof)
	if err := sendPlain(conn, PoolPktResponse, respPl, uint64(time.Now().UnixNano())); err != nil {
		zeroize(es, ss)
		return nil, err
	}

	ackHdr, ackPl, _, err := readRawPacket(conn)
	if err != nil {
		zeroize(es, ss)
		return nil, err
	}
	if ackHdr.Version != PoolVersion {
		zeroize(es, ss)
		return nil, fmt.Errorf("gateway speaks POOL version %d", ackHdr.Version)
	}
	if ackHdr.Type == PoolPktClose {
		zeroize(es, ss)
		return nil, handshakeCloseError(ackPl)
	}
	if ackHdr.Type != PoolPktAck {
		zeroize(es, ss)
		return nil, fmt.Errorf("handshake: expected ACK (4), got %d", ackHdr.Type)
	}

	eS, ackConfirm, err := DecodeAckV2(ackPl)
	if err != nil {
		zeroize(es, ss)
		return nil, err
	}
	th2 := HS2Th2(th1, proof, eS, ackHdr.SessionID[:])
	ee, err := x25519Shared(eCPriv, eS)
	if err != nil {
		zeroize(es, ss)
		return nil, err
	}
	se, err := x25519Shared(cPriv, eS)
	if err != nil {
		zeroize(es, ss, ee)
		return nil, err
	}
	master, err := HS2Master(th2, es, ss, ee, se)
	zeroize(es, ss, ee, se)
	if err != nil {
		return nil, err
	}
	expectedConfirm, err := HS2Confirm(th2, master)
	if err != nil {
		zeroize(master)
		return nil, err
	}
	if subtle.ConstantTimeCompare(expectedConfirm, ackConfirm) != 1 {
		zeroize(master)
		return nil, errors.New("gateway confirmation failed: handshake was tampered with")
	}

	sKey, hKey, sqKey, err := deriveKeys(master)
	zeroize(master)
	if err != nil {
		return nil, err
	}
	initSeq, err := randomNonZeroSeq()
	if err != nil {
		zeroize(sKey, hKey, sqKey)
		return nil, err
	}

	_ = conn.SetDeadline(time.Time{})
	cleanupOnErr = false

	sess := &Session{
		conn:         conn,
		peer:         peer,
		pinStatus:    pinStatus,
		channel:      opts.Channel,
		ecdhKey:      eCPriv,
		sessionKey:   sKey,
		hmacKey:      hKey,
		seqKey:       sqKey,
		sessionID:    ackHdr.SessionID,
		state:        StateEstablished,
		localSeq:     initSeq,
		rxSeenSeqs:   map[uint64]struct{}{},
		rxReassembly: map[uint32]*fragAssembly{},
		nextMsgID:    1,
		established:  time.Now(),
		dataCh:       make(chan []byte, 64),
		doneCh:       make(chan struct{}),
	}

	go sess.rxLoop()
	go sess.heartbeatLoop()
	return sess, nil
}

func (s *Session) Peer() *PeerIdentity {
	return s.peer
}

func (s *Session) PinStatus() string {
	return s.pinStatus
}

func (s *Session) Send(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	mtu := PoolDefaultMTU - PoolHeaderSize - PoolTagSize - PoolFragHeaderSize
	if len(data) <= mtu {
		return s.sendPacket(PoolPktData, 0, s.channel, data)
	}
	for msgOff := 0; msgOff < len(data); msgOff += PoolMaxFragMsgSize {
		end := msgOff + PoolMaxFragMsgSize
		if end > len(data) {
			end = len(data)
		}
		seg := data[msgOff:end]
		if len(seg) <= mtu {
			if err := s.sendPacket(PoolPktData, 0, s.channel, seg); err != nil {
				return err
			}
			continue
		}
		msgID := s.allocMsgID()
		for off := 0; off < len(seg); off += mtu {
			chunkEnd := off + mtu
			if chunkEnd > len(seg) {
				chunkEnd = len(seg)
			}
			last := chunkEnd >= len(seg)
			flags := uint16(PoolFlagFragment)
			if last {
				flags |= PoolFlagLastFrag
			}
			pl := make([]byte, PoolFragHeaderSize+(chunkEnd-off))
			binary.BigEndian.PutUint32(pl[0:4], msgID)
			binary.BigEndian.PutUint16(pl[4:6], uint16(off))
			binary.BigEndian.PutUint16(pl[6:8], uint16(len(seg)))
			copy(pl[PoolFragHeaderSize:], seg[off:chunkEnd])
			if err := s.sendPacket(PoolPktData, flags, s.channel, pl); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Session) allocMsgID() uint32 {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	id := s.nextMsgID
	s.nextMsgID++
	return id
}

func (s *Session) sendPacket(pktType uint8, flags uint16, channel uint8, payload []byte) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()

	if s.state != StateEstablished {
		return errors.New("session not established")
	}
	s.localSeq++
	seq := s.localSeq

	wirePayload := payload
	wireFlags := flags
	if len(wirePayload) > 0 {
		nonce := aeadNonce(s.hmacKey, seq)
		var err error
		wirePayload, err = aeadEncrypt(s.sessionKey, nonce, wirePayload, nil)
		if err != nil {
			return err
		}
		wireFlags |= PoolFlagEncrypted
	}

	ts := uint64(time.Now().UnixNano())
	hdr := EncodeHeader(Header{
		Version:    PoolVersion,
		Type:       pktType,
		Flags:      wireFlags,
		Seq:        seq,
		Ack:        s.remoteSeq,
		SessionID:  s.sessionID,
		Timestamp:  ts,
		PayloadLen: uint16(len(wirePayload)),
		Channel:    channel,
	})
	wire := make([]byte, PoolHeaderSize+len(wirePayload))
	copy(wire[:PoolHeaderSize], hdr)
	copy(wire[PoolHeaderSize:], wirePayload)
	mac := hmacSHA256(s.hmacKey, wire)
	copy(wire[PoolHeaderSize-PoolHMACSize:PoolHeaderSize], mac)

	s.lastSendTs = ts
	s.packetsSent++
	_, err := s.conn.Write(wire)
	return err
}

func (s *Session) ReadData() ([]byte, error) {
	select {
	case b, ok := <-s.dataCh:
		if !ok {
			if s.closeErr != nil {
				return nil, s.closeErr
			}
			return nil, io.EOF
		}
		return b, nil
	case <-s.doneCh:
		select {
		case b, ok := <-s.dataCh:
			if ok {
				return b, nil
			}
		default:
		}
		if s.closeErr != nil {
			return nil, s.closeErr
		}
		return nil, io.EOF
	}
}

func (s *Session) rxLoop() {
	defer func() {
		s.shutdown(io.EOF)
	}()
	for {
		hdr, pl, raw, err := readRawPacket(s.conn)
		if err != nil {
			s.shutdown(err)
			return
		}
		if hdr.Version != PoolVersion {
			continue
		}
		if !stateValidPkt(s.state, hdr.Type) {
			continue
		}

		// Verify HMAC over header (with HMAC bytes zeroed) || encrypted payload.
		macInput := make([]byte, len(raw))
		copy(macInput, raw)
		for i := PoolHeaderSize - PoolHMACSize; i < PoolHeaderSize; i++ {
			macInput[i] = 0
		}
		expectedMAC := hmacSHA256(s.hmacKey, macInput)
		if subtle.ConstantTimeCompare(expectedMAC, hdr.HMAC[:]) != 1 {
			continue
		}

		if len(pl) > 0 && (hdr.Flags&PoolFlagEncrypted) != 0 {
			pl, err = aeadDecrypt(s.sessionKey, aeadNonce(s.hmacKey, hdr.Seq), pl, nil)
			if err != nil {
				continue
			}
		}

		if !s.trackRemoteSeq(hdr.Seq) {
			continue
		}
		s.packetsRecv++

		switch hdr.Type {
		case PoolPktAck:
			s.sendMu.Lock()
			if s.lastSendTs != 0 && hdr.Ack == s.localSeq {
				now := uint64(time.Now().UnixNano())
				if now >= s.lastSendTs {
					s.rttNs = now - s.lastSendTs
				}
			}
			s.sendMu.Unlock()
		case PoolPktData:
			s.handleData(hdr, pl)
		case PoolPktHeartbeat:
			_ = s.sendPacket(PoolPktAck, 0, 0, nil)
		case PoolPktRekey:
			if len(pl) >= PoolKeySize {
				newSecret, err := x25519Shared(s.ecdhKey, pl[:PoolKeySize])
				if err == nil {
					sk, hk, sqk, err := deriveKeys(newSecret)
					zeroize(newSecret)
					if err == nil {
						s.sendMu.Lock()
						zeroize(s.sessionKey, s.hmacKey, s.seqKey)
						s.sessionKey = sk
						s.hmacKey = hk
						s.seqKey = sqk
						s.rekeyCount++
						s.sendMu.Unlock()
					}
				}
			}
		case PoolPktClose:
			s.shutdown(io.EOF)
			return
		}
	}
}

func (s *Session) trackRemoteSeq(seq uint64) bool {
	if _, seen := s.rxSeenSeqs[seq]; seen {
		return false
	}
	if seq < s.expectedRemoteSeq && s.expectedRemoteSeq-seq > PoolReplayWindow {
		return false
	}
	s.rxSeenSeqs[seq] = struct{}{}
	if s.expectedRemoteSeq > 0 && seq > s.expectedRemoteSeq {
		s.packetsLost += seq - s.expectedRemoteSeq
	}
	if seq >= s.expectedRemoteSeq {
		s.expectedRemoteSeq = seq + 1
	}
	s.sendMu.Lock()
	s.remoteSeq = seq
	s.sendMu.Unlock()

	if len(s.rxSeenSeqs) > PoolReplayWindow*2 && s.expectedRemoteSeq > PoolReplayWindow {
		floor := s.expectedRemoteSeq - PoolReplayWindow
		for seen := range s.rxSeenSeqs {
			if seen < floor {
				delete(s.rxSeenSeqs, seen)
			}
		}
	}
	return true
}

func (s *Session) handleData(hdr Header, payload []byte) {
	if (hdr.Flags & PoolFlagFragment) == 0 {
		out := append([]byte(nil), payload...)
		select {
		case s.dataCh <- out:
		case <-s.doneCh:
		}
		return
	}
	if len(payload) < PoolFragHeaderSize {
		return
	}
	msgID := binary.BigEndian.Uint32(payload[0:4])
	fragOffset := int(binary.BigEndian.Uint16(payload[4:6]))
	totalLen := int(binary.BigEndian.Uint16(payload[6:8]))
	body := payload[PoolFragHeaderSize:]
	last := (hdr.Flags & PoolFlagLastFrag) != 0

	entry, ok := s.rxReassembly[msgID]
	if !ok {
		allocLen := totalLen
		if allocLen < len(body) {
			allocLen = len(body)
		}
		entry = &fragAssembly{
			buf:      make([]byte, allocLen),
			deadline: time.Now().Add(PoolFragTimeout),
		}
		s.rxReassembly[msgID] = entry
	}
	if fragOffset+len(body) > len(entry.buf) {
		grown := make([]byte, fragOffset+len(body))
		copy(grown, entry.buf)
		entry.buf = grown
	}
	copy(entry.buf[fragOffset:], body)
	entry.received += len(body)

	if len(s.rxReassembly) > PoolMaxFrags {
		now := time.Now()
		for id, e := range s.rxReassembly {
			if now.After(e.deadline) {
				delete(s.rxReassembly, id)
			}
		}
	}

	if last && entry.received >= len(entry.buf) {
		delete(s.rxReassembly, msgID)
		select {
		case s.dataCh <- entry.buf:
		case <-s.doneCh:
		}
	}
}

func (s *Session) heartbeatLoop() {
	ticker := time.NewTicker(PoolHeartbeatSec * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.sendMu.Lock()
			established := s.state == StateEstablished
			rtt := s.rttNs
			recv := s.packetsRecv
			if recv == 0 {
				recv = 1
			}
			lossPPM := uint32((s.packetsLost * 1_000_000) / recv)
			rekeys := s.rekeyCount
			s.sendMu.Unlock()
			if !established {
				return
			}
			uptimeNs := uint64(time.Since(s.established).Nanoseconds())
			tel := encodeTelemetry(rtt, lossPPM, uptimeNs, rekeys)
			_ = s.sendPacket(PoolPktHeartbeat, PoolFlagTelemetry, 0, tel)
		case <-s.doneCh:
			return
		}
	}
}

func (s *Session) shutdown(err error) {
	s.closeOnce.Do(func() {
		if err != nil {
			s.closeErr = err
		} else {
			s.closeErr = io.EOF
		}
		s.sendMu.Lock()
		s.state = StateClosing
		zeroize(s.sessionKey, s.hmacKey, s.seqKey)
		s.sendMu.Unlock()
		_ = s.conn.Close()
		close(s.doneCh)
		close(s.dataCh)
	})
}

func (s *Session) Close() error {
	s.sendMu.Lock()
	est := s.state == StateEstablished
	s.sendMu.Unlock()
	if est {
		_ = s.sendPacket(PoolPktClose, 0, 0, nil)
	}
	s.shutdown(io.EOF)
	return nil
}
