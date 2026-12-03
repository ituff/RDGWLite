package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// NTLM and its channel binding structure require these algorithms on the wire.
const (
	ntUnicode = 0x00000001
	ntRequest = 0x00000004
	ntSign    = 0x00000010
	ntSeal    = 0x00000020
	ntLM      = 0x00000200
	ntAlways  = 0x00008000
	ntDomain  = 0x00010000
	ntESS     = 0x00080000
	ntInfo    = 0x00800000
	ntVersion = 0x02000000
	nt128     = 0x20000000
	ntKey     = 0x40000000
	nt56      = 0x80000000
)

var (
	ntSignature = []byte("NTLMSSP\x00")
	byteOrder   = binary.LittleEndian
	errNTLM     = errors.New("invalid NTLMv2 exchange")
	ntlmOID     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}
	spnegoOID   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2}
)

func put16(dst []byte, n uint16) { byteOrder.PutUint16(dst, n) }
func put32(dst []byte, n uint32) { byteOrder.PutUint32(dst, n) }

func utf16LE(value string) []byte {
	result := make([]byte, 0, len(value)*2)
	for _, c := range utf16.Encode([]rune(value)) {
		result = byteOrder.AppendUint16(result, c)
	}
	return result
}

func fromUTF16(value []byte) (string, bool) {
	if len(value)%2 != 0 {
		return "", false
	}
	codes := make([]uint16, len(value)/2)
	for i := range codes {
		codes[i] = byteOrder.Uint16(value[i*2:])
	}
	decoded := string(utf16.Decode(codes))
	return decoded, bytes.Equal(utf16LE(decoded), value)
}

func ntPasswordHash(password string) []byte {
	h := md4.New()
	encoded := utf16LE(password)
	h.Write(encoded)
	clear(encoded)
	return h.Sum(nil)
}

func ntMAC(key []byte, values ...[]byte) []byte {
	h := hmac.New(md5.New, key)
	for _, v := range values {
		h.Write(v)
	}
	return h.Sum(nil)
}

func avPair(list []byte, id uint16, value []byte) []byte {
	list = byteOrder.AppendUint16(list, id)
	list = byteOrder.AppendUint16(list, uint16(len(value)))
	return append(list, value...)
}

func securityBuffer(dst []byte, length, offset int) {
	put16(dst, uint16(length))
	put16(dst[2:], uint16(length))
	put32(dst[4:], uint32(offset))
}

func ntType(data []byte, want uint32) bool {
	return len(data) >= 12 && bytes.Equal(data[:8], ntSignature) && byteOrder.Uint32(data[8:]) == want
}

type ntChallenge struct {
	negotiate, challenge []byte
	expires              time.Time
	timestamp            uint64
	flags                uint32
}

func newChallenge(negotiate []byte, host string, now time.Time) (*ntChallenge, error) {
	if !ntType(negotiate, 1) || len(negotiate) < 16 {
		return nil, errNTLM
	}
	client := byteOrder.Uint32(negotiate[12:])
	if client&(ntUnicode|ntLM|ntESS) != ntUnicode|ntLM|ntESS {
		return nil, errNTLM
	}
	flags := client&(ntUnicode|ntLM|ntESS|ntAlways|ntSign|ntSeal|ntVersion|nt128|nt56|ntKey) |
		ntRequest | ntDomain | ntInfo
	if flags&(ntSign|ntSeal) == 0 {
		flags &^= ntKey
	}
	label, domain, _ := strings.Cut(host, ".")
	netBIOS := strings.ToUpper(label[:min(15, len(label))])
	ts := uint64(now.UnixNano()/100 + 116444736000000000)
	info := avPair(nil, 2, utf16LE(netBIOS))
	info = avPair(info, 1, utf16LE(netBIOS))
	info = avPair(info, 4, utf16LE(domain))
	info = avPair(info, 3, utf16LE(host))
	info = avPair(info, 7, byteOrder.AppendUint64(nil, ts))
	info = avPair(info, 0, nil)
	name := utf16LE(netBIOS)
	n := 48
	if flags&ntVersion != 0 {
		n += 8
	}
	challenge := make([]byte, n)
	copy(challenge, ntSignature)
	put32(challenge[8:], 2)
	securityBuffer(challenge[12:], len(name), n)
	put32(challenge[20:], flags)
	if _, err := rand.Read(challenge[24:32]); err != nil {
		return nil, err
	}
	securityBuffer(challenge[40:], len(info), n+len(name))
	if flags&ntVersion != 0 {
		copy(challenge[48:], []byte{10, 0, 0, 0, 0, 0, 0, 15})
	}
	challenge = append(challenge, name...)
	challenge = append(challenge, info...)
	return &ntChallenge{negotiate, challenge, now.Add(12 * time.Second), ts, flags}, nil
}

type ntResponse struct {
	username, principal, domain string
	proof, blob, encrypted      []byte
	micOffset                   int
	mic, binding                []byte
}

func parseNTResponse(data []byte, c *ntChallenge) (ntResponse, error) {
	var a ntResponse
	if !ntType(data, 3) || len(data) < 64 {
		return a, errNTLM
	}
	flags := byteOrder.Uint32(data[60:])
	const securityFlags = ntUnicode | ntLM | ntESS | ntSign | ntSeal | ntKey | nt128 | nt56 | ntVersion
	if flags&securityFlags != c.flags&securityFlags {
		return a, errNTLM
	}
	offset := 64
	if flags&ntVersion != 0 {
		offset += 8
	}
	var fields [6][]byte
	start := len(data)
	for i := range fields {
		b := data[12+i*8:]
		length, position := int(byteOrder.Uint16(b)), uint64(byteOrder.Uint32(b[4:]))
		if length == 0 {
			continue
		}
		if position < uint64(offset) || position+uint64(length) > uint64(len(data)) {
			return a, errNTLM
		}
		start = min(start, int(position))
		fields[i] = data[int(position) : int(position)+length]
	}
	if len(fields[1]) < 48 || len(fields[2]) > 512 || len(fields[3]) > 64 {
		return a, errNTLM
	}
	var ok bool
	if a.principal, ok = fromUTF16(fields[3]); !ok {
		return a, errNTLM
	}
	if a.username, _ = identifier(a.principal); a.username == "" {
		return a, errNTLM
	}
	if a.domain, ok = fromUTF16(fields[2]); !ok || strings.ContainsRune(a.domain, 0) {
		return a, errNTLM
	}
	a.proof, a.blob, a.encrypted = fields[1][:16], fields[1][16:], fields[5]
	if !bytes.Equal(a.blob[:8], []byte{1, 1, 0, 0, 0, 0, 0, 0}) ||
		byteOrder.Uint64(a.blob[8:]) != c.timestamp ||
		!bytes.Equal(a.blob[24:28], []byte{0, 0, 0, 0}) {
		return a, errNTLM
	}
	attributes, ok := ntAttributes(a.blob[28:])
	if !ok {
		return a, errNTLM
	}
	a.binding = attributes[10]
	if a.binding != nil && len(a.binding) != 16 {
		return a, errNTLM
	}
	if avFlags, exists := attributes[6]; exists {
		if len(avFlags) != 4 {
			return a, errNTLM
		}
		if byteOrder.Uint32(avFlags)&2 != 0 {
			if start < offset+16 {
				return a, errNTLM
			}
			a.micOffset = offset
			a.mic = data[offset : offset+16]
		}
	}
	if a.mic == nil && start >= offset+16 {
		return a, errNTLM
	}
	return a, nil
}

func ntAttributes(data []byte) (map[uint16][]byte, bool) {
	out := make(map[uint16][]byte)
	for len(data) >= 4 && len(out) < 32 {
		id, length := byteOrder.Uint16(data), int(byteOrder.Uint16(data[2:]))
		data = data[4:]
		if id == 0 {
			return out, length == 0 && (len(data) == 0 || bytes.Equal(data, []byte{0, 0, 0, 0}))
		}
		if _, exists := out[id]; exists || len(data) < length {
			return nil, false
		}
		out[id], data = data[:length], data[length:]
	}
	return nil, false
}

type ntVerification uint8

const (
	ntRejected ntVerification = iota
	ntBadPassword
	ntVerified
)

func verifyNTResponse(c *ntChallenge, data []byte, a ntResponse, binding []byte, requireBinding bool, hash []byte) ntVerification {
	if !time.Now().Before(c.expires) {
		return ntRejected
	}
	zero := make([]byte, 16)
	hasBinding := len(a.binding) == 16 && subtle.ConstantTimeCompare(a.binding, zero) != 1
	if (requireBinding && (!hasBinding || a.mic == nil)) || (hasBinding && !hmac.Equal(a.binding, binding)) {
		return ntRejected
	}
	responseKey := ntMAC(hash, utf16LE(strings.ToUpper(a.principal)+a.domain))
	defer clear(responseKey)
	expected := ntMAC(responseKey, c.challenge[24:32], a.blob)
	proofMatches := hmac.Equal(a.proof, expected)
	micMatches := true
	if a.mic != nil {
		sessionKey := ntMAC(responseKey, a.proof)
		defer clear(sessionKey)
		if c.flags&ntKey != 0 {
			if len(a.encrypted) != 16 {
				return ntRejected
			}
			cipher, err := rc4.NewCipher(sessionKey)
			if err != nil {
				return ntRejected
			}
			cipher.XORKeyStream(sessionKey, a.encrypted)
		} else if len(a.encrypted) != 0 {
			return ntRejected
		}
		mic := ntMAC(sessionKey, c.negotiate, c.challenge, data[:a.micOffset], zero, data[a.micOffset+16:])
		micMatches = hmac.Equal(a.mic, mic)
	}
	// An incorrect password also produces a different MIC. An incorrect MIC
	// with a valid password proof is a protocol failure, not a password failure.
	if !proofMatches {
		return ntBadPassword
	}
	if !micMatches {
		return ntRejected
	}
	return ntVerified
}

type spnegoInit struct {
	Mechanisms []asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
	Flags      asn1.BitString          `asn1:"optional,explicit,tag:1"`
	Token      []byte                  `asn1:"explicit,tag:2"`
}

type spnegoResponse struct {
	State     asn1.Enumerated       `asn1:"optional,explicit,tag:0"`
	Mechanism asn1.ObjectIdentifier `asn1:"optional,explicit,tag:1"`
	Token     []byte                `asn1:"optional,explicit,tag:2"`
}

type spnegoAccepted struct {
	State asn1.Enumerated `asn1:"explicit,tag:0"`
}

func unwrapSPNEGO(data []byte) ([]byte, bool) {
	var outer asn1.RawValue
	rest, err := asn1.Unmarshal(data, &outer)
	if err != nil || len(rest) != 0 || !outer.IsCompound {
		return nil, false
	}
	if outer.Class == 1 && outer.Tag == 0 {
		var mech asn1.ObjectIdentifier
		payload, err := asn1.Unmarshal(outer.Bytes, &mech)
		if err != nil || !mech.Equal(spnegoOID) {
			return nil, false
		}
		rest, err = asn1.Unmarshal(payload, &outer)
		if err != nil || len(rest) != 0 || outer.Class != 2 || outer.Tag != 0 || !outer.IsCompound {
			return nil, false
		}
		var init spnegoInit
		rest, err = asn1.Unmarshal(outer.Bytes, &init)
		// A single NTLM mechanism requires no SPNEGO mechanism-list MIC.
		return init.Token, err == nil && len(rest) == 0 && len(init.Mechanisms) == 1 &&
			init.Mechanisms[0].Equal(ntlmOID) && ntType(init.Token, 1)
	}
	if outer.Class != 2 || outer.Tag != 1 {
		return nil, false
	}
	var reply spnegoResponse
	rest, err = asn1.Unmarshal(outer.Bytes, &reply)
	return reply.Token, err == nil && len(rest) == 0 && len(reply.Mechanism) == 0 && ntType(reply.Token, 3)
}

func wrapSPNEGO(challenge []byte) []byte {
	var payload []byte
	if challenge == nil {
		payload, _ = asn1.Marshal(spnegoAccepted{State: 0})
	} else {
		payload, _ = asn1.Marshal(spnegoResponse{State: 1, Mechanism: ntlmOID, Token: challenge})
	}
	result, _ := asn1.Marshal(asn1.RawValue{Class: 2, Tag: 1, IsCompound: true, Bytes: payload})
	return result
}
