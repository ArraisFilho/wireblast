package generator

import (
	"crypto/rand"
	"encoding/binary"

	"github.com/atoonk/wireblast/internal/config"
)

// fastRNG is a zero-allocation xorshift64* PRNG owned by a single generator.
// It is not safe for concurrent use; each queue owns its own instance.
type fastRNG struct {
	state uint64
}

func newFastRNG(seed uint64) fastRNG {
	if seed == 0 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err == nil {
			seed = binary.LittleEndian.Uint64(b[:])
		}
		if seed == 0 {
			seed = 0x9e3779b97f4a7c15
		}
	}
	return fastRNG{state: seed}
}

// next returns a high-entropy 64-bit pseudorandom value.
func (r *fastRNG) next() uint64 {
	x := r.state
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	r.state = x
	return x * 2685821657736338717
}

// fillRandom fills dst with high-entropy pseudorandom bytes without allocating.
func (r *fastRNG) fillRandom(dst []byte) {
	i := 0
	for ; i+8 <= len(dst); i += 8 {
		binary.LittleEndian.PutUint64(dst[i:], r.next())
	}
	if i < len(dst) {
		v := r.next()
		for ; i < len(dst); i++ {
			dst[i] = byte(v)
			v >>= 8
		}
	}
}

// payloadFiller writes per-packet payloads for non-pattern --payload modes.
type payloadFiller struct {
	mode config.PayloadMode
	rng  fastRNG
}

// newPayloadFiller returns a filler for mode, or nil for PayloadPattern (which
// uses the constant fill baked into the packet template).
func newPayloadFiller(mode config.PayloadMode, seed uint64) *payloadFiller {
	if mode == "" || mode == config.PayloadPattern {
		return nil
	}
	return &payloadFiller{
		mode: mode,
		rng:  newFastRNG(seed),
	}
}

// Fill writes a payload into dst according to the configured PayloadMode.
func (p *payloadFiller) Fill(dst []byte) {
	if len(dst) == 0 {
		return
	}
	switch p.mode {
	case config.PayloadRandom:
		p.rng.fillRandom(dst)
	case config.PayloadQUIC:
		p.fillQUIC(dst)
	case config.PayloadDNS:
		p.fillDNS(dst)
	}
}

// fillQUIC writes an RFC 9000 QUIC v1 Initial Long Header followed by
// high-entropy random payload bytes:
//
//	Byte 0:      0xC3 (Header Form=1, Fixed Bit=1, Type=Initial(00), PKN Len=4)
//	Bytes 1..4:  0x00000001 (QUIC v1)
//	Byte 5:      0x08 (DCID Length = 8)
//	Bytes 6..13: 8 random bytes (Destination Connection ID)
//	Byte 14:     0x08 (SCID Length = 8)
//	Bytes 15..22: 8 random bytes (Source Connection ID)
//	Byte 23:     0x00 (Token Length = 0)
//	Bytes 24..25: 2-byte QUIC varint payload length (0x4000 | remaining)
//	Bytes 26..N: high-entropy random bytes (encrypted PKN + payload)
func (p *payloadFiller) fillQUIC(dst []byte) {
	p.rng.fillRandom(dst)
	dst[0] = 0xc3
	if len(dst) < 5 {
		return
	}
	dst[1], dst[2], dst[3], dst[4] = 0x00, 0x00, 0x00, 0x01
	if len(dst) >= 26 {
		dst[5] = 8  // DCID len
		dst[14] = 8 // SCID len
		dst[23] = 0 // Token len
		rem := len(dst) - 26
		if rem > 16383 {
			rem = 16383
		}
		binary.BigEndian.PutUint16(dst[24:26], 0x4000|uint16(rem))
	} else if len(dst) >= 7 {
		dst[5] = 0 // DCID len
		dst[6] = 0 // SCID len
	}
}

// dnsExampleQuestion is the wire-format DNS Question for "example.com IN A"
// (17 bytes: 13-byte QNAME + 2-byte QTYPE A + 2-byte QCLASS IN).
var dnsExampleQuestion = [17]byte{
	7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
	3, 'c', 'o', 'm',
	0,
	0x00, 0x01, // QTYPE = A
	0x00, 0x01, // QCLASS = IN
}

// dnsRootQuestion is the minimal 5-byte DNS Question for ". IN A".
var dnsRootQuestion = [5]byte{
	0,          // root label
	0x00, 0x01, // QTYPE = A
	0x00, 0x01, // QCLASS = IN
}

// fillDNS writes an RFC 1035 standard DNS query header (with a per-packet
// random Transaction ID) and a valid Question section when space permits.
func (p *payloadFiller) fillDNS(dst []byte) {
	txid := uint16(p.rng.next())
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], txid)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // standard query, RD=1
	if len(dst) >= 17 {
		binary.BigEndian.PutUint16(hdr[4:6], 1) // QDCOUNT = 1
	}
	if len(dst) < 12 {
		copy(dst, hdr[:len(dst)])
		return
	}
	copy(dst[0:12], hdr[:])
	switch {
	case len(dst) >= 12+len(dnsExampleQuestion):
		copy(dst[12:], dnsExampleQuestion[:])
		clear(dst[12+len(dnsExampleQuestion):])
	case len(dst) >= 12+len(dnsRootQuestion):
		copy(dst[12:], dnsRootQuestion[:])
		clear(dst[12+len(dnsRootQuestion):])
	default:
		clear(dst[12:])
	}
}
