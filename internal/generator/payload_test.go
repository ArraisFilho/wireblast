package generator

import (
	"encoding/binary"
	"math"
	"net/netip"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/atoonk/wireblast/internal/config"
	"github.com/atoonk/wireblast/internal/packet"
)

func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, v := range b {
		counts[v]++
	}
	n := float64(len(b))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func TestPortRangeFlowsSequentialAndRandom(t *testing.T) {
	srcPS, err := config.ParsePortSet("53,1024-65535")
	if err != nil {
		t.Fatal(err)
	}
	dstPS, err := config.ParsePortSet("53,443,8000-8002")
	if err != nil {
		t.Fatal(err)
	}

	for _, scatter := range []bool{false, true} {
		s := FlowSpec{
			SrcIP:         netip.MustParseAddr("10.0.0.1"),
			Dst:           netip.MustParsePrefix("10.0.0.2/32"),
			SrcPorts:      srcPS,
			DstPorts:      dstPS,
			Flows:         500,
			Scatter:       scatter,
			srcPortStride: scatterStride(srcPS.Count()),
			dstPortStride: scatterStride(dstPS.Count()),
		}
		seenSrc := make(map[uint16]bool)
		seenDst := make(map[uint16]bool)
		for n := range 500 {
			f := s.At(n)
			if !srcPS.Contains(f.SrcPort) {
				t.Fatalf("scatter=%v flow %d: src port %d outside %s", scatter, n, f.SrcPort, srcPS)
			}
			if !dstPS.Contains(f.DstPort) {
				t.Fatalf("scatter=%v flow %d: dst port %d outside %s", scatter, n, f.DstPort, dstPS)
			}
			seenSrc[f.SrcPort] = true
			seenDst[f.DstPort] = true
		}
		if len(seenSrc) != 500 {
			t.Errorf("scatter=%v: got %d distinct src ports, want 500", scatter, len(seenSrc))
		}
		if len(seenDst) != dstPS.Count() {
			t.Errorf("scatter=%v: got %d distinct dst ports, want %d", scatter, len(seenDst), dstPS.Count())
		}
		if !scatter {
			// Sequential starts with 53, then 1024, 1025...
			if s.At(0).SrcPort != 53 || s.At(1).SrcPort != 1024 || s.At(2).SrcPort != 1025 {
				t.Errorf("sequential src ports = %d,%d,%d, want 53,1024,1025",
					s.At(0).SrcPort, s.At(1).SrcPort, s.At(2).SrcPort)
			}
			if s.At(0).DstPort != 53 || s.At(1).DstPort != 443 || s.At(2).DstPort != 8000 || s.At(5).DstPort != 53 {
				t.Errorf("sequential dst ports unexpected: %d,%d,%d,%d",
					s.At(0).DstPort, s.At(1).DstPort, s.At(2).DstPort, s.At(5).DstPort)
			}
		} else {
			// Random mode should spread across the full 1024-65535 range, not just the bottom 500.
			highPorts := 0
			for p := range seenSrc {
				if p > 10000 {
					highPorts++
				}
			}
			if highPorts < 300 {
				t.Errorf("random mode only hit %d ports > 10000 out of 500 flows; expected spread across range", highPorts)
			}
		}
	}
}

func TestPayloadFillerFormats(t *testing.T) {
	t.Run("random", func(t *testing.T) {
		f := newPayloadFiller(config.PayloadRandom, 42)
		buf := make([]byte, 4096)
		f.Fill(buf)
		if h := shannonEntropy(buf); h < 7.5 {
			t.Errorf("random payload entropy = %.2f bits/byte, want >= 7.5", h)
		}
		buf2 := make([]byte, 64)
		f.Fill(buf2)
		if string(buf[:64]) == string(buf2) {
			t.Error("consecutive random payloads should differ")
		}
	})

	t.Run("quic", func(t *testing.T) {
		f := newPayloadFiller(config.PayloadQUIC, 99)
		buf := make([]byte, 1200)
		f.Fill(buf)
		if buf[0]&0xc0 != 0xc0 {
			t.Errorf("QUIC first byte = 0x%02x, want Long Header + Fixed Bit (0xc0)", buf[0])
		}
		if ver := binary.BigEndian.Uint32(buf[1:5]); ver != 1 {
			t.Errorf("QUIC version = 0x%08x, want 0x00000001", ver)
		}
		if buf[5] != 8 || buf[14] != 8 || buf[23] != 0 {
			t.Errorf("QUIC header lengths: dcid=%d scid=%d token=%d, want 8, 8, 0", buf[5], buf[14], buf[23])
		}
		wantLen := uint16(0x4000 | (1200 - 26))
		if gotLen := binary.BigEndian.Uint16(buf[24:26]); gotLen != wantLen {
			t.Errorf("QUIC payload varint = 0x%04x, want 0x%04x", gotLen, wantLen)
		}
		if h := shannonEntropy(buf[26:]); h < 7.0 {
			t.Errorf("QUIC body entropy = %.2f bits/byte, want >= 7.0", h)
		}
		// Small buffers must not panic.
		for _, sz := range []int{0, 1, 4, 5, 7, 15, 25, 26} {
			small := make([]byte, sz)
			f.Fill(small)
		}
	})

	t.Run("dns", func(t *testing.T) {
		f := newPayloadFiller(config.PayloadDNS, 7)
		buf := make([]byte, 64)
		f.Fill(buf)
		var dns layers.DNS
		if err := dns.DecodeFromBytes(buf, gopacket.NilDecodeFeedback); err != nil {
			t.Fatalf("gopacket DNS decode failed: %v", err)
		}
		if dns.QR || !dns.RD || dns.QDCount != 1 || len(dns.Questions) != 1 {
			t.Fatalf("unexpected DNS header: QR=%v RD=%v QDCount=%d", dns.QR, dns.RD, dns.QDCount)
		}
		if string(dns.Questions[0].Name) != "example.com" || dns.Questions[0].Type != layers.DNSTypeA {
			t.Errorf("DNS question = %s %v, want example.com A", dns.Questions[0].Name, dns.Questions[0].Type)
		}
		tx1 := dns.ID
		f.Fill(buf)
		if binary.BigEndian.Uint16(buf[0:2]) == tx1 {
			t.Error("consecutive DNS queries should use fresh transaction IDs")
		}
		// Small buffers (including 18-byte payload of a 64B IPv4 UDP frame) must decode or not panic.
		small18 := make([]byte, 18)
		f.Fill(small18)
		var dnsSmall layers.DNS
		if err := dnsSmall.DecodeFromBytes(small18, gopacket.NilDecodeFeedback); err != nil {
			t.Fatalf("18-byte DNS payload decode failed: %v", err)
		}
		if dnsSmall.QDCount != 1 {
			t.Errorf("18-byte DNS QDCount = %d, want 1", dnsSmall.QDCount)
		}
		for _, sz := range []int{0, 1, 6, 12, 16, 17, 28, 29} {
			s := make([]byte, sz)
			f.Fill(s)
		}
	})
}

// verifyWirePacket decodes a generated Ethernet frame with gopacket and
// verifies L3/L4 lengths, ports, and checksums for both IPv4 and IPv6.
func verifyWirePacket(t *testing.T, raw []byte, is6 bool, proto uint8, srcPS, dstPS config.PortSet, payloadMode config.PayloadMode) {
	t.Helper()
	p := gopacket.NewPacket(raw, layers.LayerTypeEthernet, gopacket.NoCopy)
	// When src or dst port is 53, gopacket auto-dispatches the UDP payload to
	// its DNS decoder, which naturally rejects random/QUIC bytes. Only require
	// error-free L7 decoding when payloadMode is DNS.
	if err := p.ErrorLayer(); err != nil && payloadMode == config.PayloadDNS {
		t.Fatalf("gopacket decode error: %v", err.Error())
	}

	var l4Payload []byte
	var srcPort, dstPort uint16

	if is6 {
		ip6, ok := p.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
		if !ok {
			t.Fatalf("missing IPv6 layer")
		}
		if int(ip6.Length) != len(raw)-packet.EthHeaderLen-packet.IPv6HeaderLen {
			t.Fatalf("IPv6 payload length = %d, want %d", ip6.Length, len(raw)-packet.EthHeaderLen-packet.IPv6HeaderLen)
		}
		if proto == packet.ProtoUDP {
			udp, ok := p.Layer(layers.LayerTypeUDP).(*layers.UDP)
			if !ok {
				t.Fatalf("missing UDP layer")
			}
			srcPort, dstPort = uint16(udp.SrcPort), uint16(udp.DstPort)
			l4Payload = udp.Payload
			if udp.Checksum == 0 {
				t.Fatalf("IPv6 UDP checksum must not be 0")
			}
			// Recompute expected checksum via pseudo-header + L4 bytes.
			l4Off := packet.EthHeaderLen + packet.IPv6HeaderLen
			if !validL4Checksum6(raw[l4Off:], ip6.SrcIP, ip6.DstIP, packet.ProtoUDP) {
				t.Fatalf("invalid IPv6 UDP checksum (got 0x%04x)", udp.Checksum)
			}
		} else {
			tcp, ok := p.Layer(layers.LayerTypeTCP).(*layers.TCP)
			if !ok {
				t.Fatalf("missing TCP layer")
			}
			srcPort, dstPort = uint16(tcp.SrcPort), uint16(tcp.DstPort)
			l4Payload = tcp.Payload
			l4Off := packet.EthHeaderLen + packet.IPv6HeaderLen
			if !validL4Checksum6(raw[l4Off:], ip6.SrcIP, ip6.DstIP, packet.ProtoTCP) {
				t.Fatalf("invalid IPv6 TCP checksum (got 0x%04x)", tcp.Checksum)
			}
		}
	} else {
		ip4, ok := p.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		if !ok {
			t.Fatalf("missing IPv4 layer")
		}
		if int(ip4.Length) != len(raw)-packet.EthHeaderLen {
			t.Fatalf("IPv4 total length = %d, want %d", ip4.Length, len(raw)-packet.EthHeaderLen)
		}
		if packet.Checksum(raw[packet.EthHeaderLen:packet.EthHeaderLen+packet.IPv4HeaderLen]) != 0 {
			t.Fatalf("invalid IPv4 header checksum")
		}
		if proto == packet.ProtoUDP {
			udp, ok := p.Layer(layers.LayerTypeUDP).(*layers.UDP)
			if !ok {
				t.Fatalf("missing UDP layer")
			}
			srcPort, dstPort = uint16(udp.SrcPort), uint16(udp.DstPort)
			l4Payload = udp.Payload
		} else {
			tcp, ok := p.Layer(layers.LayerTypeTCP).(*layers.TCP)
			if !ok {
				t.Fatalf("missing TCP layer")
			}
			srcPort, dstPort = uint16(tcp.SrcPort), uint16(tcp.DstPort)
			l4Payload = tcp.Payload
			l4Off := packet.EthHeaderLen + packet.IPv4HeaderLen
			if !validL4Checksum4(raw[l4Off:], ip4.SrcIP, ip4.DstIP, packet.ProtoTCP) {
				t.Fatalf("invalid IPv4 TCP checksum (got 0x%04x)", tcp.Checksum)
			}
		}
	}

	if !srcPS.Contains(srcPort) {
		t.Fatalf("srcPort %d not in %s", srcPort, srcPS)
	}
	if !dstPS.Contains(dstPort) {
		t.Fatalf("dstPort %d not in %s", dstPort, dstPS)
	}

	switch payloadMode {
	case config.PayloadQUIC:
		if len(l4Payload) >= 5 && (l4Payload[0]&0xc0 != 0xc0 || binary.BigEndian.Uint32(l4Payload[1:5]) != 1) {
			t.Fatalf("invalid QUIC header in packet payload: %x", l4Payload[:5])
		}
	case config.PayloadDNS:
		if len(l4Payload) >= 29 {
			var dns layers.DNS
			if err := dns.DecodeFromBytes(l4Payload, gopacket.NilDecodeFeedback); err != nil {
				t.Fatalf("invalid DNS payload in packet: %v", err)
			}
			if dns.QDCount != 1 {
				t.Fatalf("DNS QDCount = %d, want 1", dns.QDCount)
			}
		}
	}
}

func validL4Checksum4(l4 []byte, src, dst []byte, proto uint8) bool {
	var s4, d4 [4]byte
	copy(s4[:], src)
	copy(d4[:], dst)
	sum := packet.PseudoHeaderSum(s4, d4, proto, len(l4))
	return foldAndCheck(l4, sum)
}

func validL4Checksum6(l4 []byte, src, dst []byte, proto uint8) bool {
	var s16, d16 [16]byte
	copy(s16[:], src)
	copy(d16[:], dst)
	sum := packet.PseudoHeaderSum6(s16, d16, proto, len(l4))
	return foldAndCheck(l4, sum)
}

func foldAndCheck(b []byte, sum uint32) bool {
	i := 0
	for ; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if i < len(b) {
		sum += uint32(b[i]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum) == 0xffff
}

// End-to-end verification across IPv4 and IPv6, UDP and TCP, with port ranges,
// variable packet sizes (1030-1428), and all payload modes (random, quic, dns).
func TestIPv4AndIPv6VariableSizePortRangeAndPayloads(t *testing.T) {
	srcPS, _ := config.ParsePortSet("53,1024-65535")
	dstPS, _ := config.ParsePortSet("53,443,1024-2048")

	families := []struct {
		name string
		src  string
		dst  string
		is6  bool
	}{
		{"ipv4", "192.0.2.1", "192.0.2.0/24", false},
		{"ipv6", "2001:db8::1", "2001:db8::/64", true},
	}
	modes := []struct {
		mode  config.Mode
		proto uint8
	}{
		{config.ModeUDP, packet.ProtoUDP},
		{config.ModeTCPSYN, packet.ProtoTCP},
	}
	payloads := []config.PayloadMode{
		config.PayloadRandom,
		config.PayloadQUIC,
		config.PayloadDNS,
	}

	for _, fam := range families {
		for _, mo := range modes {
			for _, pm := range payloads {
				name := fam.name + "/" + string(mo.mode) + "/" + string(pm)
				t.Run(name, func(t *testing.T) {
					cfg := config.Default()
					cfg.Interface = "eth0"
					cfg.Mode = mo.mode
					cfg.SrcIP = fam.src
					cfg.DstIP = fam.dst
					cfg.SrcPortRange = "53,1024-65535"
					cfg.DstPortRange = "53,443,1024-2048"
					cfg.Flows = 64
					cfg.FlowOrder = config.FlowRandom
					cfg.PacketSize = 1030
					cfg.PacketSizeMax = 1428
					cfg.Payload = pm
					if err := cfg.Validate(); err != nil {
						t.Fatalf("Validate: %v", err)
					}

					dstPrefix, _ := config.ParseDst(cfg.DstIP)
					g, err := New(Spec{
						Cfg:    &cfg,
						SrcMAC: [6]byte{2, 0, 0, 0, 0, 1},
						DstMAC: [6]byte{2, 0, 0, 0, 0, 2},
						SrcIP:  netip.MustParseAddr(cfg.SrcIP),
						Dst:    dstPrefix,
						Queue:  0,
						Queues: 1,
					})
					if err != nil {
						t.Fatalf("New: %v", err)
					}
					if g.MaxFrameLen() != config.FrameBytes(1428) {
						t.Fatalf("MaxFrameLen() = %d, want %d", g.MaxFrameLen(), config.FrameBytes(1428))
					}

					buf := make([]byte, 2048)
					seenLens := make(map[int]bool)
					minLen := config.FrameBytes(1030)
					maxLen := config.FrameBytes(1428)
					for range 100 {
						n, _ := g.Next(buf)
						if n < minLen || n > maxLen {
							t.Fatalf("Next() wrote %d bytes, want in [%d, %d]", n, minLen, maxLen)
						}
						seenLens[n] = true
						verifyWirePacket(t, buf[:n], fam.is6, mo.proto, srcPS, dstPS, pm)
					}
					if len(seenLens) < 20 {
						t.Errorf("variable packet size only produced %d distinct lengths in 100 packets", len(seenLens))
					}

					// Zero allocations on the hot path.
					allocs := testing.AllocsPerRun(50, func() {
						_, _ = g.Next(buf)
					})
					if allocs != 0 {
						t.Errorf("Next() allocated %.1f times/op, want 0", allocs)
					}
				})
			}
		}
	}
}
