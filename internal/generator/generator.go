package generator

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/atoonk/wireblast/internal/config"
	"github.com/atoonk/wireblast/internal/packet"
	"github.com/atoonk/wireblast/internal/stats"
)

// Generator produces the packets one queue transmits.
//
// A Generator is owned by exactly one transmit goroutine. Implementations must
// not allocate in Next: the whole point is that a 10 Gbit/s run does no
// per-packet memory work.
type Generator interface {
	// Next writes the next packet into frame and returns how many bytes it
	// wrote — the Ethernet frame length excluding the FCS the NIC appends —
	// along with the protocol class for statistics.
	Next(frame []byte) (int, stats.Class)

	// AvgWireBytes is the mean on-the-wire size of a packet, including the 20
	// bytes of preamble, start-frame delimiter and interframe gap. The rate
	// limiter charges this per packet up front and reconciles against the real
	// sizes afterwards, so it only has to be a good estimate.
	AvgWireBytes() int

	// MaxFrameLen is the largest frame this generator can emit, so the
	// dataplane can check it fits in a UMEM frame before attaching anything.
	MaxFrameLen() int

	// Describe is a short human-readable summary of the packet-size behaviour,
	// e.g. "fixed 64-byte frames" or "IMIX 7:4:1 (64/594/1518B)".
	Describe() string
}

// Pacer is implemented by generators that carry their own timing, currently
// only PCAP replay preserving a capture's original inter-packet gaps. When a
// Generator also implements Pacer the transmit loop sends one packet at a time
// and waits the returned delay in between, obeying whichever of the pacer and
// the rate limiter is slower.
type Pacer interface {
	// Delay is how long to wait before producing the next packet.
	Delay() time.Duration
}

// wireOverhead is the on-the-wire framing a frame costs beyond the bytes we
// write: 7 preamble + 1 start-frame delimiter + 4 FCS + 12 interframe gap.
const wireOverhead = 24

// Spec is everything the factory needs to build a queue's generator. The
// addressing is already resolved: discovery has picked the source address and
// the next-hop MAC before this point.
type Spec struct {
	Cfg    *config.Config
	SrcMAC [6]byte
	DstMAC [6]byte
	Src    netip.Prefix
	SrcIP  netip.Addr
	Dst    netip.Prefix

	// Queue and Queues place this generator in the flow space.
	Queue, Queues int

	// Frames is the PCAP replay source, required for config.ModePCAP.
	Frames FrameSource
}

// New builds the generator for one queue.
func New(s Spec) (Generator, error) {
	if s.Queues < 1 {
		s.Queues = 1
	}
	switch s.Cfg.Mode {
	case config.ModeUDP:
		return newFlowGen(s, packet.ProtoUDP, nil)
	case config.ModeTCPSYN:
		return newFlowGen(s, packet.ProtoTCP, nil)
	case config.ModeIMIX:
		return newFlowGen(s, packet.ProtoUDP, DefaultIMIX)
	case config.ModeRaw:
		return newRawGen(s)
	case config.ModePCAP:
		return newPCAPGen(s)
	case config.ModeReceive:
		return nil, fmt.Errorf("generator: %q transmits nothing, so it has no generator", s.Cfg.Mode)
	}
	return nil, fmt.Errorf("generator: unsupported mode %q", s.Cfg.Mode)
}

// flowGen generates IPv4 UDP or TCP packets across a deterministic flow space,
// optionally varying the frame size through a size mix (IMIX).
type flowGen struct {
	tmpl   *packet.Template
	spec   FlowSpec
	cursor queueCursor
	class  stats.Class

	// table, when set, holds this queue's whole flow cycle already built, so a
	// packet is one copy. nil falls back to mutating tmpl per packet.
	table *frameTable

	// sizes is the expanded frame-size cycle, nil for fixed-size traffic.
	sizes   []int
	sizeIdx int

	// varSize is true when --packet-size specifies a min-max range; each packet
	// draws uniformly from [minFrame, maxFrame] via sizeRNG.
	varSize  bool
	minFrame int
	sizeRNG  fastRNG

	// payload, when non-nil, writes per-packet payloads (random, quic, dns).
	payload *payloadFiller

	avgWire  int
	maxFrame int
	describe string
}

func newFlowGen(s Spec, proto uint8, mix []MixEntry) (*flowGen, error) {
	cfg := s.Cfg
	src := s.Src
	if !src.IsValid() && s.SrcIP.IsValid() {
		src = netip.PrefixFrom(s.SrcIP, s.SrcIP.BitLen())
	}
	if !src.IsValid() || !s.Dst.IsValid() {
		return nil, fmt.Errorf("generator: source and destination addresses must be set")
	}
	if src.Addr().Is4() != s.Dst.Addr().Is4() {
		return nil, fmt.Errorf("generator: source %s and destination %s are different address families",
			src, s.Dst)
	}

	var srcPorts, dstPorts config.PortSet
	if cfg.SrcPortRange != "" {
		ps, err := config.ParsePortSet(cfg.SrcPortRange)
		if err != nil {
			return nil, fmt.Errorf("generator: --src-port %q: %w", cfg.SrcPortRange, err)
		}
		srcPorts = ps
	}
	if cfg.DstPortRange != "" {
		ps, err := config.ParsePortSet(cfg.DstPortRange)
		if err != nil {
			return nil, fmt.Errorf("generator: --dst-port %q: %w", cfg.DstPortRange, err)
		}
		dstPorts = ps
	}

	scatterMode := cfg.FlowOrder == config.FlowRandom
	spec := FlowSpec{
		Src:         src,
		SrcIP:       src.Addr(),
		Dst:         s.Dst,
		SrcPort:     cfg.SrcPort,
		DstPort:     cfg.DstPort,
		SrcPorts:    srcPorts,
		DstPorts:    dstPorts,
		VaryDstPort: cfg.VaryDstPort,
		Flows:       max(cfg.Flows, 1),
		Scatter:     scatterMode,
		stride:      flowStride(cfg),
	}
	if scatterMode {
		if c := srcPorts.Count(); c > 1 {
			spec.srcPortStride = scatterStride(c)
		}
		if c := dstPorts.Count(); c > 1 {
			spec.dstPortStride = scatterStride(c)
		}
	}

	g := &flowGen{
		spec:    spec,
		cursor:  newQueueCursor(s.Queue, s.Queues, max(cfg.Flows, 1)),
		payload: newPayloadFiller(cfg.EffectivePayload(), 0),
	}
	switch proto {
	case packet.ProtoUDP:
		g.class = stats.ClassUDP
	case packet.ProtoTCP:
		g.class = stats.ClassTCP
	}

	// Frame sizes. config.PacketSize counts the FCS; the template holds the
	// bytes we actually write, which is four fewer.
	frameLen := config.FrameBytes(cfg.PacketSize)
	maxFrame := frameLen
	if mix != nil {
		// Raise any mix entry below the smallest frame this family and tagging
		// can actually put on the wire, so the frames built, the sizes reported
		// and the bytes on the wire all agree. Two floors combine: a tagged frame
		// cannot go below 68 (the NIC pads anything smaller), and an IPv6 frame
		// needs 20 more header bytes than IPv4. The mix drives the size entirely
		// here, so --packet-size plays no part (it is not even range-checked).
		minTotal := config.MinPacketSize
		hdr := packet.EthHeaderLen + packet.IPv4HeaderLen + packet.UDPHeaderLen + config.FCSLen
		if !src.Addr().Is4() {
			hdr += packet.IPv6HeaderLen - packet.IPv4HeaderLen
		}
		if cfg.VLAN != 0 {
			minTotal += config.VLANTagLen
			hdr += config.VLANTagLen
		}
		minTotal = max(minTotal, hdr)

		effMix := make([]MixEntry, len(mix))
		for i, e := range mix {
			if e.Size < minTotal {
				e.Size = minTotal
			}
			effMix[i] = e
		}
		sizes, err := ExpandMix(effMix)
		if err != nil {
			return nil, err
		}
		g.sizes = make([]int, len(sizes))
		maxFrame = 0
		for i, total := range sizes {
			g.sizes[i] = config.FrameBytes(total)
			maxFrame = max(maxFrame, g.sizes[i])
		}
		frameLen = g.sizes[0]
		g.describe = DescribeMix(effMix)
	} else if cfg.IsVariablePacketSize() {
		minTotal, maxTotal := cfg.PacketSizeRange()
		frameLen = config.FrameBytes(minTotal)
		maxFrame = config.FrameBytes(maxTotal)
		g.varSize = true
		g.minFrame = frameLen
		g.sizeRNG = newFastRNG(uint64(s.Queue+1)*0x9e3779b97f4a7c15 ^ 0xbf58476d1ce4e5b9)
		g.describe = fmt.Sprintf("variable %d-%d byte frames (mean %dB)", minTotal, maxTotal, (minTotal+maxTotal)/2)
	} else {
		g.describe = fmt.Sprintf("fixed %d-byte frames", cfg.PacketSize)
	}
	if p := cfg.EffectivePayload(); p != config.PayloadPattern {
		g.describe += fmt.Sprintf(", payload %s", p)
	}

	first := g.spec.At(g.cursor.idx)
	tmpl, err := packet.Build(packet.Spec{
		SrcMAC: s.SrcMAC, DstMAC: s.DstMAC,
		VLAN:        uint16(cfg.VLAN),
		SrcIP:       first.SrcIP,
		DstIP:       first.DstIP,
		Proto:       proto,
		SrcPort:     first.SrcPort,
		DstPort:     first.DstPort,
		FrameLen:    frameLen,
		Cap:         maxFrame,
		PayloadByte: byte(cfg.PayloadByte),
	})
	if err != nil {
		return nil, err
	}
	g.tmpl = tmpl
	g.maxFrame = maxFrame

	// The rate limiter's per-packet estimate: exact for fixed sizes, the mean
	// for a mix or variable range (Settle corrects the difference afterwards).
	if g.sizes != nil {
		total := 0
		for _, n := range g.sizes {
			total += n + wireOverhead
		}
		g.avgWire = total / len(g.sizes)
	} else if g.varSize {
		g.avgWire = (g.minFrame+g.maxFrame)/2 + wireOverhead
	} else {
		g.avgWire = frameLen + wireOverhead
	}
	g.buildTable(s.Queues, frameLen)
	return g, nil
}

// maxFrameTableBytes caps one queue's prebuilt table. Past it the flow set is
// large enough that the table would cost more memory than the per-packet work
// it saves is worth, and the mutating path takes over. At 68-byte frames this
// is around half a million flows per queue.
const maxFrameTableBytes = 32 << 20

// buildTable prebuilds every frame this queue will ever send, in the order it
// will send them.
//
// It is worth doing because nothing inside a flow changes between packets: the
// IP identification field is fixed, a SYN carries no varying sequence number,
// and the payload is a constant fill. So the whole of Next — the flow lookup
// with its divisions, the four header writes, and the checksum patches, which
// for TCP are three serialised read-modify-writes of the same two bytes —
// produces a frame that repeats with the flow cycle. Building each one once
// turns the hot path into a single copy.
//
// The frames are built by driving the same template setters the mutating path
// uses, so every combination they already handle — IPv4 and IPv6, VLAN tags,
// UDP and TCP, --vary-dst-port — is right here without restating any of it.
// Scattered flow order is baked into the table's order, so the stride search
// never runs per packet either.
//
// A mixed-size run is left alone: its size cycle turns independently of the
// flow cycle, so the table would have to hold their combined period.
func (g *flowGen) buildTable(queues, frameLen int) {
	if g.sizes != nil || g.varSize || g.payload != nil || frameLen <= 0 {
		return
	}
	// The cursor steps by the queue count and wraps at the flow count, so this
	// queue only ever visits flows/gcd(flows, queues) of them before repeating.
	flows := g.spec.Flows
	if queues < 1 {
		queues = 1
	}
	n := flows / gcd(flows, queues)
	if n < 1 || n > maxFrameTableBytes/frameLen {
		return
	}

	buf := make([]byte, n*frameLen)
	cur := g.cursor // a copy: the real cursor is not consumed here
	for i := range n {
		f := g.spec.At(cur.next())
		g.tmpl.SetSrcIP(f.SrcIP)
		g.tmpl.SetDstIP(f.DstIP)
		g.tmpl.SetSrcPort(f.SrcPort)
		g.tmpl.SetDstPort(f.DstPort)
		copy(buf[i*frameLen:(i+1)*frameLen], g.tmpl.Bytes())
	}
	g.table = &frameTable{buf: buf, stride: frameLen, n: n}
}

// flowStride precomputes the scatter multiplier, which depends only on the
// flow count. Zero when flows are walked in order and it is never needed.
func flowStride(cfg *config.Config) int {
	if cfg.FlowOrder != config.FlowRandom {
		return 0
	}
	return scatterStride(max(cfg.Flows, 1))
}

// frameTable is one queue's flow cycle, prebuilt and laid out end to end.
type frameTable struct {
	buf    []byte // n frames of stride bytes
	stride int
	n      int
	idx    int
}

// next copies the frame at the cursor into dst and advances.
func (t *frameTable) next(dst []byte) int {
	off := t.idx * t.stride
	if t.idx++; t.idx == t.n {
		t.idx = 0
	}
	return copy(dst, t.buf[off:off+t.stride])
}

func (g *flowGen) Next(frame []byte) (int, stats.Class) {
	if g.table != nil {
		return g.table.next(frame), g.class
	}
	f := g.spec.At(g.cursor.next())
	g.tmpl.SetSrcIP(f.SrcIP)
	g.tmpl.SetDstIP(f.DstIP)
	g.tmpl.SetSrcPort(f.SrcPort)
	g.tmpl.SetDstPort(f.DstPort)

	nextLen := g.tmpl.Len()
	if g.sizes != nil {
		nextLen = g.sizes[g.sizeIdx]
		if g.sizeIdx++; g.sizeIdx == len(g.sizes) {
			g.sizeIdx = 0
		}
	} else if g.varSize {
		span := uint64(g.maxFrame - g.minFrame + 1)
		nextLen = g.minFrame + int(g.sizeRNG.next()%span)
	}

	if g.payload != nil {
		// SetFrameLenAndPayload updates length, fills the payload, and
		// recomputes any maintained L4 checksum in a single pass.
		_ = g.tmpl.SetFrameLenAndPayload(nextLen, g.payload.Fill)
	} else if g.sizes != nil || g.varSize {
		// SetFrameLen only fails for a length outside the template's capacity,
		// which the constructor already sized for; ignore it here rather than
		// branch on an impossible error in the hot path.
		_ = g.tmpl.SetFrameLen(nextLen)
	}
	return g.tmpl.WriteTo(frame), g.class
}

func (g *flowGen) AvgWireBytes() int { return g.avgWire }
func (g *flowGen) MaxFrameLen() int  { return g.maxFrame }
func (g *flowGen) Describe() string  { return g.describe }

// rawGen emits Ethernet frames with a chosen EtherType and payload pattern
// (or dynamic payload / variable size range when configured).
type rawGen struct {
	tmpl     *packet.Template
	minFrame int
	maxFrame int
	varSize  bool
	sizeRNG  fastRNG
	payload  *payloadFiller
	avgWire  int
	describe string
}

func newRawGen(s Spec) (*rawGen, error) {
	cfg := s.Cfg
	minTotal, maxTotal := cfg.PacketSizeRange()
	minFrame := config.FrameBytes(minTotal)
	maxFrame := config.FrameBytes(maxTotal)
	varSize := cfg.IsVariablePacketSize()

	tmpl, err := packet.Build(packet.Spec{
		SrcMAC: s.SrcMAC, DstMAC: s.DstMAC,
		VLAN:        uint16(cfg.VLAN),
		EtherType:   uint16(cfg.EtherType),
		FrameLen:    minFrame,
		Cap:         maxFrame,
		PayloadByte: byte(cfg.PayloadByte),
	})
	if err != nil {
		return nil, err
	}
	desc := fmt.Sprintf("fixed %d-byte frames, EtherType 0x%04x", cfg.PacketSize, cfg.EtherType)
	avgWire := minFrame + wireOverhead
	if varSize {
		desc = fmt.Sprintf("variable %d-%d byte frames (mean %dB), EtherType 0x%04x",
			minTotal, maxTotal, (minTotal+maxTotal)/2, cfg.EtherType)
		avgWire = (minFrame+maxFrame)/2 + wireOverhead
	}
	if p := cfg.EffectivePayload(); p != config.PayloadPattern {
		desc += fmt.Sprintf(", payload %s", p)
	}
	return &rawGen{
		tmpl:     tmpl,
		minFrame: minFrame,
		maxFrame: maxFrame,
		varSize:  varSize,
		sizeRNG:  newFastRNG(uint64(s.Queue+1)*0x9e3779b97f4a7c15 ^ 0x94d049bb133111eb),
		payload:  newPayloadFiller(cfg.EffectivePayload(), 0),
		avgWire:  avgWire,
		describe: desc,
	}, nil
}

func (g *rawGen) Next(frame []byte) (int, stats.Class) {
	nextLen := g.tmpl.Len()
	if g.varSize {
		span := uint64(g.maxFrame - g.minFrame + 1)
		nextLen = g.minFrame + int(g.sizeRNG.next()%span)
	}
	if g.payload != nil {
		_ = g.tmpl.SetFrameLenAndPayload(nextLen, g.payload.Fill)
	} else if g.varSize {
		_ = g.tmpl.SetFrameLen(nextLen)
	}
	return g.tmpl.WriteTo(frame), stats.ClassOther
}

func (g *rawGen) AvgWireBytes() int { return g.avgWire }
func (g *rawGen) MaxFrameLen() int  { return g.maxFrame }
func (g *rawGen) Describe() string  { return g.describe }
