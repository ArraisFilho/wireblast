package config

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// ParseIPOrCIDR parses an IPv4 or IPv6 address given as either a bare host
// address or a CIDR prefix, returning it as a masked prefix. A bare address
// becomes a /32 (IPv4) or /128 (IPv6).
func ParseIPOrCIDR(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, errors.New("empty address")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		// Unmap a v4-mapped v6 prefix (::ffff:a.b.c.d/N) down to plain v4. The
		// prefix length must then fit the unmapped address: ::ffff:10.0.0.0/104
		// is nonsense because a v4 prefix is /0 to /32. Without this check
		// PrefixFrom would build an invalid prefix and Masked would silently
		// return the zero prefix, which slips past validation and only surfaces
		// later as a baffling "addresses must be set".
		addr := p.Addr().Unmap()
		if p.Bits() > addr.BitLen() {
			return netip.Prefix{}, fmt.Errorf(
				"%s is not a valid prefix: a v4-mapped address takes /0 to /%d, not /%d",
				s, addr.BitLen(), p.Bits())
		}
		return netip.PrefixFrom(addr, p.Bits()).Masked(), nil
	}
	a, err := parseHostIP(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil // /32 for v4, /128 for v6
}

// ParseDst parses a destination given as either a bare IPv4/IPv6 address or a
// CIDR, and returns it as a masked prefix. A bare address becomes a /32 or /128.
func ParseDst(s string) (netip.Prefix, error) {
	if strings.TrimSpace(s) == "" {
		return netip.Prefix{}, errors.New("empty destination")
	}
	return ParseIPOrCIDR(s)
}

// parseHostIP parses a bare IPv4 or IPv6 address, normalising a v4-mapped v6
// address to plain v4.
func parseHostIP(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, err
	}
	return a.Unmap(), nil
}

// ParseHostIP parses a bare IPv4 or IPv6 address.
func ParseHostIP(s string) (netip.Addr, error) { return parseHostIP(s) }

// ParseMAC parses a 6-byte Ethernet hardware address.
func ParseMAC(s string) (net.HardwareAddr, error) {
	mac, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(mac) != 6 {
		return nil, fmt.Errorf("%s is not a 6-byte Ethernet address", s)
	}
	return mac, nil
}

func isBroadcast(mac net.HardwareAddr) bool {
	for _, b := range mac {
		if b != 0xff {
			return false
		}
	}
	return len(mac) == 6
}

// unlimitedWords are the spellings that explicitly select "no limit".
var unlimitedWords = map[string]bool{
	"0": true, "unlimited": true, "none": true, "line-rate": true,
	"linerate": true, "max": true, "off": true,
}

// ParsePPS parses a packets-per-second rate. It accepts a plain number and the
// decimal SI suffixes k/K, m/M and g/G (1e3, 1e6, 1e9 — not powers of two,
// because packet rates are quoted in decimal), optionally followed by "pps".
// "0", "unlimited", "line-rate", "none", "max" and "off" all mean no limit,
// returned as 0.
//
//	ParsePPS("1000000") == 1000000
//	ParsePPS("1M")      == 1000000
//	ParsePPS("14.88M")  == 14880000
//	ParsePPS("unlimited") == 0
func ParsePPS(s string) (uint64, error) {
	return parseRate(s, "pps", []string{"pps", "packets/s", "p/s"})
}

// ParseBPS parses a bit-rate. It accepts a plain number of bits per second and
// the decimal SI suffixes k/K, m/M, g/G and t/T, optionally followed by any of
// "bps", "bit", "bits", "b/s" or "bit/s". The same words as ParsePPS mean
// unlimited.
//
//	ParseBPS("1000000000") == 1e9
//	ParseBPS("1G")         == 1e9
//	ParseBPS("2.5Gbps")    == 2.5e9
//	ParseBPS("100Mbit/s")  == 1e8
//
// The rate is measured in on-the-wire bits: each frame costs
// (PacketSize + 20) * 8 bits, so "10G" really does mean 10G line rate.
func ParseBPS(s string) (uint64, error) {
	return parseRate(s, "bps", []string{"bits/s", "bit/s", "bits", "bit", "bps", "b/s"})
}

func parseRate(s, kind string, units []string) (uint64, error) {
	t := strings.ToLower(strings.TrimSpace(s))
	if t == "" {
		return 0, fmt.Errorf("empty %s value", kind)
	}
	if unlimitedWords[t] {
		return 0, nil
	}
	// Strip a trailing unit, longest match first so "bits/s" wins over "bit".
	for _, u := range units {
		if strings.HasSuffix(t, u) {
			t = strings.TrimSpace(strings.TrimSuffix(t, u))
			break
		}
	}
	mult := uint64(1)
	if t != "" {
		switch t[len(t)-1] {
		case 'k':
			mult, t = 1e3, t[:len(t)-1]
		case 'm':
			mult, t = 1e6, t[:len(t)-1]
		case 'g':
			mult, t = 1e9, t[:len(t)-1]
		case 't':
			mult, t = 1e12, t[:len(t)-1]
		}
	}
	t = strings.TrimSpace(t)
	if t == "" {
		return 0, fmt.Errorf("%q is not a %s rate", s, kind)
	}
	// Integers exactly; anything with a decimal point via float.
	if !strings.ContainsAny(t, ".eE") {
		n, err := strconv.ParseUint(t, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("%q is not a %s rate", s, kind)
		}
		if n > math.MaxUint64/mult { // mult is >= 1, so no divide-by-zero
			return 0, fmt.Errorf("%q is too large a %s rate", s, kind)
		}
		return n * mult, nil
	}
	f, err := strconv.ParseFloat(t, 64)
	if err != nil {
		return 0, fmt.Errorf("%q is not a %s rate", s, kind)
	}
	if f < 0 {
		return 0, fmt.Errorf("%q is negative", s)
	}
	// Converting a float that exceeds uint64 range is implementation-defined, so
	// reject it rather than wrap to a garbage rate.
	if prod := f * float64(mult); prod > float64(math.MaxUint64) {
		return 0, fmt.Errorf("%q is too large a %s rate", s, kind)
	}
	return uint64(f * float64(mult)), nil
}

// FormatPPS renders a packet rate the way a human would say it.
func FormatPPS(pps uint64) string {
	if pps == 0 {
		return "unlimited"
	}
	return formatSI(float64(pps)) + "pps"
}

// FormatBPS renders a bit rate the way a human would say it.
func FormatBPS(bps uint64) string {
	if bps == 0 {
		return "unlimited"
	}
	return formatSI(float64(bps)) + "bps"
}

// ParseSize parses a memory size in bytes. It accepts a plain number and the
// suffixes k/K, m/M, g/G and t/T, optionally followed by "B" or "iB". Unlike
// ParsePPS and ParseBPS the multipliers are binary (1k = 1024), because memory
// is quoted in powers of two: the default capture budget is 1<<30, and a
// decimal "1G" would silently be smaller than that default.
//
//	ParseSize("1073741824") == 1 << 30
//	ParseSize("512M")       == 512 << 20
//	ParseSize("4G")         == 4 << 30
//	ParseSize("4GiB")       == 4 << 30
//	ParseSize("1.5G")       == 3 << 29
//
// There is no "unlimited": a size of zero or the unlimited words are errors,
// because an unbounded load is exactly what a memory budget exists to prevent.
func ParseSize(s string) (uint64, error) {
	t := strings.ToLower(strings.TrimSpace(s))
	if t == "" {
		return 0, errors.New("empty size value")
	}
	if unlimitedWords[t] {
		return 0, fmt.Errorf("%q is not a size; give a byte count like 512M or 4G", s)
	}
	// Strip a trailing unit, longest first so "gib" is consumed before the "g"
	// multiplier is looked for.
	for _, u := range []string{"ib", "b"} {
		if strings.HasSuffix(t, u) {
			t = strings.TrimSpace(strings.TrimSuffix(t, u))
			break
		}
	}
	mult := uint64(1)
	if t != "" {
		switch t[len(t)-1] {
		case 'k':
			mult, t = 1<<10, t[:len(t)-1]
		case 'm':
			mult, t = 1<<20, t[:len(t)-1]
		case 'g':
			mult, t = 1<<30, t[:len(t)-1]
		case 't':
			mult, t = 1<<40, t[:len(t)-1]
		}
	}
	t = strings.TrimSpace(t)
	if t == "" {
		return 0, fmt.Errorf("%q is not a size", s)
	}
	var n uint64
	// Integers exactly; anything with a decimal point via float.
	if !strings.ContainsAny(t, ".eE") {
		v, err := strconv.ParseUint(t, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("%q is not a size", s)
		}
		if v > math.MaxUint64/mult {
			return 0, fmt.Errorf("%q is too large a size", s)
		}
		n = v * mult
	} else {
		f, err := strconv.ParseFloat(t, 64)
		if err != nil {
			return 0, fmt.Errorf("%q is not a size", s)
		}
		if f < 0 {
			return 0, fmt.Errorf("%q is negative", s)
		}
		if prod := f * float64(mult); prod > float64(math.MaxUint64) {
			return 0, fmt.Errorf("%q is too large a size", s)
		}
		n = uint64(f * float64(mult))
	}
	if n == 0 {
		return 0, fmt.Errorf("%q is not a usable size", s)
	}
	return n, nil
}

// FormatSize renders a byte count in the binary units ParseSize accepts.
func FormatSize(n uint64) string {
	v := float64(n)
	switch {
	case v >= 1<<40:
		return trimZeros(strconv.FormatFloat(v/(1<<40), 'f', 2, 64)) + "T"
	case v >= 1<<30:
		return trimZeros(strconv.FormatFloat(v/(1<<30), 'f', 2, 64)) + "G"
	case v >= 1<<20:
		return trimZeros(strconv.FormatFloat(v/(1<<20), 'f', 2, 64)) + "M"
	case v >= 1<<10:
		return trimZeros(strconv.FormatFloat(v/(1<<10), 'f', 2, 64)) + "k"
	default:
		return strconv.FormatUint(n, 10)
	}
}

func formatSI(v float64) string {
	switch {
	case v >= 1e9:
		return trimZeros(strconv.FormatFloat(v/1e9, 'f', 2, 64)) + "G"
	case v >= 1e6:
		return trimZeros(strconv.FormatFloat(v/1e6, 'f', 2, 64)) + "M"
	case v >= 1e3:
		return trimZeros(strconv.FormatFloat(v/1e3, 'f', 2, 64)) + "k"
	default:
		return trimZeros(strconv.FormatFloat(v, 'f', 2, 64))
	}
}

func trimZeros(s string) string {
	if !strings.Contains(s, ".") {
		return s
	}
	s = strings.TrimRight(s, "0")
	return strings.TrimSuffix(s, ".")
}

// ParsePorts parses a comma-separated port list, e.g. "53,5353".
func ParsePorts(s string) ([]uint16, error) {
	var out []uint16
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		n, err := strconv.ParseUint(f, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("%q is not a port number", f)
		}
		out = append(out, uint16(n))
	}
	if len(out) == 0 {
		return nil, errors.New("no ports given")
	}
	return out, nil
}

// PortRange is an inclusive [Min, Max] range of L4 ports (1-65535).
type PortRange struct {
	Min uint16
	Max uint16
}

// PortSet is an ordered list of port ranges parsed from a port specification
// such as "9000", "53,443", or "53,1024-65535".
type PortSet struct {
	Ranges []PortRange
	total  int
}

// ParsePortSet parses a comma-separated list of single ports and inclusive
// min-max ranges, e.g. "53,1024-65535". Port 0 is rejected.
func ParsePortSet(s string) (PortSet, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return PortSet{}, errors.New("empty port specification")
	}
	parts := strings.Split(s, ",")
	ranges := make([]PortRange, 0, len(parts))
	total := 0
	for _, raw := range parts {
		part := strings.TrimSpace(raw)
		if part == "" {
			return PortSet{}, fmt.Errorf("empty entry in port list %q", s)
		}
		if strings.Contains(part, "-") {
			bounds := strings.Split(part, "-")
			if len(bounds) != 2 {
				return PortSet{}, fmt.Errorf("%q is not a valid port range (use min-max)", part)
			}
			lo, err := parsePortNum(bounds[0])
			if err != nil {
				return PortSet{}, fmt.Errorf("%q in port range %q: %w", bounds[0], part, err)
			}
			hi, err := parsePortNum(bounds[1])
			if err != nil {
				return PortSet{}, fmt.Errorf("%q in port range %q: %w", bounds[1], part, err)
			}
			if lo > hi {
				return PortSet{}, fmt.Errorf("port range %d-%d has min > max", lo, hi)
			}
			ranges = append(ranges, PortRange{Min: lo, Max: hi})
			total += int(hi) - int(lo) + 1
		} else {
			p, err := parsePortNum(part)
			if err != nil {
				return PortSet{}, err
			}
			ranges = append(ranges, PortRange{Min: p, Max: p})
			total++
		}
	}
	return PortSet{Ranges: ranges, total: total}, nil
}

func parsePortNum(s string) (uint16, error) {
	s = strings.TrimSpace(s)
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("%q is not a valid port number (1-65535)", s)
	}
	return uint16(n), nil
}

// Count returns the total number of ports represented by the PortSet.
func (ps PortSet) Count() int {
	if ps.total > 0 {
		return ps.total
	}
	total := 0
	for _, r := range ps.Ranges {
		if r.Max >= r.Min {
			total += int(r.Max) - int(r.Min) + 1
		}
	}
	return total
}

// IsSingle reports whether the PortSet contains exactly one port.
func (ps PortSet) IsSingle() bool {
	return ps.Count() == 1
}

// First returns the first port in the PortSet, or 0 if empty.
func (ps PortSet) First() uint16 {
	if len(ps.Ranges) == 0 {
		return 0
	}
	return ps.Ranges[0].Min
}

// At returns the i-th port in the PortSet (modulo Count). Returns 0 if empty.
func (ps PortSet) At(i int) uint16 {
	total := ps.Count()
	if total == 0 {
		return 0
	}
	idx := ((i % total) + total) % total
	for _, r := range ps.Ranges {
		span := int(r.Max) - int(r.Min) + 1
		if idx < span {
			return uint16(int(r.Min) + idx)
		}
		idx -= span
	}
	return ps.Ranges[0].Min
}

// Contains reports whether p is included in any range of the PortSet.
func (ps PortSet) Contains(p uint16) bool {
	for _, r := range ps.Ranges {
		if p >= r.Min && p <= r.Max {
			return true
		}
	}
	return false
}

// String renders the PortSet in canonical comma-separated form.
func (ps PortSet) String() string {
	parts := make([]string, len(ps.Ranges))
	for i, r := range ps.Ranges {
		if r.Min == r.Max {
			parts[i] = strconv.Itoa(int(r.Min))
		} else {
			parts[i] = fmt.Sprintf("%d-%d", r.Min, r.Max)
		}
	}
	return strings.Join(parts, ",")
}

// ParsePacketSize parses a packet size specification: either a single integer
// (e.g. "1400", returning 1400, 0) or an inclusive min-max range (e.g.
// "1030-1428", returning 1030, 1428). A degenerate range like "1400-1400"
// collapses to a fixed size (1400, 0).
func ParsePacketSize(s string) (minSize, maxSize int, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, 0, errors.New("empty packet size")
	}
	if !strings.Contains(s, "-") {
		n, err := strconv.Atoi(s)
		if err != nil {
			return 0, 0, fmt.Errorf("%q is not a packet size", s)
		}
		return n, 0, nil
	}
	parts := strings.Split(s, "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("%q is not a valid packet size range (use min-max)", s)
	}
	lo, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return 0, 0, fmt.Errorf("%q is not a valid packet size range", s)
	}
	hi, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return 0, 0, fmt.Errorf("%q is not a valid packet size range", s)
	}
	if lo > hi {
		return 0, 0, fmt.Errorf("packet size range %d-%d has min > max", lo, hi)
	}
	if lo == hi {
		return lo, 0, nil
	}
	return lo, hi, nil
}

// FormatPacketSize renders a packet size or range as a string.
func FormatPacketSize(minSize, maxSize int) string {
	if maxSize > minSize {
		return fmt.Sprintf("%d-%d", minSize, maxSize)
	}
	return strconv.Itoa(minSize)
}
