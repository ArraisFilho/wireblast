package config

import (
	"net/netip"
	"testing"
)

func TestParsePPS(t *testing.T) {
	tests := []struct {
		in      string
		want    uint64
		wantErr bool
	}{
		{"1000000", 1_000_000, false},
		{"1M", 1_000_000, false},
		{"1m", 1_000_000, false},
		{"14.88M", 14_880_000, false},
		{"100k", 100_000, false},
		{"2G", 2_000_000_000, false},
		{"500", 500, false},
		{"1Mpps", 1_000_000, false},
		{" 1M ", 1_000_000, false},
		{"0", 0, false},
		{"unlimited", 0, false},
		{"line-rate", 0, false},
		{"max", 0, false},
		{"none", 0, false},
		{"", 0, true},
		{"fast", 0, true},
		{"1X", 0, true},
		{"-5", 0, true},
		// Overflow must error, not wrap to a garbage rate: the integer path
		// where n fits uint64 but n*mult does not, and the raw-integer path.
		{"18446744073t", 0, true},         // 1.8e10 * 1e12 > 2^64
		{"99999999999999999999", 0, true}, // 20 digits, exceeds uint64 on its own
		{"1e40", 0, true},                 // float path overflow
	}
	for _, tt := range tests {
		got, err := ParsePPS(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("ParsePPS(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if err == nil && got != tt.want {
			t.Errorf("ParsePPS(%q) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

func TestParseBPS(t *testing.T) {
	tests := []struct {
		in      string
		want    uint64
		wantErr bool
	}{
		{"1000000000", 1e9, false},
		{"1G", 1e9, false},
		{"10G", 1e10, false},
		{"2.5Gbps", 2.5e9, false},
		{"100Mbit/s", 1e8, false},
		{"100Mbits", 1e8, false},
		{"1Tbps", 1e12, false},
		{"512k", 512_000, false},
		{"unlimited", 0, false},
		{"", 0, true},
		{"lots", 0, true},
	}
	for _, tt := range tests {
		got, err := ParseBPS(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("ParseBPS(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if err == nil && got != tt.want {
			t.Errorf("ParseBPS(%q) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

func TestParseSize(t *testing.T) {
	tests := []struct {
		in      string
		want    uint64
		wantErr bool
	}{
		{"1073741824", 1 << 30, false},
		{"512M", 512 << 20, false},
		{"512m", 512 << 20, false},
		{"4G", 4 << 30, false},
		{"4g", 4 << 30, false},
		{"4GB", 4 << 30, false},
		{"4GiB", 4 << 30, false},
		{"4096MB", 4096 << 20, false},
		{"1.5G", 3 << 29, false},
		{"2T", 2 << 40, false},
		{"64k", 64 << 10, false},
		{" 4G ", 4 << 30, false},
		{"100", 100, false},
		// Sizes have no "unlimited": a budget of nothing is not a budget.
		{"0", 0, true},
		{"unlimited", 0, true},
		{"max", 0, true},
		{"", 0, true},
		{"-1G", 0, true},
		{"xyz", 0, true},
		{"1X", 0, true},
		{"99999999999999999999", 0, true}, // exceeds uint64 on its own
		{"18446744073t", 0, true},         // fits uint64 until the multiplier
		{"1e40", 0, true},                 // float path overflow
	}
	for _, tt := range tests {
		got, err := ParseSize(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("ParseSize(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if err == nil && got != tt.want {
			t.Errorf("ParseSize(%q) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

func TestFormatSize(t *testing.T) {
	tests := []struct {
		in   uint64
		want string
	}{
		{1 << 30, "1G"},
		{512 << 20, "512M"},
		{4 << 30, "4G"},
		{3 << 29, "1.5G"},
		{2 << 40, "2T"},
		{64 << 10, "64k"},
		{100, "100"},
	}
	for _, tt := range tests {
		if got := FormatSize(tt.in); got != tt.want {
			t.Errorf("FormatSize(%d) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestFormatRates(t *testing.T) {
	tests := []struct {
		pps  uint64
		want string
	}{
		{0, "unlimited"},
		{500, "500pps"},
		{100_000, "100kpps"},
		{1_000_000, "1Mpps"},
		{14_880_000, "14.88Mpps"},
		{2_000_000_000, "2Gpps"},
	}
	for _, tt := range tests {
		if got := FormatPPS(tt.pps); got != tt.want {
			t.Errorf("FormatPPS(%d) = %q, want %q", tt.pps, got, tt.want)
		}
	}
	if got := FormatBPS(10e9); got != "10Gbps" {
		t.Errorf("FormatBPS(10e9) = %q, want 10Gbps", got)
	}
	if got := FormatBPS(0); got != "unlimited" {
		t.Errorf("FormatBPS(0) = %q, want unlimited", got)
	}
}

func TestParseDst(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"192.0.2.10", "192.0.2.10/32", false},
		{"10.0.0.0/24", "10.0.0.0/24", false},
		{"10.0.0.5/24", "10.0.0.0/24", false}, // masked
		{"10.0.0.1/32", "10.0.0.1/32", false},
		{"2001:db8::1", "2001:db8::1/128", false},
		{"2001:db8::/32", "2001:db8::/32", false},
		{"2001:db8::5/64", "2001:db8::/64", false}, // masked
		{"2603:c021:c00f:f801:0:1eda:1e8c:c60/64", "2603:c021:c00f:f801::/64", false},
		{"", "", true},
		{"nope", "", true},
		{"10.0.0.0/33", "", true},
		// A v4-mapped v6 address collapses to plain v4, so a prefix length past
		// /32 is nonsense and must be rejected, not silently turned into the zero
		// prefix (which used to slip past validation as "addresses must be set").
		{"::ffff:10.0.0.0", "10.0.0.0/32", false},
		{"::ffff:10.0.0.0/24", "10.0.0.0/24", false},
		{"::ffff:10.0.0.0/104", "", true},
		{"::ffff:1.2.3.4/120", "", true},
	}
	for _, tt := range tests {
		got, err := ParseDst(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("ParseDst(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if err == nil && got != netip.MustParsePrefix(tt.want) {
			t.Errorf("ParseDst(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestParseMAC(t *testing.T) {
	if _, err := ParseMAC("3c:ec:ef:b4:c2:dc"); err != nil {
		t.Errorf("valid MAC rejected: %v", err)
	}
	if _, err := ParseMAC(" 3c-ec-ef-b4-c2-dc "); err != nil {
		t.Errorf("dashed MAC rejected: %v", err)
	}
	if _, err := ParseMAC("01:02:03:04:05:06:07:08"); err == nil {
		t.Error("8-byte address should be rejected as non-Ethernet")
	}
	if _, err := ParseMAC("garbage"); err == nil {
		t.Error("garbage MAC should be rejected")
	}
}

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("53, 5353,80")
	if err != nil {
		t.Fatalf("ParsePorts: %v", err)
	}
	want := []uint16{53, 5353, 80}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	for _, bad := range []string{"", "0", "70000", "http"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("ParsePorts(%q) should fail", bad)
		}
	}
}

func TestParsePortSet(t *testing.T) {
	ps, err := ParsePortSet("53,1024-65535")
	if err != nil {
		t.Fatalf("ParsePortSet: %v", err)
	}
	if got, want := ps.Count(), 1+(65535-1024+1); got != want {
		t.Errorf("Count() = %d, want %d", got, want)
	}
	if ps.IsSingle() {
		t.Error("IsSingle() should be false for multi-port range")
	}
	if ps.First() != 53 {
		t.Errorf("First() = %d, want 53", ps.First())
	}
	if ps.At(0) != 53 || ps.At(1) != 1024 || ps.At(2) != 1025 || ps.At(ps.Count()-1) != 65535 {
		t.Errorf("unexpected At() values: [0]=%d [1]=%d [2]=%d [last]=%d",
			ps.At(0), ps.At(1), ps.At(2), ps.At(ps.Count()-1))
	}
	// Wraps modulo Count and tolerates negative indices.
	if ps.At(ps.Count()) != 53 || ps.At(-1) != 65535 {
		t.Errorf("wraparound failed: At(Count)=%d At(-1)=%d", ps.At(ps.Count()), ps.At(-1))
	}
	if !ps.Contains(53) || !ps.Contains(1024) || !ps.Contains(65535) || ps.Contains(80) || ps.Contains(1023) {
		t.Error("Contains() returned unexpected result")
	}
	if got := ps.String(); got != "53,1024-65535" {
		t.Errorf("String() = %q, want 53,1024-65535", got)
	}

	// Single port and degenerate range.
	single, err := ParsePortSet(" 9000 ")
	if err != nil || !single.IsSingle() || single.First() != 9000 || single.Count() != 1 {
		t.Fatalf("single port parse failed: %+v, err=%v", single, err)
	}
	degen, err := ParsePortSet("443-443")
	if err != nil || !degen.IsSingle() || degen.First() != 443 {
		t.Fatalf("degenerate range failed: %+v, err=%v", degen, err)
	}

	// Invalid specifications.
	for _, bad := range []string{"", "0", "0-100", "65536", "1000-500", "53,", ",53", "10-20-30", "abc", "53,abc"} {
		if _, err := ParsePortSet(bad); err == nil {
			t.Errorf("ParsePortSet(%q) should fail", bad)
		}
	}
}

func TestParsePacketSize(t *testing.T) {
	tests := []struct {
		in      string
		wantMin int
		wantMax int
		wantErr bool
	}{
		{"1400", 1400, 0, false},
		{" 64 ", 64, 0, false},
		{"1030-1428", 1030, 1428, false},
		{" 1030 - 1428 ", 1030, 1428, false},
		{"1400-1400", 1400, 0, false},
		{"", 0, 0, true},
		{"1428-1030", 0, 0, true},
		{"100-200-300", 0, 0, true},
		{"abc", 0, 0, true},
		{"100-abc", 0, 0, true},
	}
	for _, tt := range tests {
		lo, hi, err := ParsePacketSize(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("ParsePacketSize(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if err == nil && (lo != tt.wantMin || hi != tt.wantMax) {
			t.Errorf("ParsePacketSize(%q) = (%d, %d), want (%d, %d)", tt.in, lo, hi, tt.wantMin, tt.wantMax)
		}
	}
	if got := FormatPacketSize(1400, 0); got != "1400" {
		t.Errorf("FormatPacketSize(1400, 0) = %q, want 1400", got)
	}
	if got := FormatPacketSize(1030, 1428); got != "1030-1428" {
		t.Errorf("FormatPacketSize(1030, 1428) = %q, want 1030-1428", got)
	}
}
