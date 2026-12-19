package main

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// realClientHello captures the ClientHello Go's TLS stack sends for sni.
func realClientHello(t *testing.T, sni string) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	go func() {
		_ = tls.Client(c1, &tls.Config{ServerName: sni, InsecureSkipVerify: true}).Handshake()
	}()
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	hdr := make([]byte, 5)
	if _, err := c2.Read(hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, binary.BigEndian.Uint16(hdr[3:5]))
	for n := 0; n < len(body); {
		m, err := c2.Read(body[n:])
		if err != nil {
			t.Fatal(err)
		}
		n += m
	}
	c2.Close()
	c1.Close()
	return append(hdr, body...)
}

func TestParseClientHello(t *testing.T) {
	hello := realClientHello(t, "Example.COM")
	info, err := parseClientHello(hello)
	if err != nil || info.SNI != "example.com" {
		t.Fatalf("got %+v, %v", info, err)
	}
	// Split across TCP segments: first part is incomplete.
	if _, err := parseClientHello(hello[:40]); err != errIncomplete {
		t.Fatalf("want errIncomplete, got %v", err)
	}
	// Split across two TLS records.
	hs := hello[5:]
	rec := func(b []byte) []byte {
		return append([]byte{0x16, 0x03, 0x01, byte(len(b) >> 8), byte(len(b))}, b...)
	}
	two := append(rec(hs[:50]), rec(hs[50:])...)
	if info, err := parseClientHello(two); err != nil || info.SNI != "example.com" {
		t.Fatalf("multi-record: %+v, %v", info, err)
	}
	if _, err := parseClientHello([]byte("GET / HTTP/1.1\r\n")); err != errNotTLS {
		t.Fatalf("want errNotTLS, got %v", err)
	}
}

func TestParseHTTPHost(t *testing.T) {
	h, ok := parseHTTPHost([]byte("GET /x HTTP/1.1\r\nUser-Agent: a\r\nHost: Neverssl.com:8080\r\n\r\n"))
	if !ok || h != "neverssl.com" {
		t.Fatalf("got %q %v", h, ok)
	}
	if _, ok := parseHTTPHost([]byte{0x16, 0x03, 0x01}); ok {
		t.Fatal("TLS detected as HTTP")
	}
}

func buildPacket(t *testing.T, src, dst string, proto uint8, sport, dport uint16, payload []byte) []byte {
	t.Helper()
	var l4 []byte
	if proto == protoTCP {
		l4 = make([]byte, 20)
		l4[12] = 5 << 4
		l4[13] = 0x18
	} else {
		l4 = make([]byte, 8)
	}
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	l4 = append(l4, payload...)
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	if s.Is4() {
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(l4)))
		ip[9] = proto
		copy(ip[12:16], s.AsSlice())
		copy(ip[16:20], d.AsSlice())
		return append(ip, l4...)
	}
	ip := make([]byte, 40)
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(l4)))
	ip[6] = proto
	copy(ip[8:24], s.AsSlice())
	copy(ip[24:40], d.AsSlice())
	return append(ip, l4...)
}

func TestParsePacket(t *testing.T) {
	for _, tc := range []struct{ src, dst string }{{"100.64.1.2", "93.184.216.34"}, {"fd7a:115c:a1e0::5", "2606:4700::1"}} {
		p, err := parsePacket(buildPacket(t, tc.src, tc.dst, protoTCP, 40000, 443, []byte("hi")))
		if err != nil || p.Proto != protoTCP || p.DstPort != 443 || p.SrcPort != 40000 || string(p.Payload) != "hi" || p.Src.String() != tc.src {
			t.Fatalf("%s: %+v %v", tc.src, p, err)
		}
	}
}

func dnsResponse(t *testing.T, name string, ip [4]byte, rcode dnsmessage.RCode) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true, RCode: rcode})
	n := dnsmessage.MustNewName(name)
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	_ = b.StartAnswers()
	if rcode == dnsmessage.RCodeSuccess {
		_ = b.AResource(dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: ip})
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestParseDNS(t *testing.T) {
	info, err := parseDNS(dnsResponse(t, "Tracker.Example.net.", [4]byte{1, 2, 3, 4}, dnsmessage.RCodeSuccess))
	if err != nil || !info.Response || info.Question != "tracker.example.net" || len(info.Answers) != 1 || info.Answers[0].IP.String() != "1.2.3.4" {
		t.Fatalf("%+v %v", info, err)
	}
	info, _ = parseDNS(dnsResponse(t, "nope.invalid.", [4]byte{}, dnsmessage.RCodeNameError))
	if !info.NX {
		t.Fatal("NX not detected")
	}
}

func testState(t *testing.T) (*State, Machine) {
	t.Helper()
	s, err := LoadState(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.AddMachine(Peer{ID: "n1", Name: "laptop", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.2")}})
	if err != nil {
		t.Fatal(err)
	}
	return s, m
}

func TestDecide(t *testing.T) {
	s, m := testState(t)
	f := FlowFacts{Dst: netip.MustParseAddr("142.250.1.1"), Proto: protoTCP, DPort: 443, Host: "ads.doubleclick.net"}

	if d := s.Decide(m, f); d.Block {
		t.Fatal("observe mode must not block")
	}
	if _, err := s.AddRules([]Rule{{Scope: ScopeGlobal, Action: "block", Type: "domain", Value: "*.doubleclick.net"}}); err != nil {
		t.Fatal(err)
	}
	m.Mode = ModeBlocklist
	if d := s.Decide(m, f); !d.Block || d.RuleID == "" {
		t.Fatalf("global domain block: %+v", d)
	}
	// Machine allow beats global block.
	if _, err := s.AddRules([]Rule{{Scope: m.ID, Action: "allow", Type: "domain", Value: "doubleclick.net"}}); err != nil {
		t.Fatal(err)
	}
	if d := s.Decide(m, f); d.Block {
		t.Fatalf("machine allow should win: %+v", d)
	}
	// Allowlist: unknown destinations are blocked by default.
	m.Mode = ModeAllowlist
	other := FlowFacts{Dst: netip.MustParseAddr("1.2.3.4"), Proto: protoTCP, DPort: 443, Host: "example.org"}
	if d := s.Decide(m, other); !d.Block || !d.Default {
		t.Fatalf("allowlist default: %+v", d)
	}
	// Domain rules also match names learned from DNS.
	if _, err := s.AddRules([]Rule{{Scope: m.ID, Action: "allow", Type: "domain", Value: "example.org"}}); err != nil {
		t.Fatal(err)
	}
	other.Host, other.Names = "", []string{"cdn.example.org"}
	if d := s.Decide(m, other); d.Block {
		t.Fatalf("DNS name allow: %+v", d)
	}
	// Port and CIDR rules.
	if _, err := s.AddRules([]Rule{
		{Scope: m.ID, Action: "block", Type: "port", Value: "6881-6889/tcp"},
		{Scope: m.ID, Action: "allow", Type: "cidr", Value: "10.0.0.0/8"},
	}); err != nil {
		t.Fatal(err)
	}
	if d := s.Decide(m, FlowFacts{Dst: netip.MustParseAddr("10.1.2.3"), Proto: protoTCP, DPort: 6885}); !d.Block {
		t.Fatal("port block must win over cidr allow in the same scope")
	}
	if d := s.Decide(m, FlowFacts{Dst: netip.MustParseAddr("10.1.2.3"), Proto: protoUDP, DPort: 6885}); d.Block {
		t.Fatal("tcp-only port rule matched udp")
	}
	// Toggles apply in every mode.
	m.Mode, m.BlockQUIC, m.BlockEncDNS = ModeObserve, true, true
	if d := s.Decide(m, FlowFacts{Dst: netip.MustParseAddr("1.2.3.4"), Proto: protoUDP, DPort: 443}); !d.Block {
		t.Fatal("QUIC toggle")
	}
	if d := s.Decide(m, FlowFacts{Dst: netip.MustParseAddr("1.1.1.1"), Proto: protoTCP, DPort: 443}); !d.Block {
		t.Fatal("DoH toggle")
	}
}

func TestRuleValidation(t *testing.T) {
	for _, r := range []Rule{
		{Action: "block", Type: "domain", Value: "bad domain"},
		{Action: "block", Type: "ip", Value: "1.2.3"},
		{Action: "block", Type: "port", Value: "70000"},
		{Action: "block", Type: "port", Value: "443/sctp"},
		{Action: "nope", Type: "ip", Value: "1.2.3.4"},
	} {
		if err := r.normalize(); err == nil {
			t.Errorf("%+v should be invalid", r)
		}
	}
}

func TestStatePersistence(t *testing.T) {
	dir := t.TempDir()
	s, _ := LoadState(dir)
	m, _ := s.AddMachine(Peer{ID: "n1", Name: "phone", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.9")}})
	mode := ModeAllowlist
	_, _ = s.PatchMachine(m.ID, MachinePatch{Mode: &mode})
	_, _ = s.AddRules([]Rule{{Scope: m.ID, Action: "allow", Type: "cidr", Value: "192.168.1.7/24"}})

	s2, err := LoadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s2.MachineByIP(netip.MustParseAddr("100.64.0.9"))
	if !ok || got.Mode != ModeAllowlist {
		t.Fatalf("machine not restored: %+v", got)
	}
	r := s2.Rules(m.ID)
	if len(r) != 1 || r[0].Value != "192.168.1.0/24" || !r[0].matches(FlowFacts{Dst: netip.MustParseAddr("192.168.1.200")}) {
		t.Fatalf("rule not restored: %+v", r)
	}
}

func TestStatsAndFindings(t *testing.T) {
	st := NewStore(1000)
	base := time.Now().Add(-10 * time.Minute)
	src := netip.MustParseAddr("100.64.0.2")
	mk := func(i int, dst string, proto uint8, port uint16, host, srcName string, at time.Time) *Flow {
		st.mu.Lock()
		defer st.mu.Unlock()
		f, _ := st.upsert(FlowKey{Proto: proto, Src: netip.AddrPortFrom(src, uint16(30000+i)), Dst: netip.AddrPortFrom(netip.MustParseAddr(dst), port)}, "m", at)
		f.Host, f.HostSource, f.State, f.Start = host, srcName, StateClosed, at
		return f
	}
	// Beacon every 30 s.
	for i := 0; i < 10; i++ {
		mk(i, "203.0.113.5", protoTCP, 443, "telemetry.vendor.com", "sni", base.Add(time.Duration(i)*30*time.Second))
	}
	mk(20, "198.51.100.1", protoTCP, 80, "neverssl.com", "http", base)
	mk(21, "198.51.100.2", protoTCP, 4444, "", "", base)
	mk(22, "1.1.1.1", protoTCP, 443, "cloudflare-dns.com", "sni", base)
	mk(23, "142.250.1.1", protoUDP, 443, "", "", base)
	big := mk(24, "192.0.2.10", protoTCP, 443, "upload.backup.io", "sni", base)
	st.mu.Lock()
	st.setCounters(big, 50<<20, 1<<20, 1, 1, base)
	st.mu.Unlock()

	s := st.Stats("m", time.Now())
	if s.KPIs.Connections != 15 || s.TopDomains[0].Name != "vendor.com" || s.TopDomains[0].Conns != 10 {
		t.Fatalf("kpis/top: %+v %+v", s.KPIs, s.TopDomains[:1])
	}
	ids := map[string]bool{}
	for _, f := range s.Findings {
		ids[f.ID] = true
	}
	for _, want := range []string{"beaconing", "http", "rawip", "ports", "encdns", "quic", "upload"} {
		if !ids[want] {
			t.Errorf("missing finding %q (got %v)", want, ids)
		}
	}
	if len(s.Timeline.Points) == 0 || len(s.Timeline.Points) > maxPoints+1 {
		t.Fatalf("timeline points: %d", len(s.Timeline.Points))
	}
	var conns int
	for _, p := range s.Timeline.Points {
		conns += p.Conns
	}
	if conns != 15 {
		t.Fatalf("timeline conns = %d", conns)
	}
	if d := st.Destinations("m"); len(d) != 6 {
		t.Fatalf("destinations: %d", len(d))
	}
}

func TestParseNameservers(t *testing.T) {
	conf := "# comment\nnameserver 127.0.0.11\nsearch local\nnameserver 9.9.9.9\n\n"
	got := parseNameservers([]byte(conf))
	if len(got) != 2 || got[0] != "127.0.0.11" || got[1] != "9.9.9.9" {
		t.Fatalf("got %v", got)
	}
	if got := parseNameservers([]byte("nameserver 127.0.0.1\n")); len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}

func TestResolveUpstreams(t *testing.T) {
	// Explicit list wins and gets port 53 appended.
	if got := resolveUpstreams([]string{"9.9.9.9"}, []byte("nameserver 127.0.0.11\n")); len(got) != 1 || got[0] != "9.9.9.9:53" {
		t.Fatalf("explicit: %v", got)
	}
	if got := resolveUpstreams([]string{"9.9.9.9:5300"}, nil); len(got) != 1 || got[0] != "9.9.9.9:5300" {
		t.Fatalf("explicit with port: %v", got)
	}
	// Fallback: resolv.conf nameservers, loopback skipped.
	if got := resolveUpstreams(nil, []byte("nameserver 127.0.0.11\nsearch local\n")); len(got) != 1 || got[0] != "127.0.0.11:53" {
		t.Fatalf("resolv.conf: %v", got)
	}
	// Loopback-only resolv.conf falls through to the public fallback.
	if got := resolveUpstreams(nil, []byte("nameserver 127.0.0.1\n")); len(got) != 2 || got[0] != "1.1.1.1:53" {
		t.Fatalf("loopback only: %v", got)
	}
	// Public fallback when nothing else is available.
	if got := resolveUpstreams(nil, nil); len(got) != 2 || got[0] != "1.1.1.1:53" || got[1] != "9.9.9.9:53" {
		t.Fatalf("fallback: %v", got)
	}
}

func TestDNSRelayRotation(t *testing.T) {
	r := &DNSRelay{upstreams: []string{"a:53", "b:53"}}
	if r.upstream() != "a:53" {
		t.Fatalf("first upstream: %s", r.upstream())
	}
	r.fail() // next=1
	if r.upstream() != "b:53" {
		t.Fatalf("after fail: %s", r.upstream())
	}
	r.fail() // next=2, wraps back to the first upstream
	if r.upstream() != "a:53" {
		t.Fatalf("wrap-around: %s", r.upstream())
	}
	r.fail() // next=3
	if r.upstream() != "b:53" {
		t.Fatalf("wrap-around again: %s", r.upstream())
	}
}

func TestDNSLearn(t *testing.T) {
	c := NewDNSCache()
	r := &DNSRelay{cache: c}
	r.learn(dnsResponse(t, "Tracker.Example.net.", [4]byte{1, 2, 3, 4}, dnsmessage.RCodeSuccess))
	names := c.Lookup("", netip.MustParseAddr("1.2.3.4"))
	if len(names) != 1 || names[0] != "tracker.example.net" {
		t.Fatalf("learned names: %v", names)
	}
	// NX responses must not add entries.
	r.learn(dnsResponse(t, "nope.invalid.", [4]byte{}, dnsmessage.RCodeNameError))
	if names := c.Lookup("", netip.MustParseAddr("5.6.7.8")); len(names) != 0 {
		t.Fatalf("NX learned: %v", names)
	}
	// Malformed input is a no-op.
	r.learn([]byte("garbage"))
}

func TestNftRulesetSyntax(t *testing.T) {
	rs := nftRuleset("tailscale0", 0)
	for _, want := range []string{"queue num 0 bypass", "ct mark 1297022977 goto reject_conn", "@kill4"} {
		if !strings.Contains(rs, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
}
