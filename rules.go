package main

import (
	"net/netip"
	"strings"
)

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

// FlowFacts is what is known about a connection when a decision is made.
type FlowFacts struct {
	Dst   netip.Addr
	Proto uint8
	DPort uint16
	Host  string   // SNI / HTTP Host / DNS query name, if seen
	Names []string // names the DNS cache maps Dst to
}

type Decision struct {
	Block   bool
	Default bool // decision comes from the mode default, not from a rule or toggle
	Reason  string
	RuleID  string
}

// Well-known encrypted DNS endpoints. Blocking them pushes clients back to
// plain DNS, which keeps domain names visible.
var dohHosts = []string{
	"dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
	"chrome.cloudflare-dns.com", "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com",
	"dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net",
	"doh.opendns.com", "dns.nextdns.io", "doh.cleanbrowsing.org", "dns.adguard-dns.com",
	"dns.adguard.com", "doh.mullvad.net", "dns.mullvad.net", "base.dns.mullvad.net",
	"doh.dns.sb", "dns.controld.com", "freedns.controld.com", "doh.libredns.gr",
}

var dohIPs = func() map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	for _, s := range []string{
		"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
		"208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
		"45.90.28.0", "45.90.30.0", "194.242.2.2", "76.76.2.0", "185.228.168.168",
		"2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888",
		"2001:4860:4860::8844", "2620:fe::fe", "2620:fe::9",
	} {
		m[netip.MustParseAddr(s)] = true
	}
	return m
}()

func isDoHHost(h string) bool {
	for _, d := range dohHosts {
		if domainMatch(h, d) {
			return true
		}
	}
	return false
}

// isEncryptedDNS reports whether a flow looks like DoT or DoH.
func isEncryptedDNS(f FlowFacts) bool {
	if f.DPort == 853 {
		return true
	}
	if f.DPort != 443 {
		return false
	}
	if dohIPs[f.Dst.Unmap()] {
		return true
	}
	if f.Host != "" && isDoHHost(f.Host) {
		return true
	}
	return false
}

// domainMatch reports whether host equals domain or is a subdomain of it.
func domainMatch(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func (r *Rule) matches(f FlowFacts) bool {
	switch r.Type {
	case "domain":
		if f.Host != "" {
			return domainMatch(f.Host, r.Value)
		}
		for _, n := range f.Names {
			if domainMatch(n, r.Value) {
				return true
			}
		}
		return false
	case "ip", "cidr":
		return f.Dst.IsValid() && r.prefix.Contains(f.Dst.Unmap())
	case "port":
		if r.proto != 0 && r.proto != f.Proto {
			return false
		}
		return f.DPort >= r.portLo && f.DPort <= r.portHi
	}
	return false
}

// Decide applies, in order: the per-machine QUIC / encrypted-DNS toggles
// (all modes), then machine rules, then global rules (blocklist/allowlist
// modes only; inside a scope a block rule beats an allow rule), then the
// mode's default.
func (s *State) Decide(m Machine, f FlowFacts) Decision {
	if m.BlockQUIC && f.Proto == protoUDP && f.DPort == 443 {
		return Decision{Block: true, Reason: "QUIC blocked"}
	}
	if m.BlockEncDNS && isEncryptedDNS(f) {
		return Decision{Block: true, Reason: "encrypted DNS blocked"}
	}
	if m.Mode == ModeObserve {
		return Decision{}
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, scope := range []string{m.ID, ScopeGlobal} {
		var allow *Rule
		for _, r := range s.rules {
			if r.Scope != scope || !r.matches(f) {
				continue
			}
			if r.Action == "block" {
				return Decision{Block: true, Reason: "rule: block " + r.Type + " " + r.Value, RuleID: r.ID}
			}
			if allow == nil {
				allow = r
			}
		}
		if allow != nil {
			return Decision{Reason: "rule: allow " + allow.Type + " " + allow.Value, RuleID: allow.ID}
		}
	}
	if m.Mode == ModeAllowlist {
		return Decision{Block: true, Default: true, Reason: "not in allowlist"}
	}
	return Decision{}
}

// Hit increments the hit counter of a rule (once per connection decision).
func (s *State) Hit(ruleID string) {
	if ruleID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rules {
		if r.ID == ruleID {
			r.Hits++
			return
		}
	}
}
