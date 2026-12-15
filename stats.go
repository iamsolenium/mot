package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

type KPIs struct {
	Connections  int       `json:"connections"`
	Active       int       `json:"active"`
	Blocked      int       `json:"blocked"`
	Domains      int       `json:"domains"`
	IPs          int       `json:"ips"`
	BytesIn      uint64    `json:"bytesIn"`
	BytesOut     uint64    `json:"bytesOut"`
	DNSQueries   int       `json:"dnsQueries"`
	DNSFailed    int       `json:"dnsFailed"`
	Since        time.Time `json:"since"`
	LastActivity time.Time `json:"lastActivity,omitzero"`
}

type Timeline struct {
	Step   int      `json:"step"` // seconds per point
	Points []Bucket `json:"points"`
}

type Ranked struct {
	Name    string `json:"name"`
	Conns   int    `json:"conns"`
	Blocked int    `json:"blocked"`
	Bytes   uint64 `json:"bytes"`
	Hosts   int    `json:"hosts,omitempty"`
}

type Finding struct {
	ID       string   `json:"id"`
	Severity string   `json:"severity"` // info | warning | serious
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Count    int      `json:"count"`
	Examples []string `json:"examples,omitempty"`
	Action   string   `json:"action,omitempty"` // UI hint: "blockQuic" | "blockEncDns"
}

type Stats struct {
	KPIs       KPIs      `json:"kpis"`
	Timeline   Timeline  `json:"timeline"`
	TopDomains []Ranked  `json:"topDomains"`
	Services   []Ranked  `json:"services"`
	Findings   []Finding `json:"findings"`
}

// Destination aggregates all connections to one hostname (or bare IP).
type Destination struct {
	Host      string    `json:"host"`
	Domain    string    `json:"domain"`
	Named     bool      `json:"named"`
	Source    string    `json:"source,omitempty"`
	IPs       []string  `json:"ips"`
	Ports     []string  `json:"ports"`
	Conns     int       `json:"conns"`
	Active    int       `json:"active"`
	Blocked   int       `json:"blocked"`
	BytesIn   uint64    `json:"bytesIn"`
	BytesOut  uint64    `json:"bytesOut"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
}

func registrable(host string) string {
	if host == "" {
		return ""
	}
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}

func flowTarget(f *Flow) string {
	if f.Host != "" {
		return f.Host
	}
	return f.DstIP
}

func isLive(f *Flow) bool { return f.State == StateActive || f.State == StatePending }

func (s *Store) Destinations(machineID string) []Destination {
	flows := s.Flows(machineID)
	by := map[string]*Destination{}
	ipSet := map[string]map[string]bool{}
	portSet := map[string]map[string]bool{}
	for i := len(flows) - 1; i >= 0; i-- { // oldest first
		f := &flows[i]
		t := flowTarget(f)
		d := by[t]
		if d == nil {
			d = &Destination{Host: t, Domain: registrable(f.Host), Named: f.Host != "", Source: f.HostSource, FirstSeen: f.Start}
			by[t] = d
			ipSet[t], portSet[t] = map[string]bool{}, map[string]bool{}
		}
		if f.HostSource == "sni" || f.HostSource == "http" {
			d.Source = f.HostSource
		}
		d.Conns++
		if isLive(f) {
			d.Active++
		}
		if f.State == StateBlocked {
			d.Blocked++
		}
		d.BytesIn += f.BytesIn
		d.BytesOut += f.BytesOut
		if f.LastSeen.After(d.LastSeen) {
			d.LastSeen = f.LastSeen
		}
		ipSet[t][f.DstIP] = true
		portSet[t][fmt.Sprintf("%d/%s", f.DstPort, f.Proto)] = true
	}
	out := make([]Destination, 0, len(by))
	for t, d := range by {
		d.IPs = sortedKeys(ipSet[t], 8)
		d.Ports = sortedKeys(portSet[t], 8)
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

func sortedKeys(m map[string]bool, limit int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > limit {
		out = append(out[:limit], fmt.Sprintf("+%d", len(m)-limit))
	}
	return out
}

func (s *Store) Stats(machineID string, now time.Time) Stats {
	flows := s.Flows(machineID)
	var st Stats

	s.mu.Lock()
	if d := s.data[machineID]; d != nil {
		st.KPIs.Since, st.KPIs.LastActivity = d.since, d.lastActivity
		st.KPIs.DNSQueries, st.KPIs.DNSFailed = d.dnsQueries, d.dnsNX
	} else {
		st.KPIs.Since = now
	}
	s.mu.Unlock()

	domains := map[string]*Ranked{}
	domainHosts := map[string]map[string]bool{}
	svc := map[string]*Ranked{}
	ips := map[string]bool{}
	for i := range flows {
		f := &flows[i]
		k := &st.KPIs
		k.Connections++
		k.BytesIn += f.BytesIn
		k.BytesOut += f.BytesOut
		if isLive(f) {
			k.Active++
		}
		blocked := 0
		if f.State == StateBlocked {
			k.Blocked++
			blocked = 1
		}
		ips[f.DstIP] = true
		bytes := f.BytesIn + f.BytesOut

		dn := registrable(f.Host)
		if dn == "" {
			dn = f.DstIP
		}
		r := domains[dn]
		if r == nil {
			r = &Ranked{Name: dn}
			domains[dn] = r
			domainHosts[dn] = map[string]bool{}
		}
		r.Conns++
		r.Blocked += blocked
		r.Bytes += bytes
		domainHosts[dn][flowTarget(f)] = true

		sn := f.Service
		if sn == "" {
			sn = fmt.Sprintf("%d/%s", f.DstPort, f.Proto)
		}
		v := svc[sn]
		if v == nil {
			v = &Ranked{Name: sn}
			svc[sn] = v
		}
		v.Conns++
		v.Blocked += blocked
		v.Bytes += bytes
	}
	named := 0
	for dn, r := range domains {
		r.Hosts = len(domainHosts[dn])
		if !looksLikeIP(dn) {
			named++
		}
	}
	st.KPIs.Domains = named
	st.KPIs.IPs = len(ips)
	st.TopDomains = topRanked(domains, 10, "")
	st.Services = topRanked(svc, 8, "Other")
	st.Timeline = s.timeline(machineID, st.KPIs.Since, now)
	st.Findings = findings(flows, st.KPIs, now)
	return st
}

func looksLikeIP(s string) bool {
	return strings.Count(s, ".") == 3 && strings.Trim(s, "0123456789.") == "" || strings.Contains(s, ":")
}

func topRanked(m map[string]*Ranked, n int, other string) []Ranked {
	all := make([]Ranked, 0, len(m))
	for _, r := range m {
		all = append(all, *r)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Conns != all[j].Conns {
			return all[i].Conns > all[j].Conns
		}
		return all[i].Name < all[j].Name
	})
	if len(all) <= n {
		return all
	}
	top := all[:n]
	if other == "" {
		return top
	}
	rest := Ranked{Name: other}
	for _, r := range all[n-1:] {
		rest.Conns += r.Conns
		rest.Blocked += r.Blocked
		rest.Bytes += r.Bytes
	}
	return append(all[:n-1], rest)
}

var timelineSteps = []int{5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600}

const maxPoints = 120

func (s *Store) timeline(machineID string, since, now time.Time) Timeline {
	buckets := s.sortedBuckets(machineID)
	start := since.Unix()
	if len(buckets) > 0 && buckets[0].T < start {
		start = buckets[0].T
	}
	end := now.Unix()
	if end-start > 24*3600 {
		start = end - 24*3600
	}
	// Show at least 5 minutes so a fresh session isn't one fat bar.
	if end-start < 300 {
		start = end - 300
	}
	step := timelineSteps[len(timelineSteps)-1]
	for _, st := range timelineSteps {
		if (end-start)/int64(st) <= maxPoints {
			step = st
			break
		}
	}
	first := start / int64(step) * int64(step)
	n := int((end-first)/int64(step)) + 1
	pts := make([]Bucket, n)
	for i := range pts {
		pts[i].T = first + int64(i*step)
	}
	for _, b := range buckets {
		i := int((b.T - first) / int64(step))
		if i < 0 || i >= n {
			continue
		}
		pts[i].Conns += b.Conns
		pts[i].Blocked += b.Blocked
		pts[i].In += b.In
		pts[i].Out += b.Out
	}
	return Timeline{Step: step, Points: pts}
}

// findings derives things worth a closer look from the connection log.
func findings(flows []Flow, k KPIs, now time.Time) []Finding {
	var out []Finding
	type agg struct {
		n   int
		ex  map[string]bool
		sum uint64
	}
	newAgg := func() *agg { return &agg{ex: map[string]bool{}} }
	httpA, rawA, encA, quicA, echA, portA, tunA, longA := newAgg(), newAgg(), newAgg(), newAgg(), newAgg(), newAgg(), newAgg(), newAgg()
	reasons := map[string]int{}
	starts := map[string][]time.Time{}
	upload := map[string]*[2]uint64{}

	for i := range flows {
		f := &flows[i]
		t := flowTarget(f)
		if f.State == StateBlocked {
			reasons[f.Reason]++
			continue
		}
		facts := f.facts(nil)
		switch {
		case f.HostSource == "http" || (f.proto == protoTCP && f.DstPort == 80):
			httpA.n++
			httpA.ex[t] = true
		}
		if f.Host == "" && f.proto != protoICMP && f.proto != protoICMPv6 && f.DstPort != 53 && f.DstPort != 123 {
			rawA.n++
			rawA.ex[fmt.Sprintf("%s:%d/%s", f.DstIP, f.DstPort, f.Proto)] = true
		}
		if isEncryptedDNS(facts) {
			encA.n++
			encA.ex[t] = true
		}
		if f.proto == protoUDP && f.DstPort == 443 {
			quicA.n++
			quicA.ex[t] = true
		}
		if f.ECH {
			echA.n++
			echA.ex[t] = true
		}
		switch f.Service {
		case "Tor", "OpenVPN", "WireGuard", "IKE", "IPsec NAT-T":
			tunA.n++
			tunA.ex[fmt.Sprintf("%s (%s:%d)", f.Service, f.DstIP, f.DstPort)] = true
		default:
			if !isCommonPort(f.proto, f.DstPort) {
				portA.n++
				name := fmt.Sprintf("%d/%s", f.DstPort, f.Proto)
				if f.Service != "" {
					name += " " + f.Service
				}
				portA.ex[name+" → "+t] = true
			}
		}
		end := f.End
		if end.IsZero() {
			end = now
		}
		if isLive(f) && end.Sub(f.Start) > 30*time.Minute {
			longA.n++
			longA.ex[fmt.Sprintf("%s (%s)", t, end.Sub(f.Start).Round(time.Minute))] = true
		}
		starts[t] = append(starts[t], f.Start)
		u := upload[t]
		if u == nil {
			u = &[2]uint64{}
			upload[t] = u
		}
		u[0] += f.BytesOut
		u[1] += f.BytesIn
	}

	add := func(a *agg, id, sev, title, detail, action string) {
		if a.n == 0 {
			return
		}
		out = append(out, Finding{ID: id, Severity: sev, Title: title, Detail: detail, Count: a.n, Examples: sortedExamples(a.ex, 6), Action: action})
	}

	// Beaconing: many connections to the same target at a regular interval.
	beacons := newAgg()
	for t, ts := range starts {
		if len(ts) < 8 {
			continue
		}
		sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
		var iv []float64
		for i := 1; i < len(ts); i++ {
			iv = append(iv, ts[i].Sub(ts[i-1]).Seconds())
		}
		mean, cv := meanCV(iv)
		if mean >= 5 && cv < 0.2 {
			beacons.n++
			beacons.ex[fmt.Sprintf("%s every ~%s (%d times)", t, (time.Duration(mean)*time.Second).Round(time.Second), len(ts))] = true
		}
	}
	add(beacons, "beaconing", "serious", "Periodic connections",
		"Connections repeat at a very regular interval. Typical of telemetry, update checks or malware beaconing.", "")

	// Large uploads.
	up := newAgg()
	for t, u := range upload {
		if u[0] > 5<<20 && u[0] > 2*u[1] {
			up.n++
			up.ex[fmt.Sprintf("%s ↑ %s / ↓ %s", t, humanBytes(u[0]), humanBytes(u[1]))] = true
		}
	}
	add(up, "upload", "serious", "Large uploads",
		"Destinations receiving much more data than they send back (backups, sync, or data exfiltration).", "")

	add(tunA, "tunnels", "warning", "VPN or anonymizer traffic",
		"Traffic to VPN or Tor ports. The content of these connections cannot be inspected.", "")
	add(httpA, "http", "warning", "Unencrypted HTTP",
		"Plaintext HTTP requests. Their content and headers are readable on the network.", "")
	add(rawA, "rawip", "warning", "Connections without a hostname",
		"No DNS name, SNI or Host header was seen. Hardcoded IPs or protocols that hide the destination name.", "")
	add(portA, "ports", "warning", "Uncommon ports",
		"Traffic on ports other than web, DNS, mail, time or push services.", "")
	if k.DNSQueries >= 20 && float64(k.DNSFailed)/float64(k.DNSQueries) > 0.2 {
		out = append(out, Finding{ID: "dnsfail", Severity: "warning", Title: "Many failed DNS lookups",
			Detail: fmt.Sprintf("%d of %d queries returned NXDOMAIN. Misconfiguration, ad blocking, or generated domain names.", k.DNSFailed, k.DNSQueries),
			Count:  k.DNSFailed})
	}
	add(encA, "encdns", "info", "Encrypted DNS in use",
		"DNS over HTTPS/TLS hides the domains the device looks up. Block it to force plain DNS and recover visibility.", "blockEncDns")
	add(quicA, "quic", "info", "QUIC / HTTP3 traffic",
		"Hostnames are not extracted from QUIC. Block QUIC to make apps fall back to TLS over TCP.", "blockQuic")
	add(echA, "ech", "info", "Encrypted Client Hello",
		"The real hostname is encrypted; only the provider's public name is visible.", "")
	add(longA, "long", "info", "Long-lived connections",
		"Connections open for more than 30 minutes (push channels, streaming, tunnels).", "")
	if k.Blocked > 0 {
		ex := map[string]bool{}
		for r, n := range reasons {
			ex[fmt.Sprintf("%s (%d)", r, n)] = true
		}
		out = append(out, Finding{ID: "blocked", Severity: "info", Title: "Blocked attempts",
			Detail: "Connections stopped by MoT, grouped by reason.", Count: k.Blocked, Examples: sortedExamples(ex, 6)})
	}
	return out
}

func sortedExamples(m map[string]bool, n int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > n {
		out = append(out[:n], fmt.Sprintf("and %d more", len(m)-n))
	}
	return out
}

func meanCV(v []float64) (mean, cv float64) {
	if len(v) == 0 {
		return 0, math.Inf(1)
	}
	for _, x := range v {
		mean += x
	}
	mean /= float64(len(v))
	if mean == 0 {
		return 0, math.Inf(1)
	}
	var ss float64
	for _, x := range v {
		ss += (x - mean) * (x - mean)
	}
	return mean, math.Sqrt(ss/float64(len(v))) / mean
}

func humanBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
