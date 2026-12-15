package main

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

type FlowKey struct {
	Proto uint8
	Src   netip.AddrPort
	Dst   netip.AddrPort
}

func (k FlowKey) unmap() FlowKey {
	return FlowKey{
		Proto: k.Proto,
		Src:   netip.AddrPortFrom(k.Src.Addr().Unmap(), k.Src.Port()),
		Dst:   netip.AddrPortFrom(k.Dst.Addr().Unmap(), k.Dst.Port()),
	}
}

type FlowState string

const (
	StatePending FlowState = "pending" // seen by the inspector, not yet confirmed by conntrack
	StateActive  FlowState = "active"
	StateClosed  FlowState = "closed"
	StateBlocked FlowState = "blocked"
	StateKilled  FlowState = "killed"
)

// Flow is one connection from a monitored machine.
type Flow struct {
	ID         uint64    `json:"id"`
	MachineID  string    `json:"machineId"`
	Proto      string    `json:"proto"`
	SrcPort    uint16    `json:"srcPort"`
	DstIP      string    `json:"dstIp"`
	DstPort    uint16    `json:"dstPort"`
	Service    string    `json:"service"`
	Host       string    `json:"host,omitempty"`
	HostSource string    `json:"hostSource,omitempty"` // sni | http | dns-query | dns
	ECH        bool      `json:"ech,omitempty"`
	TLS        bool      `json:"tls,omitempty"`
	State      FlowState `json:"state"`
	Reason     string    `json:"reason,omitempty"`
	Start      time.Time `json:"start"`
	LastSeen   time.Time `json:"lastSeen"`
	End        time.Time `json:"end,omitzero"`
	BytesOut   uint64    `json:"bytesOut"`
	BytesIn    uint64    `json:"bytesIn"`
	PktsOut    uint64    `json:"pktsOut"`
	PktsIn     uint64    `json:"pktsIn"`
	Attempts   int       `json:"attempts,omitempty"`

	key      FlowKey
	proto    uint8
	dst      netip.Addr
	inspects int    // packets seen by the inspector
	buf      []byte // partial TLS ClientHello
	decided  bool
}

func (f *Flow) facts(names []string) FlowFacts {
	return FlowFacts{Dst: f.dst, Proto: f.proto, DPort: f.DstPort, Host: f.Host, Names: names}
}

// Bucket aggregates activity of one machine over bucketSize.
type Bucket struct {
	T       int64  `json:"t"` // unix seconds, start of bucket
	Conns   int    `json:"conns"`
	Blocked int    `json:"blocked"`
	In      uint64 `json:"in"`
	Out     uint64 `json:"out"`
}

const bucketSize = 5 // seconds
const maxBuckets = 24 * 3600 / bucketSize

type machineData struct {
	flows        []*Flow // oldest first
	buckets      map[int64]*Bucket
	lastActivity time.Time
	dnsQueries   int
	dnsNX        int
	since        time.Time
}

// Store holds the in-memory connection log. Nothing here is persisted:
// MoT is meant for short analysis sessions.
type Store struct {
	mu       sync.Mutex
	nextID   uint64
	maxFlows int
	byKey    map[FlowKey]*Flow
	byID     map[uint64]*Flow
	data     map[string]*machineData
	seenSrc  map[netip.Addr]time.Time // tailnet sources using the exit node (any machine)
	dns      *DNSCache
}

func NewStore(maxFlows int) *Store {
	return &Store{
		maxFlows: maxFlows,
		byKey:    map[FlowKey]*Flow{},
		byID:     map[uint64]*Flow{},
		data:     map[string]*machineData{},
		seenSrc:  map[netip.Addr]time.Time{},
		dns:      NewDNSCache(),
	}
}

func (s *Store) md(id string) *machineData {
	d := s.data[id]
	if d == nil {
		d = &machineData{buckets: map[int64]*Bucket{}, since: time.Now()}
		s.data[id] = d
	}
	return d
}

func (d *machineData) bucket(t time.Time) *Bucket {
	k := t.Unix() / bucketSize * bucketSize
	b := d.buckets[k]
	if b == nil {
		b = &Bucket{T: k}
		d.buckets[k] = b
		if len(d.buckets) > maxBuckets {
			cut := k - maxBuckets*bucketSize
			for bk := range d.buckets {
				if bk < cut {
					delete(d.buckets, bk)
				}
			}
		}
	}
	return b
}

// upsert returns the live flow for key, creating it if needed. Must hold s.mu.
func (s *Store) upsert(key FlowKey, machineID string, now time.Time) (*Flow, bool) {
	key = key.unmap()
	if f, ok := s.byKey[key]; ok && f.State != StateClosed && f.State != StateKilled {
		f.LastSeen = now
		return f, false
	}
	s.nextID++
	f := &Flow{
		ID: s.nextID, MachineID: machineID, Proto: protoName(key.Proto),
		SrcPort: key.Src.Port(), DstIP: key.Dst.Addr().String(), DstPort: key.Dst.Port(),
		Service: serviceName(key.Proto, key.Dst.Port()),
		State:   StatePending, Start: now, LastSeen: now,
		key: key, proto: key.Proto, dst: key.Dst.Addr(),
	}
	if names := s.dns.Lookup(machineID, f.dst); len(names) > 0 {
		f.Host, f.HostSource = names[0], "dns"
	}
	s.byKey[key] = f
	s.byID[f.ID] = f
	d := s.md(machineID)
	d.flows = append(d.flows, f)
	d.lastActivity = now
	d.bucket(now).Conns++
	if len(d.flows) > s.maxFlows {
		s.evict(d)
	}
	return f, true
}

func (s *Store) evict(d *machineData) {
	n := len(d.flows) - s.maxFlows
	for _, f := range d.flows[:n] {
		delete(s.byID, f.ID)
		if s.byKey[f.key] == f {
			delete(s.byKey, f.key)
		}
	}
	d.flows = append([]*Flow(nil), d.flows[n:]...)
}

// setCounters records absolute conntrack counters and books the delta into
// the time series. Must hold s.mu.
func (s *Store) setCounters(f *Flow, out, in, pOut, pIn uint64, now time.Time) {
	dOut, dIn := sub(out, f.BytesOut), sub(in, f.BytesIn)
	if dOut == 0 && dIn == 0 {
		return
	}
	f.BytesOut, f.BytesIn, f.PktsOut, f.PktsIn = max(out, f.BytesOut), max(in, f.BytesIn), max(pOut, f.PktsOut), max(pIn, f.PktsIn)
	f.LastSeen = now
	d := s.md(f.MachineID)
	b := d.bucket(now)
	b.Out += dOut
	b.In += dIn
	d.lastActivity = now
}

func sub(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return 0
}

func (s *Store) markBlocked(f *Flow, reason string, now time.Time) {
	if f.State != StateBlocked {
		s.md(f.MachineID).bucket(now).Blocked++
	}
	f.State, f.Reason, f.End = StateBlocked, reason, now
	f.Attempts++
}

func (s *Store) noteSource(src netip.Addr, now time.Time) {
	s.mu.Lock()
	s.seenSrc[src.Unmap()] = now
	s.mu.Unlock()
}

// LastSeenSource reports when ip last sent traffic through the exit node.
func (s *Store) LastSeenSource(ips []netip.Addr) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	var t time.Time
	for _, ip := range ips {
		if v := s.seenSrc[ip.Unmap()]; v.After(t) {
			t = v
		}
	}
	return t
}

func (s *Store) FlowByID(id uint64) (Flow, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.byID[id]
	if !ok {
		return Flow{}, false
	}
	return *f, true
}

// Flows returns a snapshot of a machine's flows, newest first.
func (s *Store) Flows(machineID string) []Flow {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.data[machineID]
	if d == nil {
		return nil
	}
	out := make([]Flow, len(d.flows))
	for i, f := range d.flows {
		out[len(d.flows)-1-i] = *f
	}
	return out
}

type MachineActivity struct {
	LastActivity time.Time
	Flows        int
	Active       int
}

func (s *Store) Activity(machineID string) MachineActivity {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.data[machineID]
	if d == nil {
		return MachineActivity{}
	}
	a := MachineActivity{LastActivity: d.lastActivity, Flows: len(d.flows)}
	for _, f := range d.flows {
		if f.State == StateActive || f.State == StatePending {
			a.Active++
		}
	}
	return a
}

func (s *Store) Clear(machineID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.data[machineID]; d != nil {
		for _, f := range d.flows {
			delete(s.byID, f.ID)
			if s.byKey[f.key] == f {
				delete(s.byKey, f.key)
			}
		}
	}
	delete(s.data, machineID)
}

// ActiveFlows returns pointers-free copies of live flows (for re-evaluation).
func (s *Store) ActiveFlows(machineID string) []Flow {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Flow
	if d := s.data[machineID]; d != nil {
		for _, f := range d.flows {
			if f.State == StateActive || f.State == StatePending {
				out = append(out, *f)
			}
		}
	}
	return out
}

func (s *Store) SetState(id uint64, st FlowState, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.byID[id]
	if !ok {
		return
	}
	now := time.Now()
	if st == StateBlocked {
		s.markBlocked(f, reason, now)
		return
	}
	f.State, f.Reason = st, reason
	if f.End.IsZero() {
		f.End = now
	}
}

// ---------------------------------------------------------------------------
// DNS cache: maps destination IPs back to the names that resolved to them.

type dnsEntry struct {
	name    string
	expires time.Time
}

type DNSCache struct {
	mu        sync.Mutex
	global    map[netip.Addr][]dnsEntry
	perClient map[string]map[netip.Addr][]dnsEntry
}

func NewDNSCache() *DNSCache {
	return &DNSCache{global: map[netip.Addr][]dnsEntry{}, perClient: map[string]map[netip.Addr][]dnsEntry{}}
}

const (
	dnsMinTTL = 10 * time.Minute
	dnsMaxTTL = 2 * time.Hour
)

// Add records that name resolved to ip. machineID may be empty (relay traffic
// cannot be attributed to a machine).
func (c *DNSCache) Add(machineID, name string, ip netip.Addr, ttl time.Duration) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	ttl = min(max(ttl, dnsMinTTL), dnsMaxTTL)
	exp := time.Now().Add(ttl)
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.global
	if machineID != "" {
		if c.perClient[machineID] == nil {
			c.perClient[machineID] = map[netip.Addr][]dnsEntry{}
		}
		m = c.perClient[machineID]
	}
	ip = ip.Unmap()
	list := m[ip]
	for i := range list {
		if list[i].name == name {
			list[i].expires = exp
			return
		}
	}
	if len(list) >= 8 {
		list = list[1:]
	}
	m[ip] = append(list, dnsEntry{name, exp})
}

// Lookup returns names for ip, most recent first, machine-specific first.
func (c *DNSCache) Lookup(machineID string, ip netip.Addr) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	var out []string
	collect := func(list []dnsEntry) {
		for i := len(list) - 1; i >= 0; i-- {
			if list[i].expires.After(now) {
				out = append(out, list[i].name)
			}
		}
	}
	ip = ip.Unmap()
	if pc := c.perClient[machineID]; pc != nil {
		collect(pc[ip])
	}
	collect(c.global[ip])
	return out
}

// Prune drops expired entries.
func (c *DNSCache) Prune() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	prune := func(m map[netip.Addr][]dnsEntry) {
		for ip, list := range m {
			kept := list[:0]
			for _, e := range list {
				if e.expires.After(now) {
					kept = append(kept, e)
				}
			}
			if len(kept) == 0 {
				delete(m, ip)
			} else {
				m[ip] = kept
			}
		}
	}
	prune(c.global)
	for _, m := range c.perClient {
		prune(m)
	}
}

// ---------------------------------------------------------------------------

func protoName(p uint8) string {
	switch p {
	case protoTCP:
		return "tcp"
	case protoUDP:
		return "udp"
	case protoICMP:
		return "icmp"
	case protoICMPv6:
		return "icmpv6"
	}
	return "ip/" + itoa(int(p))
}

var services = map[string]string{
	"tcp/20": "FTP data", "tcp/21": "FTP", "tcp/22": "SSH", "tcp/23": "Telnet",
	"tcp/25": "SMTP", "tcp/53": "DNS", "udp/53": "DNS", "udp/67": "DHCP",
	"tcp/80": "HTTP", "udp/123": "NTP", "tcp/110": "POP3", "tcp/143": "IMAP",
	"udp/137": "NetBIOS", "tcp/389": "LDAP", "tcp/443": "HTTPS", "udp/443": "QUIC",
	"tcp/445": "SMB", "tcp/465": "SMTPS", "udp/500": "IKE", "tcp/587": "SMTP submission",
	"tcp/636": "LDAPS", "tcp/853": "DNS over TLS", "udp/853": "DNS over QUIC",
	"tcp/993": "IMAPS", "tcp/995": "POP3S", "udp/1194": "OpenVPN", "tcp/1194": "OpenVPN",
	"udp/1900": "SSDP", "tcp/3306": "MySQL", "tcp/3389": "RDP", "udp/3478": "STUN",
	"udp/4500": "IPsec NAT-T", "tcp/5222": "XMPP", "tcp/5228": "Google Play", "udp/5353": "mDNS",
	"tcp/5432": "PostgreSQL", "tcp/5900": "VNC", "tcp/6379": "Redis", "tcp/8080": "HTTP alt",
	"tcp/8443": "HTTPS alt", "udp/41641": "Tailscale", "udp/51820": "WireGuard",
	"tcp/1883": "MQTT", "tcp/8883": "MQTT TLS", "tcp/9001": "Tor", "tcp/9030": "Tor",
	"tcp/6881": "BitTorrent", "udp/6881": "BitTorrent", "tcp/5223": "Apple Push",
	"tcp/2195": "Apple Push", "udp/19302": "Google STUN",
}

func serviceName(proto uint8, port uint16) string {
	if proto == protoICMP || proto == protoICMPv6 {
		return "ICMP"
	}
	if s, ok := services[protoName(proto)+"/"+itoa(int(port))]; ok {
		return s
	}
	return ""
}

// standardPorts are ports that are not flagged as unusual.
func isCommonPort(proto uint8, port uint16) bool {
	if proto == protoICMP || proto == protoICMPv6 {
		return true
	}
	switch port {
	case 53, 80, 123, 443, 853, 993, 995, 465, 587, 5228, 5223, 3478, 19302:
		return true
	}
	return false
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b [20]byte
	n := len(b)
	for i > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		n--
		b[n] = '-'
	}
	return string(b[n:])
}

// sortedBuckets returns the machine's buckets ordered by time.
func (s *Store) sortedBuckets(machineID string) []Bucket {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.data[machineID]
	if d == nil {
		return nil
	}
	out := make([]Bucket, 0, len(d.buckets))
	for _, b := range d.buckets {
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].T < out[j].T })
	return out
}
