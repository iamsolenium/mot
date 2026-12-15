package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Mode string

const (
	ModeObserve   Mode = "observe"   // record only, rules are not enforced
	ModeBlocklist Mode = "blocklist" // everything allowed except block rules
	ModeAllowlist Mode = "allowlist" // everything blocked except allow rules
)

func (m Mode) valid() bool {
	return m == ModeObserve || m == ModeBlocklist || m == ModeAllowlist
}

// Machine is a tailnet node that was added to MoT for monitoring.
type Machine struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	DNSName     string       `json:"dnsName"`
	OS          string       `json:"os"`
	User        string       `json:"user"`
	IPs         []netip.Addr `json:"ips"`
	Mode        Mode         `json:"mode"`
	BlockQUIC   bool         `json:"blockQuic"`
	BlockEncDNS bool         `json:"blockEncDns"`
	AddedAt     time.Time    `json:"addedAt"`
}

const ScopeGlobal = "global"

// Rule is an allow/block rule, either global or scoped to one machine.
type Rule struct {
	ID        string    `json:"id"`
	Scope     string    `json:"scope"`  // "global" or a machine ID
	Action    string    `json:"action"` // "allow" | "block"
	Type      string    `json:"type"`   // "domain" | "ip" | "cidr" | "port"
	Value     string    `json:"value"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	Hits      uint64    `json:"hits"`

	prefix netip.Prefix
	portLo uint16
	portHi uint16
	proto  uint8 // 0 = any
}

// normalize validates the rule and fills its parsed fields.
func (r *Rule) normalize() error {
	r.Value = strings.ToLower(strings.TrimSpace(r.Value))
	if r.Action != "allow" && r.Action != "block" {
		return fmt.Errorf("action must be allow or block")
	}
	if r.Value == "" {
		return errors.New("empty value")
	}
	switch r.Type {
	case "domain":
		v := strings.TrimPrefix(strings.TrimPrefix(r.Value, "*."), ".")
		v = strings.TrimSuffix(v, ".")
		if v == "" || strings.ContainsAny(v, " /:") {
			return fmt.Errorf("invalid domain %q", r.Value)
		}
		r.Value = v
	case "ip":
		a, err := netip.ParseAddr(r.Value)
		if err != nil {
			return fmt.Errorf("invalid IP %q", r.Value)
		}
		r.Value = a.Unmap().String()
		r.prefix = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
	case "cidr":
		p, err := netip.ParsePrefix(r.Value)
		if err != nil {
			return fmt.Errorf("invalid CIDR %q", r.Value)
		}
		r.prefix = p.Masked()
		r.Value = r.prefix.String()
	case "port":
		spec, proto, _ := strings.Cut(r.Value, "/")
		switch proto {
		case "":
			r.proto = 0
		case "tcp":
			r.proto = protoTCP
		case "udp":
			r.proto = protoUDP
		default:
			return fmt.Errorf("invalid protocol %q (tcp or udp)", proto)
		}
		lo, hi, isRange := strings.Cut(spec, "-")
		l, err := strconv.ParseUint(lo, 10, 16)
		if err != nil || l == 0 {
			return fmt.Errorf("invalid port %q", r.Value)
		}
		h := l
		if isRange {
			if h, err = strconv.ParseUint(hi, 10, 16); err != nil || h < l {
				return fmt.Errorf("invalid port range %q", r.Value)
			}
		}
		r.portLo, r.portHi = uint16(l), uint16(h)
	default:
		return fmt.Errorf("type must be domain, ip, cidr or port")
	}
	return nil
}

// State is the persisted configuration: monitored machines and rules.
type State struct {
	mu       sync.RWMutex
	path     string
	machines []*Machine
	rules    []*Rule
	byIP     map[netip.Addr]*Machine
}

type stateFile struct {
	Machines []*Machine `json:"machines"`
	Rules    []*Rule    `json:"rules"`
}

func LoadState(dir string) (*State, error) {
	s := &State{path: filepath.Join(dir, "state.json"), byIP: map[netip.Addr]*Machine{}}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, os.MkdirAll(dir, 0o755)
	}
	if err != nil {
		return nil, err
	}
	var f stateFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", s.path, err)
	}
	s.machines = f.Machines
	for _, r := range f.Rules {
		if r.normalize() == nil {
			s.rules = append(s.rules, r)
		}
	}
	s.reindex()
	return s, nil
}

// save must be called with s.mu held.
func (s *State) save() error {
	b, err := json.MarshalIndent(stateFile{Machines: s.machines, Rules: s.rules}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *State) reindex() {
	s.byIP = map[netip.Addr]*Machine{}
	for _, m := range s.machines {
		for _, ip := range m.IPs {
			s.byIP[ip.Unmap()] = m
		}
	}
}

// MachineByIP returns a copy of the monitored machine owning ip.
func (s *State) MachineByIP(ip netip.Addr) (Machine, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.byIP[ip.Unmap()]
	if !ok {
		return Machine{}, false
	}
	return *m, true
}

func (s *State) Machine(id string) (Machine, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, m := range s.machines {
		if m.ID == id {
			return *m, true
		}
	}
	return Machine{}, false
}

func (s *State) Machines() []Machine {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Machine, len(s.machines))
	for i, m := range s.machines {
		out[i] = *m
	}
	return out
}

// MonitoredIPs returns every Tailscale IP of every monitored machine.
func (s *State) MonitoredIPs() []netip.Addr {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]netip.Addr, 0, len(s.byIP))
	for ip := range s.byIP {
		out = append(out, ip)
	}
	return out
}

func (s *State) AddMachine(p Peer) (Machine, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.machines {
		if m.ID == p.ID {
			return *m, nil
		}
	}
	m := &Machine{
		ID: p.ID, Name: p.Name, DNSName: p.DNSName, OS: p.OS, User: p.User,
		IPs: p.IPs, Mode: ModeObserve, AddedAt: time.Now(),
	}
	s.machines = append(s.machines, m)
	s.reindex()
	return *m, s.save()
}

// RemoveMachine deletes the machine and its machine-scoped rules.
func (s *State) RemoveMachine(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.machines = slices.DeleteFunc(s.machines, func(m *Machine) bool { return m.ID == id })
	s.rules = slices.DeleteFunc(s.rules, func(r *Rule) bool { return r.Scope == id })
	s.reindex()
	return s.save()
}

type MachinePatch struct {
	Mode        *Mode `json:"mode"`
	BlockQUIC   *bool `json:"blockQuic"`
	BlockEncDNS *bool `json:"blockEncDns"`
}

func (s *State) PatchMachine(id string, p MachinePatch) (Machine, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.machines {
		if m.ID != id {
			continue
		}
		if p.Mode != nil {
			if !p.Mode.valid() {
				return Machine{}, fmt.Errorf("invalid mode %q", *p.Mode)
			}
			m.Mode = *p.Mode
		}
		if p.BlockQUIC != nil {
			m.BlockQUIC = *p.BlockQUIC
		}
		if p.BlockEncDNS != nil {
			m.BlockEncDNS = *p.BlockEncDNS
		}
		return *m, s.save()
	}
	return Machine{}, errNotFound
}

// SyncPeers refreshes machine metadata (IPs, name, OS) from the tailnet.
// It returns true when the set of monitored IPs changed.
func (s *State) SyncPeers(get func(id string) (Peer, bool)) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed, dirty := false, false
	for _, m := range s.machines {
		p, ok := get(m.ID)
		if !ok {
			continue
		}
		if !slices.Equal(m.IPs, p.IPs) && len(p.IPs) > 0 {
			m.IPs, changed, dirty = p.IPs, true, true
		}
		if m.Name != p.Name || m.OS != p.OS || m.User != p.User || m.DNSName != p.DNSName {
			m.Name, m.OS, m.User, m.DNSName, dirty = p.Name, p.OS, p.User, p.DNSName, true
		}
	}
	if changed {
		s.reindex()
	}
	if dirty {
		_ = s.save()
	}
	return changed
}

func (s *State) Rules(scope string) []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Rule
	for _, r := range s.rules {
		if scope == "" || r.Scope == scope {
			out = append(out, *r)
		}
	}
	return out
}

// AddRules validates and stores rules; duplicates are skipped.
func (s *State) AddRules(in []Rule) ([]Rule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var added []Rule
	for _, r := range in {
		r := r
		if err := r.normalize(); err != nil {
			return nil, err
		}
		if r.Scope == "" {
			r.Scope = ScopeGlobal
		}
		if r.Scope != ScopeGlobal && !s.hasMachine(r.Scope) {
			return nil, fmt.Errorf("unknown machine %q", r.Scope)
		}
		dup := slices.ContainsFunc(s.rules, func(o *Rule) bool {
			return o.Scope == r.Scope && o.Action == r.Action && o.Type == r.Type && o.Value == r.Value
		})
		if dup {
			continue
		}
		r.ID = newID()
		r.CreatedAt = time.Now()
		r.Hits = 0
		s.rules = append(s.rules, &r)
		added = append(added, r)
	}
	return added, s.save()
}

func (s *State) hasMachine(id string) bool {
	return slices.ContainsFunc(s.machines, func(m *Machine) bool { return m.ID == id })
}

func (s *State) DeleteRule(id string) (Rule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.rules {
		if r.ID == id {
			s.rules = slices.Delete(s.rules, i, i+1)
			return *r, s.save()
		}
	}
	return Rule{}, errNotFound
}

var errNotFound = errors.New("not found")

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
