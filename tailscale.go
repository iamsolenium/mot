package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TSClient talks to tailscaled's LocalAPI over its unix socket.
type TSClient struct {
	hc *http.Client
}

func NewTSClient(socket string) *TSClient {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}
	return &TSClient{hc: &http.Client{Transport: tr, Timeout: 5 * time.Second}}
}

type TSPeer struct {
	ID           string       `json:"ID"`
	HostName     string       `json:"HostName"`
	DNSName      string       `json:"DNSName"`
	OS           string       `json:"OS"`
	TailscaleIPs []netip.Addr `json:"TailscaleIPs"`
	Online       bool         `json:"Online"`
	UserID       int64        `json:"UserID"`
}

type TSUser struct {
	LoginName   string `json:"LoginName"`
	DisplayName string `json:"DisplayName"`
}

type TSStatus struct {
	BackendState string             `json:"BackendState"`
	Self         *TSPeer            `json:"Self"`
	Peer         map[string]*TSPeer `json:"Peer"`
	User         map[string]TSUser  `json:"User"`
}

func (c *TSClient) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled.sock"+path, nil)
	if err != nil {
		return err
	}
	req.Host = "local-tailscaled.sock"
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("localapi %s: %s", path, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *TSClient) Status(ctx context.Context) (*TSStatus, error) {
	var st TSStatus
	if err := c.get(ctx, "/localapi/v0/status", &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// WhoIs returns the login name of the tailnet user owning addr ("ip:port").
func (c *TSClient) WhoIs(ctx context.Context, addr string) (string, error) {
	var out struct {
		UserProfile struct {
			LoginName string `json:"LoginName"`
		} `json:"UserProfile"`
	}
	if err := c.get(ctx, "/localapi/v0/whois?addr="+url.QueryEscape(addr), &out); err != nil {
		return "", err
	}
	return out.UserProfile.LoginName, nil
}

// Peer is the UI-facing view of a tailnet node.
type Peer struct {
	ID      string       `json:"id"`
	Name    string       `json:"name"`
	DNSName string       `json:"dnsName"`
	OS      string       `json:"os"`
	IPs     []netip.Addr `json:"ips"`
	Online  bool         `json:"online"`
	User    string       `json:"user"`
}

// PeerCache keeps a periodically refreshed copy of the tailnet status.
type PeerCache struct {
	ts *TSClient

	mu      sync.RWMutex
	self    *Peer
	backend string
	peers   map[string]Peer
	lastErr error
	updated time.Time
}

func NewPeerCache(ts *TSClient) *PeerCache {
	return &PeerCache{ts: ts, peers: map[string]Peer{}}
}

func (p *PeerCache) Run(ctx context.Context, onUpdate func()) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		p.refresh(ctx)
		if onUpdate != nil {
			onUpdate()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (p *PeerCache) refresh(ctx context.Context) {
	st, err := p.ts.Status(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastErr = err
	if err != nil {
		return
	}
	conv := func(tp *TSPeer) Peer {
		u := st.User[strconv.FormatInt(tp.UserID, 10)]
		return Peer{
			ID: tp.ID, Name: shortName(tp), DNSName: strings.TrimSuffix(tp.DNSName, "."),
			OS: tp.OS, IPs: tp.TailscaleIPs, Online: tp.Online, User: u.LoginName,
		}
	}
	p.backend = st.BackendState
	if st.Self != nil {
		s := conv(st.Self)
		s.Online = st.BackendState == "Running"
		p.self = &s
	}
	peers := make(map[string]Peer, len(st.Peer))
	for _, tp := range st.Peer {
		if tp.ID == "" {
			continue
		}
		peers[tp.ID] = conv(tp)
	}
	p.peers = peers
	p.updated = time.Now()
}

func shortName(tp *TSPeer) string {
	if n, _, ok := strings.Cut(tp.DNSName, "."); ok && n != "" {
		return n
	}
	return tp.HostName
}

func (p *PeerCache) List() []Peer {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]Peer, 0, len(p.peers))
	for _, v := range p.peers {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (p *PeerCache) Get(id string) (Peer, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	v, ok := p.peers[id]
	return v, ok
}

func (p *PeerCache) Self() (*Peer, string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.self, p.backend, p.lastErr
}
