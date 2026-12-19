package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// DNSRelay is a tiny forwarding resolver on 127.0.0.1:53.
//
// When a tailnet client uses MoT as its exit node with MagicDNS, tailscaled
// resolves the client's queries locally with the system resolver. MoT points
// /etc/resolv.conf (shared with the Tailscale container) at this relay so it
// can learn which IPs belong to which domain names. Those queries cannot be
// attributed to a machine; they feed the global DNS cache.
type DNSRelay struct {
	upstreams []string
	cache     *DNSCache

	origResolv []byte
	mu         sync.Mutex
	next       int
}

const resolvConf = "/etc/resolv.conf"

func NewDNSRelay(upstreams []string, cache *DNSCache) (*DNSRelay, error) {
	orig, err := os.ReadFile(resolvConf)
	if err != nil {
		return nil, err
	}
	return &DNSRelay{cache: cache, origResolv: orig, upstreams: resolveUpstreams(upstreams, orig)}, nil
}

// resolveUpstreams picks the relay's upstreams: the explicit list wins;
// otherwise the nameservers from the original resolv.conf (loopback skipped,
// so the relay never points at itself); otherwise a public fallback.
func resolveUpstreams(explicit []string, orig []byte) []string {
	var out []string
	for _, u := range explicit {
		out = append(out, withPort(u))
	}
	if len(out) == 0 {
		for _, ns := range parseNameservers(orig) {
			if ns == "127.0.0.1" || ns == "::1" {
				continue
			}
			out = append(out, withPort(ns))
		}
	}
	if len(out) == 0 {
		out = []string{"1.1.1.1:53", "9.9.9.9:53"}
	}
	return out
}

func withPort(s string) string {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(s, "53")
}

func parseNameservers(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "nameserver" {
			out = append(out, f[1])
		}
	}
	return out
}

// Start listens and rewrites resolv.conf. Restore must be called on exit.
func (r *DNSRelay) Start(ctx context.Context) error {
	pc, err := net.ListenPacket("udp", "127.0.0.1:53")
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:53")
	if err != nil {
		pc.Close()
		return err
	}
	go func() { <-ctx.Done(); pc.Close(); ln.Close() }()
	go r.serveUDP(pc)
	go r.serveTCP(ln)

	// Keep search/options lines, replace nameservers. Write in place: the
	// file is a bind mount shared with the Tailscale container.
	var b strings.Builder
	b.WriteString("# managed by MoT (DNS relay); original restored on exit\nnameserver 127.0.0.1\n")
	for _, line := range strings.Split(string(r.origResolv), "\n") {
		if f := strings.Fields(line); len(f) > 0 && (f[0] == "search" || f[0] == "options") {
			b.WriteString(line + "\n")
		}
	}
	if err := os.WriteFile(resolvConf, []byte(b.String()), 0o644); err != nil {
		return err
	}
	slog.Info("dns relay started", "upstreams", r.upstreams)
	return nil
}

func (r *DNSRelay) Restore() {
	if err := os.WriteFile(resolvConf, r.origResolv, 0o644); err != nil {
		slog.Warn("restore resolv.conf", "err", err)
	}
}

func (r *DNSRelay) upstream() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	u := r.upstreams[r.next%len(r.upstreams)]
	return u
}

// fail moves to the next upstream after an error.
func (r *DNSRelay) fail() {
	r.mu.Lock()
	r.next++
	r.mu.Unlock()
}

func (r *DNSRelay) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			resp, err := r.exchangeUDP(q)
			if err != nil {
				return
			}
			r.learn(resp)
			_, _ = pc.WriteTo(resp, addr)
		}()
	}
}

func (r *DNSRelay) exchangeUDP(q []byte) ([]byte, error) {
	for attempt := 0; attempt < 2; attempt++ {
		c, err := net.DialTimeout("udp", r.upstream(), 2*time.Second)
		if err != nil {
			r.fail()
			continue
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err = c.Write(q); err == nil {
			buf := make([]byte, 65535)
			var n int
			if n, err = c.Read(buf); err == nil {
				c.Close()
				return buf[:n], nil
			}
		}
		c.Close()
		r.fail()
	}
	return nil, errors.New("all upstreams failed")
}

func (r *DNSRelay) serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go r.handleTCP(c)
	}
}

func (r *DNSRelay) handleTCP(c net.Conn) {
	defer c.Close()
	up, err := net.DialTimeout("tcp", r.upstream(), 3*time.Second)
	if err != nil {
		r.fail()
		return
	}
	defer up.Close()
	for {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		q, err := readTCPMsg(c)
		if err != nil {
			return
		}
		_ = up.SetDeadline(time.Now().Add(5 * time.Second))
		if err := writeTCPMsg(up, q); err != nil {
			return
		}
		resp, err := readTCPMsg(up)
		if err != nil {
			return
		}
		r.learn(resp)
		if err := writeTCPMsg(c, resp); err != nil {
			return
		}
	}
}

func readTCPMsg(c net.Conn) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(c, b)
	return b, err
}

func writeTCPMsg(c net.Conn, b []byte) error {
	out := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(out, uint16(len(b)))
	copy(out[2:], b)
	_, err := c.Write(out)
	return err
}

func (r *DNSRelay) learn(resp []byte) {
	info, err := parseDNS(resp)
	if err != nil {
		return
	}
	for _, a := range info.Answers {
		r.cache.Add("", a.Name, a.IP, a.TTL)
	}
}
