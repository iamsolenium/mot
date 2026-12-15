package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"github.com/mdlayher/netlink"
)

const maxHelloBuf = 16 << 10

// runQueue inspects packets sent to NFQUEUE by the nftables ruleset.
func (a *App) runQueue(ctx context.Context) error {
	nf, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      a.cfg.Queue,
		MaxPacketLen: 0xffff,
		MaxQueueLen:  4096,
		Copymode:     nfqueue.NfQnlCopyPacket,
		Flags:        nfqueue.NfQaCfgFlagFailOpen,
		WriteTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		return err
	}
	defer nf.Close()
	_ = nf.SetOption(netlink.NoENOBUFS, true)

	hook := func(attr nfqueue.Attribute) int {
		if attr.PacketID == nil || attr.Payload == nil {
			return 0
		}
		id := *attr.PacketID
		verdict, mark := a.inspect(*attr.Payload, time.Now())
		var err error
		if mark != 0 {
			err = nf.SetVerdictWithConnMark(id, verdict, mark)
		} else {
			err = nf.SetVerdict(id, verdict)
		}
		if err != nil {
			slog.Debug("nfqueue verdict", "err", err)
		}
		return 0
	}
	errFn := func(err error) int {
		var opErr *netlink.OpError
		if errors.As(err, &opErr) && opErr.Timeout() {
			return 0
		}
		slog.Warn("nfqueue", "err", err)
		return 0
	}
	if err := nf.RegisterWithErrorFunc(ctx, hook, errFn); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

// inspect returns the verdict and the conntrack mark (0 = leave unchanged).
func (a *App) inspect(raw []byte, now time.Time) (int, int) {
	p, err := parsePacket(raw)
	if err != nil {
		return nfqueue.NfAccept, 0
	}

	// DNS answer heading back to a monitored machine.
	if p.Proto == protoUDP && p.SrcPort == 53 {
		if m, ok := a.state.MachineByIP(p.Dst); ok {
			a.learnDNS(m.ID, p.Payload)
			return nfqueue.NfAccept, 0
		}
	}

	m, ok := a.state.MachineByIP(p.Src)
	if !ok || isTailnet(p.Dst) {
		return nfqueue.NfAccept, markAllowed
	}
	key := FlowKey{
		Proto: p.Proto,
		Src:   netip.AddrPortFrom(p.Src, p.SrcPort),
		Dst:   netip.AddrPortFrom(p.Dst, p.DstPort),
	}

	s := a.store
	s.mu.Lock()
	defer s.mu.Unlock()
	f, _ := s.upsert(key, m.ID, now)
	if f.State == StateBlocked {
		// Retransmission of an already blocked connection.
		f.Attempts++
		return nfqueue.NfDrop, markBlocked
	}
	f.inspects++

	needMore := false
	switch {
	case p.Proto == protoUDP && p.DstPort == 53:
		if info, err := parseDNS(p.Payload); err == nil && info.Question != "" {
			f.Host, f.HostSource = info.Question, "dns-query"
			s.md(m.ID).dnsQueries++
		}
	case p.Proto == protoTCP:
		needMore = a.inspectTCP(f, p)
	}
	if needMore && f.inspects >= a.cfg.PacketLimit {
		needMore = false
	}

	names := s.dns.Lookup(m.ID, f.dst)
	if f.Host == "" && len(names) > 0 {
		f.Host, f.HostSource = names[0], "dns"
	}
	d := a.state.Decide(m, f.facts(names))
	// A default-deny verdict waits until the hostname had a chance to show
	// up (e.g. the TLS ClientHello after the TCP handshake).
	if d.Block && !(needMore && d.Default) {
		f.buf = nil
		a.state.Hit(d.RuleID)
		s.markBlocked(f, d.Reason, now)
		return nfqueue.NfDrop, markBlocked
	}
	if needMore {
		return nfqueue.NfAccept, 0
	}
	f.buf = nil
	f.decided = true
	a.state.Hit(d.RuleID)
	if d.Reason != "" {
		f.Reason = d.Reason
	}
	return nfqueue.NfAccept, markAllowed
}

// inspectTCP looks at the client's first payload bytes for a TLS SNI or an
// HTTP Host header. It returns true while it still needs more packets.
func (a *App) inspectTCP(f *Flow, p Packet) bool {
	if f.HostSource == "sni" || f.HostSource == "http" {
		return false
	}
	if len(p.Payload) == 0 {
		// Handshake packets: wait for data unless the connection is ending.
		return p.TCPFlags&0x05 == 0 // not FIN/RST
	}
	if len(f.buf) == 0 {
		if host, ok := parseHTTPHost(p.Payload); ok {
			if host != "" {
				f.Host, f.HostSource = host, "http"
			}
			return false
		}
		if p.Payload[0] != 0x16 {
			return false // neither TLS nor HTTP
		}
	}
	if len(f.buf)+len(p.Payload) > maxHelloBuf {
		f.buf = nil
		return false
	}
	f.buf = append(f.buf, p.Payload...)
	info, err := parseClientHello(f.buf)
	switch {
	case errors.Is(err, errIncomplete):
		return true
	case err != nil:
		f.buf = nil
		return false
	}
	f.buf = nil
	f.TLS, f.ECH = true, info.ECH
	if info.SNI != "" {
		f.Host, f.HostSource = info.SNI, "sni"
	}
	return false
}

// learnDNS records A/AAAA answers seen on the wire for a machine.
func (a *App) learnDNS(machineID string, payload []byte) {
	info, err := parseDNS(payload)
	if err != nil || !info.Response {
		return
	}
	if info.NX {
		a.store.mu.Lock()
		a.store.md(machineID).dnsNX++
		a.store.mu.Unlock()
	}
	for _, ans := range info.Answers {
		a.store.dns.Add(machineID, ans.Name, ans.IP, ans.TTL)
	}
}
