package main

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"time"

	"github.com/ti-mo/conntrack"
	"github.com/ti-mo/netfilter"
)

var tailnetV4 = netip.MustParsePrefix("100.64.0.0/10")
var tailnetV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

func isTailnet(ip netip.Addr) bool {
	ip = ip.Unmap()
	return tailnetV4.Contains(ip) || tailnetV6.Contains(ip)
}

// enableAccounting turns on per-connection byte counters (best effort: the
// compose file also sets the sysctl).
func enableAccounting() {
	_ = os.WriteFile("/proc/sys/net/netfilter/nf_conntrack_acct", []byte("1"), 0o644)
}

// runConntrack follows conntrack events and periodically dumps the table to
// keep byte counters of long-lived connections up to date.
func (a *App) runConntrack(ctx context.Context) error {
	enableAccounting()
	ev, err := conntrack.Dial(nil)
	if err != nil {
		return err
	}
	defer ev.Close()
	_ = ev.SetReadBuffer(4 << 20)
	evCh := make(chan conntrack.Event, 4096)
	errCh, err := ev.Listen(evCh, 2, []netfilter.NetlinkGroup{netfilter.GroupCTNew, netfilter.GroupCTDestroy})
	if err != nil {
		return err
	}

	dump, err := conntrack.Dial(nil)
	if err != nil {
		return err
	}
	defer dump.Close()

	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errCh:
			// ENOBUFS under load: events were lost, the periodic dump catches up.
			slog.Warn("conntrack events", "err", err)
		case e := <-evCh:
			if e.Flow != nil {
				a.onConntrack(e.Type, e.Flow)
			}
		case <-t.C:
			flows, err := dump.Dump(nil)
			if err != nil {
				slog.Warn("conntrack dump", "err", err)
				continue
			}
			a.onDump(flows)
		}
	}
}

func ctKey(f *conntrack.Flow) FlowKey {
	o := f.TupleOrig
	return FlowKey{
		Proto: o.Proto.Protocol,
		Src:   netip.AddrPortFrom(o.IP.SourceAddress, o.Proto.SourcePort),
		Dst:   netip.AddrPortFrom(o.IP.DestinationAddress, o.Proto.DestinationPort),
	}.unmap()
}

func (a *App) onConntrack(typ any, f *conntrack.Flow) {
	key := ctKey(f)
	src, dst := key.Src.Addr(), key.Dst.Addr()
	if !isTailnet(src) || isTailnet(dst) {
		return
	}
	now := time.Now()
	a.store.noteSource(src, now)
	m, ok := a.state.MachineByIP(src)
	if !ok {
		return
	}
	s := a.store
	s.mu.Lock()
	defer s.mu.Unlock()
	switch typ {
	case conntrack.EventNew:
		fl, _ := s.upsert(key, m.ID, now)
		if fl.State == StatePending {
			fl.State = StateActive
		}
	case conntrack.EventDestroy:
		fl, ok := s.byKey[key]
		if !ok || fl.MachineID != m.ID {
			return
		}
		s.setCounters(fl, f.CountersOrig.Bytes, f.CountersReply.Bytes, f.CountersOrig.Packets, f.CountersReply.Packets, now)
		if fl.State == StateActive || fl.State == StatePending {
			fl.State = StateClosed
		}
		if fl.End.IsZero() {
			fl.End = now
		}
	}
}

func (a *App) onDump(flows []conntrack.Flow) {
	now := time.Now()
	s := a.store
	seen := make(map[FlowKey]bool, len(flows))
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range flows {
		f := &flows[i]
		key := ctKey(f)
		if !isTailnet(key.Src.Addr()) || isTailnet(key.Dst.Addr()) {
			continue
		}
		seen[key] = true
		fl, ok := s.byKey[key]
		if !ok {
			// Missed NEW event (or flow predates MoT): pick it up if monitored.
			m, mok := a.state.MachineByIP(key.Src.Addr())
			if !mok || f.Mark == markBlocked {
				continue
			}
			fl, _ = s.upsert(key, m.ID, now)
			fl.decided = f.Mark == markAllowed
		}
		if fl.State == StatePending {
			fl.State = StateActive
		}
		s.setCounters(fl, f.CountersOrig.Bytes, f.CountersReply.Bytes, f.CountersOrig.Packets, f.CountersReply.Packets, now)
	}
	// Flows that vanished from the table without a DESTROY event.
	for key, fl := range s.byKey {
		if (fl.State == StateActive) && !seen[key] && now.Sub(fl.LastSeen) > 5*time.Second {
			fl.State = StateClosed
			fl.End = fl.LastSeen
		}
	}
}

// deleteConntrack removes a connection from the kernel table.
func deleteConntrack(k FlowKey) error {
	c, err := conntrack.Dial(nil)
	if err != nil {
		return err
	}
	defer c.Close()
	f := conntrack.NewFlow(k.Proto, 0, k.Src.Addr(), k.Dst.Addr(), k.Src.Port(), k.Dst.Port(), 0, 0)
	return c.Delete(f)
}
