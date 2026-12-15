package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

// Conntrack marks set through NFQUEUE verdicts. Tailscale only uses packet
// marks (meta mark), never ct marks, so these do not collide.
const (
	markBlocked = 0x4d4f0001 // "MO" + 1: connection is blocked
	markAllowed = 0x4d4f0002 // "MO" + 2: decided, stop inspecting
)

const nftTable = "mot"

// nftRuleset builds the whole "inet mot" table.
//
// Order in the forward chain:
//  1. killed connections (manual kill) and blocked connections are rejected,
//  2. DNS answers going back to monitored machines are queued (to learn
//     IP -> domain mappings with machine attribution),
//  3. decided connections are accepted without inspection,
//  4. every other packet from a monitored machine is queued.
//
// "bypass" makes the kernel accept packets when MoT is not listening, so a
// crash never cuts traffic (fail-open).
func nftRuleset(iface string, queue uint16) string {
	q := fmt.Sprintf("queue num %d bypass", queue)
	return fmt.Sprintf(`table inet %[1]s {
	set mon4 { type ipv4_addr; }
	set mon6 { type ipv6_addr; }
	set kill4 { type ipv4_addr . inet_proto . inet_service . ipv4_addr . inet_service; flags timeout; timeout 15m; }
	set kill6 { type ipv6_addr . inet_proto . inet_service . ipv6_addr . inet_service; flags timeout; timeout 15m; }

	chain reject_conn {
		meta l4proto tcp reject with tcp reset
		reject with icmpx type admin-prohibited
	}

	chain forward {
		type filter hook forward priority -5; policy accept;
		ip saddr . meta l4proto . th sport . ip daddr . th dport @kill4 goto reject_conn
		ip daddr . meta l4proto . th dport . ip saddr . th sport @kill4 goto reject_conn
		ip6 saddr . meta l4proto . th sport . ip6 daddr . th dport @kill6 goto reject_conn
		ip6 daddr . meta l4proto . th dport . ip6 saddr . th sport @kill6 goto reject_conn
		ct mark %[4]d goto reject_conn
		oifname "%[2]s" ip daddr @mon4 udp sport 53 %[3]s
		oifname "%[2]s" ip6 daddr @mon6 udp sport 53 %[3]s
		ct mark %[5]d accept
		iifname "%[2]s" ip saddr @mon4 %[3]s
		iifname "%[2]s" ip6 saddr @mon6 %[3]s
	}
}
`, nftTable, iface, q, markBlocked, markAllowed)
}

func nftRun(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// nftSetup (re)creates the table atomically.
func nftSetup(iface string, queue uint16) error {
	return nftRun(fmt.Sprintf("add table inet %[1]s\ndelete table inet %[1]s\n%[2]s", nftTable, nftRuleset(iface, queue)))
}

func nftTeardown() error {
	return nftRun(fmt.Sprintf("add table inet %[1]s\ndelete table inet %[1]s\n", nftTable))
}

// nftSyncMonitored replaces the monitored address sets.
func nftSyncMonitored(ips []netip.Addr) error {
	var v4, v6 []string
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			v4 = append(v4, ip.Unmap().String())
		} else {
			v6 = append(v6, ip.String())
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "flush set inet %s mon4\nflush set inet %s mon6\n", nftTable, nftTable)
	if len(v4) > 0 {
		fmt.Fprintf(&b, "add element inet %s mon4 { %s }\n", nftTable, strings.Join(v4, ", "))
	}
	if len(v6) > 0 {
		fmt.Fprintf(&b, "add element inet %s mon6 { %s }\n", nftTable, strings.Join(v6, ", "))
	}
	return nftRun(b.String())
}

// nftKill adds a connection to the kill set: both directions get rejected.
func nftKill(k FlowKey) error {
	if k.Proto != protoTCP && k.Proto != protoUDP {
		return fmt.Errorf("only TCP and UDP connections can be killed")
	}
	set := "kill4"
	if !k.Src.Addr().Is4() {
		set = "kill6"
	}
	return nftRun(fmt.Sprintf("add element inet %s %s { %s . %s . %d . %s . %d }\n",
		nftTable, set, k.Src.Addr(), protoName(k.Proto), k.Src.Port(), k.Dst.Addr(), k.Dst.Port()))
}
