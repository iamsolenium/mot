package main

import (
	"os"
	"strconv"
	"strings"
)

// Config holds runtime settings, all read from MOT_* environment variables.
type Config struct {
	Listen      string   // MOT_LISTEN: address the web UI listens on inside the container
	DataDir     string   // MOT_DATA_DIR: where state.json (machines + rules) is stored
	TSSocket    string   // MOT_TS_SOCKET: tailscaled LocalAPI unix socket
	TSIface     string   // MOT_TS_IFACE: Tailscale interface name
	Queue       uint16   // MOT_QUEUE: NFQUEUE number
	Admins      []string // MOT_ADMINS: tailnet login names allowed to open the UI over Tailscale
	Token       string   // MOT_TOKEN: optional token required for non-tailnet access
	DNSRelay    bool     // MOT_DNS_RELAY: run the local DNS relay to learn IP -> domain mappings
	DNSUpstream []string // MOT_DNS_UPSTREAM: upstream resolvers for the relay (default: from resolv.conf)
	MaxFlows    int      // MOT_MAX_FLOWS: max connections kept in memory per machine
	PacketLimit int      // MOT_PACKET_LIMIT: packets inspected per connection before a final decision
}

func loadConfig() Config {
	return Config{
		Listen:      env("MOT_LISTEN", ":8080"),
		DataDir:     env("MOT_DATA_DIR", "/data"),
		TSSocket:    env("MOT_TS_SOCKET", "/var/run/tailscale/tailscaled.sock"),
		TSIface:     env("MOT_TS_IFACE", "tailscale0"),
		Queue:       uint16(envInt("MOT_QUEUE", 0)),
		Admins:      envList("MOT_ADMINS"),
		Token:       os.Getenv("MOT_TOKEN"),
		DNSRelay:    envBool("MOT_DNS_RELAY", true),
		DNSUpstream: envList("MOT_DNS_UPSTREAM"),
		MaxFlows:    envInt("MOT_MAX_FLOWS", 20000),
		PacketLimit: envInt("MOT_PACKET_LIMIT", 10),
	}
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return def
}

func envBool(k string, def bool) bool {
	if v, err := strconv.ParseBool(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func envList(k string) []string {
	var out []string
	for _, s := range strings.Split(os.Getenv(k), ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
