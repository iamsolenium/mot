# MoT — MITM over Tailscale

MoT is a Tailscale exit node that shows, per machine, every outgoing connection
and lets you cut or filter them.

It intercepts traffic from selected tailnet machines (via nftables + NFQUEUE),
inspects it (TLS SNI, HTTP Host, DNS), attributes every connection to a
machine, and applies allow/block rules you control from a built-in web UI.

## Features

- **Per-machine visibility** — every connection a monitored machine makes, with
  protocol, destination IP/port, domain name (from SNI, Host header or DNS),
  TLS/ECH detection and byte/packet counts.
- **Three modes per machine**
  - `observe` — record only, nothing is enforced.
  - `blocklist` — everything is allowed except what a rule blocks.
  - `allowlist` — everything is blocked except what a rule allows.
- **Rules** scoped globally or per machine, on `domain`, `ip`, `cidr` or
  `port` (optional `tcp`/`udp` protocol and ranges, e.g. `8000-8100/udp`).
  A block rule always wins over an allow rule inside the same scope.
- **Encrypted traffic toggles** — block QUIC (UDP/443) and/or encrypted DNS
  (DoT port 853, DoH on well-known resolvers) per machine, enforced in every
  mode.
- **Local DNS relay** — learns IP → domain mappings so connections without SNI
  can still be matched by domain rules.
- **Live kill** — drop a connection in both directions instantly, or let the
  rule engine re-evaluate all live connections when rules change.
- **Fail-open by design** — if MoT crashes, the kernel accepts packets
  (`queue … bypass`), so traffic is never cut.
- **Export** — CSV or JSON dump of a machine's flows, plus statistics and
  destinations views.
- **No build step for the UI** — the web dashboard (vanilla JS) is embedded in
  the binary.

## How it works

1. `nft` installs an `inet mot` table with a `forward` hook. Packets from
   monitored machines' Tailscale IPs are sent to an NFQUEUE; decided or
   already-known connections are accepted early via packet marks.
2. The Go process reads the queue, parses protocols (TLS SNI/ECH, HTTP Host,
   DNS queries), and builds one `Flow` record per connection.
3. `State.Decide` applies: per-machine toggles → machine rules → global rules
   → mode default. Blocked flows are rejected via nftables kill sets and
   conntrack marks; allowed flows are marked so they stop being inspected.
4. The embedded web UI (and a small REST API) drive everything: add machines,
   manage rules, kill flows, export data.

## Requirements

- Linux host with **nftables** and the `nf_tables` / `nf_queue` kernel modules.
- A machine running **tailscaled** whose LocalAPI socket is reachable
  (MoT talks to it to resolve peer identities and keep the monitored-IP sets
  in sync).
- The tailscaled container must run with `NET_ADMIN` and the host must allow
  packet forwarding (`net.ipv4.ip_forward=1`).
- To use MoT as an exit node: declare the tailscaled container as an exit node
  in the Tailadmin console, then point client devices at it.
- Optional: MagicDNS on, so the DNS relay can map IPs back to domains.

## Quick start (Docker)

```bash
git clone https://github.com/iamsolenium/mot && cd mot
# Edit docker-compose.yml: set TS_AUTHKEY and MOT_ADMINS.
docker compose up -d --build
```

The dashboard is then reachable at `http://<host>:8080` (protected by
`MOT_TOKEN` if set, or by tailnet identity otherwise).

## Configuration

All settings are read from environment variables:

| Variable | Default | Description |
|---|---|---|
| `MOT_LISTEN` | `:8080` | Address the web UI listens on |
| `MOT_DATA_DIR` | `/data` | Where `state.json` (machines + rules) is stored |
| `MOT_TS_SOCKET` | `/var/run/tailscale/tailscaled.sock` | tailscaled LocalAPI unix socket |
| `MOT_TS_IFACE` | `tailscale0` | Tailscale interface name |
| `MOT_QUEUE` | `0` | NFQUEUE number |
| `MOT_ADMINS` | *(empty)* | Tailnet login names allowed to open the UI over Tailscale |
| `MOT_TOKEN` | *(empty)* | Token required for non-tailnet access (HTTP basic auth password or `?token=`) |
| `MOT_DNS_RELAY` | `true` | Run the local DNS relay to learn IP → domain mappings |
| `MOT_DNS_UPSTREAM` | *(from resolv.conf)* | Upstream resolvers for the relay |
| `MOT_MAX_FLOWS` | `20000` | Max connections kept in memory per machine |
| `MOT_PACKET_LIMIT` | `10` | Packets inspected per connection before a final decision |
| `MOT_DEBUG` | *(unset)* | Any value enables debug logging |

## Access control

- Requests arriving **over Tailscale**: allowed only for logins listed in
  `MOT_ADMINS` (resolved via tailscaled's `WhoIs`, no password needed).
- Requests from **outside the tailnet** (published port): require `MOT_TOKEN`
  if set (basic auth password, or a one-time `?token=` that sets a cookie).
- State-changing requests must be **same-origin** (CSRF protection).
- Security headers (`X-Frame-Options`, CSP, etc.) are always set.

## Limitations

- Only TCP and UDP connections can be killed; ICMP flows are recorded but not
  blockable.
- A connection is decided after at most `MOT_PACKET_LIMIT` packets; very long
  flows may never be fully classified.
- ECH (Encrypted Client Hello) hides the SNI, so domain rules can't match
  those connections — use IP/CIDR rules or enable the DNS relay.
- State (machines, rules, hit counters) is persisted to a single JSON file;
  concurrent instances are not supported.

## Development

```bash
go test ./...
go vet ./...
```

`MOT_DEBUG=1 go run .` for verbose logs. The web UI is served from the
embedded `web/` directory — no separate build.

## License

MIT — see [LICENSE](LICENSE).