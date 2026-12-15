// MoT (MITM over Tailscale) is a Tailscale exit node that shows, per
// machine, every outgoing connection and lets you cut or filter them.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

var version = "dev"

type App struct {
	cfg     Config
	state   *State
	store   *Store
	ts      *TSClient
	peers   *PeerCache
	started time.Time
}

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel()})))
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func logLevel() slog.Level {
	if os.Getenv("MOT_DEBUG") != "" {
		return slog.LevelDebug
	}
	return slog.LevelInfo
}

func run() error {
	cfg := loadConfig()
	state, err := LoadState(cfg.DataDir)
	if err != nil {
		return err
	}
	ts := NewTSClient(cfg.TSSocket)
	a := &App{
		cfg: cfg, state: state, store: NewStore(cfg.MaxFlows), ts: ts,
		peers: NewPeerCache(ts), started: time.Now(),
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := nftSetup(cfg.TSIface, cfg.Queue); err != nil {
		return err
	}
	defer func() {
		if err := nftTeardown(); err != nil {
			slog.Warn("nft teardown", "err", err)
		}
	}()
	if err := nftSyncMonitored(state.MonitoredIPs()); err != nil {
		return err
	}

	if cfg.DNSRelay {
		relay, err := NewDNSRelay(cfg.DNSUpstream, a.store.dns)
		if err == nil {
			err = relay.Start(ctx)
		}
		if err != nil {
			slog.Warn("dns relay disabled", "err", err)
		} else {
			defer relay.Restore()
		}
	}

	errc := make(chan error, 3)
	go func() { errc <- wrap("nfqueue", a.runQueue(ctx)) }()
	go func() { errc <- wrap("conntrack", a.runConntrack(ctx)) }()
	go a.peers.Run(ctx, a.onPeers)
	go a.housekeeping(ctx)

	srv := &http.Server{Addr: cfg.Listen, Handler: a.routes(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- wrap("http", err)
		}
	}()
	slog.Info("MoT started", "version", version, "listen", cfg.Listen, "iface", cfg.TSIface, "machines", len(state.Machines()))

	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	stop()
	return err
}

func wrap(what string, err error) error {
	if err == nil {
		return nil
	}
	return errors.New(what + ": " + err.Error())
}

// onPeers keeps machine metadata and the nftables sets in sync with the tailnet.
func (a *App) onPeers() {
	if a.state.SyncPeers(a.peers.Get) {
		a.syncSets()
	}
}

func (a *App) syncSets() {
	if err := nftSyncMonitored(a.state.MonitoredIPs()); err != nil {
		slog.Error("sync monitored set", "err", err)
	}
}

func (a *App) housekeeping(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.store.dns.Prune()
		}
	}
}

// killFlow rejects a live connection in both directions.
func (a *App) killFlow(f Flow, reason string) error {
	if err := nftKill(f.key); err != nil {
		return err
	}
	if err := deleteConntrack(f.key); err != nil {
		slog.Debug("conntrack delete", "err", err)
	}
	a.store.SetState(f.ID, StateKilled, reason)
	return nil
}

// reevaluate applies the current rules to the machine's live connections and
// kills the ones that are now blocked.
func (a *App) reevaluate(machineID string) int {
	m, ok := a.state.Machine(machineID)
	if !ok {
		return 0
	}
	n := 0
	for _, f := range a.store.ActiveFlows(machineID) {
		d := a.state.Decide(m, f.facts(a.store.dns.Lookup(machineID, f.dst)))
		if d.Block && !(d.Default && !f.decided && f.Host == "") {
			if err := a.killFlow(f, d.Reason); err == nil {
				a.store.SetState(f.ID, StateBlocked, d.Reason)
				n++
			}
		}
	}
	return n
}

// reevaluateAll is used after a global rule change.
func (a *App) reevaluateAll() {
	for _, m := range a.state.Machines() {
		a.reevaluate(m.ID)
	}
}
