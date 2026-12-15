package main

import (
	"crypto/subtle"
	"embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed web
var webFS embed.FS

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", http.FileServerFS(static))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })

	mux.HandleFunc("GET /api/status", a.apiStatus)
	mux.HandleFunc("GET /api/peers", a.apiPeers)
	mux.HandleFunc("GET /api/machines", a.apiMachines)
	mux.HandleFunc("POST /api/machines", a.apiAddMachine)
	mux.HandleFunc("PATCH /api/machines/{id}", a.apiPatchMachine)
	mux.HandleFunc("DELETE /api/machines/{id}", a.apiRemoveMachine)
	mux.HandleFunc("POST /api/machines/{id}/clear", a.apiClear)
	mux.HandleFunc("GET /api/machines/{id}/flows", a.apiFlows)
	mux.HandleFunc("GET /api/machines/{id}/destinations", a.apiDestinations)
	mux.HandleFunc("GET /api/machines/{id}/stats", a.apiStats)
	mux.HandleFunc("GET /api/machines/{id}/export", a.apiExport)
	mux.HandleFunc("POST /api/machines/{id}/allowlist-from-observed", a.apiAllowObserved)
	mux.HandleFunc("POST /api/flows/{id}/kill", a.apiKill)
	mux.HandleFunc("GET /api/rules", a.apiRules)
	mux.HandleFunc("POST /api/rules", a.apiAddRules)
	mux.HandleFunc("DELETE /api/rules/{id}", a.apiDeleteRule)
	return a.secure(mux)
}

// secure enforces access control:
//   - requests arriving over Tailscale are allowed only for logins listed in
//     MOT_ADMINS (identity from tailscaled's WhoIs, no password needed);
//   - other requests (published Docker port) need MOT_TOKEN if it is set;
//   - state-changing requests must be same-origin.
func (a *App) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if isTailnet(ap.Addr()) {
			login, err := a.ts.WhoIs(r.Context(), ap.String())
			if err != nil || !slices.Contains(a.cfg.Admins, login) {
				http.Error(w, "forbidden: tailnet user not in MOT_ADMINS", http.StatusForbidden)
				return
			}
		} else if a.cfg.Token != "" && !a.tokenOK(w, r) {
			w.Header().Set("WWW-Authenticate", `Basic realm="MoT"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOrigin(r) {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// tokenOK accepts the token as HTTP basic auth password (any user name) or
// as ?token= once, which then sets a cookie.
func (a *App) tokenOK(w http.ResponseWriter, r *http.Request) bool {
	eq := func(s string) bool { return subtle.ConstantTimeCompare([]byte(s), []byte(a.cfg.Token)) == 1 }
	if _, p, ok := r.BasicAuth(); ok && eq(p) {
		return true
	}
	if c, err := r.Cookie("mot_token"); err == nil && eq(c.Value) {
		return true
	}
	if t := r.URL.Query().Get("token"); t != "" && eq(t) {
		http.SetCookie(w, &http.Cookie{Name: "mot_token", Value: t, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
		return true
	}
	return false
}

func sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return r.Header.Get("Sec-Fetch-Site") == "" || r.Header.Get("Sec-Fetch-Site") == "same-origin"
	}
	u, err := url.Parse(o)
	return err == nil && u.Host == r.Host
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4<<20))
	return dec.Decode(v)
}

func (a *App) apiStatus(w http.ResponseWriter, _ *http.Request) {
	self, backend, err := a.peers.Self()
	resp := map[string]any{
		"version": version, "startedAt": a.started, "backendState": backend,
		"self": self, "tailscaleError": nil,
	}
	if err != nil {
		resp["tailscaleError"] = err.Error()
	}
	writeJSON(w, resp)
}

const liveWindow = 30 * time.Second

type peerView struct {
	Peer
	Added       bool      `json:"added"`
	LastExitUse time.Time `json:"lastExitUse,omitzero"`
	UsingExit   bool      `json:"usingExit"`
}

func (a *App) apiPeers(w http.ResponseWriter, _ *http.Request) {
	now := time.Now()
	var out []peerView
	for _, p := range a.peers.List() {
		_, added := a.state.Machine(p.ID)
		t := a.store.LastSeenSource(p.IPs)
		out = append(out, peerView{Peer: p, Added: added, LastExitUse: t, UsingExit: !t.IsZero() && now.Sub(t) < 2*time.Minute})
	}
	writeJSON(w, out)
}

type machineView struct {
	Machine
	Online       bool      `json:"online"`
	Live         bool      `json:"live"`
	LastActivity time.Time `json:"lastActivity,omitzero"`
	Flows        int       `json:"flows"`
	Active       int       `json:"active"`
}

func (a *App) machineView(m Machine) machineView {
	act := a.store.Activity(m.ID)
	p, _ := a.peers.Get(m.ID)
	return machineView{
		Machine: m, Online: p.Online, LastActivity: act.LastActivity,
		Live:  !act.LastActivity.IsZero() && time.Since(act.LastActivity) < liveWindow,
		Flows: act.Flows, Active: act.Active,
	}
}

func (a *App) apiMachines(w http.ResponseWriter, _ *http.Request) {
	out := []machineView{}
	for _, m := range a.state.Machines() {
		out = append(out, a.machineView(m))
	}
	writeJSON(w, out)
}

func (a *App) apiAddMachine(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	p, ok := a.peers.Get(req.ID)
	if !ok {
		writeErr(w, http.StatusNotFound, errors.New("unknown tailnet node"))
		return
	}
	m, err := a.state.AddMachine(p)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	a.syncSets()
	slog.Info("machine added", "name", m.Name, "ips", m.IPs)
	writeJSON(w, a.machineView(m))
}

func (a *App) apiPatchMachine(w http.ResponseWriter, r *http.Request) {
	var p MachinePatch
	if err := readJSON(r, &p); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	m, err := a.state.PatchMachine(r.PathValue("id"), p)
	if errors.Is(err, errNotFound) {
		writeErr(w, http.StatusNotFound, err)
		return
	} else if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	killed := a.reevaluate(m.ID)
	writeJSON(w, map[string]any{"machine": a.machineView(m), "killed": killed})
}

func (a *App) apiRemoveMachine(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.state.RemoveMachine(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	a.syncSets()
	a.store.Clear(id)
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) apiClear(w http.ResponseWriter, r *http.Request) {
	a.store.Clear(r.PathValue("id"))
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) requireMachine(w http.ResponseWriter, r *http.Request) (Machine, bool) {
	m, ok := a.state.Machine(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, errors.New("machine not monitored"))
	}
	return m, ok
}

// filterFlows applies ?state= and ?q= (substring on host, IP, port, service).
func filterFlows(flows []Flow, r *http.Request) []Flow {
	state := r.URL.Query().Get("state")
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	out := flows[:0]
	for _, f := range flows {
		switch state {
		case "active":
			if !isLive(&f) {
				continue
			}
		case "blocked":
			if f.State != StateBlocked && f.State != StateKilled {
				continue
			}
		}
		if q != "" {
			hay := strings.ToLower(fmt.Sprintf("%s %s %d %s %s %s", f.Host, f.DstIP, f.DstPort, f.Proto, f.Service, f.Reason))
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, f)
	}
	return out
}

func (a *App) apiFlows(w http.ResponseWriter, r *http.Request) {
	m, ok := a.requireMachine(w, r)
	if !ok {
		return
	}
	flows := filterFlows(a.store.Flows(m.ID), r)
	total := len(flows)
	limit := 500
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = min(l, 5000)
	}
	if len(flows) > limit {
		flows = flows[:limit]
	}
	if flows == nil {
		flows = []Flow{}
	}
	writeJSON(w, map[string]any{"total": total, "flows": flows})
}

func (a *App) apiDestinations(w http.ResponseWriter, r *http.Request) {
	m, ok := a.requireMachine(w, r)
	if !ok {
		return
	}
	d := a.store.Destinations(m.ID)
	if d == nil {
		d = []Destination{}
	}
	writeJSON(w, d)
}

func (a *App) apiStats(w http.ResponseWriter, r *http.Request) {
	m, ok := a.requireMachine(w, r)
	if !ok {
		return
	}
	writeJSON(w, a.store.Stats(m.ID, time.Now()))
}

func (a *App) apiExport(w http.ResponseWriter, r *http.Request) {
	m, ok := a.requireMachine(w, r)
	if !ok {
		return
	}
	flows := a.store.Flows(m.ID)
	name := fmt.Sprintf("mot-%s-%s", m.Name, time.Now().Format("20060102-150405"))
	if r.URL.Query().Get("format") == "csv" {
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"id", "start", "end", "state", "reason", "proto", "host", "host_source", "dst_ip", "dst_port", "service", "bytes_out", "bytes_in", "packets_out", "packets_in", "tls", "ech"})
		for _, f := range flows {
			end := ""
			if !f.End.IsZero() {
				end = f.End.Format(time.RFC3339)
			}
			_ = cw.Write([]string{
				strconv.FormatUint(f.ID, 10), f.Start.Format(time.RFC3339), end, string(f.State), f.Reason,
				f.Proto, f.Host, f.HostSource, f.DstIP, strconv.Itoa(int(f.DstPort)), f.Service,
				strconv.FormatUint(f.BytesOut, 10), strconv.FormatUint(f.BytesIn, 10),
				strconv.FormatUint(f.PktsOut, 10), strconv.FormatUint(f.PktsIn, 10),
				strconv.FormatBool(f.TLS), strconv.FormatBool(f.ECH),
			})
		}
		cw.Flush()
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.json"`)
	writeJSON(w, map[string]any{
		"machine": m, "exportedAt": time.Now(), "stats": a.store.Stats(m.ID, time.Now()),
		"destinations": a.store.Destinations(m.ID), "flows": flows,
	})
}

// apiAllowObserved turns every domain seen so far into machine allow rules,
// the usual first step before switching a machine to allowlist mode.
func (a *App) apiAllowObserved(w http.ResponseWriter, r *http.Request) {
	m, ok := a.requireMachine(w, r)
	if !ok {
		return
	}
	seen := map[string]bool{}
	var rules []Rule
	for _, d := range a.store.Destinations(m.ID) {
		if d.Blocked == d.Conns {
			continue
		}
		v, typ := d.Domain, "domain"
		if !d.Named {
			v, typ = d.Host, "ip"
		}
		if v == "" || seen[typ+v] {
			continue
		}
		seen[typ+v] = true
		rules = append(rules, Rule{Scope: m.ID, Action: "allow", Type: typ, Value: v, Note: "from observed traffic"})
	}
	added, err := a.state.AddRules(rules)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, map[string]any{"added": len(added)})
}

func (a *App) apiKill(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	f, ok := a.store.FlowByID(id)
	if !ok {
		writeErr(w, http.StatusNotFound, errNotFound)
		return
	}
	if !isLive(&f) {
		writeErr(w, http.StatusConflict, errors.New("connection is not active"))
		return
	}
	if err := a.killFlow(f, "killed manually"); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) apiRules(w http.ResponseWriter, r *http.Request) {
	rules := a.state.Rules(r.URL.Query().Get("scope"))
	if rules == nil {
		rules = []Rule{}
	}
	writeJSON(w, rules)
}

// apiAddRules accepts one rule, or {"rules":[...]} for bulk import.
func (a *App) apiAddRules(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rule
		Rules []Rule `json:"rules"`
		Apply bool   `json:"apply"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	in := req.Rules
	if len(in) == 0 {
		in = []Rule{req.Rule}
	}
	added, err := a.state.AddRules(in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	killed := 0
	scopes := map[string]bool{}
	for _, r := range added {
		scopes[r.Scope] = true
	}
	if scopes[ScopeGlobal] {
		a.reevaluateAll()
	} else {
		for s := range scopes {
			killed += a.reevaluate(s)
		}
	}
	if added == nil {
		added = []Rule{}
	}
	writeJSON(w, map[string]any{"added": added, "killed": killed})
}

func (a *App) apiDeleteRule(w http.ResponseWriter, r *http.Request) {
	rule, err := a.state.DeleteRule(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	// Removing an allow rule can block live connections in allowlist mode.
	if rule.Scope == ScopeGlobal {
		a.reevaluateAll()
	} else {
		a.reevaluate(rule.Scope)
	}
	w.WriteHeader(http.StatusNoContent)
}
