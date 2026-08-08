// Package webui serves the optional loopback-only local console.
package webui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/erkanrzgc/firewall/internal/enforcer"
	"github.com/erkanrzgc/firewall/internal/policy"
	"github.com/erkanrzgc/firewall/internal/service"
	"github.com/erkanrzgc/firewall/internal/store"
)

const (
	maxBodyBytes  = 4 << 20
	sessionCookie = "fw_session"
)

type Server struct {
	store          *store.Store
	service        *service.Service
	bootstrapToken string
	sessionToken   string
	csrfToken      string
	mu             sync.RWMutex
	requests       []time.Time
}

func New(statePath, bootstrapToken string) (*Server, error) {
	if len(bootstrapToken) < 32 {
		return nil, fmt.Errorf("bootstrap token must contain at least 32 characters")
	}
	state, err := store.Open(statePath, store.Options{})
	if err != nil {
		return nil, err
	}
	session, err := token(32)
	if err != nil {
		state.Close()
		return nil, err
	}
	csrf, err := token(24)
	if err != nil {
		state.Close()
		return nil, err
	}
	return &Server{
		store: state, service: service.New(state, enforcer.New(enforcerEnv())),
		bootstrapToken: bootstrapToken, sessionToken: session, csrfToken: csrf,
	}, nil
}

func enforcerEnv() string {
	switch os.Getenv("FIREWALL_ENFORCER") {
	case "nftables":
		return "nftables"
	default:
		return "audit"
	}
}

func (s *Server) Close() error { return s.store.Close() }

func (s *Server) ListenAndServe(ctx context.Context, ready func(string)) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /bootstrap", s.bootstrap)
	mux.HandleFunc("GET /", s.auth(s.index))
	mux.HandleFunc("GET /app.css", s.auth(s.css))
	mux.HandleFunc("GET /app.js", s.auth(s.javascript))
	mux.HandleFunc("GET /api/session", s.auth(s.session))
	mux.HandleFunc("GET /api/status", s.auth(s.status))
	mux.HandleFunc("GET /api/capabilities", s.auth(s.capabilities))
	mux.HandleFunc("GET /api/events", s.auth(s.events))
	mux.HandleFunc("POST /api/validate", s.authCSRF(s.validate))
	mux.HandleFunc("POST /api/plan", s.authCSRF(s.plan))
	mux.HandleFunc("POST /api/apply", s.authCSRF(s.apply))
	mux.HandleFunc("POST /api/confirm", s.authCSRF(s.confirm))
	mux.HandleFunc("POST /api/rollback", s.authCSRF(s.rollback))
	server := &http.Server{
		Handler:           s.securityHeaders(s.rateLimit(mux)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	done := make(chan error, 1)
	go func() {
		err := server.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		done <- err
	}()
	address := "http://" + listener.Addr().String()
	if ready != nil {
		ready(address)
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	return <-done
}

func (s *Server) bootstrap(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	provided := r.URL.Query().Get("token")
	if s.bootstrapToken == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(s.bootstrapToken)) != 1 {
		http.Error(w, "invalid or expired bootstrap token", http.StatusUnauthorized)
		return
	}
	s.bootstrapToken = ""
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: s.sessionToken, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: 3600,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookie)
		if err != nil || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(s.sessionToken)) != 1 {
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) authCSRF(next http.HandlerFunc) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(s.csrfToken)) != 1 {
			http.Error(w, "invalid CSRF token", http.StatusForbidden)
			return
		}
		next(w, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		now := time.Now()
		cutoff := now.Add(-time.Minute)
		kept := s.requests[:0]
		for _, request := range s.requests {
			if request.After(cutoff) {
				kept = append(kept, request)
			}
		}
		s.requests = kept
		if len(s.requests) >= 240 {
			s.mu.Unlock()
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		s.requests = append(s.requests, now)
		s.mu.Unlock()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) index(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, indexHTML)
}

func (s *Server) css(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = io.WriteString(w, appCSS)
}

func (s *Server) javascript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	_, _ = io.WriteString(w, appJS)
}

func (s *Server) session(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"csrfToken": s.csrfToken})
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	_, _ = s.service.Reconcile(r.Context())
	value, err := s.service.Status(r.Context())
	respond(w, value, err)
}

func (s *Server) capabilities(w http.ResponseWriter, r *http.Request) {
	respond(w, s.service.Capabilities(r.Context()), nil)
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	events, err := s.store.Events(r.Context(), after, 200)
	respond(w, events, err)
}

func (s *Server) validate(w http.ResponseWriter, r *http.Request) {
	p, err := readPolicy(w, r)
	if err == nil {
		err = s.service.Validate(r.Context(), p)
	}
	if err != nil {
		respond(w, nil, err)
		return
	}
	_, hash, _ := policy.Canonical(p)
	respond(w, map[string]any{"valid": true, "hash": hash, "warnings": policy.ShadowWarnings(p)}, nil)
}

func (s *Server) plan(w http.ResponseWriter, r *http.Request) {
	p, err := readPolicy(w, r)
	if err != nil {
		respond(w, nil, err)
		return
	}
	value, err := s.service.Plan(r.Context(), p)
	respond(w, value, err)
}

func (s *Server) apply(w http.ResponseWriter, r *http.Request) {
	p, err := readPolicy(w, r)
	if err != nil {
		respond(w, nil, err)
		return
	}
	var expected *int64
	if raw := r.URL.Query().Get("expectedRevision"); raw != "" {
		value, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || value < 0 {
			respond(w, nil, fmt.Errorf("invalid expectedRevision"))
			return
		}
		expected = &value
	}
	timeout := 120 * time.Second
	if raw := r.URL.Query().Get("confirmTimeout"); raw != "" {
		timeout, err = time.ParseDuration(raw)
		if err != nil {
			respond(w, nil, fmt.Errorf("invalid confirmTimeout"))
			return
		}
	}
	value, err := s.service.Apply(r.Context(), service.ApplyRequest{
		Policy: p, ExpectedRevision: expected,
		IdempotencyKey: r.Header.Get("Idempotency-Key"), ConfirmTimeout: timeout,
	})
	respond(w, value, err)
}

func (s *Server) confirm(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	err := decodeJSON(w, r, &body)
	if err == nil {
		var value store.Revision
		value, err = s.service.Confirm(r.Context(), body.Token)
		respond(w, value, err)
		return
	}
	respond(w, nil, err)
}

func (s *Server) rollback(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Reason string `json:"reason"`
	}
	err := decodeJSON(w, r, &body)
	if err == nil {
		if body.Reason == "" {
			body.Reason = "local console rollback"
		}
		var revision int64
		revision, err = s.service.Rollback(r.Context(), body.Reason)
		respond(w, map[string]any{"activeRevision": revision}, err)
		return
	}
	respond(w, nil, err)
}

func readPolicy(w http.ResponseWriter, r *http.Request) (*policy.Policy, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	return policy.Parse(data)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}

func respond(w http.ResponseWriter, value any, err error) {
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrRevisionConflict) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, value)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func token(size int) (string, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

const indexHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Firewall local console</title><link rel="stylesheet" href="/app.css"></head>
<body><main><header><div><p class="eyebrow">LOCAL CONSOLE</p><h1>Host firewall</h1></div><button id="refresh">Refresh</button></header>
<section class="grid"><article><h2>Status</h2><pre id="status">Loading…</pre></article><article><h2>Capabilities</h2><pre id="caps">Loading…</pre></article></section>
<section><h2>Typed policy</h2><textarea id="policy" spellcheck="false" aria-label="Policy YAML"></textarea>
<div class="actions"><button data-action="validate">Validate</button><button data-action="plan">Plan</button><button class="danger" data-action="apply">Apply in audit mode</button></div>
<div class="confirm"><input id="confirm-token" type="text" autocomplete="off" placeholder="Confirmation token"><button id="confirm">Confirm</button><button class="danger" id="rollback">Rollback</button></div>
<pre id="result">Policy changes require validation and a confirmation token.</pre></section>
<section><h2>Audit events</h2><pre id="events">Loading…</pre></section></main><script src="/app.js"></script></body></html>`

const appCSS = `:root{color-scheme:dark;font:15px ui-monospace,SFMono-Regular,Consolas,monospace;background:#090d12;color:#d9e2ec}
*{box-sizing:border-box}body{margin:0}main{max-width:1120px;margin:auto;padding:32px}header{display:flex;justify-content:space-between;align-items:center}
h1{font:700 34px system-ui;margin:4px 0 24px}h2{font:650 17px system-ui}.eyebrow{color:#66d9a8;font-size:12px;letter-spacing:.14em}
section,article{background:#101720;border:1px solid #273341;border-radius:10px;padding:18px;margin:16px 0}.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;background:none;border:0;padding:0}
.grid article{margin:0}pre{white-space:pre-wrap;overflow:auto;color:#a9bacb}textarea{width:100%;height:360px;background:#091018;color:#d9e2ec;border:1px solid #344354;border-radius:6px;padding:14px;resize:vertical}
button{background:#1b2937;color:#e7eef6;border:1px solid #3a4c60;border-radius:6px;padding:9px 13px;cursor:pointer}button:hover{border-color:#66d9a8}.actions{display:flex;gap:8px;margin-top:12px}.danger{border-color:#aa5c61}
input{flex:1;min-width:200px;background:#091018;color:#d9e2ec;border:1px solid #344354;border-radius:6px;padding:9px}.confirm{display:flex;gap:8px;margin-top:12px}
@media(max-width:720px){main{padding:16px}.grid{grid-template-columns:1fr}}`

const appJS = `let csrf="";
const example=` + "`" + `apiVersion: firewall.erkanrzgc.dev/v1
kind: HostFirewallPolicy
metadata:
  name: local-host
spec:
  mode: audit
  profile: workstation
  defaultInbound: deny
  defaultOutbound: allow
  rules:
    - id: audit-ssh
      precedence: 100
      direction: inbound
      action: audit
      family: any
      protocol: tcp
      ports: [{from: 22}]
      log: {enabled: true, samplePerMinute: 60}
` + "`" + `;
const out=(id,v)=>document.getElementById(id).textContent=JSON.stringify(v,null,2);
async function api(path,options={}){options.headers={...(options.headers||{}),"X-CSRF-Token":csrf};const r=await fetch(path,options);const j=await r.json();if(!r.ok)throw new Error(j.error||r.statusText);return j}
async function refresh(){try{const [s,c,e]=await Promise.all([api("/api/status"),api("/api/capabilities"),api("/api/events")]);out("status",s);out("caps",c);out("events",e)}catch(e){out("status",{error:e.message})}}
document.getElementById("policy").value=example;document.getElementById("refresh").onclick=refresh;
document.querySelectorAll("[data-action]").forEach(b=>b.onclick=async()=>{try{const action=b.dataset.action;const q=action==="apply"?"?confirmTimeout=120s":"";const v=await api("/api/"+action+q,{method:"POST",headers:{"Content-Type":"application/yaml","Idempotency-Key":crypto.randomUUID()},body:document.getElementById("policy").value});out("result",v);refresh()}catch(e){out("result",{error:e.message})}});
document.getElementById("confirm").onclick=async()=>{try{const v=await api("/api/confirm",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({token:document.getElementById("confirm-token").value})});out("result",v);refresh()}catch(e){out("result",{error:e.message})}};
document.getElementById("rollback").onclick=async()=>{try{const v=await api("/api/rollback",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({reason:"local console rollback"})});out("result",v);refresh()}catch(e){out("result",{error:e.message})}};
api("/api/session").then(s=>{csrf=s.csrfToken;refresh()}).catch(e=>out("status",{error:e.message}));`
