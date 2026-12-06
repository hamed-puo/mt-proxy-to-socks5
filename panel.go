package main

import (
	_ "embed"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/index.html
var indexHTML []byte

type Panel struct {
	st       *Store
	port     int
	mu       sync.Mutex
	sessions map[string]time.Time
	fails    map[string][]time.Time
}

func NewPanel(st *Store, port int) *Panel {
	return &Panel{st: st, port: port, sessions: map[string]time.Time{}, fails: map[string][]time.Time{}}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func jerr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (pn *Panel) authed(r *http.Request) bool {
	c, err := r.Cookie("mts_session")
	if err != nil {
		return false
	}
	pn.mu.Lock()
	defer pn.mu.Unlock()
	exp, ok := pn.sessions[c.Value]
	if !ok || time.Now().After(exp) {
		delete(pn.sessions, c.Value)
		return false
	}
	return true
}

func clientIP(r *http.Request) string {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

func reqHost(r *http.Request) string {
	h := r.Host
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.Trim(h, "[]")
}

func (pn *Panel) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(indexHTML)
	})

	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		pn.mu.Lock()
		var recent []time.Time
		for _, t := range pn.fails[ip] {
			if time.Since(t) < 10*time.Minute {
				recent = append(recent, t)
			}
		}
		pn.fails[ip] = recent
		pn.mu.Unlock()
		if len(recent) >= 8 {
			jerr(w, 429, "too many attempts, wait 10 minutes")
			return
		}
		var in struct{ User, Pass string }
		json.NewDecoder(r.Body).Decode(&in)
		if !pn.st.CheckAdmin(in.User, in.Pass) {
			pn.mu.Lock()
			pn.fails[ip] = append(pn.fails[ip], time.Now())
			pn.mu.Unlock()
			jerr(w, 401, "wrong username or password")
			return
		}
		tok := randHex(24)
		pn.mu.Lock()
		pn.sessions[tok] = time.Now().Add(7 * 24 * time.Hour)
		pn.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "mts_session", Value: tok, Path: "/", HttpOnly: true,
			SameSite: http.SameSiteStrictMode, MaxAge: 7 * 24 * 3600})
		writeJSON(w, 200, map[string]bool{"ok": true})
	})

	api := http.NewServeMux()
	api.HandleFunc("POST /api/logout", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("mts_session"); err == nil {
			pn.mu.Lock()
			delete(pn.sessions, c.Value)
			pn.mu.Unlock()
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	api.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		ph, pool, list := pn.st.View(reqHost(r))
		writeJSON(w, 200, map[string]any{"public_host": ph, "detected_host": reqHost(r), "pool": pool, "proxies": list})
	})
	api.HandleFunc("POST /api/proxies", func(w http.ResponseWriter, r *http.Request) {
		var in ProxyInput
		json.NewDecoder(r.Body).Decode(&in)
		p, err := pn.st.Add(in, pn.port)
		if err != nil {
			jerr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, p)
	})
	api.HandleFunc("PUT /api/proxies/{id}", func(w http.ResponseWriter, r *http.Request) {
		var in ProxyInput
		json.NewDecoder(r.Body).Decode(&in)
		p, err := pn.st.Update(r.PathValue("id"), in, pn.port)
		if err != nil {
			jerr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, p)
	})
	api.HandleFunc("DELETE /api/proxies/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := pn.st.Delete(r.PathValue("id")); err != nil {
			jerr(w, 404, err.Error())
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	api.HandleFunc("POST /api/proxies/{id}/flags", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Single *bool `json:"single"`
			InPool *bool `json:"in_pool"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		if err := pn.st.SetFlags(r.PathValue("id"), in.Single, in.InPool); err != nil {
			jerr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	api.HandleFunc("POST /api/proxies/{id}/test", func(w http.ResponseWriter, r *http.Request) {
		p, ok := pn.st.Get(r.PathValue("id"))
		if !ok {
			jerr(w, 404, "not found")
			return
		}
		var d time.Duration
		var err error
		if p.Single { // full path through its own SOCKS5 port
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(p.SocksPort))
			d, err = TestThroughSocks(addr, p.User, p.Pass, true, tagIntermediate, 2)
		} else {
			d, err = ProbeMTProxy(p)
		}
		if err != nil {
			jerr(w, 502, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "ms": d.Milliseconds()})
	})
	api.HandleFunc("POST /api/pool", func(w http.ResponseWriter, r *http.Request) {
		var in PoolCfg
		json.NewDecoder(r.Body).Decode(&in)
		if err := pn.st.SetPool(in, pn.port); err != nil {
			jerr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	api.HandleFunc("POST /api/check", func(w http.ResponseWriter, r *http.Request) {
		pn.st.TriggerCheck()
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	api.HandleFunc("POST /api/settings", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			PublicHost string `json:"public_host"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		if err := pn.st.SetPublicHost(strings.TrimSpace(in.PublicHost)); err != nil {
			jerr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	api.HandleFunc("POST /api/password", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ User, Old, New string }
		json.NewDecoder(r.Body).Decode(&in)
		pn.st.mu.Lock()
		cur := pn.st.cfg.AdminUser
		pn.st.mu.Unlock()
		if !pn.st.CheckAdmin(cur, in.Old) {
			jerr(w, 400, "current password is wrong")
			return
		}
		if len(in.New) < 6 {
			jerr(w, 400, "new password must be at least 6 characters")
			return
		}
		if in.User == "" {
			in.User = cur
		}
		pn.st.SetAdmin(in.User, in.New)
		writeJSON(w, 200, map[string]bool{"ok": true})
	})

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		if !pn.authed(r) {
			jerr(w, 401, "login required")
			return
		}
		// basic CSRF guard: state-changing requests must be JSON from our page
		if r.Method != http.MethodGet && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			jerr(w, 400, "bad request")
			return
		}
		api.ServeHTTP(w, r)
	})
	return mux
}
