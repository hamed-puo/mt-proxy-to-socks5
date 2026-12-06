package main

// Pool: one SOCKS5 endpoint that always routes through the fastest
// working config. A background checker pings every config that is in use.

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type PoolCfg struct {
	Enabled  bool   `json:"enabled"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Pass     string `json:"pass"`
	Interval int    `json:"interval"` // seconds between checks
}

type Health struct {
	OK      bool   `json:"ok"`
	Ms      int64  `json:"ms"`
	Err     string `json:"err"`
	Checked int64  `json:"checked"`
}

func (s *Store) interval() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.Pool.Interval < 10 {
		return 60 * time.Second
	}
	return time.Duration(s.cfg.Pool.Interval) * time.Second
}

// RunChecker pings all enabled configs forever.
func (s *Store) RunChecker() {
	for {
		s.CheckAll()
		select {
		case <-time.After(s.interval()):
		case <-s.checkNow:
		}
	}
}

func (s *Store) CheckAll() {
	s.mu.Lock()
	var list []Proxy
	for _, p := range s.cfg.Proxies {
		if p.Single || p.InPool {
			list = append(list, *p)
		}
	}
	s.mu.Unlock()

	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)
	for _, p := range list {
		wg.Add(1)
		sem <- struct{}{}
		go func(p Proxy) {
			defer func() { <-sem; wg.Done() }()
			d, err := ProbeMTProxy(p)
			// second try on failure, to avoid dropping a config on one lost packet
			if err != nil {
				d, err = ProbeMTProxy(p)
			}
			h := Health{OK: err == nil, Ms: d.Milliseconds(), Checked: time.Now().Unix()}
			if err != nil {
				h.Err = err.Error()
			}
			s.mu.Lock()
			s.health[p.ID] = h
			s.mu.Unlock()
		}(p)
	}
	wg.Wait()
	if best := s.poolCandidates(); len(best) > 0 {
		log.Printf("[pool] check done, best: %s", best[0].Name)
	} else if len(list) > 0 {
		log.Printf("[pool] check done, no config is working")
	}
}

func (s *Store) TriggerCheck() {
	select {
	case s.checkNow <- struct{}{}:
	default:
	}
}

// poolCandidates: healthy configs by ping, then never-checked ones.
func (s *Store) poolCandidates() []Proxy {
	s.mu.Lock()
	defer s.mu.Unlock()
	var good, unknown []Proxy
	for _, p := range s.cfg.Proxies {
		if !p.InPool {
			continue
		}
		h, ok := s.health[p.ID]
		switch {
		case !ok:
			unknown = append(unknown, *p)
		case h.OK:
			good = append(good, *p)
		}
	}
	sort.SliceStable(good, func(i, j int) bool { return s.health[good[i].ID].Ms < s.health[good[j].ID].Ms })
	return append(good, unknown...)
}

func (s *Store) markFailed(id string, err error) {
	s.mu.Lock()
	h := s.health[id]
	h.OK, h.Err, h.Checked = false, err.Error(), time.Now().Unix()
	s.health[id] = h
	s.mu.Unlock()
	s.TriggerCheck()
}

func (s *Store) startPoolLocked() {
	if s.pool != nil {
		s.pool.Stop()
		s.pool = nil
	}
	s.poolErr = ""
	pc := s.cfg.Pool
	if !pc.Enabled || pc.Port == 0 {
		return
	}
	r, err := startListener("pool", pc.User, pc.Pass, s.cfg.SocksBind, pc.Port, s.poolCandidates, s.markFailed)
	if err != nil {
		s.poolErr = err.Error()
		return
	}
	s.pool = r
}

func (s *Store) SetPool(in PoolCfg, panelPort int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	in.User, in.Pass = strings.TrimSpace(in.User), strings.TrimSpace(in.Pass)
	if in.User == "" {
		in.User = "u" + randToken(7)
	}
	if in.Pass == "" {
		in.Pass = randToken(14)
	}
	if len(in.User) > 255 || len(in.Pass) > 255 {
		return errors.New("username/password too long")
	}
	if in.Interval == 0 {
		in.Interval = 60
	}
	if in.Interval < 10 {
		return errors.New("check interval must be at least 10 seconds")
	}
	if in.Port < 1 || in.Port > 65535 {
		return errors.New("invalid pool port")
	}
	if in.Port == panelPort {
		return errors.New("pool port is the panel port")
	}
	for _, p := range s.cfg.Proxies {
		if p.SocksPort == in.Port {
			return fmt.Errorf("port %d is used by config %s", in.Port, p.Name)
		}
	}
	if in.Port != s.cfg.Pool.Port || s.pool == nil {
		if in.Enabled && !portFree(in.Port) {
			return fmt.Errorf("port %d is busy on this server", in.Port)
		}
	}
	s.cfg.Pool = in
	s.startPoolLocked()
	return s.saveLocked()
}

type PoolView struct {
	PoolCfg
	Running bool   `json:"running"`
	Error   string `json:"error"`
	Best    string `json:"best"`
	BestMs  int64  `json:"best_ms"`
	Last    string `json:"last_used"`
	Active  int64  `json:"active"`
	Total   int64  `json:"total"`
	BytesUp int64  `json:"bytes_up"`
	BytesDn int64  `json:"bytes_dn"`
	TmeLink string `json:"tme_link"`
	TgLink  string `json:"tg_link"`
	Socks5  string `json:"socks5"`
}

func socksLinks(host string, port int, user, pass string) (tme, tg, s5 string) {
	qe := func(x string) string { return strings.ReplaceAll(url.QueryEscape(x), "+", "%20") }
	q := "server=" + qe(host) + "&port=" + strconv.Itoa(port) + "&user=" + qe(user) + "&pass=" + qe(pass)
	return "https://t.me/socks?" + q, "tg://socks?" + q,
		"socks5://" + url.UserPassword(user, pass).String() + "@" + net.JoinHostPort(host, strconv.Itoa(port))
}

func (s *Store) poolView(host string) PoolView {
	v := PoolView{PoolCfg: s.cfg.Pool, Error: s.poolErr}
	if v.Interval == 0 {
		v.Interval = 60
	}
	if r := s.pool; r != nil {
		v.Running = true
		v.Active = atomic.LoadInt64(&r.stats.Active)
		v.Total = atomic.LoadInt64(&r.stats.Total)
		v.BytesUp = atomic.LoadInt64(&r.stats.BytesUp)
		v.BytesDn = atomic.LoadInt64(&r.stats.BytesDn)
		v.Last, _ = r.lastUsed.Load().(string)
		if e, _ := r.stats.LastErr.Load().(string); e != "" && v.Error == "" {
			v.Error = e
		}
	}
	var bestMs int64 = -1
	for _, p := range s.cfg.Proxies {
		if h, ok := s.health[p.ID]; ok && h.OK && p.InPool && (bestMs < 0 || h.Ms < bestMs) {
			bestMs, v.Best, v.BestMs = h.Ms, p.Name, h.Ms
		}
	}
	if v.Port > 0 {
		v.TmeLink, v.TgLink, v.Socks5 = socksLinks(host, v.Port, v.User, v.Pass)
	}
	return v
}
