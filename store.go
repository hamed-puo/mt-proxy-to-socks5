package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Proxy struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Link      string `json:"link"`
	Server    string `json:"server"`
	Port      int    `json:"port"`
	Secret    string `json:"secret"`
	Kind      string `json:"kind"` // "" = MTProto, "vless"
	SocksPort int    `json:"socks_port"`
	User      string `json:"user"`
	Pass      string `json:"pass"`
	OutIP     string `json:"out_ip"`
	Single    bool   `json:"enabled"` // own SOCKS5 port is listening
	InPool    bool   `json:"in_pool"` // member of the main auto-select SOCKS5
	Created   int64  `json:"created"`
}

type Config struct {
	AdminUser  string   `json:"admin_user"`
	AdminSalt  string   `json:"admin_salt"`
	AdminHash  string   `json:"admin_hash"`
	PublicHost string   `json:"public_host"`
	SocksBind  string   `json:"socks_bind"`
	Schema     int      `json:"schema"`
	Pool       PoolCfg  `json:"pool"`
	Proxies    []*Proxy `json:"proxies"`
}

type Store struct {
	path     string
	mu       sync.Mutex
	cfg      Config
	runners  map[string]*Runner
	errs     map[string]string
	health   map[string]Health
	pool     *Runner
	poolErr  string
	checkNow chan struct{}
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func randToken(n int) string {
	const al = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	rand.Read(b)
	for i := range b {
		b[i] = al[int(b[i])%len(al)]
	}
	return string(b)
}

func hashPass(salt, pass string) string {
	h := sha256.Sum256([]byte(salt + ":" + pass))
	return hex.EncodeToString(h[:])
}

func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, runners: map[string]*Runner{}, errs: map[string]string{},
		health: map[string]Health{}, checkNow: make(chan struct{}, 1)}
	b, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(b, &s.cfg); err != nil {
			return nil, fmt.Errorf("config %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if s.cfg.Schema < 2 { // before per-config flags: every enabled config joined the pool
		for _, p := range s.cfg.Proxies {
			p.InPool = p.Single
		}
		s.cfg.Schema = 2
	}
	if s.cfg.SocksBind == "" {
		s.cfg.SocksBind = "0.0.0.0"
	}
	return s, nil
}

func (s *Store) saveLocked() error {
	os.MkdirAll(filepath.Dir(s.path), 0o700)
	b, _ := json.MarshalIndent(s.cfg, "", "  ")
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) SetAdmin(user, pass string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.AdminUser = user
	s.cfg.AdminSalt = randHex(16)
	s.cfg.AdminHash = hashPass(s.cfg.AdminSalt, pass)
	return s.saveLocked()
}

func (s *Store) HasAdmin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.AdminHash != ""
}

func (s *Store) CheckAdmin(user, pass string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return user == s.cfg.AdminUser && hashPass(s.cfg.AdminSalt, pass) == s.cfg.AdminHash
}

func (s *Store) startLocked(p *Proxy) {
	if r := s.runners[p.ID]; r != nil {
		r.Stop()
		delete(s.runners, p.ID)
	}
	delete(s.errs, p.ID)
	if !p.Single {
		return
	}
	r, err := StartRunner(*p, s.cfg.SocksBind)
	if err != nil {
		s.errs[p.ID] = err.Error()
		return
	}
	s.runners[p.ID] = r
}

func (s *Store) StartAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.cfg.Proxies {
		s.startLocked(p)
	}
	s.startPoolLocked()
}

func portFree(port int) bool {
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

type ProxyInput struct {
	Name      string `json:"name"`
	Link      string `json:"link"`
	SocksPort int    `json:"socks_port"`
	User      string `json:"user"`
	Pass      string `json:"pass"`
	OutIP     string `json:"out_ip"`
	Single    *bool  `json:"single"`
	InPool    *bool  `json:"in_pool"`
}

func boolOr(b *bool, def bool) bool {
	if b == nil {
		return def
	}
	return *b
}

func (s *Store) validate(in *ProxyInput, selfID string, panelPort int) (*Proxy, error) {
	var server, secret, kind, defName string
	var port int
	if k := linkKind(in.Link); k != "" {
		_, info, err := xrayOutbound(in.Link, "")
		if err != nil {
			return nil, err
		}
		in.Link = strings.TrimSpace(in.Link)
		if _, err := newXrayCheck(in.Link); err != nil {
			return nil, err
		}
		server, port, kind, defName = info.Server, info.Port, k, info.Name
		in.Link = strings.TrimSpace(in.Link)
	} else {
		var err error
		server, port, secret, err = ParseProxyLink(in.Link)
		if err != nil {
			return nil, err
		}
		if _, err := ParseSecret(secret); err != nil {
			return nil, err
		}
	}
	in.OutIP = strings.TrimSpace(in.OutIP)
	if in.OutIP != "" {
		if net.ParseIP(in.OutIP) == nil {
			return nil, errors.New("outgoing IP is not a valid IP address")
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(in.OutIP, "0"))
		if err != nil {
			return nil, fmt.Errorf("IP %s is not assigned to this server", in.OutIP)
		}
		ln.Close()
	}
	if len(in.User) > 255 || len(in.Pass) > 255 {
		return nil, errors.New("username/password too long")
	}
	if in.User == "" {
		in.User = "u" + randToken(7)
	}
	if in.Pass == "" {
		in.Pass = randToken(14)
	}
	used := map[int]bool{panelPort: true}
	if s.cfg.Pool.Port > 0 {
		used[s.cfg.Pool.Port] = true
	}
	for _, p := range s.cfg.Proxies {
		if p.ID != selfID {
			used[p.SocksPort] = true
		}
	}
	if in.SocksPort == 0 {
		for i := 0; i < 200; i++ {
			b := make([]byte, 2)
			rand.Read(b)
			cand := 20000 + (int(b[0])<<8|int(b[1]))%40000
			if !used[cand] && portFree(cand) {
				in.SocksPort = cand
				break
			}
		}
		if in.SocksPort == 0 {
			return nil, errors.New("no free port found")
		}
	}
	if in.SocksPort < 1 || in.SocksPort > 65535 {
		return nil, errors.New("invalid SOCKS port")
	}
	if used[in.SocksPort] {
		return nil, fmt.Errorf("port %d is already used by the panel or another proxy", in.SocksPort)
	}
	if in.Name == "" {
		in.Name = defName
	}
	if in.Name == "" {
		in.Name = server
	}
	return &Proxy{Name: in.Name, Link: in.Link, Server: server, Port: port, Secret: secret, Kind: kind,
		SocksPort: in.SocksPort, User: in.User, Pass: in.Pass, OutIP: in.OutIP, Single: boolOr(in.Single, true), InPool: boolOr(in.InPool, true)}, nil
}

func (s *Store) Add(in ProxyInput, panelPort int) (*Proxy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.validate(&in, "", panelPort)
	if err != nil {
		return nil, err
	}
	if !portFree(p.SocksPort) {
		return nil, fmt.Errorf("port %d is busy on this server", p.SocksPort)
	}
	p.ID = randHex(6)
	p.Created = time.Now().Unix()
	s.cfg.Proxies = append(s.cfg.Proxies, p)
	s.startLocked(p)
	go s.TriggerCheck()
	return p, s.saveLocked()
}

func (s *Store) Update(id string, in ProxyInput, panelPort int) (*Proxy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.find(id)
	if old == nil {
		return nil, errors.New("not found")
	}
	p, err := s.validate(&in, id, panelPort)
	if err != nil {
		return nil, err
	}
	if p.SocksPort != old.SocksPort && !portFree(p.SocksPort) {
		return nil, fmt.Errorf("port %d is busy on this server", p.SocksPort)
	}
	p.ID, p.Created = old.ID, old.Created
	p.Single, p.InPool = boolOr(in.Single, old.Single), boolOr(in.InPool, old.InPool)
	*old = *p
	delete(s.health, id)
	xrayDrop(id)
	s.startLocked(old)
	go s.TriggerCheck()
	return old, s.saveLocked()
}

func (s *Store) find(id string) *Proxy {
	for _, p := range s.cfg.Proxies {
		if p.ID == id {
			return p
		}
	}
	return nil
}

func (s *Store) Get(id string) (Proxy, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.find(id)
	if p == nil {
		return Proxy{}, false
	}
	return *p, true
}

func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.cfg.Proxies {
		if p.ID == id {
			p.Single = false
			s.startLocked(p)
			s.cfg.Proxies = append(s.cfg.Proxies[:i], s.cfg.Proxies[i+1:]...)
			delete(s.health, id)
			xrayDrop(id)
			return s.saveLocked()
		}
	}
	return errors.New("not found")
}

func (s *Store) SetFlags(id string, single, inPool *bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.find(id)
	if p == nil {
		return errors.New("not found")
	}
	if single != nil && *single != p.Single {
		if *single && !portFree(p.SocksPort) {
			return fmt.Errorf("port %d is busy on this server", p.SocksPort)
		}
		p.Single = *single
		s.startLocked(p)
	}
	if inPool != nil {
		p.InPool = *inPool
	}
	if !p.Single && !p.InPool {
		delete(s.health, p.ID)
	}
	go s.TriggerCheck()
	return s.saveLocked()
}

func (s *Store) SetPublicHost(h string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.PublicHost = h
	return s.saveLocked()
}

type ProxyView struct {
	Proxy
	Mode     string  `json:"mode"`
	Running  bool    `json:"running"`
	Error    string  `json:"error"`
	Active   int64   `json:"active"`
	Total    int64   `json:"total"`
	BytesUp  int64   `json:"bytes_up"`
	BytesDn  int64   `json:"bytes_dn"`
	TmeLink  string  `json:"tme_link"`
	TgLink   string  `json:"tg_link"`
	Socks5   string  `json:"socks5"`
	HostUsed string  `json:"host_used"`
	Health   *Health `json:"health"`
}

func (s *Store) View(fallbackHost string) (string, PoolView, []ProxyView) {
	s.mu.Lock()
	defer s.mu.Unlock()
	host := s.cfg.PublicHost
	if host == "" {
		host = fallbackHost
	}
	out := []ProxyView{}
	for _, p := range s.cfg.Proxies {
		v := ProxyView{Proxy: *p, HostUsed: host}
		if isXray(p.Kind) {
			v.Mode = xrayModeName(p.Link)
		} else if sec, err := ParseSecret(p.Secret); err == nil {
			v.Mode = sec.ModeName()
		}
		if r := s.runners[p.ID]; r != nil {
			v.Running = true
			v.Active = atomic.LoadInt64(&r.stats.Active)
			v.Total = atomic.LoadInt64(&r.stats.Total)
			v.BytesUp = atomic.LoadInt64(&r.stats.BytesUp)
			v.BytesDn = atomic.LoadInt64(&r.stats.BytesDn)
			v.Error, _ = r.stats.LastErr.Load().(string)
		}
		if e := s.errs[p.ID]; e != "" {
			v.Error = e
		}
		v.TmeLink, v.TgLink, v.Socks5 = socksLinks(host, p.SocksPort, p.User, p.Pass)
		if h, ok := s.health[p.ID]; ok {
			hh := h
			v.Health = &hh
		}
		out = append(out, v)
	}
	return s.cfg.PublicHost, s.poolView(host), out
}
