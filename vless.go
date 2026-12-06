package main

// VLESS upstreams, run through an embedded xray-core instance per config.
// A VLESS upstream is a general proxy, so its SOCKS5 relays any TCP traffic.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
)

const (
	KindVLESS = "vless"
	KindSS    = "ss"
)

// linkKind returns the xray-based kind of a share link, or "" for MTProto.
func linkKind(link string) string {
	l := strings.ToLower(strings.TrimSpace(link))
	switch {
	case strings.HasPrefix(l, "vless://"):
		return KindVLESS
	case strings.HasPrefix(l, "ss://"):
		return KindSS
	}
	return ""
}

// isXray: configs that run through an embedded xray-core instance
// (general proxies: any TCP traffic can pass).
func isXray(kind string) bool { return kind == KindVLESS || kind == KindSS }

func xrayOutbound(link, outIP string) (map[string]any, *vlessInfo, error) {
	if linkKind(link) == KindSS {
		return ssOutbound(link, outIP)
	}
	return vlessOutbound(link, outIP)
}

func b64any(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// ssOutbound parses ss:// links: SIP002 (base64 or plain userinfo) and the
// legacy fully-base64 form. Shadowsocks 2022 keys may contain '/' and ':'.
func ssOutbound(link, outIP string) (map[string]any, *vlessInfo, error) {
	s := strings.TrimSpace(link)[len("ss://"):]
	name := ""
	if i := strings.LastIndex(s, "#"); i >= 0 {
		name, _ = url.PathUnescape(s[i+1:])
		s = s[:i]
	}
	if i := strings.Index(s, "?"); i >= 0 {
		q, _ := url.ParseQuery(s[i+1:])
		if q.Get("plugin") != "" {
			return nil, nil, errors.New("shadowsocks plugins (obfs, v2ray-plugin...) are not supported")
		}
		s = s[:i]
	}
	s = strings.TrimSuffix(s, "/")
	if !strings.Contains(s, "@") { // legacy: base64(method:password@host:port)
		b, err := b64any(s)
		if err != nil {
			return nil, nil, errors.New("ss link: cannot decode")
		}
		s = string(b)
	}
	at := strings.LastIndex(s, "@")
	if at < 0 {
		return nil, nil, errors.New("ss link must look like ss://method:password@host:port")
	}
	userinfo, hostport := s[:at], s[at+1:]
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, nil, fmt.Errorf("ss link: bad host:port: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, nil, errors.New("ss link has no valid port")
	}
	if !strings.Contains(userinfo, ":") {
		b, err := b64any(userinfo)
		if err != nil {
			return nil, nil, errors.New("ss link: cannot decode method:password")
		}
		userinfo = string(b)
	} else if u, err := url.PathUnescape(userinfo); err == nil {
		userinfo = u
	}
	method, pass, ok := strings.Cut(userinfo, ":")
	if !ok || method == "" || pass == "" {
		return nil, nil, errors.New("ss link: missing method or password")
	}
	ob := map[string]any{"protocol": "shadowsocks", "settings": map[string]any{
		"address": host, "port": port, "method": strings.ToLower(method), "password": pass}}
	if outIP != "" {
		ob["sendThrough"] = outIP
	}
	return ob, &vlessInfo{Server: host, Port: port, Name: name, Network: "ss", Security: strings.ToLower(method)}, nil
}

type vlessInfo struct {
	Server   string
	Port     int
	Name     string
	Network  string
	Security string
}

// vlessOutbound converts a vless:// share link into an xray outbound object.
func vlessOutbound(link, outIP string) (map[string]any, *vlessInfo, error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		return nil, nil, err
	}
	if u.Scheme != "vless" || u.User == nil || u.Hostname() == "" {
		return nil, nil, errors.New("vless link must look like vless://uuid@host:port?...")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 || port > 65535 {
		return nil, nil, errors.New("vless link has no valid port")
	}
	q := u.Query()
	get := func(k, def string) string {
		if v := q.Get(k); v != "" {
			return v
		}
		return def
	}
	enc := get("encryption", "none")
	settings := map[string]any{"address": u.Hostname(), "port": port, "id": u.User.Username(), "encryption": enc}
	if f := q.Get("flow"); f != "" {
		settings["flow"] = f
	}

	network := strings.ToLower(get("type", "tcp"))
	if network == "splithttp" {
		network = "xhttp"
	}
	if network == "raw" {
		network = "tcp"
	}
	security := strings.ToLower(get("security", "none"))
	stream := map[string]any{"network": network, "security": security}

	switch network {
	case "tcp":
		if q.Get("headerType") == "http" {
			req := map[string]any{"path": strings.Split(get("path", "/"), ",")}
			if h := q.Get("host"); h != "" {
				req["headers"] = map[string]any{"Host": strings.Split(h, ",")}
			}
			stream["tcpSettings"] = map[string]any{"header": map[string]any{"type": "http", "request": req}}
		}
	case "ws":
		ws := map[string]any{"path": get("path", "/")}
		if h := q.Get("host"); h != "" {
			ws["host"] = h
		}
		stream["wsSettings"] = ws
	case "httpupgrade":
		hu := map[string]any{"path": get("path", "/")}
		if h := q.Get("host"); h != "" {
			hu["host"] = h
		}
		stream["httpupgradeSettings"] = hu
	case "grpc":
		g := map[string]any{"serviceName": q.Get("serviceName")}
		if a := q.Get("authority"); a != "" {
			g["authority"] = a
		}
		if q.Get("mode") == "multi" {
			g["multiMode"] = true
		}
		stream["grpcSettings"] = g
	case "xhttp":
		x := map[string]any{"path": get("path", "/"), "mode": get("mode", "auto")}
		if h := q.Get("host"); h != "" {
			x["host"] = h
		}
		if e := q.Get("extra"); e != "" {
			var extra map[string]any
			if err := json.Unmarshal([]byte(e), &extra); err != nil {
				return nil, nil, fmt.Errorf("vless link: bad xhttp extra: %v", err)
			}
			x["extra"] = extra
		}
		stream["xhttpSettings"] = x
	default:
		return nil, nil, fmt.Errorf("vless transport %q is not supported (tcp, ws, grpc, httpupgrade, xhttp)", network)
	}

	switch security {
	case "", "none":
		stream["security"] = "none"
	case "tls":
		t := map[string]any{"serverName": get("sni", q.Get("host"))}
		if fp := q.Get("fp"); fp != "" {
			t["fingerprint"] = fp
		}
		if a := q.Get("alpn"); a != "" {
			t["alpn"] = strings.Split(a, ",")
		}
		if q.Get("allowInsecure") == "1" || q.Get("insecure") == "1" {
			t["allowInsecure"] = true
		}
		stream["tlsSettings"] = t
	case "reality":
		r := map[string]any{"serverName": q.Get("sni"), "fingerprint": get("fp", "chrome"),
			"password": get("pbk", q.Get("password")), "shortId": q.Get("sid"), "spiderX": q.Get("spx")}
		if v := q.Get("pqv"); v != "" {
			r["mldsa65Verify"] = v
		}
		stream["realitySettings"] = r
	default:
		return nil, nil, fmt.Errorf("vless security %q is not supported", security)
	}

	ob := map[string]any{"protocol": "vless", "settings": settings, "streamSettings": stream}
	if outIP != "" {
		ob["sendThrough"] = outIP
	}
	name, _ := url.PathUnescape(u.Fragment)
	return ob, &vlessInfo{Server: u.Hostname(), Port: port, Name: name, Network: network, Security: stream["security"].(string)}, nil
}

func newXray(link, outIP string) (*core.Instance, error) {
	ob, _, err := xrayOutbound(link, outIP)
	if err != nil {
		return nil, err
	}
	js, _ := json.Marshal(map[string]any{"log": map[string]any{"loglevel": "none"}, "outbounds": []any{ob}})
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(js))
	if err != nil {
		return nil, fmt.Errorf("vless config: %v", err)
	}
	inst, err := core.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("vless config: %v", err)
	}
	if err := inst.Start(); err != nil {
		return nil, err
	}
	return inst, nil
}

// one running xray instance per config, rebuilt when the link or out IP changes
var xrayReg = struct {
	sync.Mutex
	m map[string]xrayEntry
}{m: map[string]xrayEntry{}}

type xrayEntry struct {
	key  string
	inst *core.Instance
}

func xrayFor(p Proxy) (*core.Instance, error) {
	key := p.Link + "|" + p.OutIP
	xrayReg.Lock()
	defer xrayReg.Unlock()
	if e, ok := xrayReg.m[p.ID]; ok {
		if e.key == key {
			return e.inst, nil
		}
		e.inst.Close()
		delete(xrayReg.m, p.ID)
	}
	inst, err := newXray(p.Link, p.OutIP)
	if err != nil {
		return nil, err
	}
	xrayReg.m[p.ID] = xrayEntry{key: key, inst: inst}
	return inst, nil
}

func xrayDrop(id string) {
	xrayReg.Lock()
	if e, ok := xrayReg.m[id]; ok {
		e.inst.Close()
		delete(xrayReg.m, id)
	}
	xrayReg.Unlock()
}

// dialVLESS opens a TCP stream to host:port through the config's VLESS server.
func dialVLESS(p Proxy, host string, port int) (xnet.Conn, error) {
	inst, err := xrayFor(p)
	if err != nil {
		return nil, err
	}
	return core.Dial(context.Background(), inst, xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(port)))
}

// ProbeVLESS measures a Telegram round trip (DC2) through the VLESS server.
func ProbeVLESS(p Proxy) (time.Duration, error) {
	start := time.Now()
	c, err := dialVLESS(p, "149.154.167.51", 443)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(12 * time.Second))
	t := time.AfterFunc(13*time.Second, func() { c.Close() }) // in case deadlines are ignored
	defer t.Stop()
	if _, err := c.Write(tagIntermediate); err != nil {
		return 0, err
	}
	if err := reqPQ(&tagFramer{rw: c, tag: tagIntermediate}); err != nil {
		return 0, fmt.Errorf("no answer from Telegram through %s: %v", p.Kind, err)
	}
	return time.Since(start), nil
}

// Probe dispatches on the config kind.
func Probe(p Proxy) (time.Duration, error) {
	if isXray(p.Kind) {
		return ProbeVLESS(p)
	}
	return ProbeMTProxy(p)
}

func xrayModeName(link string) string {
	_, info, err := xrayOutbound(link, "")
	switch {
	case err != nil:
		return strings.ToUpper(linkKind(link))
	case info.Network == "ss":
		return "Shadowsocks " + info.Security
	}
	return "VLESS " + info.Network + "/" + info.Security
}

// newXrayCheck builds (but does not start) the xray config to validate a link.
func newXrayCheck(link string) (bool, error) {
	ob, _, err := xrayOutbound(link, "")
	if err != nil {
		return false, err
	}
	js, _ := json.Marshal(map[string]any{"log": map[string]any{"loglevel": "none"}, "outbounds": []any{ob}})
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(js))
	if err != nil {
		return false, fmt.Errorf("config: %v", err)
	}
	inst, err := core.New(cfg)
	if err != nil {
		return false, fmt.Errorf("config: %v", err)
	}
	inst.Close()
	return true, nil
}
