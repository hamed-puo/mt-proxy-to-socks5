package main

// VLESS upstreams, run through an embedded xray-core instance per config.
// A VLESS upstream is a general proxy, so its SOCKS5 relays any TCP traffic.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

const KindVLESS = "vless"

func isVLESSLink(link string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(link)), "vless://")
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
	ob, _, err := vlessOutbound(link, outIP)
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
		return 0, fmt.Errorf("no answer from Telegram through VLESS: %v", err)
	}
	return time.Since(start), nil
}

// Probe dispatches on the config kind.
func Probe(p Proxy) (time.Duration, error) {
	if p.Kind == KindVLESS {
		return ProbeVLESS(p)
	}
	return ProbeMTProxy(p)
}

func vlessModeName(link string) string {
	_, info, err := vlessOutbound(link, "")
	if err != nil {
		return "VLESS"
	}
	return "VLESS " + info.Network + "/" + info.Security
}
