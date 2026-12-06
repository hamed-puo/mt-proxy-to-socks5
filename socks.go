package main

// SOCKS5 front-end that only carries Telegram traffic: every CONNECT is
// relayed through the configured MTProxy, whatever target the client asked for.

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Stats struct {
	Active  int64
	Total   int64
	BytesUp int64
	BytesDn int64
	LastErr atomic.Value // string
}

type Runner struct {
	name       string
	user, pass string
	pick       func() []Proxy           // upstream candidates, best first
	report     func(id string, e error) // optional: called when an upstream dial fails
	lastUsed   atomic.Value             // string: name of the last upstream used
	ln         net.Listener
	stats      *Stats
	mu         sync.Mutex
	conns      map[net.Conn]struct{}
}

// validDC: real DCs are 1..5 (negative = media), test DCs 10001..10005.
func validDC(dc int16) bool {
	a := int(dc)
	if a < 0 {
		a = -a
	}
	return (a >= 1 && a <= 5) || (a >= 10001 && a <= 10005)
}

// dcByIP maps a Telegram DC address to its DC id. known=false means a guess.
func dcByIP(host string) (dc int16, known bool) {
	ip := net.ParseIP(host)
	if ip == nil {
		return 2, false
	}
	if v4 := ip.To4(); v4 != nil {
		a, b, c, d := v4[0], v4[1], v4[2], v4[3]
		switch {
		case a == 149 && b == 154 && c == 175:
			if d >= 100 && d <= 120 {
				return 3, true
			}
			return 1, true
		case a == 149 && b == 154 && c == 167:
			if d == 91 || d == 92 {
				return 4, true
			}
			return 2, true
		case a == 149 && b == 154 && (c == 164 || c == 165 || c == 166):
			return 4, true
		case a == 95 && b == 161 && c == 76:
			return 2, true
		case a == 91 && b == 108 && c == 56:
			return 5, true
		case a == 91 && b == 108 && c == 4:
			return 4, true
		}
		return 2, false
	}
	s := ip.String()
	for _, m := range []struct {
		prefix string
		dc     int16
	}{
		{"2001:b28:f23d:f001:", 1}, {"2001:67c:4e8:f002:", 2}, {"2001:b28:f23d:f003:", 3},
		{"2001:67c:4e8:f004:", 4}, {"2001:b28:f23f:f005:", 5},
	} {
		if strings.HasPrefix(s, m.prefix) {
			return m.dc, true
		}
	}
	return 2, false
}

func StartRunner(p Proxy, bind string) (*Runner, error) {
	if p.Kind == KindVLESS {
		if _, err := xrayFor(p); err != nil {
			return nil, err
		}
	} else if _, err := ParseSecret(p.Secret); err != nil {
		return nil, err
	}
	return startListener(p.Name, p.User, p.Pass, bind, p.SocksPort, func() []Proxy { return []Proxy{p} }, nil)
}

func startListener(name, user, pass, bind string, port int, pick func() []Proxy, report func(string, error)) (*Runner, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort(bind, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	r := &Runner{name: name, user: user, pass: pass, pick: pick, report: report, ln: ln, stats: &Stats{}, conns: map[net.Conn]struct{}{}}
	r.stats.LastErr.Store("")
	r.lastUsed.Store("")
	go r.serve()
	return r, nil
}

// dialBest tries the candidates in order and returns the first working upstream.
func (r *Runner) dialBest(cands []Proxy, tag []byte, dc int16) (io.ReadWriter, net.Conn, []byte, string, error) {
	if len(cands) == 0 {
		return nil, nil, nil, "", errors.New("no upstream")
	}
	if len(cands) > 3 {
		cands = cands[:3]
	}
	var lastErr error
	for _, p := range cands {
		sec, err := ParseSecret(p.Secret)
		if err != nil {
			continue
		}
		upTag := tag
		if bytes.Equal(tag, tagFull) {
			upTag = tagIntermediate
		}
		if (sec.Mode == ModeDD || sec.Mode == ModeTLS) && !bytes.Equal(tag, tagPadded) {
			upTag = tagPadded
		}
		up, conn, err := DialMTProxy(p.Server, p.Port, sec, upTag, dc, p.OutIP, 10*time.Second)
		if err == nil {
			r.lastUsed.Store(p.Name)
			return up, conn, upTag, p.Name, nil
		}
		lastErr = err
		from := ""
		if p.OutIP != "" {
			from = " from " + p.OutIP
		}
		r.fail("MTProxy %s (%s:%d) unreachable%s: %v", p.Name, p.Server, p.Port, from, err)
		if r.report != nil {
			r.report(p.ID, err)
		}
	}
	return nil, nil, nil, "", lastErr
}

func (r *Runner) Stop() {
	r.ln.Close()
	r.mu.Lock()
	for c := range r.conns {
		c.Close()
	}
	r.mu.Unlock()
}

func (r *Runner) serve() {
	for {
		c, err := r.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go r.handle(c)
	}
}

func (r *Runner) track(c net.Conn, add bool) {
	r.mu.Lock()
	if add {
		r.conns[c] = struct{}{}
	} else {
		delete(r.conns, c)
	}
	r.mu.Unlock()
}

func (r *Runner) fail(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	r.stats.LastErr.Store(time.Now().Format("15:04:05") + " " + msg)
	log.Printf("[%s] %s", r.name, msg)
}

func (r *Runner) handle(c net.Conn) {
	r.track(c, true)
	defer func() { r.track(c, false); c.Close() }()
	atomic.AddInt64(&r.stats.Total, 1)
	atomic.AddInt64(&r.stats.Active, 1)
	defer atomic.AddInt64(&r.stats.Active, -1)

	c.SetDeadline(time.Now().Add(20 * time.Second))
	host, port, err := r.socksHandshake(c)
	if err != nil {
		return
	}
	cands := r.pick()
	if len(cands) == 0 {
		r.fail("no usable config (all are down or none is ticked for this SOCKS5)")
		return
	}
	var vl, mt []Proxy
	for _, p := range cands {
		if p.Kind == KindVLESS {
			vl = append(vl, p)
		} else {
			mt = append(mt, p)
		}
	}
	// best config is VLESS: plain relay of whatever the client sends
	if cands[0].Kind == KindVLESS {
		c.SetDeadline(time.Time{})
		r.relayRaw(c, nil, host, port, vl)
		return
	}

	// sniff the client's MTProto transport; raw keeps the bytes as received
	var raw []byte
	notMTProto := func(sample []byte) {
		if len(vl) > 0 {
			c.SetDeadline(time.Time{})
			r.relayRaw(c, raw, host, port, vl)
			return
		}
		r.fail("client %s is not speaking Telegram MTProto (target %s): %s", c.RemoteAddr(), host, guessProto(sample))
	}
	first := make([]byte, 1)
	if _, err := io.ReadFull(c, first); err != nil {
		log.Printf("[%s] %s target %s: client sent nothing after SOCKS5 connect (%v)", r.name, c.RemoteAddr(), host, err)
		return
	}
	raw = append(raw, first...)
	transport := "plain"
	var tag []byte
	var dc int16
	var client io.ReadWriter = c
	var clientF framer
	if first[0] == 0xef {
		tag = tagAbridged
	} else {
		rest := make([]byte, 3)
		if _, err := io.ReadFull(c, rest); err != nil {
			return
		}
		raw = append(raw, rest...)
		head := append([]byte{}, raw...)
		next := make([]byte, 4)
		if bytes.Equal(head, tagIntermediate) || bytes.Equal(head, tagPadded) {
			tag = head
		} else if looksNonMTProto(head) {
			notMTProto(head)
			return
		} else if _, err := io.ReadFull(c, next); err != nil {
			return
		} else if l := binary.LittleEndian.Uint32(head); bytes.Equal(next, []byte{0, 0, 0, 0}) && l >= 12 && l < 1<<20 {
			// TCP full transport: first frame has seq 0 (an obfuscated init never has zeros here)
			raw = append(raw, next...)
			tag = tagFull
			clientF = &fullFramer{r: io.MultiReader(bytes.NewReader(append(head, next...)), c), w: c}
		} else {
			raw = append(raw, next...)
			init := make([]byte, 64)
			copy(init, head)
			copy(init[4:], next)
			if _, err := io.ReadFull(c, init[8:]); err != nil {
				return
			}
			raw = append(raw, init[8:]...)
			fromClient, toClient := deriveObf(init, nil)
			plain := make([]byte, 64)
			fromClient.XORKeyStream(plain, init)
			tag = append([]byte{}, plain[56:60]...)
			if !bytes.Equal(tag, tagAbridged) && !bytes.Equal(tag, tagIntermediate) && !bytes.Equal(tag, tagPadded) {
				notMTProto(init)
				return
			}
			dc = int16(binary.LittleEndian.Uint16(plain[60:62]))
			client = &obfConn{rw: c, enc: toClient, dec: fromClient}
			transport = "obf"
		}
	}
	if len(mt) == 0 { // only VLESS configs left
		c.SetDeadline(time.Time{})
		r.relayRaw(c, raw, host, port, vl)
		return
	}
	// Telegram mobile apps leave random bytes where the DC id goes when they
	// connect without a proxy secret, so only trust it when it is a real DC.
	dcSrc := "handshake"
	if !validDC(dc) {
		ipDC, known := dcByIP(host)
		dc = ipDC
		dcSrc = "ip"
		if !known {
			dcSrc = "unknown ip, guessed"
		}
	}

	start := time.Now()
	up, upConn, upTag, via, err := r.dialBest(mt, tag, dc)
	if err != nil {
		if len(vl) > 0 {
			c.SetDeadline(time.Time{})
			r.relayRaw(c, raw, host, port, vl)
		}
		return
	}
	var nUp, nDn int64
	closedBy := ""
	var closeOnce sync.Once
	setClosed := func(who string) { closeOnce.Do(func() { closedBy = who }) }
	defer func() {
		log.Printf("[%s] %s -> DC%d (%s, %s/%s, target %s) via %s: %v up=%d down=%d, closed by %s",
			r.name, c.RemoteAddr(), dc, dcSrc, transport, tagName(tag), host, via,
			time.Since(start).Round(time.Millisecond), atomic.LoadInt64(&nUp), atomic.LoadInt64(&nDn), closedBy)
	}()
	r.track(upConn, true)
	defer func() { r.track(upConn, false); upConn.Close() }()
	c.SetDeadline(time.Time{})

	done := make(chan struct{}, 2)
	if bytes.Equal(tag, upTag) {
		go func() { io.Copy(&countW{up, &r.stats.BytesUp, &nUp}, client); setClosed("client"); done <- struct{}{} }()
		go func() { io.Copy(&countW{client, &r.stats.BytesDn, &nDn}, up); setClosed("server"); done <- struct{}{} }()
	} else {
		if clientF == nil {
			clientF = newFramer(client, tag)
		}
		upF := &tagFramer{rw: up, tag: upTag}
		go func() {
			for {
				d, qa, err := clientF.ReadFrame()
				if err != nil {
					break
				}
				if qa {
					continue
				}
				if upF.WriteFrame(d) != nil {
					break
				}
				atomic.AddInt64(&r.stats.BytesUp, int64(len(d)))
				atomic.AddInt64(&nUp, int64(len(d)))
			}
			setClosed("client")
			done <- struct{}{}
		}()
		go func() {
			for {
				d, qa, err := upF.ReadFrame()
				if err != nil {
					break
				}
				if qa {
					continue
				}
				if bytes.Equal(upTag, tagPadded) {
					d = stripPadding(d)
				}
				if clientF.WriteFrame(d) != nil {
					break
				}
				atomic.AddInt64(&r.stats.BytesDn, int64(len(d)))
				atomic.AddInt64(&nDn, int64(len(d)))
			}
			setClosed("server")
			done <- struct{}{}
		}()
	}
	<-done
}

// socksHandshake performs RFC1928 + RFC1929 and returns the requested host.
func (r *Runner) socksHandshake(c net.Conn) (string, int, error) {
	h := make([]byte, 2)
	if _, err := io.ReadFull(c, h); err != nil || h[0] != 5 {
		return "", 0, errors.New("not socks5")
	}
	methods := make([]byte, h[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", 0, err
	}
	if !bytes.Contains(methods, []byte{2}) {
		c.Write([]byte{5, 0xff})
		r.fail("client from %s did not offer username/password auth", c.RemoteAddr())
		return "", 0, errors.New("no auth")
	}
	c.Write([]byte{5, 2})
	a := make([]byte, 2)
	if _, err := io.ReadFull(c, a); err != nil {
		return "", 0, err
	}
	user := make([]byte, a[1])
	if _, err := io.ReadFull(c, user); err != nil {
		return "", 0, err
	}
	pl := make([]byte, 1)
	if _, err := io.ReadFull(c, pl); err != nil {
		return "", 0, err
	}
	pass := make([]byte, pl[0])
	if _, err := io.ReadFull(c, pass); err != nil {
		return "", 0, err
	}
	okU := subtle.ConstantTimeCompare(user, []byte(r.user)) == 1
	okP := subtle.ConstantTimeCompare(pass, []byte(r.pass)) == 1
	if !okU || !okP {
		c.Write([]byte{1, 1})
		r.fail("wrong username/password from %s", c.RemoteAddr())
		return "", 0, errors.New("auth failed")
	}
	c.Write([]byte{1, 0})

	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return "", 0, err
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		io.ReadFull(c, b)
		host = net.IP(b).String()
	case 3:
		l := make([]byte, 1)
		io.ReadFull(c, l)
		b := make([]byte, l[0])
		io.ReadFull(c, b)
		host = string(b)
	case 4:
		b := make([]byte, 16)
		io.ReadFull(c, b)
		host = net.IP(b).String()
	default:
		c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", 0, errors.New("bad atyp")
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(c, port); err != nil {
		return "", 0, err
	}
	if req[1] != 1 { // only CONNECT
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", 0, errors.New("unsupported command")
	}
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	return host, int(binary.BigEndian.Uint16(port)), nil
}

// ---------- end-to-end test client ----------

// TestThroughSocks connects to the local SOCKS5 port like a Telegram app,
// sends req_pq_multi and checks that a matching resPQ comes back.
func TestThroughSocks(addr, user, pass string, obfuscated bool, tag []byte, dc int16) (time.Duration, error) {
	return testThroughSocks(addr, user, pass, obfuscated, tag, dc, false, false)
}

// testThroughSocks; phoneLike=true mimics Telegram mobile: random bytes instead of
// the DC id in the handshake. v6 targets the DC's IPv6 address.
// socksLogin connects to a SOCKS5 server and authenticates.
func socksLogin(addr, user, pass string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(25 * time.Second))
	c.Write([]byte{5, 1, 2})
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil || b[1] != 2 {
		c.Close()
		return nil, errors.New("socks: auth method rejected")
	}
	a := append([]byte{1, byte(len(user))}, user...)
	a = append(append(a, byte(len(pass))), pass...)
	c.Write(a)
	if _, err := io.ReadFull(c, b); err != nil || b[1] != 0 {
		c.Close()
		return nil, errors.New("socks: username/password rejected")
	}
	return c, nil
}

// TestHTTPS fetches https://api.telegram.org/ through the SOCKS5 (needs a VLESS config).
func TestHTTPS(addr, user, pass string) (time.Duration, string, error) {
	start := time.Now()
	c, err := socksLogin(addr, user, pass)
	if err != nil {
		return 0, "", err
	}
	defer c.Close()
	host := "api.telegram.org"
	c.Write(append(append([]byte{5, 1, 0, 3, byte(len(host))}, host...), 0x01, 0xbb))
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0 {
		return 0, "", errors.New("socks: CONNECT failed")
	}
	tc := tls.Client(c, &tls.Config{ServerName: host})
	if err := tc.Handshake(); err != nil {
		return 0, "", fmt.Errorf("TLS handshake failed: %v", err)
	}
	tc.Write([]byte("GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"))
	line, err := bufio.NewReader(tc).ReadString('\n')
	if err != nil {
		return 0, "", fmt.Errorf("no HTTP answer: %v", err)
	}
	return time.Since(start), strings.TrimSpace(line), nil
}

func testThroughSocks(addr, user, pass string, obfuscated bool, tag []byte, dc int16, phoneLike, v6 bool) (time.Duration, error) {
	start := time.Now()
	c, err := socksLogin(addr, user, pass)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	if v6 {
		dcIP6 := map[int16]string{1: "2001:b28:f23d:f001::a", 2: "2001:67c:4e8:f002::a", 3: "2001:b28:f23d:f003::a", 4: "2001:67c:4e8:f004::a", 5: "2001:b28:f23f:f005::a"}[dc]
		c.Write(append(append([]byte{5, 1, 0, 4}, net.ParseIP(dcIP6).To16()...), 0x01, 0xbb))
	} else {
		dcIP := map[int16][]byte{1: {149, 154, 175, 50}, 2: {149, 154, 167, 51}, 3: {149, 154, 175, 100}, 4: {149, 154, 167, 91}, 5: {91, 108, 56, 130}}[dc]
		c.Write(append(append([]byte{5, 1, 0, 1}, dcIP...), 0x01, 0xbb))
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0 {
		return 0, errors.New("socks: CONNECT failed")
	}

	var rw io.ReadWriter = c
	if obfuscated {
		init := genInit(tag, dc)
		if phoneLike {
			for {
				rand.Read(init[60:62])
				if !validDC(int16(binary.LittleEndian.Uint16(init[60:62]))) {
					break
				}
			}
		}
		enc, dec := deriveObf(init, nil)
		e := make([]byte, 64)
		enc.XORKeyStream(e, init)
		copy(e[:56], init[:56])
		c.Write(e)
		rw = &obfConn{rw: c, enc: enc, dec: dec}
	} else if bytes.Equal(tag, tagAbridged) {
		c.Write([]byte{0xef})
	} else if !bytes.Equal(tag, tagFull) {
		c.Write(tag)
	}

	if err := reqPQ(newFramer(rw, tag)); err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

// reqPQ sends an unencrypted req_pq_multi and waits for the matching resPQ.
func reqPQ(f framer) error {
	nonce := make([]byte, 16)
	rand.Read(nonce)
	msg := make([]byte, 20, 40)
	binary.LittleEndian.PutUint64(msg[8:16], uint64(time.Now().Unix())<<32)
	binary.LittleEndian.PutUint32(msg[16:20], 20)
	msg = binary.LittleEndian.AppendUint32(msg, 0xbe7e8ef1)
	msg = append(msg, nonce...)
	if err := f.WriteFrame(msg); err != nil {
		return err
	}
	for {
		d, qa, err := f.ReadFrame()
		if err != nil {
			return fmt.Errorf("no reply from Telegram through the MTProxy: %v", err)
		}
		if qa {
			continue
		}
		if len(d) == 4 {
			return fmt.Errorf("Telegram returned error code %d", int32(binary.LittleEndian.Uint32(d)))
		}
		if len(d) < 40 || binary.LittleEndian.Uint32(d[20:24]) != 0x05162463 || !bytes.Equal(d[24:40], nonce) {
			return errors.New("unexpected reply (not resPQ)")
		}
		return nil
	}
}

// ProbeMTProxy measures a full round trip to Telegram through one config.
func ProbeMTProxy(p Proxy) (time.Duration, error) {
	sec, err := ParseSecret(p.Secret)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	up, conn, err := DialMTProxy(p.Server, p.Port, sec, tagIntermediate, 2, p.OutIP, 10*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := reqPQ(&tagFramer{rw: up, tag: tagIntermediate}); err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

type countW struct {
	w      io.Writer
	n, own *int64
}

func (c *countW) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	atomic.AddInt64(c.n, int64(n))
	atomic.AddInt64(c.own, int64(n))
	return n, err
}

func tagName(t []byte) string {
	switch {
	case bytes.Equal(t, tagAbridged):
		return "abridged"
	case bytes.Equal(t, tagIntermediate):
		return "intermediate"
	case bytes.Equal(t, tagPadded):
		return "padded"
	case bytes.Equal(t, tagFull):
		return "full"
	}
	return "?"
}

// guessProto names common non-MTProto traffic for the log.
func guessProto(b []byte) string {
	switch {
	case len(b) >= 3 && b[0] == 0x16 && b[1] == 0x03:
		return "HTTPS/TLS - e.g. Bot API (api.telegram.org) or a browser; only MTProto libraries (Pyrogram, Telethon, TDLib) work through this SOCKS5"
	case bytes.HasPrefix(b, []byte("GET ")) || bytes.HasPrefix(b, []byte("POST")) || bytes.HasPrefix(b, []byte("HEAD")) ||
		bytes.HasPrefix(b, []byte("CONN")) || bytes.HasPrefix(b, []byte("PUT ")) || bytes.HasPrefix(b, []byte("OPTI")):
		return "plain HTTP request - only Telegram MTProto is supported"
	case len(b) >= 2 && b[0] == 'S' && b[1] == 'S':
		return "SSH - only Telegram MTProto is supported"
	}
	return "unknown protocol - only Telegram MTProto is supported"
}

// looksNonMTProto spots TLS / HTTP / SSH from the first 4 bytes, so such
// clients are not kept waiting for a 64-byte MTProto header.
func looksNonMTProto(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	if b[0] == 0x16 && b[1] == 0x03 && b[2] <= 0x04 {
		return true
	}
	switch string(b[:4]) {
	case "GET ", "POST", "HEAD", "PUT ", "CONN", "OPTI", "DELE", "PATC", "SSH-":
		return true
	}
	return false
}

// relayRaw pipes the client to host:port through a VLESS config, replaying pre first.
func (r *Runner) relayRaw(c net.Conn, pre []byte, host string, port int, cands []Proxy) {
	if len(cands) > 3 {
		cands = cands[:3]
	}
	for _, p := range cands {
		up, err := dialVLESS(p, host, port)
		if err == nil && len(pre) > 0 {
			if _, err = up.Write(pre); err != nil {
				up.Close()
			}
		}
		if err != nil {
			r.fail("VLESS %s failed for %s:%d: %v", p.Name, host, port, err)
			if r.report != nil {
				r.report(p.ID, err)
			}
			continue
		}
		r.lastUsed.Store(p.Name)
		r.track(up, true)
		start := time.Now()
		nUp, nDn := int64(len(pre)), int64(0)
		atomic.AddInt64(&r.stats.BytesUp, nUp)
		closedBy := ""
		var once sync.Once
		done := make(chan struct{}, 2)
		go func() {
			io.Copy(&countW{up, &r.stats.BytesUp, &nUp}, c)
			once.Do(func() { closedBy = "client" })
			done <- struct{}{}
		}()
		go func() {
			io.Copy(&countW{c, &r.stats.BytesDn, &nDn}, up)
			once.Do(func() { closedBy = "server" })
			done <- struct{}{}
		}()
		<-done
		up.Close()
		r.track(up, false)
		log.Printf("[%s] %s -> %s (raw) via %s: %v up=%d down=%d, closed by %s", r.name, c.RemoteAddr(),
			net.JoinHostPort(host, strconv.Itoa(port)), p.Name, time.Since(start).Round(time.Millisecond),
			atomic.LoadInt64(&nUp), atomic.LoadInt64(&nDn), closedBy)
		return
	}
}
