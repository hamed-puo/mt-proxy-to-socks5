package main

// MTProto proxy (MTProxy) client side: secret parsing, obfuscated2,
// FakeTLS and transport framing.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	ModeClassic = iota // 16-byte secret
	ModeDD             // dd + 16 bytes: padded intermediate
	ModeTLS            // ee + 16 bytes + domain: FakeTLS
)

var (
	tagAbridged     = []byte{0xef, 0xef, 0xef, 0xef}
	tagIntermediate = []byte{0xee, 0xee, 0xee, 0xee}
	tagPadded       = []byte{0xdd, 0xdd, 0xdd, 0xdd}
)

type Secret struct {
	Key    []byte
	Mode   int
	Domain string
}

func (s *Secret) ModeName() string {
	switch s.Mode {
	case ModeDD:
		return "dd (padded)"
	case ModeTLS:
		return "ee (FakeTLS: " + s.Domain + ")"
	}
	return "classic"
}

func isHex(s string) bool {
	if len(s) == 0 || len(s)%2 != 0 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}
	return true
}

func secretFromBytes(b []byte) (*Secret, error) {
	switch {
	case len(b) == 16:
		return &Secret{Key: b, Mode: ModeClassic}, nil
	case len(b) == 17 && b[0] == 0xdd:
		return &Secret{Key: b[1:], Mode: ModeDD}, nil
	case len(b) > 17 && b[0] == 0xee:
		return &Secret{Key: b[1:17], Mode: ModeTLS, Domain: string(b[17:])}, nil
	}
	return nil, fmt.Errorf("secret length %d / prefix not recognized", len(b))
}

func ParseSecret(s string) (*Secret, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, " ", "+")
	if isHex(s) {
		if b, err := hex.DecodeString(s); err == nil {
			if sec, err := secretFromBytes(b); err == nil {
				return sec, nil
			}
		}
	}
	t := strings.TrimRight(s, "=")
	t = strings.NewReplacer("+", "-", "/", "_").Replace(t)
	b, err := base64.RawURLEncoding.DecodeString(t)
	if err != nil {
		return nil, errors.New("secret is neither hex nor base64")
	}
	return secretFromBytes(b)
}

// ParseProxyLink accepts https://t.me/proxy?..., tg://proxy?... or host:port:secret.
func ParseProxyLink(link string) (server string, port int, secret string, err error) {
	link = strings.TrimSpace(link)
	if !strings.Contains(link, "?") {
		parts := strings.Split(link, ":")
		if len(parts) == 3 {
			p, e := strconv.Atoi(parts[1])
			if e != nil {
				return "", 0, "", errors.New("bad port")
			}
			return parts[0], p, parts[2], nil
		}
		return "", 0, "", errors.New("link must look like https://t.me/proxy?server=..&port=..&secret=..")
	}
	u, e := url.Parse(link)
	if e != nil {
		return "", 0, "", e
	}
	q := u.Query()
	server, secret = q.Get("server"), q.Get("secret")
	port, e = strconv.Atoi(q.Get("port"))
	if server == "" || secret == "" || e != nil || port <= 0 || port > 65535 {
		return "", 0, "", errors.New("link is missing server, port or secret")
	}
	return server, port, secret, nil
}

// ---------- obfuscated2 ----------

func newCTR(key, iv []byte) cipher.Stream {
	b, _ := aes.NewCipher(key)
	return cipher.NewCTR(b, iv)
}

// deriveObf returns (stream for initiator->responder, stream for responder->initiator).
func deriveObf(init []byte, secret []byte) (cipher.Stream, cipher.Stream) {
	key := append([]byte{}, init[8:40]...)
	iv := append([]byte{}, init[40:56]...)
	rev := make([]byte, 48)
	for i := 0; i < 48; i++ {
		rev[i] = init[55-i]
	}
	rkey, riv := rev[:32], rev[32:48]
	if secret != nil {
		h := sha256.Sum256(append(key, secret...))
		key = h[:]
		h2 := sha256.Sum256(append(append([]byte{}, rkey...), secret...))
		rkey = h2[:]
	}
	return newCTR(key, iv), newCTR(rkey, riv)
}

func genInit(tag []byte, dc int16) []byte {
	init := make([]byte, 64)
	for {
		rand.Read(init)
		if init[0] == 0xef {
			continue
		}
		f := string(init[:4])
		if f == "HEAD" || f == "POST" || f == "GET " || f == "OPTI" || f == "\xee\xee\xee\xee" ||
			f == "\xdd\xdd\xdd\xdd" || f == "\x16\x03\x01\x02" {
			continue
		}
		if binary.LittleEndian.Uint32(init[4:8]) == 0 {
			continue
		}
		break
	}
	copy(init[56:60], tag)
	binary.LittleEndian.PutUint16(init[60:62], uint16(dc))
	return init
}

// obfConn wraps an io.ReadWriter with AES-CTR in both directions.
type obfConn struct {
	rw       io.ReadWriter
	enc, dec cipher.Stream
}

func (o *obfConn) Read(p []byte) (int, error) {
	n, err := o.rw.Read(p)
	if n > 0 {
		o.dec.XORKeyStream(p[:n], p[:n])
	}
	return n, err
}

func (o *obfConn) Write(p []byte) (int, error) {
	buf := make([]byte, len(p))
	o.enc.XORKeyStream(buf, p)
	return o.rw.Write(buf)
}

// ---------- FakeTLS ----------

type tlsConn struct {
	c    net.Conn
	rbuf []byte
}

func (t *tlsConn) Read(p []byte) (int, error) {
	for len(t.rbuf) == 0 {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(t.c, hdr); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:5]))
		body := make([]byte, n)
		if _, err := io.ReadFull(t.c, body); err != nil {
			return 0, err
		}
		switch hdr[0] {
		case 0x14:
			continue
		case 0x17:
			t.rbuf = body
		default:
			return 0, fmt.Errorf("faketls: unexpected record type %#x", hdr[0])
		}
	}
	n := copy(p, t.rbuf)
	t.rbuf = t.rbuf[n:]
	return n, nil
}

func (t *tlsConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > 16384 {
			n = 16384
		}
		rec := make([]byte, 5+n)
		rec[0], rec[1], rec[2] = 0x17, 0x03, 0x03
		binary.BigEndian.PutUint16(rec[3:5], uint16(n))
		copy(rec[5:], p[:n])
		if _, err := t.c.Write(rec); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func u16(v int) []byte { return []byte{byte(v >> 8), byte(v)} }

func ext(typ int, data []byte) []byte {
	return append(append(u16(typ), u16(len(data))...), data...)
}

func buildClientHello(domain string) []byte {
	sid := make([]byte, 32)
	rand.Read(sid)
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pub := priv.PublicKey().Bytes()

	ciphers := []int{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	var cs []byte
	for _, c := range ciphers {
		cs = append(cs, u16(c)...)
	}

	var exts []byte
	sni := append([]byte{0}, u16(len(domain))...)
	sni = append(sni, domain...)
	exts = append(exts, ext(0x0000, append(u16(len(sni)), sni...))...)
	exts = append(exts, ext(0x0017, nil)...)
	exts = append(exts, ext(0xff01, []byte{0})...)
	exts = append(exts, ext(0x000a, []byte{0, 6, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18})...)
	exts = append(exts, ext(0x000b, []byte{1, 0})...)
	exts = append(exts, ext(0x0023, nil)...)
	alpn := []byte{2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'}
	exts = append(exts, ext(0x0010, append(u16(len(alpn)), alpn...))...)
	exts = append(exts, ext(0x0005, []byte{1, 0, 0, 0, 0})...)
	sig := []byte{0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01}
	exts = append(exts, ext(0x000d, append(u16(len(sig)), sig...))...)
	exts = append(exts, ext(0x0012, nil)...)
	ks := append(append(u16(0x001d), u16(len(pub))...), pub...)
	exts = append(exts, ext(0x0033, append(u16(len(ks)), ks...))...)
	exts = append(exts, ext(0x002d, []byte{1, 1})...)
	exts = append(exts, ext(0x002b, []byte{4, 0x03, 0x04, 0x03, 0x03})...)

	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...) // random, filled later
	body = append(body, 32)
	body = append(body, sid...)
	body = append(body, u16(len(cs))...)
	body = append(body, cs...)
	body = append(body, 1, 0)

	// pad whole record to 517 bytes: 5 rec hdr + 4 hs hdr + body + 2 extlen + exts
	cur := 5 + 4 + len(body) + 2 + len(exts)
	if cur+4 < 517 {
		exts = append(exts, ext(0x0015, make([]byte, 517-cur-4))...)
	}
	body = append(body, u16(len(exts))...)
	body = append(body, exts...)

	hs := append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	rec := append([]byte{0x16, 0x03, 0x01}, u16(len(hs))...)
	return append(rec, hs...)
}

func readRecord(c net.Conn) ([]byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	body := make([]byte, n)
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, err
	}
	return append(hdr, body...), nil
}

func fakeTLSHandshake(c net.Conn, sec *Secret) (*tlsConn, error) {
	hello := buildClientHello(sec.Domain)
	m := hmac.New(sha256.New, sec.Key)
	m.Write(hello)
	d := m.Sum(nil)
	ts := uint32(time.Now().Unix())
	for i := 0; i < 4; i++ {
		d[28+i] ^= byte(ts >> (8 * i))
	}
	copy(hello[11:43], d)
	if _, err := c.Write(hello); err != nil {
		return nil, err
	}

	var resp []byte
	for _, want := range []byte{0x16, 0x14, 0x17} {
		r, err := readRecord(c)
		if err != nil {
			return nil, fmt.Errorf("faketls handshake: %w", err)
		}
		if r[0] != want {
			return nil, fmt.Errorf("faketls handshake: got record %#x, want %#x (wrong secret/domain?)", r[0], want)
		}
		resp = append(resp, r...)
	}
	if len(resp) < 43 {
		return nil, errors.New("faketls: short server hello")
	}
	srvRand := append([]byte{}, resp[11:43]...)
	copy(resp[11:43], make([]byte, 32))
	m2 := hmac.New(sha256.New, sec.Key)
	m2.Write(d)
	m2.Write(resp)
	if !hmac.Equal(m2.Sum(nil), srvRand) {
		return nil, errors.New("faketls: server digest mismatch (wrong secret?)")
	}
	// client ChangeCipherSpec before the first application data
	if _, err := c.Write([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}); err != nil {
		return nil, err
	}
	return &tlsConn{c: c}, nil
}

// DialMTProxy connects to the MTProxy and returns a plaintext transport stream
// already speaking protocol `tag` towards datacenter `dc`.
func DialMTProxy(server string, port int, sec *Secret, tag []byte, dc int16, outIP string, timeout time.Duration) (io.ReadWriter, net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	network := "tcp"
	if outIP != "" {
		ip := net.ParseIP(outIP)
		if ip == nil {
			return nil, nil, fmt.Errorf("bad outgoing IP %q", outIP)
		}
		d.LocalAddr = &net.TCPAddr{IP: ip}
		if ip.To4() != nil {
			network = "tcp4"
		} else {
			network = "tcp6"
		}
	}
	c, err := d.Dial(network, net.JoinHostPort(server, strconv.Itoa(port)))
	if err != nil {
		return nil, nil, err
	}
	c.SetDeadline(time.Now().Add(timeout))
	var rw io.ReadWriter = c
	if sec.Mode == ModeTLS {
		t, err := fakeTLSHandshake(c, sec)
		if err != nil {
			c.Close()
			return nil, nil, err
		}
		rw = t
	}
	init := genInit(tag, dc)
	enc, dec := deriveObf(init, sec.Key)
	encInit := make([]byte, 64)
	enc.XORKeyStream(encInit, init)
	copy(encInit[:56], init[:56])
	if _, err := rw.Write(encInit); err != nil {
		c.Close()
		return nil, nil, err
	}
	c.SetDeadline(time.Time{})
	return &obfConn{rw: rw, enc: enc, dec: dec}, c, nil
}

// ---------- transport framing (used only when re-framing is needed) ----------

// readFrame reads one frame. quickAck=true means a server quick-ack token (no payload).
func readFrame(r io.Reader, tag []byte) (data []byte, quickAck bool, err error) {
	if bytes.Equal(tag, tagAbridged) {
		b := make([]byte, 1)
		if _, err = io.ReadFull(r, b); err != nil {
			return
		}
		l := int(b[0] & 0x7f)
		if l == 0x7f {
			x := make([]byte, 3)
			if _, err = io.ReadFull(r, x); err != nil {
				return
			}
			l = int(x[0]) | int(x[1])<<8 | int(x[2])<<16
		}
		data = make([]byte, l*4)
		_, err = io.ReadFull(r, data)
		return
	}
	h := make([]byte, 4)
	if _, err = io.ReadFull(r, h); err != nil {
		return
	}
	l := binary.LittleEndian.Uint32(h)
	if l&0x80000000 != 0 {
		return nil, true, nil
	}
	if l > 16<<20 {
		return nil, false, errors.New("frame too large")
	}
	data = make([]byte, l)
	_, err = io.ReadFull(r, data)
	return
}

func writeFrame(w io.Writer, tag []byte, data []byte) error {
	var out []byte
	switch {
	case bytes.Equal(tag, tagAbridged):
		l := len(data) / 4
		if l < 0x7f {
			out = append([]byte{byte(l)}, data...)
		} else {
			out = append([]byte{0x7f, byte(l), byte(l >> 8), byte(l >> 16)}, data...)
		}
	case bytes.Equal(tag, tagPadded):
		n, _ := rand.Int(rand.Reader, big.NewInt(16))
		pad := make([]byte, n.Int64())
		rand.Read(pad)
		out = make([]byte, 4, 4+len(data)+len(pad))
		binary.LittleEndian.PutUint32(out, uint32(len(data)+len(pad)))
		out = append(append(out, data...), pad...)
	default:
		out = make([]byte, 4, 4+len(data))
		binary.LittleEndian.PutUint32(out, uint32(len(data)))
		out = append(out, data...)
	}
	_, err := w.Write(out)
	return err
}

// stripPadding guesses the real MTProto packet length inside a padded frame.
func stripPadding(d []byte) []byte {
	n := len(d)
	switch {
	case n >= 20 && binary.LittleEndian.Uint64(d[:8]) == 0:
		l := 20 + int(binary.LittleEndian.Uint32(d[16:20]))
		if l <= n {
			return d[:l]
		}
	case n >= 24:
		return d[:24+((n-24)/16)*16]
	}
	return d[:n-n%4]
}

// tagFull marks the "TCP full" transport (Telethon's default): no prefix,
// frames are len(4) + seq(4) + payload + crc32(4). MTProxy does not accept
// it, so it is always re-framed.
var tagFull = []byte("FULL")

type framer interface {
	ReadFrame() (data []byte, quickAck bool, err error)
	WriteFrame(data []byte) error
}

type tagFramer struct {
	rw  io.ReadWriter
	tag []byte
}

func (f *tagFramer) ReadFrame() ([]byte, bool, error) { return readFrame(f.rw, f.tag) }
func (f *tagFramer) WriteFrame(d []byte) error        { return writeFrame(f.rw, f.tag, d) }

type fullFramer struct {
	r          io.Reader
	w          io.Writer
	rseq, wseq uint32
}

func (f *fullFramer) ReadFrame() ([]byte, bool, error) {
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(f.r, hdr); err != nil {
		return nil, false, err
	}
	l := binary.LittleEndian.Uint32(hdr[:4])
	if l < 12 || l > 16<<20 {
		return nil, false, fmt.Errorf("tcp-full: bad frame length %d", l)
	}
	body := make([]byte, l-8)
	if _, err := io.ReadFull(f.r, body); err != nil {
		return nil, false, err
	}
	payload, crc := body[:len(body)-4], binary.LittleEndian.Uint32(body[len(body)-4:])
	h := crc32.NewIEEE()
	h.Write(hdr)
	h.Write(payload)
	if h.Sum32() != crc {
		return nil, false, errors.New("tcp-full: bad crc32")
	}
	f.rseq++
	return payload, false, nil
}

func (f *fullFramer) WriteFrame(d []byte) error {
	out := make([]byte, 8, len(d)+12)
	binary.LittleEndian.PutUint32(out[0:4], uint32(len(d)+12))
	binary.LittleEndian.PutUint32(out[4:8], f.wseq)
	out = append(out, d...)
	out = binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(out))
	f.wseq++
	_, err := f.w.Write(out)
	return err
}

func newFramer(rw io.ReadWriter, tag []byte) framer {
	if bytes.Equal(tag, tagFull) {
		return &fullFramer{r: rw, w: rw}
	}
	return &tagFramer{rw: rw, tag: tag}
}
