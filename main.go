package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	listen := flag.String("listen", "0.0.0.0", "panel bind address")
	port := flag.Int("port", 54655, "panel port")
	data := flag.String("data", "data/config.json", "config file")
	adminUser := flag.String("admin-user", "", "set panel admin username (with -admin-pass)")
	adminPass := flag.String("admin-pass", "", "set panel admin password")
	selftest := flag.String("selftest", "", "test an MTProxy link end-to-end and exit")
	outIP := flag.String("out-ip", "", "with -selftest: connect to the MTProxy from this local IP")
	testSocks := flag.String("testsocks", "", "test a running SOCKS5 link (socks5://user:pass@host:port or t.me/socks link) and exit")
	setOnly := flag.Bool("set-admin-only", false, "with -admin-pass: save the panel login and exit")
	flag.Parse()

	if *selftest != "" {
		os.Exit(runSelfTest(*selftest, *outIP))
	}
	if *testSocks != "" {
		os.Exit(runSocksTest(*testSocks))
	}

	st, err := OpenStore(*data)
	if err != nil {
		log.Fatal(err)
	}
	if *adminPass != "" {
		u := *adminUser
		if u == "" {
			u = "admin"
		}
		if err := st.SetAdmin(u, *adminPass); err != nil {
			log.Fatal(err)
		}
		log.Printf("panel admin set: user=%s", u)
		if *setOnly {
			return
		}
	} else if !st.HasAdmin() {
		pass := randToken(12)
		if err := st.SetAdmin("admin", pass); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("\n=====================================\n Panel login  user: admin   pass: %s\n (change it in the panel settings)\n=====================================\n\n", pass)
	}
	st.StartAll()
	go st.RunChecker()

	addr := net.JoinHostPort(*listen, strconv.Itoa(*port))
	log.Printf("panel listening on http://%s", addr)
	srv := &http.Server{Addr: addr, Handler: NewPanel(st, *port).Handler(), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func runSelfTest(link, outIP string) int {
	var p Proxy
	if isVLESSLink(link) {
		_, info, err := vlessOutbound(link, outIP)
		if err != nil {
			fmt.Println("link:", err)
			return 1
		}
		fmt.Printf("VLESS %s:%d  %s\n", info.Server, info.Port, vlessModeName(link))
		p = Proxy{ID: "selftest", Kind: KindVLESS, Link: strings.TrimSpace(link), Server: info.Server, Port: info.Port}
	} else {
		server, port, secret, err := ParseProxyLink(link)
		if err != nil {
			fmt.Println("link:", err)
			return 1
		}
		sec, err := ParseSecret(secret)
		if err != nil {
			fmt.Println("secret:", err)
			return 1
		}
		fmt.Printf("MTProxy %s:%d  secret mode: %s\n", server, port, sec.ModeName())
		p = Proxy{Server: server, Port: port, Secret: secret}
	}
	if outIP != "" {
		fmt.Printf("outgoing IP: %s\n", outIP)
	}
	p.Name, p.User, p.Pass, p.OutIP = "selftest", "t", "t", outIP
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	p.SocksPort = ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	r, err := StartRunner(p, "127.0.0.1")
	if err != nil {
		fmt.Println(err)
		return 1
	}
	defer r.Stop()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(p.SocksPort))
	fails := 0
	cases := []struct {
		name string
		obf  bool
		tag  []byte
		dc   int16
	}{
		{"obfuscated+abridged DC2", true, tagAbridged, 2},
		{"obfuscated+intermediate DC4", true, tagIntermediate, 4},
		{"obfuscated+padded DC1", true, tagPadded, 1},
		{"obfuscated+padded DC2", true, tagPadded, 2},
		{"obfuscated+abridged DC1", true, tagAbridged, 1},
		{"plain abridged DC2 (dc from IP)", false, tagAbridged, 2},
		{"plain intermediate DC5 (dc from IP)", false, tagIntermediate, 5},
		{"Telethon TcpFull DC2", false, tagFull, 2},
		{"Telethon TcpFull DC4", false, tagFull, 4},
	}
	for _, c := range cases {
		d, err := TestThroughSocks(addr, "t", "t", c.obf, c.tag, c.dc)
		if err != nil {
			fails++
			fmt.Printf("  FAIL %-36s %v\n", c.name, err)
		} else {
			fmt.Printf("  OK   %-36s resPQ in %v\n", c.name, d.Round(time.Millisecond))
		}
	}
	for _, dc := range []int16{1, 2, 3, 4, 5} {
		name := fmt.Sprintf("phone-like (no DC in handshake) DC%d v6", dc)
		d, err := testThroughSocks(addr, "t", "t", true, tagAbridged, dc, true, true)
		if err != nil {
			fails++
			fmt.Printf("  FAIL %-36s %v\n", name, err)
		} else {
			fmt.Printf("  OK   %-36s resPQ in %v\n", name, d.Round(time.Millisecond))
		}
	}
	if p.Kind == KindVLESS {
		if d, status, err := TestHTTPS(addr, "t", "t"); err != nil {
			fails++
			fmt.Printf("  FAIL %-36s %v\n", "HTTPS api.telegram.org (Bot API)", err)
		} else {
			fmt.Printf("  OK   %-36s %q in %v\n", "HTTPS api.telegram.org (Bot API)", status, d.Round(time.Millisecond))
		}
	}
	if _, err := TestThroughSocks(addr, "t", "wrong", true, tagAbridged, 2); err == nil {
		fmt.Println("  FAIL wrong password was accepted")
		fails++
	} else {
		fmt.Println("  OK   wrong password rejected")
	}
	if fails > 0 {
		return 1
	}
	return 0
}

func runSocksTest(link string) int {
	var host, port, user, pass string
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		fmt.Println("bad link:", err)
		return 1
	}
	if u.Scheme == "socks5" || u.Scheme == "socks5h" {
		host, port = u.Hostname(), u.Port()
		user = u.User.Username()
		pass, _ = u.User.Password()
	} else {
		q := u.Query()
		host, port, user, pass = q.Get("server"), q.Get("port"), q.Get("user"), q.Get("pass")
	}
	if host == "" || port == "" {
		fmt.Println("link must be socks5://user:pass@host:port or https://t.me/socks?server=..&port=..&user=..&pass=..")
		return 1
	}
	addr := net.JoinHostPort(host, port)
	fmt.Printf("SOCKS5 %s  user=%s\n", addr, user)
	fails := 0
	for _, dc := range []int16{1, 2, 3, 4, 5} {
		d, err := TestThroughSocks(addr, user, pass, true, tagIntermediate, dc)
		if err != nil {
			fails++
			fmt.Printf("  FAIL DC%d  %v\n", dc, err)
		} else {
			fmt.Printf("  OK   DC%d  Telegram answered in %v\n", dc, d.Round(time.Millisecond))
		}
	}
	if d, status, err := TestHTTPS(addr, user, pass); err != nil {
		fmt.Printf("  --   HTTPS api.telegram.org: not available (%v) - needs a VLESS config\n", err)
	} else {
		fmt.Printf("  OK   HTTPS api.telegram.org (Bot API) %q in %v\n", status, d.Round(time.Millisecond))
	}
	if fails > 0 {
		return 1
	}
	fmt.Println("all good")
	return 0
}
