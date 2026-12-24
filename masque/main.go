package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/config"
	"github.com/Diniboy1123/usque/internal"
	"golang.org/x/net/proxy"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

type request struct {
	Operation   string
	Accepted    bool
	Credentials config.Config
	Password    string
	Port        uint16
	Endpoint    string `json:",omitempty"`
	RemotePort  int    `json:",omitempty"`
}

type logRing struct {
	mu          sync.Mutex
	lines       []string
	max         int
	connected   chan struct{}
	connectOnce sync.Once
}

func newLogRing(max int) *logRing {
	return &logRing{max: max, connected: make(chan struct{})}
}

func (l *logRing) Write(p []byte) (int, error) {
	s := strings.TrimSpace(string(p))
	if s == "" {
		return len(p), nil
	}
	if strings.Contains(s, "Connected to MASQUE server") {
		l.connectOnce.Do(func() { close(l.connected) })
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.lines) >= l.max {
		copy(l.lines, l.lines[1:])
		l.lines[len(l.lines)-1] = s
	} else {
		l.lines = append(l.lines, s)
	}
	return len(p), nil
}

func (l *logRing) classify() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	joined := strings.ToLower(strings.Join(l.lines, "\n"))
	switch {
	case strings.Contains(joined, "access denied") || strings.Contains(joined, "login failed") || strings.Contains(joined, "different public key"):
		return "credentials"
	case strings.Contains(joined, "connection refused"):
		return "refused"
	case strings.Contains(joined, "tunnel connection failed"):
		return "http"
	case strings.Contains(joined, "certificate") || strings.Contains(joined, "tls") || strings.Contains(joined, "handshake"):
		return "tls"
	case strings.Contains(joined, "eof") || strings.Contains(joined, "protocol_violation") || strings.Contains(joined, "forcibly closed") || strings.Contains(joined, "aborted") || strings.Contains(joined, "timeout") || strings.Contains(joined, "deadline exceeded") || strings.Contains(joined, "reset by peer"):
		return "blocked"
	default:
		return ""
	}
}

var workerLogs = newLogRing(32)

// splitHelloConn fragments the first TLS ClientHello record across multiple small
// TCP segments with TCP_NODELAY so DPI boxes that only inspect the first packet
// cannot match the SNI.
type splitHelloConn struct {
	net.Conn
	splitDone bool
}

func (c *splitHelloConn) Write(p []byte) (int, error) {
	if !c.splitDone && len(p) >= 22 && p[0] == 0x16 && p[1] == 0x03 {
		c.splitDone = true
		if tc, ok := c.Conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		cuts := []int{0, 2, 5, 21, len(p)}
		total := 0
		for i := 0; i < len(cuts)-1; i++ {
			n, err := c.Conn.Write(p[cuts[i]:cuts[i+1]])
			total += n
			if err != nil {
				return total, err
			}
			if i < len(cuts)-2 {
				time.Sleep(2 * time.Millisecond)
			}
		}
		return total, nil
	}
	return c.Conn.Write(p)
}

// startSplitConnectProxy starts a loopback-only HTTP CONNECT proxy that always
// dials the fixed, pre-validated targetAddr over IPv4 TCP wrapped in splitHelloConn.
func startSplitConnectProxy(targetAddr string) (string, func(), error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go func(cc net.Conn) {
				defer cc.Close()
				_ = cc.SetDeadline(time.Now().Add(10 * time.Second))
				br := bufio.NewReader(cc)
				reqLine, err := br.ReadString('\n')
				if err != nil || !strings.HasPrefix(strings.ToUpper(reqLine), "CONNECT ") {
					return
				}
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" || line == "\n" {
						break
					}
				}
				_ = cc.SetDeadline(time.Time{})
				remoteRaw, err := (&net.Dialer{Timeout: 6 * time.Second}).Dial("tcp4", targetAddr)
				if err != nil {
					_, _ = cc.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer remoteRaw.Close()
				if tc, ok := remoteRaw.(*net.TCPConn); ok {
					_ = tc.SetNoDelay(true)
				}
				remote := &splitHelloConn{Conn: remoteRaw}
				if _, err := cc.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
					return
				}
				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(remote, br)
					if tc, ok := remoteRaw.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(cc, remote)
					if tc, ok := cc.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
					done <- struct{}{}
				}()
				<-done
			}(client)
		}
	}()
	return "http://" + ln.Addr().String(), func() { _ = ln.Close() }, nil
}

func resolveIPv4Target(host, port string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err == nil && len(addrs) > 0 {
		return net.JoinHostPort(addrs[0].String(), port)
	}
	return net.JoinHostPort(host, port)
}

func register() {
	if proxyURL, closeProxy, err := startSplitConnectProxy(resolveIPv4Target("api.cloudflareclient.com", "443")); err == nil {
		defer closeProxy()
		_ = os.Setenv("HTTPS_PROXY", proxyURL)
	}
	account, err := api.Register(internal.DefaultModel, internal.DefaultLocale, "", true)
	if err != nil || account == nil {
		fmt.Println("registration_failed")
		return
	}
	key, pub, err := internal.GenerateEcKeyPair()
	if err != nil {
		return
	}
	device, err := api.EnrollKey(account.ID, account.Token, pub, "ZHub")
	if err != nil || device == nil || len(device.Config.Peers) == 0 {
		fmt.Println("enrollment_failed")
		return
	}
	peer := device.Config.Peers[0]
	host, _, err := net.SplitHostPort(peer.Endpoint.V4)
	if err != nil {
		host = peer.Endpoint.V4
	}
	cfg := config.Config{PrivateKey: base64.StdEncoding.EncodeToString(key), EndpointV4: host,
		EndpointPubKey: peer.PublicKey, IPv4: device.Config.Interface.Addresses.V4, IPv6: device.Config.Interface.Addresses.V6}
	if _, err = cfg.GetEcEndpointPublicKey(); err != nil || !net.ParseIP(host).IsGlobalUnicast() {
		return
	}
	if _, err = netip.ParseAddr(cfg.IPv4); err != nil {
		return
	}
	// Return only tunnel credentials over the parent pipe, never the API bearer token.
	sealed, err := seal(cfg)
	if err == nil {
		_ = json.NewEncoder(os.Stdout).Encode(sealed)
	}
}

func verified(r io.Reader) bool {
	s := bufio.NewScanner(io.LimitReader(r, 8192))
	for s.Scan() {
		if s.Text() == "warp=on" || s.Text() == "warp=plus" {
			return true
		}
	}
	return false
}

func localProxy(port uint16, password string) (proxy.ContextDialer, error) {
	dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), &proxy.Auth{User: "zhub", Password: password}, &net.Dialer{Timeout: 9 * time.Second})
	if err != nil {
		return nil, err
	}
	return dialer.(proxy.ContextDialer), nil
}

func trace(ctx context.Context, t proxy.ContextDialer, ip string) string {
	// No host DNS, HTTP proxy or fallback dialer. A successful CONNECT alone is insufficient.
	c := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return t.DialContext(ctx, "tcp", ip+":443")
		}}}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://one.one.one.one/cdn-cgi/trace", nil)
	if err != nil {
		return "trace"
	}
	res, err := c.Do(req)
	if err != nil {
		return "unreachable"
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "http"
	}
	if !verified(res.Body) {
		return "unverified"
	}
	return "verified"
}

// Give the first SYN time to reach a ready tunnel. A second connection can
// succeed while the first is still backing off following a lost SYN.
func checkTrace(check func(context.Context, string) string, delay, budget time.Duration) string {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	replies := make(chan string, 2)
	for i, ip := range []string{"1.1.1.1", "1.0.0.1"} {
		go func() {
			if i > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(delay):
				}
			}
			replies <- check(ctx, ip)
		}()
	}
	reason := "unreachable"
	for range 2 {
		select {
		case <-ctx.Done():
			return reason
		case result := <-replies:
			switch result {
			case "verified":
				return result
			case "unverified":
				reason = result
			case "http":
				if reason != "unverified" {
					reason = result
				}
			}
		}
	}
	return reason
}

func probe(t proxy.ContextDialer) string {
	return probeWithBudget(t, 12*time.Second)
}

func checkStaggered(check func(context.Context, string) string, schedule []struct {
	ip    string
	delay time.Duration
}, budget time.Duration) string {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	replies := make(chan string, len(schedule))
	for _, attempt := range schedule {
		attempt := attempt
		go func() {
			if attempt.delay > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(attempt.delay):
				}
			}
			res := check(ctx, attempt.ip)
			select {
			case replies <- res:
			case <-ctx.Done():
			}
		}()
	}
	reason := "unreachable"
	for range len(schedule) {
		select {
		case <-ctx.Done():
			return reason
		case result := <-replies:
			switch result {
			case "verified":
				return result
			case "unverified":
				reason = result
			case "http":
				if reason != "unverified" {
					reason = result
				}
			}
		}
	}
	return reason
}

func probeWithBudget(t proxy.ContextDialer, budget time.Duration) string {
	schedule := []struct {
		ip    string
		delay time.Duration
	}{
		{"1.1.1.1", 0},
		{"1.0.0.1", 1500 * time.Millisecond},
		{"1.1.1.1", 3500 * time.Millisecond},
		{"1.0.0.1", 5500 * time.Millisecond},
	}
	return checkStaggered(func(ctx context.Context, ip string) string {
		return trace(ctx, t, ip)
	}, schedule, budget)
}

func serve(req request) {
	reason := "credentials"
	defer func() {
		if reason != "" {
			fmt.Println(reason)
		}
	}()
	cfg, err := unseal(req.Credentials)
	if err != nil {
		return
	}
	priv, err := cfg.GetEcPrivateKey()
	if err != nil {
		return
	}
	peer, err := cfg.GetEcEndpointPublicKey()
	if err != nil {
		return
	}
	cert, err := internal.GenerateCert(priv, &priv.PublicKey)
	if err != nil {
		return
	}
	tlsCfg, err := api.PrepareTlsConfig(priv, peer, cert, internal.ConnectSNI, false)
	if err != nil {
		return
	}
	config.AppConfig = cfg
	config.AppConfig.EndpointH2V4 = config.DefaultEndpointH2V4
	h2Split := req.Operation == "h2-split"
	h2 := req.Operation == "h2" || h2Split
	if req.Endpoint != "" {
		if ip := net.ParseIP(req.Endpoint); ip != nil && ip.To4() != nil && ip.IsGlobalUnicast() {
			if h2 {
				config.AppConfig.EndpointH2V4 = req.Endpoint
			} else {
				config.AppConfig.EndpointV4 = req.Endpoint
			}
		}
	}
	port := 443
	if req.Operation == "h3-alt" {
		port = 8443
	}
	if req.RemotePort > 0 && req.RemotePort <= 65535 {
		port = req.RemotePort
	}
	ep, err := config.SelectEndpointFromConfig(h2, false, port)
	if err != nil {
		return
	}
	if h2Split {
		if proxyURL, closeProxy, err := startSplitConnectProxy(ep.String()); err == nil {
			defer closeProxy()
			_ = os.Setenv("HTTPS_PROXY", proxyURL)
		}
	}
	v4, err := netip.ParseAddr(cfg.IPv4)
	if err != nil || !v4.Is4() {
		return
	}
	addrs := []netip.Addr{v4}
	if v6, e := netip.ParseAddr(cfg.IPv6); e == nil && v6.Is6() {
		addrs = append(addrs, v6)
	}
	reason = "netstack"
	dns := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1")}
	dev, tn, err := netstack.CreateNetTUN(addrs, dns, 1280)
	if err != nil {
		return
	}
	defer dev.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go api.MaintainTunnel(ctx, api.MaintainTunnelConfig{TLSConfig: tlsCfg, KeepalivePeriod: 15 * time.Second,
		InitialPacketSize: 1242, Endpoint: ep, Device: api.NewNetstackAdapter(dev), MTU: 1280,
		ReconnectDelay: time.Second, AlwaysReconnect: true, UseHTTP2: h2})

	reason = "local"
	srv, err := internal.NewSOCKS5Server(internal.SOCKS5Config{Addr: fmt.Sprintf("127.0.0.1:%d", req.Port),
		Username: "zhub", Password: req.Password, Resolver: &internal.TunnelDNSResolver{DNSAddrs: dns, Timeout: 6 * time.Second, TunNet: tn},
		TunNet: tn, UDPTimeout: 90 * time.Second})
	if err != nil {
		return
	}
	defer srv.Close()
	stopped := make(chan struct{})
	go func() { defer close(stopped); _ = srv.Start() }()
	select {
	case <-stopped:
		return
	case <-time.After(150 * time.Millisecond):
	}
	dialer, err := localProxy(req.Port, req.Password)
	if err != nil {
		return
	}
	// Wait for MaintainTunnel to finish connecting before sending trace probes
	// so a lost pre-connect SYN cannot stall startup.
	select {
	case <-stopped:
		return
	case <-workerLogs.connected:
		time.Sleep(100 * time.Millisecond)
	case <-time.After(6 * time.Second):
		reason = workerLogs.classify()
		if reason == "" {
			reason = "unreachable"
		}
		return
	}
	reason = probeWithBudget(dialer, 7*time.Second)
	if reason != "verified" {
		if reason == "unreachable" {
			if hint := workerLogs.classify(); hint != "" {
				reason = hint
			}
		}
		return
	}
	reason = ""
	fmt.Println("verified")
	for {
		select {
		case <-stopped:
			return
		case <-time.After(time.Minute):
		}
		if probeWithBudget(dialer, 10*time.Second) != "verified" && probeWithBudget(dialer, 10*time.Second) != "verified" {
			return
		}
		fmt.Println("verified")
	}
}

func main() {
	log.SetOutput(workerLogs)
	reader := bufio.NewReaderSize(os.Stdin, 32768)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return
	}
	var req request
	if json.Unmarshal(line, &req) != nil {
		return
	}
	if req.Operation == "register" && req.Accepted {
		register()
		return
	}
	if (req.Operation != "h2" && req.Operation != "h2-split" && req.Operation != "h3" && req.Operation != "h3-alt") || req.Port == 0 || len(strings.TrimSpace(req.Password)) < 32 {
		return
	}
	go func() { _, _ = io.Copy(io.Discard, reader); os.Exit(0) }()
	serve(req)
}
