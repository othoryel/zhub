package main

import (
	"bufio"
	"context"
	"github.com/Diniboy1123/usque/internal"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestTrace(t *testing.T) {
	for body, want := range map[string]bool{
		"fl=123\nwarp=on\n": true, "warp=plus\r\n": true, "warp=off\n": false,
		"badwarp=on": false, "warp=online": false, "": false,
		strings.Repeat("x", 8192) + "\nwarp=on": false,
	} {
		if verified(strings.NewReader(body)) != want {
			t.Errorf("trace verification failed, length %d", len(body))
		}
	}
}

func TestLocalSocks(t *testing.T) {
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	addr := l.Addr().String()
	l.Close()
	password := strings.Repeat("x", 32)
	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		c, e := echo.Accept()
		if e == nil {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()
	srv, err := internal.NewSOCKS5Server(internal.SOCKS5Config{Addr: addr, Username: "zhub", Password: password, TCPOnly: true,
		DialTCP: func(ctx context.Context, network, target string) (net.Conn, error) {
			return net.Dial("tcp", echo.Addr().String())
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go srv.Start()
	time.Sleep(150 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	bad, _ := localProxy(port, "bad")
	if c, e := bad.DialContext(ctx, "tcp", "192.0.2.1:443"); e == nil {
		c.Close()
		t.Fatal("wrong password accepted")
	}
	d, _ := localProxy(port, password)
	c, err := d.DialContext(ctx, "tcp", "192.0.2.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = c.Write([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 5)
	if _, err = io.ReadFull(c, b); err != nil || string(b) != "probe" {
		t.Fatalf("bad local echo %v", err)
	}
}

func TestDelayedTrace(t *testing.T) {
	for _, c := range []struct{ first, second, want string }{
		{"blocked", "verified", "verified"}, {"unreachable", "verified", "verified"},
		{"verified", "unreachable", "verified"}, {"unreachable", "unverified", "unverified"},
		{"http", "unreachable", "http"}, {"unreachable", "unreachable", "unreachable"},
	} {
		got := checkTrace(func(ctx context.Context, ip string) string {
			if ip == "1.0.0.1" {
				return c.second
			}
			if c.first == "blocked" {
				<-ctx.Done()
			}
			return c.first
		}, time.Millisecond, time.Second)
		if got != c.want {
			t.Fatalf("%v got %s", c, got)
		}
	}
}

func TestLogRingConnectAndClassify(t *testing.T) {
	lr := newLogRing(8)
	select {
	case <-lr.connected:
		t.Fatal("connected closed before log line")
	default:
	}
	_, _ = lr.Write([]byte("wsarecv: An existing connection was forcibly closed by the remote host"))
	if got := lr.classify(); got != "blocked" {
		t.Fatalf("expected blocked, got %q", got)
	}
	lrRefused := newLogRing(8)
	_, _ = lrRefused.Write([]byte("dial tcp: connection refused"))
	if got := lrRefused.classify(); got != "refused" {
		t.Fatalf("expected refused, got %q", got)
	}
	lrTLS := newLogRing(8)
	_, _ = lrTLS.Write([]byte("x509: certificate signed by unknown authority"))
	if got := lrTLS.classify(); got != "tls" {
		t.Fatalf("expected tls, got %q", got)
	}
	_, _ = lr.Write([]byte("Connected to MASQUE server"))
	select {
	case <-lr.connected:
	default:
		t.Fatal("connected channel was not closed on MASQUE connect log")
	}
}

func TestStaggeredProbeDoesNotBlockOnHungFirstAttempt(t *testing.T) {
	schedule := []struct {
		ip    string
		delay time.Duration
	}{
		{"1.1.1.1", 0},
		{"1.0.0.1", 20 * time.Millisecond},
	}
	start := time.Now()
	got := checkStaggered(func(ctx context.Context, ip string) string {
		if ip == "1.1.1.1" {
			<-ctx.Done()
			return "unreachable"
		}
		return "verified"
	}, schedule, 2*time.Second)
	if got != "verified" {
		t.Fatalf("expected verified, got %q", got)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("staggered probe blocked too long: %v", time.Since(start))
	}
}

func TestSplitConnectProxy(t *testing.T) {
	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		c, e := echo.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	proxyURL, closeProxy, err := startSplitConnectProxy(echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer closeProxy()
	addr := strings.TrimPrefix(proxyURL, "http://")
	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("CONNECT ignored.example:443 HTTP/1.1\r\nHost: ignored.example:443\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("expected 200 Connection Established, got %q (%v)", status, err)
	}
	_, _ = br.ReadString('\n') // blank line
	payload := append([]byte{0x16, 0x03, 0x01, 0x00, 0x20}, make([]byte, 32)...)
	for i := 5; i < len(payload); i++ {
		payload[i] = byte(i)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatal(err)
	}
	for i := range payload {
		if got[i] != payload[i] {
			t.Fatalf("byte mismatch at %d: got %02x want %02x", i, got[i], payload[i])
		}
	}
}
