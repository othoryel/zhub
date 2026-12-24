package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/Diniboy1123/usque/config"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"testing"
	"time"
)

func loopPort(t *testing.T) int {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// Opt-in harness only: credentials are supplied on stdin and never stored here.
// Both children listen on loopback only. No TUN, DNS, registry or system proxy changes.
func TestMasqueChain(t *testing.T) {
	worker, box := os.Getenv("ZHUB_TEST_WORKER"), os.Getenv("ZHUB_TEST_SINGBOX")
	if worker == "" || box == "" {
		t.Skip("requires a user-approved test profile")
	}
	var cred config.Config
	if json.NewDecoder(os.Stdin).Decode(&cred) != nil {
		t.Fatal("missing test profile")
	}
	cred, err := seal(cred)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"h3", "h2"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			auth := make([]byte, 24)
			rand.Read(auth)
			pw := hex.EncodeToString(auth)
			port := loopPort(t)
			child := exec.CommandContext(ctx, worker)
			input, _ := child.StdinPipe()
			output, _ := child.StdoutPipe()
			if e := child.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() { input.Close(); child.Wait() }()
			if e := json.NewEncoder(input).Encode(request{Operation: mode, Port: uint16(port), Password: pw, Credentials: cred}); e != nil {
				t.Fatal(e)
			}
			line, _ := bufio.NewReader(output).ReadString('\n')
			if line != "verified\n" {
				t.Fatal("worker did not verify WARP")
			}
			local := loopPort(t)
			cfg := fmt.Sprintf(`{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":%d}],"outbounds":[{"type":"socks","tag":"vpn","server":"127.0.0.1","server_port":%d,"version":"5","username":"zhub","password":"%s"}],"route":{"auto_detect_interface":true,"final":"vpn"}}`, local, port, pw)
			boxCtx, stop := context.WithCancel(ctx)
			cmd := exec.CommandContext(boxCtx, box, "run", "-c", "stdin")
			cmd.Stdin = bytes.NewBufferString(cfg)
			if e := cmd.Start(); e != nil {
				stop()
				t.Fatal(e)
			}
			defer func() { stop(); cmd.Wait() }()
			u, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", local))
			client := http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}}
			time.Sleep(650 * time.Millisecond)
			resp, err := client.Get("https://www.cloudflare.com/cdn-cgi/trace")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 || !verified(io.LimitReader(resp.Body, 8192)) {
				t.Fatal("no WARP confirmation via sing-box")
			}
		})
	}
}
