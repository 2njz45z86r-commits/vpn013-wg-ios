// SPDX-License-Identifier: MIT
package r013vless

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Both endpoints are private loopback fixtures, so this test never creates a
// TUN or changes host routing. Production outbound bytes come directly from Parse.
func TestPanelLoopbackTraffic(t *testing.T) {
	engine := os.Getenv("VPN013_PANEL_TEST_CORE")
	if engine == "" {
		t.Skip("requires pinned Xray peer binary")
	}
	core := filepath.Join(t.TempDir(), "VPN013Engine.exe")
	binary, err := payload.ReadFile("payload/VPN013Engine.exe")
	if err != nil {
		t.Fatal("embedded Windows engine missing")
	}
	if err = os.WriteFile(core, binary, 0700); err != nil {
		t.Fatal(err)
	}
	const host = "127.0.0.1"
	allocate := func(t *testing.T) int {
		s, e := net.Listen("tcp4", host+":0")
		if e != nil {
			t.Fatal(e)
		}
		defer s.Close()
		return s.Addr().(*net.TCPAddr).Port
	}
	start := func(t *testing.T, doc map[string]any) {
		t.Helper()
		body, e := json.Marshal(doc)
		if e != nil {
			t.Fatal(e)
		}
		f := filepath.Join(t.TempDir(), "fixture.json")
		if e = os.WriteFile(f, body, 0600); e != nil {
			t.Fatal(e)
		}
		cmd := exec.Command(engine, "run", "-c", f)
		var output bytes.Buffer
		cmd.Stderr = &output
		cmd.Stdout = &output
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			if t.Failed() {
				for _, marker := range []string{"failed", "invalid", "unknown", "certificate", "bind", "timeout", "authentication", "handshake", "deprecated", "removed"} {
					if count := strings.Count(strings.ToLower(output.String()), marker); count > 0 {
						t.Logf("runtime diagnostic %s=%d", marker, count)
					}
				}
			}
		})
	}
	for _, proto := range []string{"hysteria", "vmess", "trojan", "shadowsocks", "shadowsocks2022", "vless", "auto-vless", "auto-hysteria", "auto-lte"} {
		t.Run(proto, func(t *testing.T) {
			echo, e := net.Listen("tcp4", host+":0")
			if e != nil {
				t.Fatal(e)
			}
			defer echo.Close()
			echoPort := echo.Addr().(*net.TCPAddr).Port
			udp, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: echoPort})
			if e != nil {
				t.Fatal(e)
			}
			defer udp.Close()
			go func() {
				for {
					c, e := echo.Accept()
					if e != nil {
						return
					}
					go func(c net.Conn) {
						defer c.Close()
						c.SetDeadline(time.Now().Add(4 * time.Second))
						_, _ = io.Copy(c, c)
					}(c)
				}
			}()
			go func() {
				b := make([]byte, 1024)
				for {
					n, src, e := udp.ReadFromUDP(b)
					if e != nil {
						return
					}
					udp.WriteToUDP(b[:n], src)
				}
			}()
			id := fixtureID(t)
			port, entry := allocate(t), allocate(t)
			crt, kp, pin := fixtureCertificate(t, net.ParseIP(host))
			endpoint := net.JoinHostPort(host, fmt.Sprint(port))
			auth := fixtureID(t)
			st := map[string]any{"network": "tcp", "security": "tls", "tlsSettings": map[string]any{"certificates": []any{map[string]string{"certificateFile": crt, "keyFile": kp}}}}
			settings := map[string]any{}
			var link string
			protocol := proto
			switch proto {
			case "auto-vless", "auto-lte":
				protocol = "vless"
			case "auto-hysteria":
				protocol = "hysteria"
			}
			tlsQ := "?security=tls&sni=fixture.vpn013.test&pcs=" + pin
			switch protocol {
			case "hysteria":
				st["network"] = "hysteria"
				st["hysteriaSettings"] = map[string]any{"version": 2}
				st["tlsSettings"].(map[string]any)["alpn"] = []string{"h3"}
				settings = map[string]any{"version": 2, "clients": []any{map[string]any{"auth": auth}}}
				link = "hysteria2://" + auth + "@" + endpoint + "/?sni=fixture.vpn013.test&pinSHA256=" + pin
			case "vmess":
				st = map[string]any{"network": "tcp"}
				settings["clients"] = []any{map[string]any{"id": id}}
				b, _ := json.Marshal(map[string]any{"v": "2", "ps": "fixture", "add": host, "port": port, "id": id, "aid": 0, "net": "tcp", "type": "none", "tls": "none", "scy": "auto"})
				link = "vmess://" + base64.StdEncoding.EncodeToString(b)
			case "trojan":
				settings["clients"] = []any{map[string]any{"password": auth}}
				link = "trojan://" + auth + "@" + endpoint + tlsQ
			case "shadowsocks":
				st = map[string]any{"network": "tcp"}
				settings = map[string]any{"method": "aes-128-gcm", "password": auth, "network": "tcp,udp"}
				link = "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:"+auth)) + "@" + endpoint
			case "shadowsocks2022":
				protocol = "shadowsocks"
				st = map[string]any{"network": "tcp"}
				a := base64.StdEncoding.EncodeToString([]byte(auth[:16]))
				b := base64.StdEncoding.EncodeToString([]byte(id[:16]))
				settings = map[string]any{"method": "2022-blake3-aes-128-gcm", "password": a, "network": "tcp,udp", "clients": []any{map[string]any{"password": b}}}
				link = "ss://2022-blake3-aes-128-gcm:" + url.QueryEscape(a) + ":" + url.QueryEscape(b) + "@" + endpoint
			case "vless":
				settings = map[string]any{"decryption": "none", "clients": []any{map[string]any{"id": id}}}
				link = "vless://" + id + "@" + endpoint + tlsQ
			}
			profile, e := Parse(link)
			if e != nil {
				t.Fatal(e)
			}
			server := map[string]any{"inbounds": []any{map[string]any{"listen": host, "port": port, "protocol": protocol, "settings": settings, "streamSettings": st}},
				"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"redirect": echo.Addr().String(), "finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}, "port": fmt.Sprint(echoPort)}, map[string]any{"action": "block"}}}}}}
			client := object{}
			production, e := Config(profile)
			if e != nil || json.Unmarshal(production, &client) != nil {
				t.Fatal("production config build failed")
			}
			if strings.HasPrefix(proto, "auto-") {
				probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
				defer probe.Close()
				probePort := probe.Listener.Addr().(*net.TCPAddr).Port
				server["outbounds"] = []object{{"protocol": "freedom", "settings": object{"finalRules": []object{{"action": "allow", "ip": []string{"127.0.0.1/32"}, "port": fmt.Sprintf("%d,%d", echoPort, probePort)}, {"action": "block"}}}}}
				deadEndpoint := net.JoinHostPort(host, fmt.Sprint(allocate(t)))
				dead, e := Parse(strings.Replace(link, endpoint, deadEndpoint, 1))
				if e != nil {
					t.Fatal(e)
				}
				dead.Outbound["tag"] = "member-0"
				profile.Outbound["tag"] = "member-1"
				doc, e := Config(Profile{Members: []object{dead.Outbound, profile.Outbound}})
				if e != nil {
					t.Fatal(e)
				}
				if e = json.Unmarshal(doc, &client); e != nil {
					t.Fatal(e)
				}
				obs := obj(client, "observatory")
				obs["probeURL"] = probe.URL
				obs["probeInterval"] = "2s"
			}
			start(t, server)
			client["inbounds"] = []object{{"listen": host, "port": entry, "protocol": "dokodemo-door", "settings": object{"address": host, "port": echoPort, "network": "tcp,udp"}}}
			// Use the same embedded executable and framed startup reader as the GUI.
			raw, e := json.Marshal(client)
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
			t.Cleanup(cancel)
			cmd := exec.CommandContext(ctx, core)
			input, e := cmd.StdinPipe()
			if e != nil {
				t.Fatal(e)
			}
			output, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { input.Close(); _ = cmd.Wait() })
			if _, e = input.Write(append(raw, '\n')); e != nil {
				t.Fatal(e)
			}
			if !readCoreReady(output) {
				t.Fatal("embedded engine rejected the generated outbound")
			}
			for _, network := range []string{"tcp4", "udp4"} {
				payload := []byte(fixtureID(t))
				deadline := time.Now().Add(12 * time.Second)
				passed := false
				for time.Now().Before(deadline) {
					c, e := net.DialTimeout(network, net.JoinHostPort(host, fmt.Sprint(entry)), 300*time.Millisecond)
					if e == nil {
						c.SetDeadline(time.Now().Add(1100 * time.Millisecond))
						reply := make([]byte, len(payload))
						_, we := c.Write(payload)
						_, re := io.ReadFull(c, reply)
						c.Close()
						if we == nil && re == nil && bytes.Equal(reply, payload) {
							passed = true
							break
						}
					}
					time.Sleep(160 * time.Millisecond)
				}
				if !passed {
					t.Fatalf("%s nonce did not return", network)
				}
				t.Logf("%s authenticated application payload returned", network)
			}
		})
	}
}
