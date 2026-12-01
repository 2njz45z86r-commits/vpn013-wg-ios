// SPDX-License-Identifier: MIT
package r013vless

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixtureCertificate(t *testing.T, ip net.IP) (string, string, string) {
	t.Helper()
	priv, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 122))
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(2 * time.Hour), IPAddresses: []net.IP{ip}, DNSNames: []string{"fixture.vpn013.test"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &priv.PublicKey, priv)
	if e != nil {
		t.Fatal(e)
	}
	key, e := x509.MarshalPKCS8PrivateKey(priv)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	crt := filepath.Join(dir, "fixture.cer")
	kp := filepath.Join(dir, "fixture.key")
	if e = os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); e != nil {
		t.Fatal(e)
	}
	hash := sha256.Sum256(der)
	return crt, kp, hex.EncodeToString(hash[:])
}
func TestDisposableWindowsTunnel(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("VPN013_TEST_PEER") == "" {
		t.Skip("requires disposable Windows runner")
	}
	for _, kind := range []string{"vless", "hysteria"} {
		t.Run(kind, func(t *testing.T) { checkWindowsTunnel(t, kind) })
	}
}
func checkWindowsTunnel(t *testing.T, kind string) {
	// Pick the interface used by the runner. UDP Dial determines a route without sending a datagram.
	nic, e := net.Dial("udp4", "192.0.2.1:9")
	if e != nil {
		t.Fatal(e)
	}
	ip := nic.LocalAddr().(*net.UDPAddr).IP
	nic.Close()
	echo, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	port := echo.Addr().(*net.TCPAddr).Port
	nonce := fixtureID(t)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, nonce) }), ReadHeaderTimeout: 2 * time.Second}
	go srv.Serve(echo)
	defer srv.Close()
	udp, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	go func() {
		buf := make([]byte, 128)
		for {
			n, from, e := udp.ReadFromUDP(buf)
			if e != nil {
				return
			}
			if string(buf[:n]) == nonce {
				udp.WriteToUDP([]byte("ok:"+nonce), from)
			}
		}
	}()
	listener, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip})
	if e != nil {
		t.Fatal(e)
	}
	peerPort := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	crt, kp, pin := fixtureCertificate(t, ip)
	id := fixtureID(t)
	peerLog := filepath.Join(t.TempDir(), "peer.log")
	allowed := []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32", "198.18.47.97/32"}, "network": "tcp,udp", "port": fmt.Sprint(port)}, map[string]any{"action": "block"}}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		data, _ := os.ReadFile(peerLog)
		for _, marker := range []string{"received request", "blocked target", "opening connection", "connection opened", "listening TCP", "failed", "TLS handshake"} {
			t.Logf("fixture %s: %d", marker, bytes.Count(data, []byte(marker)))
		}
	})
	peer := map[string]any{"log": map[string]string{"loglevel": "debug", "error": peerLog}, "inbounds": []any{map[string]any{"listen": ip.String(), "port": peerPort, "protocol": "vless", "settings": map[string]any{"decryption": "none", "clients": []any{map[string]string{"id": id}}}, "streamSettings": map[string]any{"network": "tcp", "security": "tls", "tlsSettings": map[string]any{"certificates": []any{map[string]string{"certificateFile": crt, "keyFile": kp}}}}}}, "outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"redirect": echo.Addr().String(), "finalRules": allowed}}}}
	if dir := os.Getenv("VPN013_AUTO_FIXTURE_DIR"); dir != "" {
		if kind != "vless" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("GITHUB_REPOSITORY") != "2njz45z86r-commits/vpn013-wg-ios" {
			t.Fatal("unexpected fixture scope")
		}
		interfaces, err := net.Interfaces()
		if err != nil {
			t.Fatal(err)
		}
		physical := ""
		for _, iface := range interfaces {
			addrs, _ := iface.Addrs()
			for _, addr := range addrs {
				found, _, _ := net.ParseCIDR(addr.String())
				if found != nil && found.Equal(ip) {
					physical = iface.Name
				}
			}
		}
		if physical == "" {
			t.Fatal("physical fixture interface missing")
		}
		local := peer["outbounds"].([]any)[0].(map[string]any)
		local["tag"] = "echo"
		approved := []string{"1.1.1.1/32", "8.8.8.8/32", "2606:4700:4700::1111/128", "2001:4860:4860::8888/128"}
		peer["outbounds"] = []object{local, {"tag": "verified-health", "protocol": "freedom", "settings": object{"finalRules": []object{{"action": "allow", "network": "tcp", "ip": approved, "port": "443"}, {"action": "block"}}}, "streamSettings": object{"sockopt": object{"interface": physical}}}}
		peer["routing"] = object{"rules": []object{{"type": "field", "network": "tcp", "ip": approved, "port": "443", "outboundTag": "verified-health"}}}
	}
	if kind == "hysteria" {
		i := peer["inbounds"].([]any)[0].(map[string]any)
		i["protocol"] = "hysteria"
		i["settings"] = object{"version": 2, "clients": []object{{"auth": id}}}
		s := i["streamSettings"].(map[string]any)
		s["network"] = "hysteria"
		s["hysteriaSettings"] = object{"version": 2}
		s["tlsSettings"].(map[string]any)["alpn"] = []string{"h3"}
	}
	raw, _ := json.Marshal(peer)
	pc := filepath.Join(t.TempDir(), "peer.json")
	if e = os.WriteFile(pc, raw, 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(os.Getenv("VPN013_TEST_PEER"), "run", "-c", pc)
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	deadline := time.Now().Add(8 * time.Second)
	addr := net.JoinHostPort(ip.String(), fmt.Sprint(peerPort))
	for kind == "vless" {
		c, e := net.DialTimeout("tcp4", addr, 150*time.Millisecond)
		if e == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fixture peer failed to bind")
		}
		time.Sleep(100 * time.Millisecond)
	}
	link := "vless://" + id + "@" + addr + "?security=tls&sni=fixture.vpn013.test&type=tcp&pcs=" + pin + "#Local"
	if kind == "hysteria" {
		link = "hy2://" + id + "@" + addr + "?sni=fixture.vpn013.test&pinSHA256=" + pin + "#Local"
	}
	if dir := os.Getenv("VPN013_AUTO_FIXTURE_DIR"); dir != "" {
		if kind != "vless" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("GITHUB_REPOSITORY") != "2njz45z86r-commits/vpn013-wg-ios" {
			t.Fatal("unexpected fixture scope")
		}
		// The installed GUI imports this ephemeral, loopback-fixture credential
		// through its ordinary edit field. Never log or upload this file.
		input := filepath.Join(dir, "local-peer-input")
		if err := os.WriteFile(input, []byte(link), 0600); err != nil {
			t.Fatal("fixture input creation failed")
		}
		defer os.Remove(input)
		marker, _ := json.Marshal(map[string]string{"destination": net.JoinHostPort("198.18.47.97", fmt.Sprint(port)), "nonce": nonce})
		if err := os.WriteFile(filepath.Join(dir, "vless-ready.json"), marker, 0600); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(4 * time.Minute)
		healthReady := false
		for time.Now().Before(deadline) {
			if !healthReady {
				if _, err := os.Stat(filepath.Join(dir, "check-vless-health")); err == nil {
					ctx, cancel := context.WithTimeout(context.Background(), 11*time.Second)
					healthReady = TrafficHealthy(ctx, Adapter)
					cancel()
					if healthReady {
						if err = os.WriteFile(filepath.Join(dir, "vless-health-ok"), nil, 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			if _, e := os.Stat(filepath.Join(dir, "drop-vless")); e == nil {
				return
			}
			time.Sleep(150 * time.Millisecond)
		}
		t.Fatal("deadline waiting to drop the confirmed working test peer")
	}
	prof, e := Parse(link)
	if e != nil {
		t.Fatal(e)
	}
	session, e := Start(prof)
	if e != nil {
		t.Fatal(e)
	}
	defer session.Stop()
	if _, e = net.InterfaceByName(Adapter); e != nil {
		t.Fatal("TUN missing", e)
	}
	// Only the authenticated peer redirects this benchmark address to the private echo service.
	dest := net.JoinHostPort("198.18.47.97", fmt.Sprint(port))
	httpc := http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	var body []byte
	for i := 0; i < 3; i++ {
		res, err := httpc.Get("http://" + dest + "/nonce")
		if err == nil {
			body, _ = io.ReadAll(io.LimitReader(res.Body, 256))
			res.Body.Close()
			if bytes.Equal(body, []byte(nonce)) {
				break
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	if string(body) != nonce {
		t.Fatal("TCP nonce did not traverse TLS/VLESS/TUN")
	}
	conn, e := net.DialTimeout("udp4", dest, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, e = conn.Write([]byte(nonce)); e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, 128)
	n, e := conn.Read(buf)
	if e != nil || string(buf[:n]) != "ok:"+nonce {
		t.Fatal("UDP nonce did not traverse TLS/VLESS/TUN", e)
	}
	session.Stop()
	select {
	case <-session.Done:
	case <-time.After(12 * time.Second):
		t.Fatal("TUN did not stop")
	}
	out, e := exec.Command("powershell.exe", "-NoProfile", "-Command", "@(Get-NetRoute -InterfaceAlias 'VPN013-VLESS' -ErrorAction SilentlyContinue).Count; exit 0").Output()
	if e != nil || strings.TrimSpace(string(out)) != "0" {
		t.Fatal("VLESS routes remain")
	}
	t.Logf("verified authenticated %s TCP and UDP over Windows TUN, stopped adapter routes", kind)
}
