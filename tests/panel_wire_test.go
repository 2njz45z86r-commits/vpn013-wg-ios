// SPDX-License-Identifier: MIT
// Runs only against disposable loopback listeners and the exact Swift export.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/hysteria"
	_ "github.com/xtls/xray-core/proxy/shadowsocks"
	_ "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/proxy/vmess/inbound"
	_ "github.com/xtls/xray-core/proxy/vmess/outbound"
	_ "github.com/xtls/xray-core/transport/internet/hysteria"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/udp"
)

type object = map[string]any

func loopbackIdentity(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(13), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
}

func startFixture(t *testing.T, cfg object) *core.Instance {
	t.Helper()
	cfg["log"] = object{"loglevel": "none"}
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := r013LoadPanelJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	i, err := core.New(c)
	if err != nil {
		t.Fatal(err)
	}
	if err = i.Start(); err != nil {
		i.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { i.Close() })
	return i
}

func TestSwiftPanelWire(t *testing.T) {
	dir := os.Getenv("VPN013_SWIFT_FIXTURES")
	if dir == "" {
		t.Skip("requires outbound JSON produced by PanelProtocolTests.swift --emit")
	}
	tf, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tf.Close()
	go func() {
		for {
			c, e := tf.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	uf, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer uf.Close()
	go func() {
		b := make([]byte, 1600)
		for {
			n, addr, e := uf.ReadFrom(b)
			if e != nil {
				return
			}
			uf.WriteTo(b[:n], addr)
		}
	}()
	cert, key := loopbackIdentity(t)
	files, err := filepath.Glob(filepath.Join(dir, "ios-*-*.json"))
	if err != nil || len(files) != 7 {
		t.Fatalf("expected seven Swift exports, got %d: %v", len(files), err)
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			data, e := os.ReadFile(file)
			if e != nil {
				t.Fatal(e)
			}
			var node object
			if e = json.Unmarshal(data, &node); e != nil {
				t.Fatal(e)
			}
			proto := node["protocol"].(string)
			if proto == "tuic" {
				t.Skip("uses independent 3x-ui TUIC-server interoperability suite")
			}
			settings := node["settings"].(object)
			var serverSettings object
			port := 0
			stream := node["streamSettings"].(object)
			serverStream := object{"network": stream["network"], "security": stream["security"]}
			if stream["security"] == "tls" {
				tlsConfig := stream["tlsSettings"].(object)
				tlsConfig["certificates"] = []object{{"usage": "verify", "certificate": strings.Split(strings.TrimSpace(cert), "\n")}}
				tlsConfig["disableSystemRoot"] = true
				if proto == "hysteria" {
					leaf, _ := pem.Decode([]byte(cert))
					digest := sha256.Sum256(leaf.Bytes)
					tlsConfig["pinnedPeerCertSha256"] = hex.EncodeToString(digest[:])
				}
				st := object{"certificates": []object{{"certificate": strings.Split(strings.TrimSpace(cert), "\n"), "key": strings.Split(strings.TrimSpace(key), "\n")}}}
				if alpn, ok := tlsConfig["alpn"]; ok {
					st["alpn"] = alpn
				}
				serverStream["tlsSettings"] = st
			}
			switch proto {
			case "hysteria":
				port = int(settings["port"].(float64))
				settings["address"] = "127.0.0.1"
				serverSettings = object{"version": 2, "clients": []object{{"auth": stream["hysteriaSettings"].(object)["auth"]}}}
				serverStream["hysteriaSettings"] = object{"version": 2}
			case "vmess", "vless":
				n := settings["vnext"].([]any)[0].(object)
				port = int(n["port"].(float64))
				n["address"] = "127.0.0.1"
				serverSettings = object{"clients": []object{{"id": n["users"].([]any)[0].(object)["id"]}}}
				if proto == "vless" {
					serverSettings["decryption"] = "none"
				}
			case "shadowsocks", "trojan":
				n := settings["servers"].([]any)[0].(object)
				port = int(n["port"].(float64))
				n["address"] = "127.0.0.1"
				if proto == "trojan" {
					serverSettings = object{"clients": []object{{"password": n["password"]}}}
				} else {
					serverSettings = object{"method": n["method"], "password": n["password"], "network": "tcp,udp"}
				}
			default:
				t.Fatal("unexpected emitted protocol")
			}
			listener := object{"listen": "127.0.0.1", "port": port, "protocol": proto, "settings": serverSettings, "streamSettings": serverStream}
			// Release builds keep the production transport policy. The fixture
			// owns only these two echo ports and binds on loopback.
			tcpPort := tf.Addr().(*net.TCPAddr).Port
			udpPort := uf.LocalAddr().(*net.UDPAddr).Port
			echoRules := []object{
				{"action": "allow", "network": "tcp", "ip": []string{"127.0.0.1/32"}, "port": tcpPort},
				{"action": "allow", "network": "udp", "ip": []string{"127.0.0.1/32"}, "port": udpPort},
				{"action": "block", "network": "tcp,udp"},
			}
			server := startFixture(t, object{"inbounds": []object{listener}, "outbounds": []object{{"protocol": "freedom", "settings": object{"finalRules": echoRules}}}})
			client := startFixture(t, object{"outbounds": []object{node}})
			exercise := func(network string, addr net.Addr, length int, timeout time.Duration) bool {
				_, portText, _ := net.SplitHostPort(addr.String())
				p, _ := strconv.Atoi(portText)
				dest := xnet.TCPDestination(xnet.ParseAddress("127.0.0.1"), xnet.Port(p))
				if network == "udp" {
					dest.Network = xnet.Network_UDP
				}
				ctx, cancel := context.WithTimeout(context.Background(), timeout)
				defer cancel()
				conn, e := core.Dial(ctx, client, dest)
				if e != nil {
					return false
				}
				defer conn.Close()
				payload := make([]byte, length)
				if _, e = rand.Read(payload); e != nil {
					t.Fatal(e)
				}
				result := make(chan bool, 1)
				go func() {
					if _, e := conn.Write(payload); e != nil {
						result <- false
						return
					}
					b := make([]byte, len(payload))
					_, e := io.ReadFull(conn, b)
					result <- e == nil && bytes.Equal(b, payload)
				}()
				select {
				case ok := <-result:
					return ok
				case <-ctx.Done():
					return false
				}
			}
			if !exercise("tcp", tf.Addr(), 512, 8*time.Second) {
				t.Fatal("TCP payload failed")
			}
			if !exercise("udp", uf.LocalAddr(), 900, 8*time.Second) {
				t.Fatal("UDP payload failed")
			}
			if proto == "hysteria" {
				tlsConfig := stream["tlsSettings"].(object)
				previous := client
				tlsConfig["pinnedPeerCertSha256"] = strings.Repeat("00", 32)
				client = startFixture(t, object{"outbounds": []object{node}})
				if exercise("tcp", tf.Addr(), 128, 2*time.Second) {
					t.Fatal("mismatched pin accepted")
				}
				client.Close()
				client = previous
				t.Log("verified SHA-256 pin; altered pin rejected with the same trusted CA")
			}
			if driver := os.Getenv("VPN013_SWIFT_FAILOVER_DRIVER"); proto == "hysteria" && driver != "" {
				runLiveFailover(t, driver, func() bool { return exercise("tcp", tf.Addr(), 512, 2*time.Second) }, func() { server.Close() })
			} else {
				server.Close()
			}
			if exercise("tcp", tf.Addr(), 128, 2*time.Second) {
				t.Fatal("unexpected payload after listener stopped")
			}
			t.Log("512 random TCP bytes and 900 random UDP bytes matched; no TCP payload after listener stopped")
		})
	}
}
