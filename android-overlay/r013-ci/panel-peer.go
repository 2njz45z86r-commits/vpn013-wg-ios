//go:build ignore

// SPDX-License-Identifier: MIT
// Emulator-local panel protocol fixture. Every inbound forwards only to its own nonce echo.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	wgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/google/uuid"
	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/proxy/blackhole"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/hysteria"
	_ "github.com/xtls/xray-core/proxy/shadowsocks"
	_ "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"
	_ "github.com/xtls/xray-core/proxy/vmess/inbound"
	_ "github.com/xtls/xray-core/transport/internet/hysteria"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/dns/dnsmessage"
)

type object = map[string]any

func require(err error) {
	if err != nil {
		panic(err)
	}
}
func loopPort(udp bool) int {
	if udp {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		require(err)
		defer conn.Close()
		return conn.LocalAddr().(*net.UDPAddr).Port
	}
	conn, err := net.Listen("tcp", "127.0.0.1:0")
	require(err)
	defer conn.Close()
	return conn.Addr().(*net.TCPAddr).Port
}
func runDNS(socket net.PacketConn) {
	var data [1536]byte
	for {
		n, src, err := socket.ReadFrom(data[:])
		if err != nil {
			return
		}
		var msg dnsmessage.Message
		if msg.Unpack(data[:n]) != nil || len(msg.Questions) != 1 {
			continue
		}
		q := msg.Questions[0]
		msg.Response = true
		msg.RecursionAvailable = true
		if q.Type == dnsmessage.TypeA {
			msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 10}, Body: &dnsmessage.AResource{A: [4]byte{198, 18, 0, 1}}}}
		}
		out, err := msg.Pack()
		if err == nil {
			socket.WriteTo(out, src)
		}
	}
}
func makeWG(echoPort, relayPort int, nonce string) string {
	client, err := ecdh.X25519().GenerateKey(rand.Reader)
	require(err)
	server, err := ecdh.X25519().GenerateKey(rand.Reader)
	require(err)
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("198.18.0.1")}, nil, 1280)
	require(err)
	dev := device.NewDevice(tun, wgconn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	udpPort := loopPort(true)
	require(dev.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=%d\njc=3\njmin=40\njmax=80\ns1=17\ns2=29\nh1=40101\nh2=40102\nh3=40103\nh4=40104\npublic_key=%x\nallowed_ip=10.72.0.2/32\n", server.Bytes(), udpPort, client.PublicKey().Bytes())))
	require(dev.Up())
	echo, err := stack.ListenTCP(&net.TCPAddr{IP: net.IPv4(198, 18, 0, 1), Port: echoPort})
	require(err)
	go http.Serve(echo, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/"+nonce {
			io.WriteString(w, nonce)
		} else {
			http.NotFound(w, r)
		}
	}))
	dns, err := stack.ListenUDP(&net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 53})
	require(err)
	go runDNS(dns)
	listener, err := stack.ListenTCP(&net.TCPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 443})
	require(err)
	go func() {
		for {
			incoming, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer incoming.Close()
				out, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", relayPort), 4*time.Second)
				if err != nil {
					return
				}
				defer out.Close()
				go io.Copy(out, incoming)
				io.Copy(incoming, out)
			}()
		}
	}()
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.72.0.2/32\nDNS = 198.18.0.1\nMTU = 1280\nJc = 3\nJmin = 40\nJmax = 80\nS1 = 17\nS2 = 29\nH1 = 40101\nH2 = 40102\nH3 = 40103\nH4 = 40104\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:%d\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 15\n", base64.StdEncoding.EncodeToString(client.Bytes()), base64.StdEncoding.EncodeToString(server.PublicKey().Bytes()), udpPort)
}
func main() {
	if len(os.Args) != 3 {
		panic("expected fixture path and loopback TLS relay port")
	}
	relayPort, err := strconv.Atoi(os.Args[2])
	require(err)
	if relayPort < 1024 || relayPort > 65535 {
		panic("invalid relay port")
	}
	nonce := uuid.NewString()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	require(err)
	defer echo.Close()
	httpd := &http.Server{ReadHeaderTimeout: 4 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+nonce {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, nonce)
	})}
	go httpd.Serve(echo)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require(err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"fixture.test"}, NotBefore: time.Now().Add(-1 * time.Hour), NotAfter: time.Now().Add(2 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	require(err)
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	require(err)
	tls := object{"serverName": "fixture.test", "certificates": []object{{"certificate": strings.Split(strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))), "\n"), "key": strings.Split(strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))), "\n")}}}
	auth := uuid.NewString()
	sum := sha256.Sum256(der)
	pin := hex.EncodeToString(sum[:])
	var inbounds []object
	urls := map[string]string{}
	add := func(protocol string, port int, settings, stream object) {
		inbound := object{"listen": "127.0.0.1", "port": port, "protocol": protocol, "settings": settings}
		if stream != nil {
			inbound["streamSettings"] = stream
		}
		inbounds = append(inbounds, inbound)
	}
	hport := loopPort(true)
	add("hysteria", hport, object{"version": 2, "users": []object{{"auth": auth}}}, object{"network": "hysteria", "security": "tls", "tlsSettings": tls, "hysteriaSettings": object{"version": 2}})
	urls["hysteria"] = fmt.Sprintf("hysteria2://%s@127.0.0.1:%d/?sni=fixture.test&pinSHA256=%s#HY", auth, hport, pin)
	tport := loopPort(false)
	add("trojan", tport, object{"clients": []object{{"password": auth}}}, object{"network": "tcp", "security": "tls", "tlsSettings": tls})
	urls["trojan"] = fmt.Sprintf("trojan://%s@127.0.0.1:%d?security=tls&sni=fixture.test&pcs=%s#Trojan", auth, tport, pin)
	vlessPort := loopPort(false)
	add("vless", vlessPort, object{"clients": []object{{"id": auth}}, "decryption": "none"}, object{"network": "tcp", "security": "tls", "tlsSettings": tls})
	urls["vless"] = fmt.Sprintf("vless://%s@127.0.0.1:%d?security=tls&sni=fixture.test&pcs=%s#INCY", auth, vlessPort, pin)
	vport := loopPort(false)
	add("vmess", vport, object{"clients": []object{{"id": auth}}}, nil)
	vcfg, _ := json.Marshal(object{"v": "2", "ps": "VMess", "add": "127.0.0.1", "port": vport, "aid": "0", "id": auth, "scy": "auto", "net": "tcp", "tls": ""})
	urls["vmess"] = "vmess://" + base64.StdEncoding.EncodeToString(vcfg)
	for _, method := range []string{"aes-128-gcm", "2022-blake3-aes-128-gcm"} {
		port := loopPort(false)
		secret := auth
		if strings.HasPrefix(method, "2022") {
			secret = base64.StdEncoding.EncodeToString([]byte(uuid.NewString())[:16])
		}
		add("shadowsocks", port, object{"method": method, "password": secret, "network": "tcp,udp"}, nil)
		urls[method] = fmt.Sprintf("ss://%s@127.0.0.1:%d#%s", base64.RawURLEncoding.EncodeToString([]byte(method+":"+secret)), port, url.PathEscape(method))
	}
	dns, err := net.ListenPacket("udp", "127.0.0.1:0")
	require(err)
	go runDNS(dns)
	// The fixture can forward only header-pinned health URLs through the separate relay.
	health, err := net.Listen("tcp", "127.0.0.1:0")
	require(err)
	go func() {
		for {
			c, err := health.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if _, err := os.Stat(os.Args[1] + ".disconnect"); err == nil {
					return
				}
				out, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", relayPort), 4*time.Second)
				if err != nil {
					return
				}
				defer out.Close()
				fmt.Fprintln(os.Stderr, "test-peer-HTTPS")
				go io.Copy(out, c)
				io.Copy(c, out)
			}()
		}
	}()
	redirect := func(tag string, endpoint net.Addr, network string) object {
		_, port, _ := net.SplitHostPort(endpoint.String())
		return object{"tag": tag, "protocol": "freedom", "settings": object{"redirect": endpoint.String(), "finalRules": []object{{"action": "allow", "ip": []string{"127.0.0.1/32"}, "network": network, "port": port}, {"action": "block"}}}}
	}
	rule := func(port, network, tag string) object {
		return object{"type": "field", "port": port, "network": network, "outboundTag": tag}
	}
	raw, _ := json.Marshal(object{"log": object{"loglevel": "info"}, "inbounds": inbounds, "routing": object{"rules": []object{rule("53", "udp", "dns"), rule("443", "tcp", "health"), rule(fmt.Sprint(echo.Addr().(*net.TCPAddr).Port), "tcp", "echo")}}, "outbounds": []object{{"tag": "deny", "protocol": "blackhole"}, redirect("dns", dns.LocalAddr(), "udp"), redirect("health", health.Addr(), "tcp"), redirect("echo", echo.Addr(), "tcp")}})

	config, err := serial.LoadJSONConfig(bytes.NewReader(raw))
	require(err)
	instance, err := core.New(config)
	require(err)
	require(instance.Start())
	defer instance.Close()
	wg := makeWG(echo.Addr().(*net.TCPAddr).Port, relayPort, nonce)
	envelope, _ := json.Marshal(object{"urls": urls, "wg": wg, "port": echo.Addr().(*net.TCPAddr).Port, "nonce": nonce})
	require(os.WriteFile(os.Args[1], envelope, 0600))
	select {}
}
