// SPDX-License-Identifier: MIT
package r013vless

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
)

func TestNativePanelFormats(t *testing.T) {
	key := func() string { b := make([]byte, 32); _, _ = rand.Read(b); return base64.StdEncoding.EncodeToString(b) }
	own, peer := key(), key()
	link := url.URL{Scheme: "wireguard", User: url.User(own), Host: "example.invalid:51820", RawQuery: url.Values{"publickey": {peer}, "address": {"10.77.1.1/32,fd00::7/128"}, "dns": {"9.9.9.9"}, "keepalive": {"20"}}.Encode()}
	p, e := Parse(link.String())
	if e != nil || !strings.Contains(p.NativeConfig, peer) {
		t.Fatal("WG export failed", e)
	}
	raw := "[Interface]\nPrivateKey = " + own + "\nAddress = 10.77.2.1/32\nJc = 3\nJmin = 15\nJmax = 80\n[Peer]\nPublicKey = " + peer + "\nEndpoint = example.invalid:51820\nAllowedIPs = 0.0.0.0/0\n"
	awg := func(s string) string { return "vpn://" + base64.RawURLEncoding.EncodeToString([]byte(s)) }
	p, e = Parse(awg(raw))
	if e != nil || !strings.Contains(p.NativeConfig, "Jc = 3") {
		t.Fatal("AWG export failed", e)
	}
	if _, e = Parse(awg(strings.Replace(raw, "[Peer]", "PreUp = harmless\n[Peer]", 1))); e == nil {
		t.Fatal("managed profile accepted local command")
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	tg := "tg://proxy?server=example.invalid&port=443&secret=ee" + hex.EncodeToString(b) + hex.EncodeToString([]byte("example.invalid"))
	p, e = Parse(tg)
	if e != nil || p.TelegramURL == "" || p.Outbound != nil {
		t.Fatal("Telegram handoff", e)
	}
	if _, e = Parse(tg + "&extra=value"); e == nil {
		t.Fatal("unexpected external parameter accepted")
	}
	tuic := "tuic://" + fixtureID(t) + ":fixture@localhost:443?allow_insecure=0&congestion_control=bbr&udp_relay_mode=native&sni=localhost&alpn=h3"
	p, e = Parse(tuic)
	if e != nil || p.Outbound["protocol"] != "tuic" {
		t.Fatal("TUIC export failed", e)
	}
	if _, e = Parse(strings.Replace(tuic, "allow_insecure=0", "allow_insecure=1", 1)); e == nil {
		t.Fatal("unverified peer accepted")
	}
}
