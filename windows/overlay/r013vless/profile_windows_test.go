// SPDX-License-Identifier: MIT
package r013vless

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func fixtureID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		t.Fatal(e)
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
func TestVLESSImport(t *testing.T) {
	for _, transport := range []string{"tcp", "ws", "grpc", "httpupgrade", "xhttp"} {
		for _, security := range []string{"tls", "none", "reality"} {
			link := "vless://" + fixtureID(t) + "@example.invalid:443?security=" + security + "&type=" + transport
			if security == "reality" {
				link += "&pbk=" + strings.Repeat("A", 43)
			}
			p, e := Parse(link + "#Example")
			if e != nil {
				t.Fatal(transport, security, e)
			}
			buf, e := Config(p)
			if e != nil || !json.Valid(buf) || !bytes.Contains(buf, []byte("autoSystemRoutingTable")) {
				t.Fatal("invalid tunnel config")
			}
		}
	}
}
func TestVLESSRejectsInvalidKey(t *testing.T) {
	link := "vless://" + fixtureID(t) + "@example.invalid:443?"
	for _, entry := range []string{"security=tls&allowInsecure=1", "security=unknown", "security=reality", "type=not-a-transport", "type=xhttp&extra=%7B%22downloadSettings%22%3A%7B%7D%7D", "security=tls&security=none"} {
		if _, e := Parse(link + entry); e == nil {
			t.Fatal("invalid options accepted")
		}
	}
}
func TestVLESSVaultRoundTrip(t *testing.T) {
	link := "vless://" + fixtureID(t) + "@example.invalid:443?security=tls#profile"
	r, e := Save(link)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = Delete(r.ID) })
	duplicate, e := Save(link)
	if e != nil || duplicate.ID != r.ID {
		t.Fatal("deduplication")
	}
	p, e := Load(r.ID)
	if e != nil || p.Name != "profile" {
		t.Fatal("profile is not readable")
	}
	if e = Delete(r.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = Load(r.ID); e == nil {
		t.Fatal("deleted profile persisted")
	}
}
