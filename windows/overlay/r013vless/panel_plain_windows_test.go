// SPDX-License-Identifier: MIT
package r013vless

import "testing"

func TestPanelPlainTransport(t *testing.T) {
	for _, s := range []struct {
		link  string
		plain bool
	}{
		{"vless://" + fixtureID(t) + "@example.invalid:443?security=none", true},
		{"vless://" + fixtureID(t) + "@example.invalid:443?security=tls", false},
		{"trojan://synthetic@example.invalid:443?security=none", true},
		{"trojan://synthetic@example.invalid:443", false},
		{"hy2://synthetic@example.invalid", false},
	} {
		p, e := Parse(s.link)
		if e != nil || p.PlainTransport() != s.plain {
			t.Fatalf("incorrect transport classification: %v", e)
		}
		if (Profile{Members: []object{p.Outbound}}).PlainTransport() != s.plain {
			t.Fatal("group classification differs")
		}
	}
}
