// SPDX-License-Identifier: MIT
package r013routing

import (
	"encoding/json"
	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func TestPanelRouteCompatibility(t *testing.T) {
	c := conf.Config{Name: "Trial", Interface: conf.Interface{DNS: []net.IP{net.ParseIP("1.1.1.1")}}, Peers: []conf.Peer{{AllowedIPs: []conf.IPCidr{{IP: net.IPv4zero, Cidr: 0}, {IP: net.IPv6zero, Cidr: 0}}}}}
	s, ok := NativePanelScope(&c, ServicePolicies{})
	if !ok || !s.CanRunStandard() {
		t.Fatal("ordinary dual-stack profile ineligible")
	}
	routes, e := s.Routes()
	if e != nil {
		t.Fatal(e)
	}
	var expected []string
	for _, original := range []string{"0.0.0.0/0", "::/0"} {
		subnets, e := Exclude(netip.MustParsePrefix(original))
		if e != nil {
			t.Fatal(e)
		}
		for _, p := range subnets {
			expected = append(expected, p.String())
		}
	}
	if !slices.Equal(routes, expected) || !reflect.DeepEqual(s.DNS, []string{"1.1.1.1"}) {
		t.Fatal("native source routes or DNS changed")
	}
	body, err := json.Marshal(routes)
	if err != nil || len(body) > 1<<20-100000 {
		t.Fatalf("effective route size %d plus bounded provider profiles exceeds helper pipe", len(body))
	}
	t.Logf("encoded route size: %d bytes", len(body))
	t.Logf("equal native and proxy reserve policies: %d regional OS routes, both address families and source DNS", len(routes))
	if !slices.Equal(s.DNS, []string{"1.1.1.1"}) {
		t.Fatal("DNS mismatch")
	}
	if _, ok := NativePanelScope(&c, ServicePolicies{Profiles: []ProfilePolicy{{Name: "TRIAL", Selection: ServiceSelection{Mode: ServicesOnly}}}}); ok {
		t.Fatal("service-specific routing matched full tunnel")
	}
	c.Peers[0].AllowedIPs[0] = conf.IPCidr{IP: net.IPv4(10, 0, 0, 0), Cidr: 8}
	if _, ok := NativePanelScope(&c, ServicePolicies{}); ok {
		t.Fatal("LAN-only configuration selected")
	}
	c.Peers[0].AllowedIPs[0] = conf.IPCidr{IP: net.IPv4zero, Cidr: 0}
	c.Interface.DNS = []net.IP{net.IPv4(10, 0, 0, 53)}
	s, ok = NativePanelScope(&c, ServicePolicies{})
	if !ok || s.CanRunStandard() {
		t.Fatal("custom DNS policy replaced")
	}
	c.Interface.PostUp = "example"
	if _, ok := NativePanelScope(&c, ServicePolicies{}); ok {
		t.Fatal("profile containing a hook selected automatically")
	}
}
