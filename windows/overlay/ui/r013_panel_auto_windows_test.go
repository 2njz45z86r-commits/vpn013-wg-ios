// SPDX-License-Identifier: MIT
package ui

import (
	"github.com/amnezia-vpn/amneziawg-windows-client/r013routing"
	"github.com/amnezia-vpn/amneziawg-windows-client/r013vless"
	"strings"
	"testing"
)

func TestExplicitConnectionIntentOutlivesTunnel(t *testing.T) {
	if (panelRoute{"France", true}).adapterName() != "VPN013-France" ||
		(panelRoute{"VPN013-abc", true}).adapterName() != "VPN013-VPN013-abc" ||
		(panelRoute{"proxy", false}).adapterName() != r013vless.Adapter {
		t.Fatal("health probes must bind to the real interface created by the installed engine")
	}
	wg := "[Interface]\nPrivateKey = QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.1.0.2/32, fd13::2/128\nDNS = 1.1.1.1\n[Peer]\nPublicKey = QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
	id := strings.Repeat("a", 64)
	scope := r013routing.StandardPanelScope()
	if route, ok := savedNativeBackup(id, r013vless.Profile{NativeConfig: wg}, &scope, r013routing.ServicePolicies{}); !ok || !route.native || route.id != "VPN013-"+id[:14] {
		t.Fatal("unopened WireGuard import missing from eligible fallback candidates")
	}
	if _, ok := savedNativeBackup(id, r013vless.Profile{NativeConfig: strings.ReplaceAll(wg, "0.0.0.0/0, ::/0", "10.1.0.0/24")}, &scope, r013routing.ServicePolicies{}); ok {
		t.Fatal("local-only WireGuard import widened the source policy")
	}
	prior := manualVPNChange.current.Load()
	defer manualVPNChange.current.Store(prior)
	start := setConnectionIntent(true)
	if start&1 == 0 {
		t.Fatal("failed launch dropped explicit connect intent")
	}
	// An empty pool is retried in a later cycle while ON. A new WG
	// candidate is eligible even when no proxy session managed to start.
	p := &vlessPage{tried: map[string]bool{"wg:Trial": true}}
	if _, ok := p.alternative(panelRoute{}, []panelRoute{{"Trial", true}}, nil); ok {
		t.Fatal("reselected failed candidate in same cycle")
	}
	p.tried = make(map[string]bool)
	if next, ok := p.alternative(panelRoute{}, []panelRoute{{"Trial", true}}, nil); !ok || !next.native || next.id != "Trial" {
		t.Fatal("did not retry newly available WG after backoff")
	}
	if manualVPNChange.ownsNative(start, "Unrelated", "Trial", start) || manualVPNChange.ownsNative(start, "Trial", "Trial", start-1) || !manualVPNChange.ownsNative(start, "Trial", "Trial", start) {
		t.Fatal("native route ownership did not match the active intent")
	}
	off := setConnectionIntent(false)
	if off == start || off&1 != 0 {
		t.Fatal("manual OFF did not invalidate queued switch")
	}
	if newer := setConnectionIntent(true); newer == start || newer == off || newer&1 == 0 {
		t.Fatal("fresh start reused stale callback generation")
	}
}
