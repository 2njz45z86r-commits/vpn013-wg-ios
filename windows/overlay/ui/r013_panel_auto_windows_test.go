// SPDX-License-Identifier: MIT
package ui

import "testing"

func TestExplicitConnectionIntentOutlivesTunnel(t *testing.T) {
	prior := manualVPNChange.current.Load()
	defer manualVPNChange.current.Store(prior)
	start := setConnectionIntent(true)
	if start&1 == 0 {
		t.Fatal("failed launch dropped explicit connect intent")
	}
	// An empty pool is retried in a later cycle while ON. A new WG
	// candidate is eligible even when no proxy session managed to start.
	p := &vlessPage{tried: map[string]bool{"wg:Trial": true}}
	if _, ok := p.alternative(panelRoute{}, []panelRoute{{"Trial", true}}); ok {
		t.Fatal("reselected failed candidate in same cycle")
	}
	p.tried = make(map[string]bool)
	if next, ok := p.alternative(panelRoute{}, []panelRoute{{"Trial", true}}); !ok || !next.native || next.id != "Trial" {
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
