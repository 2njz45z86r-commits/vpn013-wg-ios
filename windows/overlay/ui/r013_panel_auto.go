// SPDX-License-Identifier: MIT
package ui

import (
	"context"
	"sort"
	"time"

	"github.com/amnezia-vpn/amneziawg-windows-client/manager"
	"github.com/amnezia-vpn/amneziawg-windows-client/r013routing"
	"github.com/amnezia-vpn/amneziawg-windows-client/r013vless"
)

type panelRoute struct {
	id     string
	native bool
}

func (r panelRoute) key() string {
	if r.native {
		return "wg:" + r.id
	}
	return "proxy:" + r.id
}

func (r panelRoute) adapterName() string {
	if r.native {
		// The installed AmneziaWG service namespaces its Wintun adapter, so
		// a saved profile and its operating-system interface have different names.
		return "VPN013-" + r.id
	}
	return r013vless.Adapter
}

func (p *vlessPage) disposeAuto() {
	p.disposed = true
	setConnectionIntent(false)
	if p.watchStop != nil {
		close(p.watchStop)
		p.watchStop = nil
	}
}

func (p *vlessPage) watchAuto(w *ManageTunnelsWindow) {
	p.watchStop = make(chan struct{})
	stop := p.watchStop
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				w.Synchronize(func() { p.pollAuto(w) })
			}
		}
	}()
}

func nativeRoutes() (active string, stopped []panelRoute, ok bool) {
	all, e := manager.IPCClientTunnels()
	if e != nil {
		return "", nil, false
	}
	for _, t := range all {
		state, e := t.State()
		if e != nil {
			return "", nil, false
		}
		switch state {
		case manager.TunnelStarted:
			if active != "" {
				return "", nil, false
			}
			active = t.Name
		case manager.TunnelStopped:
			stopped = append(stopped, panelRoute{t.Name, true})
		default:
			return "", nil, false
		}
	}
	sort.SliceStable(stopped, func(i, j int) bool { return stopped[i].id < stopped[j].id })
	return active, stopped, true
}

func (p *vlessPage) alternative(current panelRoute, native []panelRoute, policies *r013routing.ServicePolicies) (panelRoute, bool) {
	var proxy []panelRoute
	imported := make(map[string]r013vless.Saved)
	known := make(map[string]bool, len(native))
	for _, route := range native {
		known[route.id] = true
	}
	source := manualVPNChange.scope(p.generation)
	for _, row := range p.rows {
		if current.id == row.ID || p.tried["proxy:"+row.ID] {
			continue
		}
		profile, e := r013vless.Load(row.ID)
		if e != nil {
			continue
		}
		if profile.NativeConfig != "" && source != nil && policies != nil {
			route, ok := savedNativeBackup(row.ID, profile, source, *policies)
			if ok && !known[route.id] && route.key() != current.key() && !p.tried[route.key()] {
				known[route.id] = true
				imported[route.id] = row
				native = append(native, route)
			}
		} else if !profile.PlainTransport() && (profile.Outbound != nil || len(profile.Members) > 0) {
			proxy = append(proxy, panelRoute{row.ID, false})
		}
	}
	// Try the other engine first. Each saved candidate gets one turn per cycle.
	candidates := append(native, proxy...)
	if current.native {
		candidates = append(proxy, native...)
	}
	for _, r := range candidates {
		if r.key() != current.key() && !p.tried[r.key()] {
			if row, ok := imported[r.id]; ok && r.native {
				// Create the manager's encrypted profile only for the chosen
				// fallback. Existing native records must match its configuration.
				profile, err := r013vless.Load(row.ID)
				if err != nil {
					continue
				}
				if _, err = nativePanelTunnel(row.ID, profile); err != nil {
					continue
				}
			}
			return r, true
		}
	}
	return panelRoute{}, false
}

func savedNativeBackup(id string, profile r013vless.Profile, source *r013routing.PanelScope, policies r013routing.ServicePolicies) (panelRoute, bool) {
	cfg, err := panelNativeConfig(id, profile)
	if err != nil {
		return panelRoute{}, false
	}
	scope, ok := r013routing.NativePanelScope(cfg, policies)
	return panelRoute{cfg.Name, true}, ok && compatibleNative(scope, source)
}

func (p *vlessPage) pollAuto(w *ManageTunnelsWindow) {
	if p.disposed || !IsAdmin || !p.auto.Checked() || p.starting || p.switching || p.probing || time.Now().Before(p.nextProbe) {
		return
	}
	gen := manualVPNChange.Load()
	source := manualVPNChange.scope(gen)
	if gen&1 == 0 || source == nil {
		return
	}
	if p.generation != gen {
		p.generation = gen
		p.observe = ""
		p.tried = nil
		p.failures = 0
	}
	p.nextProbe = time.Now().Add(20 * time.Second)
	session, id := p.session, p.active
	backup, backupGeneration := p.autoNative, p.autoNativeGeneration
	p.probing = true
	go func() {
		current := panelRoute{id, false}
		wg, native, ok := nativeRoutes()
		if wg != "" {
			current = panelRoute{wg, true}
			if session != nil || !manualVPNChange.ownsNative(gen, wg, backup, backupGeneration) {
				ok = false
			}
		}
		healthy := false
		if ok && current.id != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 11*time.Second)
			healthy = r013vless.TrafficHealthy(ctx, current.adapterName())
			cancel()
		}
		var policies *r013routing.ServicePolicies
		if !healthy && ok {
			if currentPolicies, err := manager.IPCClientGetServicePolicies(); err == nil {
				policies = &currentPolicies
			}
			allowed := native[:0]
			for _, r := range native {
				t := manager.Tunnel{Name: r.id}
				if eligibleNativeBackup(&t, source) {
					allowed = append(allowed, r)
				}
			}
			native = allowed
		}
		w.Synchronize(func() {
			p.probing = false
			if p.disposed || !p.auto.Checked() || !ok || manualVPNChange.Load() != gen || p.session != session || p.active != id {
				return
			}
			if current.id == "" {
				// An explicit ON intent survives a failed adapter launch and an exhausted cycle.
			} else if healthy {
				if p.tried != nil || p.failures != 0 {
					p.state.SetText("Авто · передача данных подтверждена")
				}
				p.tried = nil
				p.observe = current.key()
				p.failures = 0
				return
			} else {
				if p.observe != current.key() {
					p.observe = current.key()
					p.failures = 0
				}
				p.failures++
				if p.failures < 2 {
					return
				}
			}
			if p.tried == nil {
				p.tried = make(map[string]bool)
			}
			p.tried[current.key()] = true
			next, found := p.alternative(current, native, policies)
			if !found {
				p.state.SetText("Авто · доступные профили проверены. Следующая проверка через 3 минуты.")
				p.tried = make(map[string]bool)
				if current.id == "" {
					p.toggle.SetText("Остановить автопоиск")
				}
				p.failures = 0
				p.nextProbe = time.Now().Add(3 * time.Minute)
				return
			}
			p.tried[next.key()] = true
			p.changeRoute(w, gen, current, next, session)
		})
	}()
}

func (p *vlessPage) changeRoute(w *ManageTunnelsWindow, gen uint64, current, next panelRoute, session *r013vless.Session) {
	p.switching = true
	p.state.SetText("Авто · проверка резервного подключения…")
	p.toggle.SetText("Отменить автопереход")
	p.toggle.SetEnabled(true)
	p.nextProbe = time.Now().Add(15 * time.Second)
	go func() {
		stopOK := manualVPNChange.Load() == gen
		if stopOK && current.native {
			t := manager.Tunnel{Name: current.id}
			st, e := t.State()
			stopOK = e == nil && st == manager.TunnelStarted && t.Stop() == nil
		} else if stopOK && session != nil {
			session.Stop()
			select {
			case <-session.Done:
			case <-time.After(8 * time.Second):
				stopOK = false
			}
		}
		deadline := time.Now().Add(8 * time.Second)
		ready := false
		for stopOK && manualVPNChange.Load() == gen && time.Now().Before(deadline) {
			s, e := manager.IPCClientGlobalState()
			if e != nil {
				break
			}
			if s == manager.TunnelStopped {
				ready = true
				break
			}
			if s == manager.TunnelStarting {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		w.Synchronize(func() {
			p.switching = false
			if p.disposed {
				return
			}
			if session != nil && p.session == session {
				select {
				case <-session.Done:
					p.session = nil
					p.active = ""
				default:
				}
			}
			if p.session == nil {
				p.toggle.SetText("Подключить")
			}
			if !ready || p.session != nil || !p.auto.Checked() || manualVPNChange.Load() != gen {
				return
			}
			p.observe = ""
			p.failures = 0
			if next.native {
				t := manager.Tunnel{Name: next.id}
				if !eligibleNativeBackup(&t, manualVPNChange.scope(gen)) {
					p.state.SetText("Авто · профиль не подходит для общего подключения")
					return
				}
				scope := manualVPNChange.scope(gen)
				if scope == nil {
					return
				}
				if st, e := t.State(); e == nil && st == manager.TunnelStopped && manualVPNChange.Load() == gen && startNativeBackup(&t, scope) == nil {
					if newer := manualVPNChange.Load(); newer != gen && newer&1 == 0 {
						_ = t.Stop()
						return
					}
					p.autoNative = t.Name
					p.autoNativeGeneration = gen
					p.autoNativeScope = scope
					p.toggle.SetText("Отключить")
					p.state.SetText("Авто · проверяю трафик через " + t.Name)
				} else {
					p.state.SetText("Авто · резервный профиль не запустился")
				}
				return
			}
			for _, row := range p.rows {
				if row.ID != next.id {
					continue
				}
				profile, e := r013vless.Load(row.ID)
				if e != nil {
					return
				}
				scope := manualVPNChange.scope(gen)
				if scope == nil {
					return
				}
				if scope.Regional {
					routes, e := scope.Routes()
					if e != nil {
						return
					}
					profile.RuntimeRoutes = routes
					profile.RuntimeDNS = append([]string(nil), scope.DNS...)
				}
				p.startProxy(w, row, profile)
				return
			}
		})
	}()
}
