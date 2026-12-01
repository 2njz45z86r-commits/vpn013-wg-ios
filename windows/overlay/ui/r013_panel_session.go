// SPDX-License-Identifier: MIT
package ui

import (
	"errors"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-windows-client/manager"
	"github.com/amnezia-vpn/amneziawg-windows-client/r013"
	"github.com/amnezia-vpn/amneziawg-windows-client/r013routing"
	"github.com/amnezia-vpn/amneziawg-windows-client/r013vless"
	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
)

// The low bit records the last explicit connection intent. The higher bits
// invalidate every in-flight probe and switch belonging to earlier requests.
type panelIntent struct {
	generation uint64
	scope      *r013routing.PanelScope
	nativeName string
}
type panelIntents struct{ current atomic.Pointer[panelIntent] }

var manualVPNChange panelIntents

func (i *panelIntents) Load() uint64 {
	if a := i.current.Load(); a != nil {
		return a.generation
	}
	return 0
}
func (i *panelIntents) scope(gen uint64) *r013routing.PanelScope {
	a := i.current.Load()
	if a == nil || a.generation != gen {
		return nil
	}
	return a.scope
}

// An unrelated native tunnel started by another window or process belongs to
// its caller. The watchdog may change only the manually selected native route
// or a fallback it successfully started during this connection generation.
func (i *panelIntents) ownsNative(gen uint64, active, backup string, backupGeneration uint64) bool {
	a := i.current.Load()
	return active != "" && a != nil && a.generation == gen && (active == a.nativeName || backupGeneration == gen && active == backup)
}

func newIntent(start bool, scope *r013routing.PanelScope) *panelIntent {
	for {
		old := manualVPNChange.current.Load()
		var gen uint64
		if old != nil {
			gen = old.generation
		}
		gen = (gen | 1) + 1
		if start {
			gen++
		}
		next := &panelIntent{generation: gen, scope: scope}
		if manualVPNChange.current.CompareAndSwap(old, next) {
			return next
		}
	}
}
func setConnectionIntent(start bool) uint64 {
	scope := r013routing.StandardPanelScope()
	return newIntent(start, &scope).generation
}
func setNativeIntent(name string, start bool) uint64 {
	action := newIntent(start, nil)
	if start {
		t := manager.Tunnel{Name: name}
		cfg, e := t.StoredConfig()
		if e != nil {
			return action.generation
		}
		policies, e := manager.IPCClientGetServicePolicies()
		if e != nil {
			return action.generation
		}
		if scope, ok := r013routing.NativePanelScope(&cfg, policies); ok {
			manualVPNChange.current.CompareAndSwap(action, &panelIntent{generation: action.generation, scope: &scope, nativeName: name})
		}
	}
	return action.generation
}

func manualToggle(t *manager.Tunnel) (manager.TunnelState, error) {
	s, err := t.State()
	if err != nil {
		return manager.TunnelUnknown, err
	}
	switch s {
	case manager.TunnelStarted:
		setConnectionIntent(false)
		err = t.Stop()
	case manager.TunnelStopped:
		setNativeIntent(t.Name, true)
		err = t.Start()
	}
	return s, err
}

func eligibleNativeBackup(t *manager.Tunnel, source *r013routing.PanelScope) bool {
	if source == nil || t.Name == r013.AutoName {
		return false
	}
	cfg, e := t.StoredConfig()
	if e != nil {
		return false
	}
	policies, e := manager.IPCClientGetServicePolicies()
	if e != nil {
		return false
	}
	scope, ok := r013routing.NativePanelScope(&cfg, policies)
	if !ok {
		return false
	}
	return compatibleNative(scope, source)
}

func compatibleNative(scope r013routing.PanelScope, source *r013routing.PanelScope) bool {
	if source == nil {
		return false
	}
	if source.Regional {
		return scope.Equal(*source)
	}
	return scope.CanRunStandard() && source.Equal(r013routing.StandardPanelScope())
}

func startNativeBackup(t *manager.Tunnel, source *r013routing.PanelScope) error {
	cfg, err := t.StoredConfig()
	if err != nil {
		return err
	}
	policies, err := manager.IPCClientGetServicePolicies()
	if err != nil {
		return err
	}
	scope, ok := r013routing.NativePanelScope(&cfg, policies)
	if !ok || !compatibleNative(scope, source) {
		return errors.New("incompatible routing policy")
	}
	return manager.IPCStartPanelFallback(t.Name, !source.Regional, scope.Fingerprint())
}

func panelNativeConfig(id string, p r013vless.Profile) (*conf.Config, error) {
	if len(id) != 64 {
		return nil, errors.New("invalid id")
	}
	return conf.FromWgQuick(p.NativeConfig, "VPN013-"+id[:14])
}

func nativePanelTunnel(id string, p r013vless.Profile) (*manager.Tunnel, error) {
	cfg, err := panelNativeConfig(id, p)
	if err != nil {
		return nil, err
	}
	existing, err := manager.IPCClientTunnels()
	if err != nil {
		return nil, err
	}
	for _, t := range existing {
		if t.Name != cfg.Name {
			continue
		}
		old, e := t.StoredConfig()
		if e != nil || old.ToWgQuick() != cfg.ToWgQuick() {
			return nil, errors.New("different stored configuration")
		}
		return &t, nil
	}
	t, err := manager.IPCClientNewTunnel(cfg)
	return &t, err
}

func (p *vlessPage) startProxy(w *ManageTunnelsWindow, row r013vless.Saved, profile r013vless.Profile) {
	generation := manualVPNChange.Load()
	p.runtimeScope = manualVPNChange.scope(generation)
	p.active = row.ID
	p.starting = true
	p.state.SetText("Запуск · " + row.Name)
	p.toggle.SetEnabled(false)
	go func() {
		session, err := r013vless.Start(profile)
		w.Synchronize(func() {
			p.starting = false
			if p.disposed || manualVPNChange.Load() != generation {
				if session != nil {
					session.Stop()
				}
				if !p.disposed {
					p.active = ""
					p.toggle.SetEnabled(true)
					p.toggle.SetText("Подключить")
				}
				return
			}
			p.toggle.SetEnabled(true)
			if err != nil {
				p.active = ""
				p.state.SetText("Не удалось запустить профиль. Проверьте параметры и драйвер.")
				p.tryNextAfterStartFailure(row.ID)
				return
			}
			p.session = session
			p.toggle.SetText("Отключить")
			p.state.SetText("Туннель запущен · " + row.Name)
			if st, e := manager.IPCClientGlobalState(); e != nil || st != manager.TunnelStopped {
				session.Stop()
			}
			go func() {
				<-session.Done
				w.Synchronize(func() {
					if !p.disposed && p.session == session {
						p.active = ""
						p.session = nil
						p.toggle.SetEnabled(true)
						p.toggle.SetText("Подключить")
						p.state.SetText("Туннель отключён.")
					}
				})
			}()
		})
	}()
}

func (p *vlessPage) tryNextAfterStartFailure(id string) {
	if !p.auto.Checked() || manualVPNChange.Load()&1 == 0 {
		return
	}
	p.generation = manualVPNChange.Load()
	if p.tried == nil {
		p.tried = make(map[string]bool)
	}
	p.tried["proxy:"+id] = true
	p.toggle.SetText("Остановить автопоиск")
	p.nextProbe = time.Now().Add(5 * time.Second)
}
