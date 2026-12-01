// SPDX-License-Identifier: MIT
package ui

import (
	"context"
	"fmt"
	"github.com/amnezia-vpn/amneziawg-windows-client/manager"
	"github.com/amnezia-vpn/amneziawg-windows-client/r013routing"
	"github.com/amnezia-vpn/amneziawg-windows-client/r013vless"
	"github.com/tailscale/walk"
	"github.com/tailscale/win"
	"time"
)

type vlessPage struct {
	*walk.TabPage
	rows                                               []r013vless.Saved
	list                                               *walk.ListBox
	state                                              *walk.TextLabel
	toggle                                             *walk.PushButton
	session                                            *r013vless.Session
	active                                             string
	starting, disposed, importBusy, probing, switching bool
	auto                                               *walk.CheckBox
	runtimeScope                                       *r013routing.PanelScope
	autoNativeScope                                    *r013routing.PanelScope
	autoNativeGeneration                               uint64
	autoNative                                         string
	observe                                            string
	failures                                           int
	nextProbe                                          time.Time
	tried                                              map[string]bool
	watchStop                                          chan struct{}
	generation                                         uint64
}

func (p *vlessPage) refresh() {
	rows, err := r013vless.List()
	if err != nil {
		p.state.SetText("Не удалось прочитать список VLESS для этой учётной записи Windows.")
		return
	}
	names := make([]string, len(rows))
	for i, r := range rows {
		names[i] = r.Name
	}
	if p.list.SetModel(names) == nil {
		p.rows = rows
	}
}

func addVlessPage(w *ManageTunnelsWindow) (*vlessPage, error) {
	tab, err := walk.NewTabPage()
	if err != nil {
		return nil, err
	}
	p := &vlessPage{TabPage: tab}
	ok := false
	defer func() {
		if !ok {
			w.tabs.Pages().Remove(tab)
			tab.Dispose()
		}
	}()
	if err = tab.SetTitle("VLESS"); err != nil {
		return nil, err
	}
	if err = tab.SetLayout(walk.NewVBoxLayout()); err != nil {
		return nil, err
	}
	// Walk allocates a child control's command ID from its top-level form.
	// An unattached tab has no form, so button notifications would be lost.
	if err = w.tabs.Pages().Add(tab); err != nil {
		return nil, err
	}
	edit, err := walk.NewLineEdit(tab)
	if err != nil {
		return nil, err
	}
	edit.SetCueBanner("Ключ подключения или HTTPS-ссылка подписки")
	edit.SetPasswordMode(true)
	add, err := walk.NewPushButton(tab)
	if err != nil {
		return nil, err
	}
	add.SetText("Добавить профиль или подписку")
	clipboard, err := walk.NewPushButton(tab)
	if err != nil {
		return nil, err
	}
	clipboard.SetText("Импорт из буфера обмена")
	p.auto, err = walk.NewCheckBox(tab)
	if err != nil {
		return nil, err
	}
	p.auto.SetText("Авто · переключать профиль при потере связи")
	p.list, err = walk.NewListBoxWithStyle(tab, win.LBS_EXTENDEDSEL)
	if err != nil {
		return nil, err
	}
	p.state, err = walk.NewTextLabel(tab)
	if err != nil {
		return nil, err
	}
	buttons, err := walk.NewComposite(tab)
	if err != nil {
		return nil, err
	}
	buttons.SetLayout(walk.NewHBoxLayout())
	p.toggle, err = walk.NewPushButton(buttons)
	if err != nil {
		return nil, err
	}
	p.toggle.SetText("Подключить")
	remove, err := walk.NewPushButton(buttons)
	if err != nil {
		return nil, err
	}
	remove.SetText("Удалить выбранные")
	importProfiles := func(raw string) {
		if p.importBusy {
			return
		}
		p.importBusy = true
		p.state.SetText("Импорт профилей…")
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		go func() {
			defer cancel()
			rows, err := r013vless.Import(ctx, raw)
			w.Synchronize(func() {
				if p.disposed {
					return
				}
				p.importBusy = false
				if err != nil {
					p.state.SetText("Не удалось импортировать профили. Проверьте ссылку или содержимое подписки.")
					return
				}
				edit.SetText("")
				p.refresh()
				for i, r := range p.rows {
					if r.ID == rows[0].ID {
						p.list.SetSelectedIndexes([]int{i})
						break
					}
				}
				p.state.SetText(fmt.Sprintf("Профилей импортировано: %d.", len(rows)))
			})
		}()
	}
	add.Clicked().Attach(func() { importProfiles(edit.Text()) })
	clipboard.Clicked().Attach(func() {
		raw, err := walk.Clipboard().Text()
		if err != nil || raw == "" {
			p.state.SetText("В буфере обмена нет текста.")
			return
		}
		importProfiles(raw)
	})
	p.toggle.Clicked().Attach(func() {
		if p.autoNative != "" {
			t := manager.Tunnel{Name: p.autoNative}
			if st, e := t.State(); e == nil && st == manager.TunnelStarted {
				setConnectionIntent(false)
				p.tried = nil
				p.autoNative = ""
				if t.Stop() != nil {
					p.state.SetText("Не удалось отключить AmneziaWG.")
					return
				}
				p.toggle.SetText("Подключить")
				return
			}
			p.autoNative = ""
		}
		if p.switching || p.auto.Checked() && p.session == nil && !p.starting && p.tried != nil && manualVPNChange.Load()&1 != 0 {
			setConnectionIntent(false)
			p.tried = nil
			p.toggle.SetText("Подключить")
			p.state.SetText("Автопереход отменён.")
			return
		}
		if p.session != nil {
			setConnectionIntent(false)
			p.state.SetText("Отключение…")
			p.toggle.SetEnabled(false)
			p.session.Stop()
			return
		}
		if p.starting {
			return
		}
		ids := p.list.SelectedIndexes()
		if len(ids) != 1 {
			p.state.SetText("Выберите один профиль для подключения.")
			return
		}
		row := p.rows[ids[0]]
		profile, err := r013vless.Load(row.ID)
		if err != nil {
			p.state.SetText("Не удалось открыть выбранный профиль.")
			return
		}
		if profile.TelegramURL != "" {
			if walk.MsgBox(w, "Открыть Telegram?", "Передать Telegram адрес и секрет выбранного прокси?", walk.MsgBoxYesNo|walk.MsgBoxDefButton2) == walk.DlgCmdYes {
				externalLink(w, profile.TelegramURL)
			}
			return
		}
		if profile.PlainTransport() && walk.MsgBox(w, "Подключить профиль без шифрования?", "Профиль передаёт данные до прокси без шифрования туннеля. Продолжить?", walk.MsgBoxYesNo|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return
		}
		if !IsAdmin {
			p.state.SetText("Для запуска сетевого адаптера требуются права администратора.")
			return
		}
		if s, err := manager.IPCClientGlobalState(); err != nil || s != manager.TunnelStopped {
			p.state.SetText("Сначала отключите соединение AmneziaWG.")
			return
		}
		p.generation = setConnectionIntent(true)
		p.tried = nil
		p.failures = 0
		p.observe = ""
		p.nextProbe = time.Now().Add(10 * time.Second)
		if profile.NativeConfig != "" {
			tunnel, err := nativePanelTunnel(row.ID, profile)
			if err == nil {
				p.generation = setNativeIntent(tunnel.Name, true)
				err = tunnel.Start()
			} else {
				setConnectionIntent(false)
			}
			if err != nil {
				p.state.SetText("Не удалось открыть туннель AmneziaWG.")
				return
			}
			w.tabs.SetCurrentIndex(0)
			return
		}
		p.startProxy(w, row, profile)
	})
	p.auto.CheckedChanged().Attach(func() {
		already := p.runtimeScope
		if !p.auto.Checked() {
			p.generation = setConnectionIntent(false)
		} else if p.session != nil || p.starting {
			if already != nil {
				p.generation = newIntent(true, already).generation
			} else {
				p.generation = setConnectionIntent(true)
			}
		} else if name, _, ok := nativeRoutes(); ok && name != "" {
			if name == p.autoNative && p.autoNativeScope != nil {
				p.generation = newIntent(true, p.autoNativeScope).generation
				p.autoNativeGeneration = p.generation
			} else {
				p.generation = setNativeIntent(name, true)
			}
		} else {
			p.generation = setConnectionIntent(false)
		}
		p.toggle.SetText("Подключить")
		if p.session != nil {
			p.toggle.SetText("Отключить")
		}
		p.observe = ""
		p.failures = 0
		p.tried = nil
		if p.auto.Checked() {
			p.nextProbe = time.Now().Add(10 * time.Second)
		}
	})
	p.watchAuto(w)
	remove.Clicked().Attach(func() {
		ids := p.list.SelectedIndexes()
		if len(ids) == 0 {
			return
		}
		for _, i := range ids {
			if p.rows[i].ID == p.active {
				p.state.SetText("Отключите выбранный профиль перед удалением.")
				return
			}
		}
		if walk.MsgBox(w, "Удалить выбранные профили?", fmt.Sprintf("Будут удалены локальные профили (%d).", len(ids)), walk.MsgBoxYesNo|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
			return
		}
		for _, i := range ids {
			if e := r013vless.Delete(p.rows[i].ID); e != nil {
				p.refresh()
				p.state.SetText("Не удалось удалить один из выбранных профилей.")
				return
			}
		}
		p.refresh()
		if p.session == nil {
			p.state.SetText("Выбранные профили удалены.")
		}
	})
	themeWindow(tab)
	p.refresh()
	ok = true
	return p, nil
}
