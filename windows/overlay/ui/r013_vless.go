// SPDX-License-Identifier: MIT
package ui

import (
	"fmt"
	"github.com/amnezia-vpn/amneziawg-windows-client/manager"
	"github.com/amnezia-vpn/amneziawg-windows-client/r013vless"
	"github.com/tailscale/walk"
	"github.com/tailscale/win"
)

type vlessPage struct {
	*walk.TabPage
	rows               []r013vless.Saved
	list               *walk.ListBox
	state              *walk.TextLabel
	toggle             *walk.PushButton
	session            *r013vless.Session
	active             string
	starting, disposed bool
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
			tab.Dispose()
		}
	}()
	if err = tab.SetTitle("VLESS"); err != nil {
		return nil, err
	}
	if err = tab.SetLayout(walk.NewVBoxLayout()); err != nil {
		return nil, err
	}
	edit, err := walk.NewLineEdit(tab)
	if err != nil {
		return nil, err
	}
	edit.SetCueBanner("Вставьте ключ vless://")
	edit.SetPasswordMode(true)
	add, err := walk.NewPushButton(tab)
	if err != nil {
		return nil, err
	}
	add.SetText("Добавить ключ")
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
	add.Clicked().Attach(func() {
		rec, e := r013vless.Save(edit.Text())
		if e != nil {
			p.state.SetText("Не удалось добавить ключ. Проверьте ссылку VLESS и параметры соединения.")
			return
		}
		edit.SetText("")
		p.refresh()
		for i, r := range p.rows {
			if r.ID == rec.ID {
				p.list.SetSelectedIndexes([]int{i})
				break
			}
		}
		if p.session == nil {
			p.state.SetText("Профиль сохранён.")
		}
	})
	p.toggle.Clicked().Attach(func() {
		if p.session != nil {
			p.state.SetText("Отключение VLESS…")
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
		if !IsAdmin {
			p.state.SetText("Для запуска сетевого адаптера требуются права администратора.")
			return
		}
		if st, e := manager.IPCClientGlobalState(); e != nil || st != manager.TunnelStopped {
			p.state.SetText("Сначала отключите соединение AmneziaWG.")
			return
		}
		row := p.rows[ids[0]]
		profile, e := r013vless.Load(row.ID)
		if e != nil {
			p.state.SetText("Не удалось открыть выбранный ключ.")
			return
		}
		p.active = row.ID
		p.starting = true
		p.state.SetText("Запуск VLESS…")
		p.toggle.SetEnabled(false)
		go func() {
			s, e := r013vless.Start(profile)
			w.Synchronize(func() {
				p.starting = false
				if p.disposed {
					if s != nil {
						s.Stop()
					}
					return
				}
				p.toggle.SetEnabled(true)
				if e != nil {
					p.active = ""
					p.state.SetText("Не удалось запустить VLESS. Проверьте параметры профиля и установку драйвера.")
					return
				}
				p.session = s
				p.toggle.SetText("Отключить")
				p.state.SetText("Туннель запущен · " + row.Name)
				if st, e := manager.IPCClientGlobalState(); e != nil || st != manager.TunnelStopped {
					s.Stop()
				}
				go func() {
					<-s.Done
					w.Synchronize(func() {
						if !p.disposed && p.session == s {
							p.active = ""
							p.session = nil
							p.toggle.SetEnabled(true)
							p.toggle.SetText("Подключить")
							p.state.SetText("VLESS отключён.")
						}
					})
				}()
			})
		}()
	})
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
		if walk.MsgBox(w, "Удалить выбранные профили?", fmt.Sprintf("Будут удалены локальные профили VLESS (%d).", len(ids)), walk.MsgBoxYesNo|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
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
	if err = w.tabs.Pages().Add(tab); err != nil {
		return nil, err
	}
	themeWindow(tab)
	p.refresh()
	ok = true
	return p, nil
}
