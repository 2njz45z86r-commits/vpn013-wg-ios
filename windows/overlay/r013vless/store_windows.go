// SPDX-License-Identifier: MIT
package r013vless

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/amnezia-vpn/amneziawg-windows/v3/conf/dpapi"
	"golang.org/x/sys/windows/registry"
	"sort"
	"strings"
)

const vaultPath = "Software\\VPN013\\VLESS\\Profiles"

type Saved struct{ ID, Name string }

func Save(raw string) (Saved, error) {
	raw = strings.TrimSpace(raw)
	p, err := Parse(raw)
	if err != nil {
		return Saved{}, err
	}
	digest := sha256.Sum256([]byte(raw))
	id := hex.EncodeToString(digest[:])
	record, err := dpapi.Encrypt([]byte(raw), "VPN013:"+id)
	if err != nil {
		return Saved{}, err
	}
	key, _, err := registry.CreateKey(registry.CURRENT_USER, vaultPath, registry.SET_VALUE)
	if err != nil {
		return Saved{}, err
	}
	defer key.Close()
	if err = key.SetBinaryValue(id, record); err != nil {
		return Saved{}, err
	}
	return Saved{ID: id, Name: p.Name}, nil
}

func readProfile(key registry.Key, id string) (Profile, error) {
	if b, err := hex.DecodeString(id); err != nil || len(b) != 32 {
		return Profile{}, invalid
	}
	blob, _, err := key.GetBinaryValue(id)
	if err != nil {
		return Profile{}, err
	}
	if len(blob) == 0 || len(blob) > maxStoredProfile+65536 {
		return Profile{}, invalid
	}
	raw, err := dpapi.Decrypt(blob, "VPN013:"+id)
	if err != nil {
		return Profile{}, err
	}
	defer clear(raw)
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != id {
		return Profile{}, invalid
	}
	return Parse(string(raw))
}
func Load(id string) (Profile, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, vaultPath, registry.QUERY_VALUE)
	if err != nil {
		return Profile{}, err
	}
	defer key.Close()
	return readProfile(key, id)
}
func List() ([]Saved, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, vaultPath, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer key.Close()
	ids, err := key.ReadValueNames(0)
	if err != nil {
		return nil, err
	}
	rows := make([]Saved, 0, len(ids))
	for _, id := range ids {
		p, e := readProfile(key, id)
		if e != nil {
			return nil, errors.New("Не удалось прочитать сохранённый VLESS-профиль.")
		}
		rows = append(rows, Saved{ID: id, Name: p.Name})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Name == rows[j].Name {
			return rows[i].ID < rows[j].ID
		}
		return rows[i].Name < rows[j].Name
	})
	return rows, nil
}
func Delete(id string) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, vaultPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if _, err := readProfile(key, id); err != nil {
		return err
	}
	return key.DeleteValue(id)
}
