// SPDX-License-Identifier: MIT
package r013vless

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf/dpapi"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	transactionManager  = windows.NewLazySystemDLL("KtmW32.dll")
	createTransaction   = transactionManager.NewProc("CreateTransaction")
	commitTransaction   = transactionManager.NewProc("CommitTransaction")
	createTransactedKey = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyTransactedW")
)

// All profiles in one subscription share a registry commit. Existing single-profile
// values remain readable by the previous Windows client.
func saveRoster(path string, rows []savedInput) ([]Saved, error) {
	tx, _, err := createTransaction.Call(0, 0, 0, 0, 0, 0, 0)
	if tx == ^uintptr(0) {
		return nil, err
	}
	defer windows.CloseHandle(windows.Handle(tx))
	subkey, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var key registry.Key
	status, _, _ := createTransactedKey.Call(uintptr(registry.CURRENT_USER), uintptr(unsafe.Pointer(subkey)), 0, 0, 0, registry.QUERY_VALUE|registry.SET_VALUE, 0, uintptr(unsafe.Pointer(&key)), 0, tx, 0)
	if status != 0 {
		return nil, syscall.Errno(status)
	}
	defer func() {
		if key != 0 {
			key.Close()
		}
	}()
	saved := make([]Saved, 0, len(rows))
	for _, row := range rows {
		digest := sha256.Sum256([]byte(row.Raw))
		id := hex.EncodeToString(digest[:])
		prior, _, err := key.GetBinaryValue(id)
		if errors.Is(err, registry.ErrNotExist) {
			blob, err := dpapi.Encrypt([]byte(row.Raw), "VPN013:"+id)
			if err != nil {
				return nil, err
			}
			if err = key.SetBinaryValue(id, blob); err != nil {
				return nil, err
			}
		} else if err != nil {
			return nil, err
		} else if len(prior) == 0 {
			return nil, invalid
		}
		saved = append(saved, Saved{ID: id, Name: row.Profile.Name})
	}
	if err = key.Close(); err != nil {
		return nil, err
	}
	key = 0
	if ok, _, err := commitTransaction.Call(tx); ok == 0 {
		return nil, err
	}
	return saved, nil
}

// A subscription URL is used only for the explicit import. It is not stored
// beside the encrypted access profiles or forwarded to another origin.
func Import(ctx context.Context, input string) ([]Saved, error) {
	raw := strings.TrimSpace(input)
	if strings.HasPrefix(strings.ToLower(raw), "https://") {
		link, e := url.Parse(raw)
		if e != nil || len(raw) > 8192 || link.Scheme != "https" || !validHost(link.Hostname()) || link.User != nil {
			return nil, invalid
		}
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, link.String(), nil)
		if e != nil {
			return nil, invalid
		}
		req.Header.Set("User-Agent", "VPN013-Windows")
		req.Header.Set("Accept", "application/json, text/plain")
		client := http.Client{Timeout: 20 * time.Second, CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) > 3 || next.URL.Scheme != "https" || !strings.EqualFold(next.URL.Host, link.Host) || next.URL.User != nil {
				return invalid
			}
			return nil
		}}
		resp, e := client.Do(req)
		if e != nil {
			return nil, errors.New("Не удалось загрузить подписку по HTTPS.")
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, errors.New("Сервер подписки не вернул список профилей.")
		}
		data, e := io.ReadAll(io.LimitReader(resp.Body, maxRosterBytes+1))
		if e != nil || len(data) > maxRosterBytes {
			return nil, invalid
		}
		raw = string(data)
	}
	rows, e := parseRoster(raw)
	if e != nil {
		return nil, e
	}
	return saveRoster(vaultPath, rows)
}
