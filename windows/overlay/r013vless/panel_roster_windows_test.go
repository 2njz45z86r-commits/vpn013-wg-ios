// SPDX-License-Identifier: MIT
package r013vless

import (
	"bytes"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/windows/registry"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestProviderSubscription(t *testing.T) {
	file := os.Getenv("VPN013_PANEL_ROSTER_FIXTURE")
	if file == "" {
		t.Skip("set VPN013_PANEL_ROSTER_FIXTURE to the credential-free provider fixture")
	}
	data, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	rows, e := parseRoster(string(data))
	if e != nil {
		var docs []json.RawMessage
		_ = json.Unmarshal(data, &docs)
		for i, doc := range docs {
			if _, x := parseRoster(string(doc)); x != nil {
				t.Logf("invalid document %d: %s", i, x)
			}
		}
		t.Fatal(e)
	}
	if len(rows) != 34 {
		t.Fatalf("expected 34 profiles; got %d", len(rows))
	}
	path := vaultPath + "-Test-" + fmt.Sprint(time.Now().UnixNano())
	defer registry.DeleteKey(registry.CURRENT_USER, path)
	saved, e := saveRoster(path, rows)
	if e != nil {
		t.Fatal(e)
	}
	key, e := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE)
	if e != nil {
		t.Fatal(e)
	}
	defer key.Close()
	for i, rec := range saved {
		p, e := readProfile(key, rec.ID)
		if e != nil {
			t.Fatal(i, e)
		}
		if i < 3 {
			count := []int{13, 13, 5}[i]
			family := []string{"vless", "hysteria", "vless"}[i]
			if len(p.Members) != count {
				t.Fatalf("group %d has %d members (want %d)", i, len(p.Members), count)
			}
			for _, m := range p.Members {
				if str(m, "protocol") != family {
					t.Fatalf("group %d contains wrong family", i)
				}
			}
			if i == 2 {
				for _, m := range p.Members {
					ep := one(obj(m, "settings"), "vnext")
					if !strings.HasPrefix(str(ep, "address"), "lte") {
						t.Fatal("LTE group mixed in regular entry")
					}
				}
			}
		}
	}
	old, _, e := key.GetBinaryValue(saved[0].ID)
	if e != nil {
		t.Fatal(e)
	}
	again, e := saveRoster(path, rows)
	if e != nil || !reflect.DeepEqual(saved, again) {
		t.Fatal("repeat import", e)
	}
	current, _, e := key.GetBinaryValue(saved[0].ID)
	if e != nil || !bytes.Equal(old, current) {
		t.Fatal("existing ciphertext changed", e)
	}
	t.Log("34 entries persisted and reloaded; Auto members 13 VLESS / 13 Hysteria 2 / 5 LTE, reimport retained previous bytes")
}
