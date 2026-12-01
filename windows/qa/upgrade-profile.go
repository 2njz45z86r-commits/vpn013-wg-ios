// SPDX-License-Identifier: MIT
// Disposable, unconnected fixture for the actual old and new profile stores.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/amnezia-vpn/amneziawg-windows-client/r013"
	"github.com/amnezia-vpn/amneziawg-windows-client/r013vless"
	"golang.org/x/sys/windows/registry"
)

func check(err error) {
	if err != nil {
		panic("disposable profile verification failed")
	}
}

func main() {
	if os.Getenv("GITHUB_REPOSITORY") != "2njz45z86r-commits/vpn013-wg-ios" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("GITHUB_REF_NAME") != "qa/windows-ota-1.5.8" {
		panic("incorrect runner")
	}
	if len(os.Args) != 2 || os.Args[1] != "old" && os.Args[1] != "new" {
		panic("incorrect operation")
	}
	path := filepath.Join(os.Getenv("RUNNER_TEMP"), "upgrade-profile-stamp.json")
	const name = "VPN013-OTA-Fixture"
	rows, err := r013vless.List()
	check(err)
	if os.Args[1] == "old" {
		// The shipped app's exact URL can still have the previous cached
		// catalog for a short time after publication. Use its own verifier.
		withDeadline, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
		defer cancel()
		expected := os.Getenv("VPN013_EXPECT_LIVE_MSI")
		for {
			release, fetchErr := r013.FetchRelease(withDeadline)
			if fetchErr == nil && release.Version == "1.5.8" && release.Build == 11 && len(expected) == 64 && release.SHA256 == expected && release.Newer("1.5.7", 10) {
				break
			}
			select {
			case <-withDeadline.Done():
				panic("the original 1.5.7 client did not receive the verified new public catalog")
			case <-time.After(15 * time.Second):
			}
		}
		if len(rows) != 0 {
			panic("fixture expects an empty profile store")
		}
		var b [16]byte
		_, err := rand.Read(b[:])
		check(err)
		b[6] = 0x40 | b[6]&0x0f
		b[8] = 0x80 | b[8]&0x3f
		uuid := fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
		_, err = r013vless.Save("vless://" + uuid + "@example.invalid:443?security=tls&sni=example.invalid&type=tcp#" + name)
		check(err)
		rows, err = r013vless.List()
		check(err)
	}
	if len(rows) != 1 || rows[0].Name != name {
		panic("expected exactly the original synthetic profile")
	}
	p, err := r013vless.Load(rows[0].ID)
	check(err)
	if p.Name != name || p.Outbound["protocol"] != "vless" {
		panic("profile did not decrypt")
	}
	vault, err := registry.OpenKey(registry.CURRENT_USER, "Software\\VPN013\\VLESS\\Profiles", registry.QUERY_VALUE)
	check(err)
	defer vault.Close()
	data, _, err := vault.GetBinaryValue(rows[0].ID)
	check(err)
	digest := sha256.Sum256(data)
	expected := []string{rows[0].ID, hex.EncodeToString(digest[:])}
	contents, err := json.Marshal(expected)
	check(err)
	if os.Args[1] == "old" {
		check(os.WriteFile(path, contents, 0600))
	} else {
		old, err := os.ReadFile(path)
		check(err)
		if string(old) != string(contents) {
			panic("previous ciphertext or profile ID changed")
		}
	}
	fmt.Println("Verified one readable, encrypted synthetic VLESS profile.")
}
