// SPDX-License-Identifier: MIT
package r013routing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
)

type PanelScope struct {
	IPv4, IPv6, Regional bool
	DNS                  []string
}

func StandardPanelScope() PanelScope {
	return PanelScope{true, true, false, []string{"1.1.1.1", "2606:4700:4700::1111"}}
}
func (s PanelScope) Equal(other PanelScope) bool {
	return s.IPv4 == other.IPv4 && s.IPv6 == other.IPv6 && s.Regional == other.Regional && slices.Equal(s.DNS, other.DNS)
}

func (s PanelScope) Fingerprint() string {
	body, _ := json.Marshal(s)
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:])
}

func NativePanelScope(c *conf.Config, policies ServicePolicies) (PanelScope, bool) {
	var s PanelScope
	if c == nil {
		return s, false
	}
	for _, policy := range policies.Profiles {
		if strings.EqualFold(policy.Name, c.Name) && policy.Selection.EffectiveMode() != ServicesUnchanged {
			return s, false
		}
	}
	i := c.Interface
	if len(c.Peers) != 1 || i.TableOff || i.PreUp != "" || i.PostUp != "" || i.PreDown != "" || i.PostDown != "" || len(i.DNSSearch) > 0 {
		return s, false
	}
	for _, route := range c.Peers[0].AllowedIPs {
		if route.Cidr != 0 || !route.IP.IsUnspecified() {
			return s, false
		}
		if route.IP.To4() != nil {
			s.IPv4 = true
		} else if route.IP.To16() != nil {
			s.IPv6 = true
		}
	}
	if !s.IPv4 && !s.IPv6 {
		return s, false
	}
	for _, addr := range i.DNS {
		if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
			return s, false
		}
		s.DNS = append(s.DNS, addr.String())
	}
	if len(s.DNS) == 0 {
		return s, false
	}
	s.Regional = true
	return s, true
}

// A full-tunnel fallback can use only a saved general-purpose peer. Keep
// custom DNS, split routes, shell hooks and service-specific policies out.
func (s PanelScope) CanRunStandard() bool {
	if !s.IPv4 || !s.IPv6 {
		return false
	}
	for _, a := range s.DNS {
		ip := net.ParseIP(a)
		if ip == nil {
			return false
		}
		switch ip.String() {
		case "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844":
		default:
			return false
		}
	}
	return true
}

type panelFallbackPolicy struct {
	Standard    bool
	Fingerprint string
}

var panelFallback atomic.Pointer[panelFallbackPolicy]

func SelectPanelFallback(standard bool, fingerprint string) error {
	data, err := hex.DecodeString(fingerprint)
	if err != nil || len(data) != sha256.Size {
		return errors.New("invalid policy fingerprint")
	}
	panelFallback.Store(&panelFallbackPolicy{standard, fingerprint})
	return nil
}
func IsStandardFallback() bool { p := panelFallback.Load(); return p != nil && p.Standard }

// Apply to only the configuration object held in the ephemeral tunnel process.
func ConfigureStandardFallback(c *conf.Config) error {
	fallback := panelFallback.Load()
	if fallback == nil {
		return nil
	}
	policies, err := LoadServicePolicies()
	if err != nil {
		return err
	}
	scope, ok := NativePanelScope(c, policies)
	if !ok || scope.Fingerprint() != fallback.Fingerprint || fallback.Standard && !scope.CanRunStandard() {
		return errors.New("profile routing policy changed")
	}
	if !fallback.Standard {
		return nil
	}
	c.Interface.DNS = []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("2606:4700:4700::1111")}
	return nil
}

func (s PanelScope) Routes() ([]string, error) {
	var seeds []string
	if s.IPv4 {
		seeds = append(seeds, "0.0.0.0/0")
	}
	if s.IPv6 {
		seeds = append(seeds, "::/0")
	}
	if !s.Regional {
		return seeds, nil
	}
	var routes []string
	for _, seed := range seeds {
		items, err := Exclude(netip.MustParsePrefix(seed))
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			routes = append(routes, item.String())
		}
	}
	return routes, nil
}
