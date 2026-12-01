// SPDX-License-Identifier: MIT
package r013vless

import (
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
)

func parseExternalProfile(raw, scheme, rest string) (Profile, error) {
	if scheme == "vpn" {
		decoded, ok := decode64(rest)
		if !ok || len(decoded) > 16384 {
			return Profile{}, invalid
		}
		text := strings.TrimSpace(string(decoded))
		if !strings.HasPrefix(text, "[Interface]") {
			return Profile{}, invalid
		}
		name := "AmneziaWG"
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#") && len(line) > 1 {
				v := strings.TrimSpace(line[1:])
				if printable(v, 128) && v != "" {
					name = v
					break
				}
			}
		}
		return nativeProfile(text, name)
	}
	u, e := url.Parse(raw)
	if e != nil {
		return Profile{}, invalid
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return Profile{}, invalid
	}
	for _, vs := range q {
		if len(vs) != 1 || !printable(vs[0], 1536) {
			return Profile{}, invalid
		}
	}
	if scheme == "tg" {
		if u.Host != "proxy" || u.User != nil || u.Path != "" || u.Fragment != "" || len(q) != 3 || !validHost(q.Get("server")) {
			return Profile{}, invalid
		}
		port, e := strconv.ParseUint(q.Get("port"), 10, 16)
		if e != nil || port == 0 {
			return Profile{}, invalid
		}
		secret := q.Get("secret")
		key, e := hex.DecodeString(secret)
		if e != nil || !(len(key) == 16 || len(key) == 17 && key[0] == 0xdd || len(key) > 17 && len(key) <= 270 && key[0] == 0xee && validHost(string(key[17:]))) {
			return Profile{}, invalid
		}
		return Profile{Name: "Telegram · " + q.Get("server"), TelegramURL: (&url.URL{Scheme: "tg", Host: "proxy", RawQuery: q.Encode()}).String()}, nil
	}
	if u.User == nil || u.Path != "" || !validHost(u.Hostname()) || !printable(u.Fragment, 128) {
		return Profile{}, invalid
	}
	port, e := strconv.ParseUint(u.Port(), 10, 16)
	if e != nil || port == 0 {
		return Profile{}, invalid
	}
	if _, ok := u.User.Password(); ok {
		return Profile{}, invalid
	}
	for k := range q {
		switch k {
		case "publickey", "address", "mtu", "dns", "presharedkey", "keepalive":
		default:
			return Profile{}, invalid
		}
	}
	key := func(value string) bool {
		data, e := base64.StdEncoding.Strict().DecodeString(value)
		return e == nil && len(data) == 32
	}
	if !key(u.User.Username()) || !key(q.Get("publickey")) {
		return Profile{}, invalid
	}
	cfg := []string{"[Interface]", "PrivateKey = " + u.User.Username()}
	ips := strings.Split(q.Get("address"), ",")
	for i, ip := range ips {
		p, e := netip.ParsePrefix(strings.TrimSpace(ip))
		if e != nil {
			return Profile{}, invalid
		}
		ips[i] = p.String()
	}
	cfg = append(cfg, "Address = "+strings.Join(ips, ", "))
	if dns := q.Get("dns"); dns != "" {
		ips := strings.Split(dns, ",")
		for i, ip := range ips {
			a, e := netip.ParseAddr(strings.TrimSpace(ip))
			if e != nil {
				return Profile{}, invalid
			}
			ips[i] = a.String()
		}
		cfg = append(cfg, "DNS = "+strings.Join(ips, ", "))
	}
	if mtu := q.Get("mtu"); mtu != "" {
		n, e := strconv.Atoi(mtu)
		if e != nil || n < 576 || n > 65535 {
			return Profile{}, invalid
		}
		cfg = append(cfg, "MTU = "+strconv.Itoa(n))
	}
	cfg = append(cfg, "", "[Peer]", "PublicKey = "+q.Get("publickey"))
	if psk := q.Get("presharedkey"); psk != "" {
		if !key(psk) {
			return Profile{}, invalid
		}
		cfg = append(cfg, "PresharedKey = "+psk)
	}
	cfg = append(cfg, "AllowedIPs = 0.0.0.0/0, ::/0", "Endpoint = "+net.JoinHostPort(u.Hostname(), u.Port()))
	if ka := q.Get("keepalive"); ka != "" {
		i, e := strconv.ParseUint(ka, 10, 16)
		if e != nil {
			return Profile{}, invalid
		}
		cfg = append(cfg, "PersistentKeepalive = "+strconv.Itoa(int(i)))
	}
	name := u.Fragment
	if name == "" {
		name = "WireGuard · " + u.Hostname()
	}
	return nativeProfile(strings.Join(cfg, "\n"), name)
}

func nativeProfile(text, name string) (Profile, error) {
	// Rebuild using the native parser, with a tighter input surface for profiles
	// acquired from the panel. Shell hooks cannot enter a managed profile.
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || line == "[Interface]" || line == "[Peer]" {
			continue
		}
		k, _, ok := strings.Cut(line, "=")
		if !ok {
			return Profile{}, invalid
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "privatekey", "address", "dns", "mtu", "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5", "headerprotectionkey", "contentpaddingaddition", "rekeyaftertime", "rekeytimeout", "rejectaftertime", "keepalivetimeout", "maxhandshakeattempts", "randomtrailers", "disablecookies", "publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive":
		default:
			return Profile{}, invalid
		}
	}
	c, e := conf.FromWgQuick(text, "VPN013-check")
	if e != nil || len(c.Peers) != 1 || c.Peers[0].Endpoint.Host == "" || len(c.Interface.Addresses) == 0 {
		return Profile{}, invalid
	}
	return Profile{Name: name, NativeConfig: c.ToWgQuick()}, nil
}
