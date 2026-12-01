// SPDX-License-Identifier: MIT
package r013vless

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

func printable(s string, max int) bool {
	return utf8.ValidString(s) && len(s) <= max && strings.IndexFunc(s, unicode.IsControl) < 0
}

func decode64(s string) ([]byte, bool) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding.Strict(), base64.RawStdEncoding.Strict(), base64.URLEncoding.Strict(), base64.RawURLEncoding.Strict()} {
		if d, e := enc.DecodeString(s); e == nil && utf8.Valid(d) {
			return d, true
		}
	}
	return nil, false
}

func validSSMethod(method string) bool {
	switch method {
	case "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		return true
	}
	return false
}
func parsePanelLink(raw string) (Profile, bool, error) {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return Profile{}, false, nil
	}
	scheme = strings.ToLower(scheme)
	if scheme == "vpn" || scheme == "wireguard" || scheme == "tg" {
		p, e := parseExternalProfile(raw, scheme, rest)
		return p, true, e
	}
	if scheme == "vmess" {
		p, e := parseVMess(rest)
		return p, true, e
	}
	switch scheme {
	case "hysteria2", "hy2", "trojan", "ss", "tuic":
	default:
		return Profile{}, false, nil
	}
	u, e := url.Parse(raw)
	if e != nil || !validHost(u.Hostname()) || u.User == nil || (u.Path != "" && u.Path != "/") || !printable(u.Fragment, 128) {
		return Profile{}, true, invalid
	}
	port, e := strconv.Atoi(u.Port())
	if u.Port() == "" && (scheme == "hy2" || scheme == "hysteria2") {
		port, e = 443, nil
	}
	if e != nil || port < 1 || port > 65535 {
		return Profile{}, true, invalid
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return Profile{}, true, invalid
	}
	for _, vs := range q {
		if len(vs) != 1 || !printable(vs[0], 4096) {
			return Profile{}, true, invalid
		}
	}
	auth := u.User.Username()
	if password, has := u.User.Password(); has {
		auth += ":" + password
	}
	if auth == "" || !printable(auth, 4096) {
		return Profile{}, true, invalid
	}
	name := u.Fragment
	if name == "" {
		name = u.Hostname()
	}
	node := map[string]any{"address": u.Hostname(), "port": port}
	out := map[string]any{"tag": "selected"}
	switch scheme {
	case "tuic":
		p, e := parseTUIC(u, port, name, q)
		return p, true, e
	case "hysteria2", "hy2":
		for k := range q {
			switch k {
			case "sni", "security", "alpn", "insecure", "allowInsecure", "pinSHA256", "fp", "vcn", "ech", "obfs", "obfs-password", "minPacketSize", "maxPacketSize", "mport":
			default:
				return Profile{}, true, invalid
			}
		}
		for _, k := range []string{"insecure", "allowInsecure"} {
			if q.Has(k) && q.Get(k) != "0" && q.Get(k) != "false" {
				return Profile{}, true, invalid
			}
		}
		if (q.Has("security") && q.Get("security") != "tls") || (q.Has("alpn") && q.Get("alpn") != "h3") {
			return Profile{}, true, invalid
		}
		sni := q.Get("sni")
		if sni == "" {
			sni = u.Hostname()
		}
		if !validHost(sni) {
			return Profile{}, true, invalid
		}
		node["version"] = 2
		out["protocol"] = "hysteria"
		out["settings"] = node
		tls := map[string]any{"serverName": sni, "alpn": []string{"h3"}}
		if pins := q.Get("pinSHA256"); pins != "" {
			if !validPins(pins) {
				return Profile{}, true, invalid
			}
			tls["pinnedPeerCertSha256"] = pins
		}
		if fp := q.Get("fp"); fp != "" {
			if !validFingerprint(fp) {
				return Profile{}, true, invalid
			}
			tls["fingerprint"] = fp
		}
		if v := q.Get("vcn"); v != "" {
			if !validHost(v) {
				return Profile{}, true, invalid
			}
			tls["verifyPeerCertByName"] = v
		}
		if ech := q.Get("ech"); ech != "" {
			if _, e := base64.StdEncoding.Strict().DecodeString(ech); e != nil {
				return Profile{}, true, invalid
			}
			tls["echConfigList"] = ech
		}
		stream := map[string]any{"network": "hysteria", "security": "tls", "tlsSettings": tls, "hysteriaSettings": map[string]any{"version": 2, "auth": auth}}
		masks, e := hysteriaMasks(q)
		if e != nil {
			return Profile{}, true, e
		}
		if len(masks) > 0 {
			stream["finalmask"] = map[string]any{"udp": masks}
		}
		out["streamSettings"] = stream
	case "trojan":
		if !q.Has("security") {
			q.Set("security", "tls")
		}
		if q.Has("flow") || q.Has("encryption") || q.Has("packetEncoding") {
			return Profile{}, true, invalid
		}
		stream, e := panelStream(u, q)
		if e != nil {
			return Profile{}, true, e
		}
		node["password"] = auth
		out["protocol"] = "trojan"
		out["settings"] = map[string]any{"servers": []any{node}}
		out["streamSettings"] = stream
	case "ss":
		if _, has := u.User.Password(); !has && !strings.Contains(auth, ":") {
			decoded, ok := decode64(auth)
			if !ok {
				return Profile{}, true, invalid
			}
			auth = string(decoded)
		}
		method, password, ok := strings.Cut(auth, ":")
		if !ok || password == "" || !printable(password, 4096) {
			return Profile{}, true, invalid
		}
		if !validSSMethod(method) {
			return Profile{}, true, invalid
		}
		if q.Has("flow") || q.Has("encryption") || q.Has("packetEncoding") {
			return Profile{}, true, invalid
		}
		stream, e := panelStream(u, q)
		if e != nil {
			return Profile{}, true, e
		}
		node["method"] = method
		node["password"] = password
		out["protocol"] = "shadowsocks"
		out["settings"] = map[string]any{"servers": []any{node}}
		out["streamSettings"] = stream
	}
	return Profile{Name: name, Outbound: out}, true, nil
}

// Reuse the VLESS transport validator. Only its bounded stream settings are retained.
func panelStream(u *url.URL, q url.Values) (any, error) {
	synthetic := url.URL{Scheme: "vless", Host: u.Host, User: url.User("00000000-0000-4000-8000-000000000001"), RawQuery: q.Encode()}
	p, e := Parse(synthetic.String())
	if e != nil {
		return nil, e
	}
	return p.Outbound["streamSettings"], nil
}
func parseVMess(payload string) (Profile, error) {
	data, ok := decode64(payload)
	if !ok {
		return Profile{}, invalid
	}
	var values map[string]json.RawMessage
	if json.Unmarshal(data, &values) != nil {
		return Profile{}, invalid
	}
	f := map[string]string{}
	for k, v := range values {
		switch k {
		case "v", "ps", "add", "port", "id", "aid", "scy", "net", "type", "host", "path", "tls", "sni", "fp", "alpn", "pbk", "sid", "spx", "pcs", "vcn", "ech", "authority", "mtu", "tti", "extra", "x_padding_bytes":
		default:
			return Profile{}, invalid
		}
		var s string
		if json.Unmarshal(v, &s) != nil {
			var i int
			if (k != "v" && k != "port" && k != "aid" && k != "mtu" && k != "tti") || json.Unmarshal(v, &i) != nil {
				return Profile{}, invalid
			}
			s = strconv.Itoa(i)
		}
		if !printable(s, 4096) {
			return Profile{}, invalid
		}
		f[k] = s
	}
	h := f["add"]
	port, e := strconv.Atoi(f["port"])
	if e != nil || port < 1 || port > 65535 || !validHost(h) || !uuidPattern.MatchString(f["id"]) || (f["aid"] != "" && f["aid"] != "0") || (f["v"] != "" && f["v"] != "2") {
		return Profile{}, invalid
	}
	cipher := f["scy"]
	if cipher == "" {
		cipher = "auto"
	}
	switch cipher {
	case "auto", "aes-128-gcm", "chacha20-poly1305":
	default:
		return Profile{}, invalid
	}
	q := url.Values{}
	q.Set("type", f["net"])
	q.Set("security", f["tls"])
	for _, key := range []string{"sni", "fp", "alpn", "pbk", "sid", "spx", "pcs", "vcn", "ech", "mtu", "tti", "extra", "x_padding_bytes"} {
		if f[key] != "" {
			q.Set(key, f[key])
		}
	}
	switch f["net"] {
	case "ws", "httpupgrade", "xhttp", "splithttp":
		if f["host"] != "" {
			q.Set("host", f["host"])
		}
		if f["path"] != "" {
			q.Set("path", f["path"])
		}
		if f["type"] != "" && f["type"] != "none" {
			if f["net"] != "xhttp" && f["net"] != "splithttp" {
				return Profile{}, invalid
			}
			q.Set("mode", f["type"])
		}
	case "tcp", "raw":
		if f["type"] == "http" {
			q.Set("headerType", "http")
			q.Set("path", f["path"])
			q.Set("host", f["host"])
		} else if f["type"] != "" && f["type"] != "none" {
			return Profile{}, invalid
		}
	case "grpc":
		q.Set("serviceName", f["path"])
		if f["host"] != "" {
			q.Set("authority", f["host"])
		}
		if v := f["authority"]; v != "" {
			q.Set("authority", v)
		}
		if f["type"] != "" && f["type"] != "none" {
			q.Set("mode", f["type"])
		}
	default:
		if f["type"] != "" && f["type"] != "none" {
			return Profile{}, invalid
		}
	}
	u := url.URL{Host: net.JoinHostPort(h, strconv.Itoa(port))}
	stream, e := panelStream(&u, q)
	if e != nil {
		return Profile{}, e
	}
	name := f["ps"]
	if name == "" {
		name = h
	}
	if !printable(name, 128) {
		return Profile{}, invalid
	}
	node := map[string]any{"address": h, "port": port, "users": []any{map[string]any{"id": f["id"], "security": cipher}}}
	return Profile{Name: name, Outbound: map[string]any{"tag": "selected", "protocol": "vmess", "settings": map[string]any{"vnext": []any{node}}, "streamSettings": stream}}, nil
}
func validPins(raw string) bool {
	pins := strings.Split(raw, ",")
	if len(pins) > 8 {
		return false
	}
	for _, pin := range pins {
		b, e := hex.DecodeString(strings.ReplaceAll(pin, ":", ""))
		if e != nil || len(b) != 32 {
			return false
		}
	}
	return true
}
func validFingerprint(v string) bool {
	switch v {
	case "chrome", "firefox", "safari", "ios", "android", "edge", "random", "randomized", "golang":
		return true
	}
	return false
}
func parseTUIC(u *url.URL, port int, name string, q url.Values) (Profile, error) {
	id := u.User.Username()
	pass, ok := u.User.Password()
	if !ok || !uuidPattern.MatchString(id) || pass == "" || !printable(pass, 4096) {
		return Profile{}, invalid
	}
	for k := range q {
		switch k {
		case "sni", "alpn", "congestion_control", "udp_relay_mode", "allow_insecure":
		default:
			return Profile{}, invalid
		}
	}
	if q.Has("allow_insecure") && q.Get("allow_insecure") != "0" && q.Get("allow_insecure") != "false" {
		return Profile{}, invalid
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = u.Hostname()
	}
	if !validHost(sni) {
		return Profile{}, invalid
	}
	cc := q.Get("congestion_control")
	switch cc {
	case "":
		cc = "bbr"
	case "bbr", "cubic", "new_reno":
	default:
		return Profile{}, invalid
	}
	mode := q.Get("udp_relay_mode")
	switch mode {
	case "":
		mode = "native"
	case "native", "quic":
	default:
		return Profile{}, invalid
	}
	alpn := q.Get("alpn")
	if alpn == "" {
		alpn = "h3"
	}
	alpnList := strings.Split(alpn, ",")
	if len(alpnList) > 8 {
		return Profile{}, invalid
	}
	for _, s := range alpnList {
		if !printable(s, 64) || strings.TrimSpace(s) != s || s == "" {
			return Profile{}, invalid
		}
	}
	return Profile{Name: name, Outbound: map[string]any{"tag": "selected", "protocol": "tuic", "settings": map[string]any{"address": u.Hostname(), "port": port, "uuid": id, "password": pass, "serverName": sni, "alpn": alpnList, "congestionControl": cc, "udpRelayMode": mode}}}, nil
}

func hysteriaMasks(q url.Values) ([]any, error) {
	var masks []any
	mode, secret := q.Get("obfs"), q.Get("obfs-password")
	switch mode {
	case "":
		if q.Has("obfs-password") || q.Has("minPacketSize") || q.Has("maxPacketSize") {
			return nil, invalid
		}
	case "salamander", "gecko":
		if secret == "" {
			return nil, invalid
		}
		options := map[string]any{"password": secret}
		if mode == "gecko" {
			lo, e := strconv.Atoi(q.Get("minPacketSize"))
			hi, f := strconv.Atoi(q.Get("maxPacketSize"))
			if e != nil || f != nil || lo < 1 || hi < lo || hi > 2048 {
				return nil, invalid
			}
			options["packetSize"] = strconv.Itoa(lo) + "-" + strconv.Itoa(hi)
		} else if q.Has("minPacketSize") || q.Has("maxPacketSize") {
			return nil, invalid
		}
		masks = append(masks, map[string]any{"type": "salamander", "settings": options})
	default:
		return nil, invalid
	}
	if ports := q.Get("mport"); ports != "" {
		if len(ports) > 256 {
			return nil, invalid
		}
		for _, item := range strings.Split(ports, ",") {
			lo, hi, rng := strings.Cut(item, "-")
			i, e := strconv.ParseUint(lo, 10, 16)
			if e != nil || i == 0 {
				return nil, invalid
			}
			if rng {
				j, e := strconv.ParseUint(hi, 10, 16)
				if e != nil || j < i {
					return nil, invalid
				}
			}
		}
		masks = append(masks, map[string]any{"type": "udphop", "settings": map[string]any{"mode": "intervalremote", "interval": 30, "remotePorts": ports}})
	}
	return masks, nil
}
