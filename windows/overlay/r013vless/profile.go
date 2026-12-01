// SPDX-License-Identifier: MIT
package r013vless

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

type Profile struct {
	Name          string
	Outbound      map[string]any
	Members       []map[string]any
	NativeConfig  string
	RuntimeRoutes []string
	RuntimeDNS    []string
	TelegramURL   string
}

var invalid = errors.New("Некорректная или неподдерживаемая ссылка подключения.")
var uuidPattern = regexp.MustCompile("^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$")

func validHost(h string) bool {
	if net.ParseIP(h) != nil {
		return true
	}
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
func Parse(raw string) (Profile, error) {
	var p Profile
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "{") {
		if len(raw) > maxStoredProfile {
			return p, invalid
		}
		rows, e := parseRoster(raw)
		if e != nil || len(rows) != 1 {
			return p, invalid
		}
		return rows[0].Profile, nil
	}
	if len(raw) == 0 || len(raw) > 16384 {
		return p, invalid
	}
	if profile, handled, err := parsePanelLink(raw); handled {
		return profile, err
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "vless" || u.User == nil || !uuidPattern.MatchString(u.User.Username()) || !validHost(u.Hostname()) || u.Path != "" && u.Path != "/" {
		return p, invalid
	}
	if _, ok := u.User.Password(); ok {
		return p, invalid
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return p, invalid
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return p, invalid
	}
	for k, values := range q {
		if len(values) != 1 || len(values[0]) > 4096 || strings.IndexFunc(values[0], unicode.IsControl) >= 0 {
			return p, invalid
		}
		switch k {
		case "type", "security", "encryption", "sni", "fp", "pbk", "sid", "spx", "flow", "alpn", "host", "path", "serviceName", "authority", "mode", "headerType", "allowInsecure", "insecure", "extra", "packetEncoding", "pcs", "vcn", "ech", "pqv", "x_padding_bytes", "mtu", "tti":
		default:
			return p, invalid
		}
	}
	for _, k := range []string{"allowInsecure", "insecure"} {
		if v := q.Get(k); v != "" && v != "0" && v != "false" {
			return p, invalid
		}
	}
	encryption := q.Get("encryption")
	if encryption == "" {
		encryption = "none"
	}
	if encryption != "none" && (!strings.HasPrefix(encryption, "mlkem768x25519plus.") || strings.ContainsAny(encryption, "/\\: ")) {
		return p, invalid
	}
	if v := q.Get("headerType"); v != "" && v != "none" && v != "http" {
		return p, invalid
	}
	transport := q.Get("type")
	switch transport {
	case "", "raw":
		transport = "tcp"
	case "splithttp":
		transport = "xhttp"
	}
	stream := map[string]any{"network": transport}
	switch transport {
	case "tcp":
		if q.Get("headerType") == "http" {
			paths := strings.Split(q.Get("path"), ",")
			for i, path := range paths {
				if path == "" {
					paths[i] = "/"
				} else if !strings.HasPrefix(path, "/") {
					return p, invalid
				}
			}
			request := object{"path": paths}
			if h := q.Get("host"); h != "" {
				hosts := strings.Split(h, ",")
				for _, host := range hosts {
					if !validHost(host) {
						return p, invalid
					}
				}
				request["headers"] = object{"Host": hosts}
			}
			stream["tcpSettings"] = object{"header": object{"type": "http", "request": request}}
		}
	case "kcp":
		settings := object{}
		for _, param := range []string{"mtu", "tti"} {
			if val := q.Get(param); val != "" {
				n, e := strconv.Atoi(val)
				if e != nil || (param == "mtu" && (n < 576 || n > 1460)) || (param == "tti" && (n < 10 || n > 100)) {
					return p, invalid
				}
				settings[param] = n
			}
		}
		stream["kcpSettings"] = settings
	case "ws", "httpupgrade", "xhttp":
		settings := map[string]any{}
		if h := q.Get("host"); h != "" {
			settings["host"] = h
		}
		path := q.Get("path")
		if path == "" {
			path = "/"
		}
		if !strings.HasPrefix(path, "/") {
			return p, invalid
		}
		settings["path"] = path
		if transport == "xhttp" {
			if mode := q.Get("mode"); mode != "" {
				switch mode {
				case "auto", "packet-up", "stream-up", "stream-one":
					settings["mode"] = mode
				default:
					return p, invalid
				}
			}
			if padding := q.Get("x_padding_bytes"); padding != "" {
				if !rangeValue(padding, 1<<20) {
					return p, invalid
				}
				settings["xPaddingBytes"] = padding
			}
			if extra := q.Get("extra"); extra != "" {
				var opts object
				dec := json.NewDecoder(strings.NewReader(extra))
				dec.UseNumber()
				if !json.Valid([]byte(extra)) || dec.Decode(&opts) != nil || !checkedXHTTP(opts, 0) {
					return p, invalid
				}
				settings["extra"] = opts
			}
		}
		stream[transport+"Settings"] = settings
	case "grpc":
		mode := q.Get("mode")
		if mode != "" && mode != "gun" && mode != "multi" {
			return p, invalid
		}
		stream["grpcSettings"] = map[string]any{"serviceName": q.Get("serviceName"), "authority": q.Get("authority"), "multiMode": mode == "multi"}
	default:
		return p, invalid
	}
	security := q.Get("security")
	if security == "" {
		security = "none"
	}
	if security != "tls" && security != "reality" && security != "none" {
		return p, invalid
	}
	stream["security"] = security
	host := q.Get("sni")
	if host == "" {
		host = u.Hostname()
	}
	if !validHost(host) {
		return p, invalid
	}
	opts := map[string]any{"serverName": host}
	if fp := q.Get("fp"); fp != "" {
		opts["fingerprint"] = fp
	}
	if pins := q.Get("pcs"); pins != "" {
		if security != "tls" {
			return p, invalid
		}
		for _, pin := range strings.Split(pins, ",") {
			b, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(pin), ":", ""))
			if err != nil || len(b) != 32 {
				return p, invalid
			}
		}
		opts["pinnedPeerCertSha256"] = pins
	}
	if v := q.Get("vcn"); v != "" {
		if security != "tls" || !validHost(v) {
			return p, invalid
		}
		opts["verifyPeerCertByName"] = v
	}
	if v := q.Get("ech"); v != "" {
		if security != "tls" {
			return p, invalid
		}
		if _, e := base64.StdEncoding.Strict().DecodeString(v); e != nil {
			return p, invalid
		}
		opts["echConfigList"] = v
	}
	if v := q.Get("pqv"); v != "" {
		if security != "reality" {
			return p, invalid
		}
		if _, e := base64.RawURLEncoding.Strict().DecodeString(v); e != nil {
			return p, invalid
		}
		opts["mldsa65Verify"] = v
	}
	if security == "reality" {
		pk, err := base64.RawURLEncoding.DecodeString(q.Get("pbk"))
		if err != nil || len(pk) != 32 {
			return p, invalid
		}
		sid := q.Get("sid")
		if _, err = hex.DecodeString(sid); err != nil || len(sid) > 16 {
			return p, invalid
		}
		if q.Get("fp") == "" {
			opts["fingerprint"] = "chrome"
		}
		opts["publicKey"] = q.Get("pbk")
		opts["shortId"] = sid
		if v := q.Get("spx"); v != "" {
			opts["spiderX"] = v
		}
	} else if alpn := q.Get("alpn"); alpn != "" {
		opts["alpn"] = strings.Split(alpn, ",")
	}
	if security != "none" {
		stream[security+"Settings"] = opts
	}
	user := map[string]any{"id": u.User.Username(), "encryption": encryption}
	if flow := q.Get("flow"); flow != "" {
		if flow != "xtls-rprx-vision" || transport != "tcp" && !(transport == "xhttp" && encryption != "none") {
			return p, invalid
		}
		user["flow"] = flow
	}
	settings := map[string]any{"vnext": []any{map[string]any{"address": u.Hostname(), "port": port, "users": []any{user}}}}
	if v := q.Get("packetEncoding"); v != "" {
		if v != "xudp" && v != "packet" {
			return p, invalid
		}
		settings["packetEncoding"] = v
	}
	if strings.IndexFunc(u.Fragment, unicode.IsControl) >= 0 || len([]rune(u.Fragment)) > 128 {
		return p, invalid
	}
	p.Name = u.Fragment
	if p.Name == "" {
		p.Name = u.Hostname()
	}
	p.Outbound = map[string]any{"tag": "selected", "protocol": "vless", "settings": settings, "streamSettings": stream}
	return p, nil
}

const Adapter = "VPN013-VLESS"

func Config(p Profile) ([]byte, error) {
	if p.Outbound == nil && len(p.Members) == 0 {
		return nil, invalid
	}
	settings := map[string]any{"name": Adapter, "mtu": 1500, "gateway": []string{"10.252.137.1/30", "fd8a:77d4:13::1/126"},
		"dns": []string{"1.1.1.1", "2606:4700:4700::1111"}, "autoSystemRoutingTable": []string{"0.0.0.0/0", "::/0"},
		"autoOutboundsInterface": "auto", "autoSystemWfpBlockLeak": []string{"dns", "misconfigtun"}}
	if p.RuntimeRoutes != nil {
		if len(p.RuntimeRoutes) == 0 || len(p.RuntimeDNS) == 0 {
			return nil, invalid
		}
		settings["autoSystemRoutingTable"] = p.RuntimeRoutes
		settings["dns"] = p.RuntimeDNS
	}
	doc := object{"log": object{"loglevel": "none"}, "inbounds": []object{{"tag": "vpn", "protocol": "tun", "settings": settings}}, "outbounds": []object{p.Outbound}}
	if len(p.Members) > 0 {
		doc["outbounds"] = p.Members
		doc["routing"] = object{"balancers": []object{{"tag": "auto", "selector": []string{"member-"}, "strategy": object{"type": "leastPing"}, "fallbackTag": "member-0"}}, "rules": []object{{"type": "field", "network": "tcp,udp", "balancerTag": "auto"}}}
		doc["observatory"] = object{"subjectSelector": []string{"member-"}, "probeURL": "https://www.gstatic.com/generate_204", "probeInterval": "60s", "enableConcurrency": true}
	}
	body, err := json.Marshal(doc)
	if err == nil && len(body) >= (1<<20) {
		return nil, errors.New("Профиль и маршруты превышают допустимый размер запуска.")
	}
	return body, err
}
