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
	Name     string
	Outbound map[string]any
}

var invalid = errors.New("Некорректный или неподдерживаемый VLESS-ключ.")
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
	if len(raw) == 0 || len(raw) > 16384 {
		return p, invalid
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
		case "type", "security", "encryption", "sni", "fp", "pbk", "sid", "spx", "flow", "alpn", "host", "path", "serviceName", "authority", "mode", "headerType", "allowInsecure", "insecure", "extra", "packetEncoding", "pcs":
		default:
			return p, invalid
		}
	}
	for _, k := range []string{"allowInsecure", "insecure"} {
		if v := q.Get(k); v != "" && v != "0" && v != "false" {
			return p, invalid
		}
	}
	if v := q.Get("encryption"); v != "" && v != "none" {
		return p, invalid
	}
	if v := q.Get("headerType"); v != "" && v != "none" {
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
			if extra := q.Get("extra"); extra != "" {
				// Permit scalar tuning options only. An imported link cannot supply another outbound or access local files.
				var opts map[string]json.RawMessage
				if json.Unmarshal([]byte(extra), &opts) != nil || opts == nil {
					return p, invalid
				}
				for key, v := range opts {
					switch key {
					case "noGRPCHeader", "noSSEHeader":
						var flag bool
						if string(v) == "null" || json.Unmarshal(v, &flag) != nil {
							return p, invalid
						}
					case "xPaddingBytes", "scMaxEachPostBytes", "scMinPostsIntervalMs":
						var x any
						if json.Unmarshal(v, &x) != nil {
							return p, invalid
						}
						switch val := x.(type) {
						case string:
							if len(val) > 32 {
								return p, invalid
							}
						case float64:
							if val < 0 || val > 10000000 {
								return p, invalid
							}
						default:
							return p, invalid
						}
					default:
						return p, invalid
					}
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
	user := map[string]any{"id": u.User.Username(), "encryption": "none"}
	if flow := q.Get("flow"); flow != "" {
		if flow != "xtls-rprx-vision" || transport != "tcp" {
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
	settings := map[string]any{"name": Adapter, "mtu": 1500, "gateway": []string{"10.252.137.1/30", "fd8a:77d4:13::1/126"},
		"dns": []string{"1.1.1.1", "2606:4700:4700::1111"}, "autoSystemRoutingTable": []string{"0.0.0.0/0", "::/0"},
		"autoOutboundsInterface": "auto", "autoSystemWfpBlockLeak": []string{"dns", "misconfigtun"}}
	return json.Marshal(map[string]any{"log": map[string]string{"loglevel": "none"}, "inbounds": []any{map[string]any{"tag": "vpn", "protocol": "tun", "settings": settings}}, "outbounds": []any{p.Outbound}})
}
