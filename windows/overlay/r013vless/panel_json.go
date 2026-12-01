// SPDX-License-Identifier: MIT
package r013vless

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
)

type object = map[string]any

func fields(m object, keys ...string) bool {
	if m == nil {
		return false
	}
	for k := range m {
		found := false
		for _, allow := range keys {
			if k == allow {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func obj(m object, k string) object { v, _ := m[k].(object); return v }
func str(m object, k string) string { s, _ := m[k].(string); return s }
func one(m object, k string) object {
	a, _ := m[k].([]any)
	if len(a) != 1 {
		return nil
	}
	v, _ := a[0].(object)
	return v
}
func number(v any, min, max int) bool {
	n, ok := v.(json.Number)
	if !ok {
		return false
	}
	i, e := strconv.ParseInt(string(n), 10, 64)
	return e == nil && i >= int64(min) && i <= int64(max)
}
func cleanFields(m object, limits map[string]int) bool {
	for k, limit := range limits {
		if v, ok := m[k]; ok {
			s, ok := v.(string)
			if !ok || !printable(s, limit) {
				return false
			}
		}
	}
	return true
}
func cleanArray(v any, limit int) bool {
	if v == nil {
		return true
	}
	a, ok := v.([]any)
	if !ok || len(a) > limit {
		return false
	}
	for _, x := range a {
		s, ok := x.(string)
		if !ok || !printable(s, 128) || s == "" {
			return false
		}
	}
	return true
}

func checkedTLS(t object, security string) bool {
	if !fields(t, "serverName", "fingerprint", "alpn", "allowInsecure", "pinnedPeerCertSha256", "verifyPeerCertByName", "echConfigList", "publicKey", "password", "shortId", "spiderX", "mldsa65Verify", "show") || !cleanFields(t, map[string]int{"serverName": 253, "fingerprint": 32, "pinnedPeerCertSha256": 1024, "verifyPeerCertByName": 253, "echConfigList": 8192, "publicKey": 90, "password": 90, "shortId": 16, "spiderX": 2048, "mldsa65Verify": 4096}) {
		return false
	}
	for _, key := range []string{"allowInsecure", "show"} {
		if flag, ok := t[key]; ok && flag != false {
			return false
		}
	}
	for _, key := range []string{"serverName", "verifyPeerCertByName"} {
		if s := str(t, key); s != "" && !validHost(s) {
			return false
		}
	}
	if fp := str(t, "fingerprint"); fp != "" && !validFingerprint(fp) {
		return false
	}
	if pin := str(t, "pinnedPeerCertSha256"); pin != "" && !validPins(pin) {
		return false
	}
	if ech := str(t, "echConfigList"); ech != "" {
		if _, e := base64.StdEncoding.Strict().DecodeString(ech); e != nil {
			return false
		}
	}
	if !cleanArray(t["alpn"], 8) {
		return false
	}
	if security == "reality" {
		pk := str(t, "publicKey")
		if pk == "" {
			pk = str(t, "password")
		}
		b, e := base64.RawURLEncoding.Strict().DecodeString(pk)
		if e != nil || len(b) != 32 {
			return false
		}
		if _, e = hex.DecodeString(str(t, "shortId")); e != nil {
			return false
		}
	}
	return true
}
func rangeValue(v any, max int) bool {
	if number(v, 0, max) {
		return true
	}
	s, ok := v.(string)
	if !ok {
		return false
	}
	p := strings.Split(s, "-")
	if len(p) > 2 {
		return false
	}
	last := -1
	for _, item := range p {
		i, e := strconv.Atoi(item)
		if e != nil || i < 0 || i > max || i < last {
			return false
		}
		last = i
	}
	return true
}
func checkedXHTTP(m object, depth int) bool {
	if !fields(m, "host", "path", "mode", "xPaddingBytes", "noGRPCHeader", "noSSEHeader", "scMaxEachPostBytes", "scMinPostsIntervalMs", "scMaxBufferedPosts", "scStreamUpServerSecs", "xmux", "extra", "downloadSettings", "headers", "uplinkChunkSize", "uplinkHTTPMethod", "sessionPlacement", "sessionKey", "seqPlacement", "seqKey", "uplinkDataPlacement", "uplinkDataKey", "xPaddingPlacement", "xPaddingKey", "xPaddingHeader", "xPaddingMethod", "xPaddingObfsMode") {
		return false
	}
	for k, v := range m {
		switch k {
		case "host", "path", "mode", "uplinkHTTPMethod", "sessionPlacement", "sessionKey", "seqPlacement", "seqKey", "uplinkDataPlacement", "uplinkDataKey", "xPaddingPlacement", "xPaddingKey", "xPaddingHeader", "xPaddingMethod":
			s, ok := v.(string)
			if !ok || !printable(s, 2048) {
				return false
			}
		case "noGRPCHeader", "noSSEHeader", "xPaddingObfsMode":
			if _, ok := v.(bool); !ok {
				return false
			}
		case "headers":
			h, ok := v.(object)
			if !ok || len(h) > 8 {
				return false
			}
			for name, val := range h {
				txt, ok := val.(string)
				if !ok || !printable(name, 128) || !printable(txt, 1024) {
					return false
				}
			}
		case "extra":
			if depth >= 2 || !checkedXHTTP(obj(m, k), depth+1) {
				return false
			}
		case "downloadSettings":
			download := obj(m, k)
			if depth >= 2 || download == nil || !validHost(str(download, "address")) || !number(download["port"], 1, 65535) {
				return false
			}
			cp := object{}
			for k, v := range download {
				if k != "address" && k != "port" {
					cp[k] = v
				}
			}
			if _, e := checkedStream(cp, depth+1); e != nil {
				return false
			}
		case "xmux":
			x := obj(m, k)
			if !fields(x, "maxConcurrency", "maxConnections", "cMaxReuseTimes", "hMaxRequestTimes", "hMaxReusableSecs", "hKeepAlivePeriod") {
				return false
			}
			for _, v := range x {
				if !rangeValue(v, 1000000000) {
					return false
				}
			}
		default:
			if !rangeValue(v, 1000000000) {
				return false
			}
		}
	}
	return true
}
func checkedStream(m object, depth int) (object, error) {
	if depth > 3 {
		return nil, invalid
	}
	if m == nil {
		return object{"network": "tcp", "security": "none"}, nil
	}
	n := str(m, "network")
	if n == "" {
		n = "tcp"
	}
	s := str(m, "security")
	if s == "" {
		s = "none"
	}
	keys := []string{"network", "security"}
	switch s {
	case "tls", "reality":
		keys = append(keys, s+"Settings")
		if v, ok := m[s+"Settings"]; ok {
			tls, ok := v.(object)
			if !ok || !checkedTLS(tls, s) {
				return nil, invalid
			}
		} else if s == "reality" {
			return nil, invalid
		}
	case "none":
	default:
		return nil, invalid
	}
	k := n + "Settings"
	keys = append(keys, k)
	if !fields(m, keys...) {
		return nil, invalid
	}
	settings := obj(m, k)
	if m[k] != nil && settings == nil {
		return nil, invalid
	}
	switch n {
	case "tcp", "raw":
		if settings != nil && !fields(settings) {
			if !fields(settings, "header") || !fields(obj(settings, "header"), "type") || str(obj(settings, "header"), "type") != "none" {
				return nil, invalid
			}
		}
	case "kcp":
		if settings != nil {
			if !fields(settings, "mtu", "tti") {
				return nil, invalid
			}
			if v, ok := settings["mtu"]; ok && !number(v, 576, 1460) {
				return nil, invalid
			}
			if v, ok := settings["tti"]; ok && !number(v, 10, 100) {
				return nil, invalid
			}
		}
	case "ws", "httpupgrade":
		if settings != nil {
			if !fields(settings, "path", "host", "headers") || !cleanFields(settings, map[string]int{"host": 253, "path": 2048}) {
				return nil, invalid
			}
			if val, ok := settings["headers"]; ok {
				h, ok := val.(object)
				if !ok || !fields(h, "Host") || !cleanFields(h, map[string]int{"Host": 253}) {
					return nil, invalid
				}
			}
		}
	case "grpc":
		if settings != nil {
			if !fields(settings, "authority", "serviceName", "multiMode") || !cleanFields(settings, map[string]int{"authority": 253, "serviceName": 512}) {
				return nil, invalid
			}
			if v, ok := settings["multiMode"]; ok {
				if _, ok = v.(bool); !ok {
					return nil, invalid
				}
			}
		}
	case "splithttp", "xhttp":
		if settings != nil && !checkedXHTTP(settings, depth) {
			return nil, invalid
		}
	case "hysteria":
		if s != "tls" || !fields(settings, "version", "auth") || !number(settings["version"], 2, 2) || !printable(str(settings, "auth"), 4096) || str(settings, "auth") == "" {
			return nil, invalid
		}
	default:
		return nil, invalid
	}
	return m, nil
}
func jsonOutbound(m object, name string) (Profile, error) {
	if !fields(m, "tag", "protocol", "settings", "streamSettings") {
		return Profile{}, invalid
	}
	protocol := str(m, "protocol")
	cfg := obj(m, "settings")
	if cfg == nil {
		return Profile{}, invalid
	}
	if protocol == "tuic" {
		if m["streamSettings"] != nil || !fields(cfg, "address", "port", "uuid", "password", "serverName", "alpn", "congestionControl", "udpRelayMode") || !validHost(str(cfg, "address")) || !number(cfg["port"], 1, 65535) || !uuidPattern.MatchString(str(cfg, "uuid")) || str(cfg, "password") == "" || !cleanFields(cfg, map[string]int{"password": 4096}) || !validHost(str(cfg, "serverName")) || !cleanArray(cfg["alpn"], 8) {
			return Profile{}, invalid
		}
		if cc := str(cfg, "congestionControl"); cc != "" && cc != "bbr" && cc != "cubic" && cc != "new_reno" {
			return Profile{}, invalid
		}
		if mode := str(cfg, "udpRelayMode"); mode != "" && mode != "native" && mode != "quic" {
			return Profile{}, invalid
		}
		if name == "" {
			name = str(cfg, "address")
		}
		if !printable(name, 512) {
			return Profile{}, invalid
		}
		return Profile{Name: name, Outbound: object{"tag": "selected", "protocol": protocol, "settings": cfg}}, nil
	}
	stream, e := checkedStream(obj(m, "streamSettings"), 0)
	if e != nil {
		return Profile{}, e
	}
	endpoint := cfg
	user := cfg
	switch protocol {
	case "hysteria":
		if !fields(cfg, "version", "address", "port") || !number(cfg["version"], 2, 2) || str(stream, "network") != "hysteria" {
			return Profile{}, invalid
		}
	case "vless", "vmess":
		if !fields(cfg, "vnext", "packetEncoding") {
			return Profile{}, invalid
		}
		if enc := str(cfg, "packetEncoding"); enc != "" && enc != "xudp" && enc != "packet" {
			return Profile{}, invalid
		}
		endpoint = one(cfg, "vnext")
		if !fields(endpoint, "address", "port", "users") {
			return Profile{}, invalid
		}
		user = one(endpoint, "users")
		if !fields(user, "id", "encryption", "security", "flow", "level", "email", "alterId") || !uuidPattern.MatchString(str(user, "id")) {
			return Profile{}, invalid
		}
		if protocol == "vmess" {
			switch str(user, "security") {
			case "", "auto", "aes-128-gcm", "chacha20-poly1305":
			default:
				return Profile{}, invalid
			}
		}
		if protocol == "vless" {
			if x := str(user, "encryption"); x != "" && x != "none" && (!strings.HasPrefix(x, "mlkem768x25519plus.") || strings.ContainsAny(x, "/\\\\: ")) {
				return Profile{}, invalid
			}
		}
		if flow := str(user, "flow"); flow != "" && flow != "xtls-rprx-vision" {
			return Profile{}, invalid
		}
		if a, ok := user["alterId"]; ok && !number(a, 0, 0) {
			return Profile{}, invalid
		}
		if !cleanFields(user, map[string]int{"encryption": 4096, "security": 32, "flow": 32, "email": 128}) {
			return Profile{}, invalid
		}
	case "shadowsocks", "trojan":
		if !fields(cfg, "servers") {
			return Profile{}, invalid
		}
		endpoint = one(cfg, "servers")
		if !fields(endpoint, "address", "port", "password", "method", "level", "email") || str(endpoint, "password") == "" || !cleanFields(endpoint, map[string]int{"password": 4096, "method": 64, "email": 128}) {
			return Profile{}, invalid
		}
		if protocol == "shadowsocks" && !validSSMethod(str(endpoint, "method")) {
			return Profile{}, invalid
		}
	default:
		return Profile{}, invalid
	}
	if !validHost(str(endpoint, "address")) || !number(endpoint["port"], 1, 65535) {
		return Profile{}, invalid
	}
	if name == "" {
		name = str(endpoint, "address")
	}
	if !printable(name, 512) {
		return Profile{}, invalid
	}
	return Profile{Name: name, Outbound: object{"tag": "selected", "protocol": protocol, "settings": cfg, "streamSettings": stream}}, nil
}

// A full-tunnel fallback must not silently downgrade transport encryption.
func (p Profile) PlainTransport() bool {
	outs := p.Members
	if len(outs) == 0 && p.Outbound != nil {
		outs = []object{p.Outbound}
	}
	for _, out := range outs {
		kind := str(out, "protocol")
		if kind != "vless" && kind != "trojan" {
			continue
		}
		sec := str(obj(out, "streamSettings"), "security")
		if sec == "tls" || sec == "reality" {
			continue
		}
		if kind == "trojan" {
			return true
		}
		// Both URI and JSON inputs produce a single vnext with one user. Reload
		// through JSON to normalize the two Go slice types used by these parsers.
		b, err := json.Marshal(obj(out, "settings"))
		var cfg struct {
			Vnext []struct{ Users []struct{ Encryption string } }
		}
		if err != nil || json.Unmarshal(b, &cfg) != nil || len(cfg.Vnext) != 1 || len(cfg.Vnext[0].Users) != 1 || !strings.HasPrefix(cfg.Vnext[0].Users[0].Encryption, "mlkem768x25519plus.") {
			return true
		}
	}
	return false
}

type savedInput struct {
	Raw     string
	Profile Profile
}

const maxRosterBytes = 32 << 20
const maxStoredProfile = 768 << 10

func groupDocument(p Profile) object {
	return object{"remarks": p.Name, "outbounds": p.Members, "routing": object{"balancers": []object{{"tag": "auto", "selector": []string{"member-"}, "strategy": object{"type": "leastPing"}}}}, "observatory": object{"subjectSelector": []string{"member-"}}}
}
func parseRoster(text string) ([]savedInput, error) {
	text = strings.TrimSpace(text)
	if len(text) == 0 || len(text) > maxRosterBytes {
		return nil, invalid
	}
	if text[0] != '{' && text[0] != '[' {
		if !strings.Contains(text, "://") {
			decoded, ok := decode64(strings.Join(strings.Fields(text), ""))
			if !ok {
				return nil, invalid
			}
			text = strings.TrimSpace(string(decoded))
			if len(text) > 0 && (text[0] == '[' || text[0] == '{') {
				return parseRoster(text)
			}
		}
		var rows []savedInput
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			p, e := Parse(line)
			if e != nil {
				return nil, e
			}
			rows = append(rows, savedInput{line, p})
			if len(rows) > 128 {
				return nil, invalid
			}
		}
		if len(rows) == 0 {
			return nil, invalid
		}
		return rows, nil
	}
	// The outer document may contain listeners, routes and provider API data.
	// Inspect only the client outbounds and store a fresh bounded representation.
	var docs []json.RawMessage
	if text[0] == '[' {
		if json.Unmarshal([]byte(text), &docs) != nil || len(docs) > 128 {
			return nil, invalid
		}
	} else {
		docs = []json.RawMessage{json.RawMessage(text)}
	}
	type candidate struct {
		savedInput
		rank int
	}
	var ordered []candidate
	seen := map[string]int{}
	var groups []savedInput
	for _, doc := range docs {
		var shell struct {
			Remarks   string
			Outbounds []json.RawMessage
			Meta      struct{ ServerName string }
			Routing   struct {
				Balancers []struct {
					Tag      string
					Selector []string
					Strategy struct{ Type string }
				}
			}
			Observatory struct{ SubjectSelector []string }
		}
		if json.Unmarshal(doc, &shell) != nil {
			return nil, invalid
		}
		if shell.Outbounds == nil {
			shell.Outbounds = []json.RawMessage{doc}
		}
		if strings.Contains(strings.ToLower(shell.Remarks), "авто") && len(shell.Routing.Balancers) > 0 {
			if len(shell.Routing.Balancers) != 1 {
				return nil, invalid
			}
			bal := shell.Routing.Balancers[0]
			if bal.Strategy.Type != "leastPing" || len(bal.Selector) == 0 || len(bal.Selector) > 64 || len(shell.Outbounds) > 128 {
				return nil, invalid
			}
			if len(shell.Observatory.SubjectSelector) != len(bal.Selector) {
				return nil, invalid
			}
			for i, tag := range bal.Selector {
				if tag == "" || !printable(tag, 128) || tag != shell.Observatory.SubjectSelector[i] {
					return nil, invalid
				}
			}
			group := Profile{Name: shell.Remarks}
			unique := map[string]bool{}
			if !printable(group.Name, 256) {
				return nil, invalid
			}
			family := "vless"
			if strings.Contains(strings.ToLower(shell.Remarks), "hysteria") {
				family = "hysteria"
			}
			for _, leaf := range shell.Outbounds {
				var m object
				dec := json.NewDecoder(bytes.NewReader(leaf))
				dec.UseNumber()
				if dec.Decode(&m) != nil || m == nil {
					return nil, invalid
				}
				matched := false
				for _, prefix := range bal.Selector {
					if strings.HasPrefix(str(m, "tag"), prefix) {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
				if str(m, "protocol") != family {
					return nil, invalid
				}
				p, e := jsonOutbound(m, str(m, "tag"))
				if e != nil {
					return nil, e
				}
				key, _ := json.Marshal(p.Outbound)
				if unique[string(key)] {
					continue
				}
				unique[string(key)] = true
				p.Outbound["tag"] = "member-" + strconv.Itoa(len(group.Members))
				group.Members = append(group.Members, p.Outbound)
			}
			if len(group.Members) == 0 || len(group.Members) > 64 {
				return nil, invalid
			}
			wire, e := json.Marshal(groupDocument(group))
			if e != nil || len(wire) > maxStoredProfile {
				return nil, invalid
			}
			groups = append(groups, savedInput{string(wire), group})
			continue
		}
		if len(shell.Outbounds) > 128 {
			return nil, invalid
		}
		idx := 0
		for _, leaf := range shell.Outbounds {
			var m object
			dec := json.NewDecoder(strings.NewReader(string(leaf)))
			dec.UseNumber()
			if dec.Decode(&m) != nil || m == nil {
				return nil, invalid
			}
			tag := str(m, "tag")
			switch str(m, "protocol") {
			case "freedom", "blackhole", "dns", "loopback":
				continue
			}
			name := tag
			rank := 1
			if idx == 0 {
				if shell.Meta.ServerName != "" {
					name = shell.Meta.ServerName
				} else if shell.Remarks != "" {
					name = shell.Remarks
				}
				rank = 2
			}
			idx++
			if strings.HasPrefix(tag, "backup-") || strings.HasPrefix(tag, "reserve-") || strings.HasPrefix(tag, "lte-entry-") || strings.HasPrefix(tag, "auto-") || strings.Contains(strings.ToLower(shell.Remarks), "авто") {
				rank = 0
			}
			p, e := jsonOutbound(m, name)
			if e != nil {
				return nil, e
			}
			b, e := json.Marshal(p.Outbound)
			if e != nil {
				return nil, e
			}
			id := string(b)
			if rank == 0 {
				name = str(obj(p.Outbound, "settings"), "address")
				if name == "" {
					name = tag
				}
				p.Name = name
			}
			rep := struct {
				Remarks   string   `json:"remarks"`
				Outbounds []object `json:"outbounds"`
			}{p.Name, []object{p.Outbound}}
			wire, e := json.Marshal(rep)
			if e != nil || len(wire) > maxStoredProfile {
				return nil, invalid
			}
			c := candidate{savedInput{string(wire), p}, rank}
			if old, ok := seen[id]; ok {
				if rank > ordered[old].rank {
					ordered[old] = c
				}
			} else {
				seen[id] = len(ordered)
				ordered = append(ordered, c)
			}
			if len(ordered) > 128 {
				return nil, invalid
			}
		}
	}
	rows := groups
	for _, c := range ordered {
		if len(docs) > 1 && c.rank == 0 {
			continue
		}
		rows = append(rows, c.savedInput)
	}
	if len(rows) == 0 {
		return nil, invalid
	}
	return rows, nil
}
