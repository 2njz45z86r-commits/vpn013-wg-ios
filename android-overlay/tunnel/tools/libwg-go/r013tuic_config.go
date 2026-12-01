// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	confserial "github.com/xtls/xray-core/infra/conf/serial"
	"google.golang.org/protobuf/encoding/protojson"
)

var errTUIC = errors.New("invalid or unsupported TUIC v5 configuration")

func tuicHost(value string) bool {
	if a, err := netip.ParseAddr(value); err == nil {
		return a.Zone() == ""
	}
	if len(value) == 0 || len(value) > 253 {
		return false
	}
	for _, part := range strings.Split(strings.TrimSuffix(value, "."), ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, c := range part {
			if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '-') {
				return false
			}
		}
	}
	return true
}

func (cfg *TUICClientConfig) check() error {
	id, e := uuid.Parse(cfg.Uuid)
	if e != nil || id == uuid.Nil || len(cfg.Uuid) != 36 || !tuicHost(cfg.Address) || !tuicHost(cfg.ServerName) || cfg.Port == 0 || cfg.Port > 65535 || len(cfg.Password) == 0 || len(cfg.Password) > 4096 || !utf8.ValidString(cfg.Password) || strings.IndexFunc(cfg.Password, unicode.IsControl) >= 0 {
		return errTUIC
	}
	if len(cfg.Alpn) == 0 {
		cfg.Alpn = []string{"h3"}
	}
	if len(cfg.Alpn) > 8 {
		return errTUIC
	}
	for _, a := range cfg.Alpn {
		if len(a) == 0 || len(a) > 255 || strings.IndexFunc(a, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
			return errTUIC
		}
	}
	if cfg.UdpRelayMode == "" {
		cfg.UdpRelayMode = "native"
	}
	if cfg.UdpRelayMode != "native" && cfg.UdpRelayMode != "quic" {
		return errTUIC
	}
	if cfg.CongestionControl == "" {
		cfg.CongestionControl = "bbr"
	}
	switch cfg.CongestionControl {
	case "bbr", "new_reno", "cubic":
	default:
		return errTUIC
	}
	return nil
}

// Adapt only the application's allow-listed TUIC outbound. The pinned upstream
// loader still builds every other protocol and all routing and TUN settings.
func r013LoadPanelJSON(body []byte) (*core.Config, error) {
	var document map[string]json.RawMessage
	if len(body) > 1048576 || json.Unmarshal(body, &document) != nil {
		return nil, errTUIC
	}
	var outs []map[string]json.RawMessage
	if raw, ok := document["outbounds"]; ok && json.Unmarshal(raw, &outs) != nil {
		return nil, errTUIC
	}
	adapted := map[int]*TUICClientConfig{}
	for i, row := range outs {
		var protocol string
		if json.Unmarshal(row["protocol"], &protocol) != nil || protocol != "tuic" {
			continue
		}
		for k := range row {
			if k != "tag" && k != "protocol" && k != "settings" {
				return nil, errTUIC
			}
		}
		cfg := new(TUICClientConfig)
		if protojson.Unmarshal(row["settings"], cfg) != nil || cfg.check() != nil {
			return nil, errTUIC
		}
		adapted[i] = cfg
		row["protocol"] = json.RawMessage(`"blackhole"`)
		row["settings"] = json.RawMessage(`{}`)
	}
	if len(adapted) > 0 {
		document["outbounds"], _ = json.Marshal(outs)
		body, _ = json.Marshal(document)
	}
	cfg, err := confserial.LoadJSONConfig(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if len(adapted) > 0 && len(cfg.Outbound) != len(outs) {
		return nil, errTUIC
	}
	for i, s := range adapted {
		cfg.Outbound[i].ProxySettings = serial.ToTypedMessage(s)
	}
	return cfg, nil
}

func r013StartPanelJSON(body []byte) (*core.Instance, error) {
	c, err := r013LoadPanelJSON(body)
	if err != nil {
		return nil, err
	}
	inst, err := core.New(c)
	if err != nil {
		return nil, err
	}
	if err = inst.Start(); err != nil {
		_ = inst.Close()
		return nil, err
	}
	return inst, nil
}

func init() {
	common.Must(common.RegisterConfig((*TUICClientConfig)(nil), func(ctx context.Context, v interface{}) (interface{}, error) {
		cfg := v.(*TUICClientConfig)
		if err := cfg.check(); err != nil {
			return nil, err
		}
		return newTUICClient(ctx, cfg), nil
	}))
}
