// SPDX-License-Identifier: MIT
package r013vless

import (
	"context"
	"encoding/json"
	"io"
	"math/bits"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// Pin the probe socket to the selected tunnel interface. An available physical
// network must not mask a connected-looking tunnel that drops packets.
func TrafficHealthy(ctx context.Context, adapter string) bool {
	iface, err := net.InterfaceByName(adapter)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return false
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	checked := make(chan bool, 2)
	for _, family := range []string{"tcp4", "tcp6"} {
		go func(family string) { checked <- probeFamily(ctx, iface.Index, family) }(family)
	}
	for i := 0; i < 2; i++ {
		if <-checked {
			return true
		}
	}
	return false
}

func probeFamily(ctx context.Context, index int, family string) bool {
	level, optionIndex := windows.IPPROTO_IP, int(bits.ReverseBytes32(uint32(index)))
	endpoints := []string{"https://1.1.1.1/cdn-cgi/trace", "https://8.8.8.8/resolve?name=example.com&type=A"}
	if family == "tcp6" {
		level, optionIndex = windows.IPPROTO_IPV6, index
		endpoints = []string{"https://[2606:4700:4700::1111]/cdn-cgi/trace", "https://[2001:4860:4860::8888]/resolve?name=example.com&type=A"}
	}
	d := net.Dialer{Timeout: 4 * time.Second, Control: func(network, address string, raw syscall.RawConn) error {
		var se error
		err := raw.Control(func(fd uintptr) {
			se = windows.SetsockoptInt(windows.Handle(fd), level, 31 /* IP_UNICAST_IF / IPV6_UNICAST_IF */, optionIndex)
		})
		if err != nil {
			return err
		}
		return se
	}}
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return d.DialContext(ctx, family, address)
	}}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for i, url := range endpoints {
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			return false
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, e := io.ReadAll(io.LimitReader(resp.Body, 8192))
		resp.Body.Close()
		if e != nil || resp.StatusCode != 200 {
			continue
		}
		if i == 0 {
			for _, line := range strings.Split(string(body), "\n") {
				if value, ok := strings.CutPrefix(line, "ip="); ok {
					if _, e := netip.ParseAddr(strings.TrimSpace(value)); e == nil {
						return true
					}
				}
			}
			continue
		}
		var result struct {
			Status *int
			Answer []struct {
				Type int
				Data string
			}
		}
		if json.Unmarshal(body, &result) == nil && result.Status != nil && *result.Status == 0 {
			for _, record := range result.Answer {
				if ip, e := netip.ParseAddr(record.Data); e == nil && ip.Is4() && record.Type == 1 {
					return true
				}
			}
		}
	}
	return false
}
