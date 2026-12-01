//go:build darwin

// SPDX-License-Identifier: MIT
package main

/*
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
*/
import "C"

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"runtime/debug"
	"strconv"
	"sync"
	"time"
	"unsafe"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
	wgproxy "github.com/xtls/xray-core/proxy/wireguard"
	"golang.org/x/sys/unix"

	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/dns"
	_ "github.com/xtls/xray-core/app/log"
	_ "github.com/xtls/xray-core/app/policy"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/router"
	_ "github.com/xtls/xray-core/app/stats"
	_ "github.com/xtls/xray-core/proxy/blackhole"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/hysteria"
	_ "github.com/xtls/xray-core/proxy/shadowsocks"
	_ "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/tun"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/proxy/vmess/outbound"
	_ "github.com/xtls/xray-core/transport/internet/grpc"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/hysteria"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/websocket"
)

// One shared Go archive avoids duplicate Go runtimes in the extension. Proxy
// starts are serialized; the caller must stop the previously selected VPN.
var r013Proxy struct {
	sync.Mutex
	instance            *core.Instance
	fd                  int
	previousMemoryLimit int64
}

// Diagnostic-only conversion entry point. The caller owns the returned C
// string and must free it; nil means invalid or unsupported input. The function
// neither starts a tunnel nor applies routes or DNS, and must not log secrets.
//
//export R013ProxyConvertWireGuard
func R013ProxyConvertWireGuard(raw *C.char) (out *C.char) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	if raw == nil {
		return nil
	}
	length := C.strnlen(raw, 1048577)
	if length == 0 || length > 1048576 {
		return nil
	}
	data := C.GoBytes(unsafe.Pointer(raw), C.int(length))
	encoded := r013ConvertWireGuardJSON(data)
	if len(encoded) == 0 {
		return nil
	}
	return C.CString(string(encoded))
}

// Process bounded input without logging or returning details of invalid data.
func r013ConvertWireGuardJSON(data []byte) []byte {
	if len(data) == 0 || len(data) > 1048576 {
		return nil
	}
	var request struct {
		UAPI      string   `json:"uapi"`
		Addresses []string `json:"addresses"`
		MTU       int      `json:"mtu"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return nil
	}
	settings, err := wgproxy.VPN013ConvertUAPI(request.UAPI, request.Addresses, request.MTU)
	if err != nil {
		return nil
	}
	encoded, err := json.Marshal(settings)
	if err != nil {
		return nil
	}
	return encoded
}

//export R013ProxyValidate
func R013ProxyValidate(raw *C.char) C.int {
	if raw == nil {
		return -1
	}
	text := C.GoString(raw)
	if len(text) == 0 || len(text) > 1048576 {
		return -1
	}
	if _, err := r013LoadPanelJSON([]byte(text)); err != nil {
		return -4
	}
	return 0
}

//export R013ProxyStart
func R013ProxyStart(raw *C.char, fd C.int) (result C.int) {
	r013Proxy.Lock()
	defer r013Proxy.Unlock()
	if r013Proxy.instance != nil {
		return -2
	}
	if raw == nil || fd < 0 {
		return -1
	}
	text := C.GoString(raw)
	if len(text) == 0 || len(text) > 1048576 || !json.Valid([]byte(text)) {
		return -1
	}
	// Never take ownership of NetworkExtension's descriptor. The pinned TUN
	// implementation treats an injected fd as externally owned; close OUR dup
	// only after the core has stopped reading it.
	duplicate, err := unix.Dup(int(fd))
	if err != nil {
		return -3
	}
	keep := false
	var pending *core.Instance
	previousMemoryLimit := int64(0)
	limited := false
	previousEnvironment, hadEnvironment := os.LookupEnv("XRAY_TUN_FD")
	defer func() {
		if recover() != nil {
			result = -6
			keep = false
		}
		if hadEnvironment {
			_ = os.Setenv("XRAY_TUN_FD", previousEnvironment)
		} else {
			_ = os.Unsetenv("XRAY_TUN_FD")
		}
		if !keep {
			if pending != nil {
				_ = pending.Close()
			}
			_ = unix.Close(duplicate)
			if limited {
				debug.SetMemoryLimit(previousMemoryLimit)
			}
		}
	}()
	if err = os.Setenv("XRAY_TUN_FD", strconv.Itoa(duplicate)); err != nil {
		return -3
	}
	previousMemoryLimit = debug.SetMemoryLimit(40 << 20) // Soft GC target, not an extension-RSS guarantee.
	limited = true
	configuration, err := r013LoadPanelJSON([]byte(text))
	if err != nil {
		return -4
	}
	instance, err := core.New(configuration)
	pending = instance
	if err != nil {
		return -4
	}
	if err = instance.Start(); err != nil {
		return -5
	}
	r013Proxy.instance, r013Proxy.fd = instance, duplicate
	r013Proxy.previousMemoryLimit = previousMemoryLimit
	keep = true
	return 0
}

//export R013ProxyStop
func R013ProxyStop() {
	R013ProxyProbeReset()
	r013Proxy.Lock()
	defer r013Proxy.Unlock()
	if r013Proxy.instance != nil {
		_ = r013Proxy.instance.Close()
		_ = unix.Close(r013Proxy.fd)
		r013Proxy.instance = nil
		debug.SetMemoryLimit(r013Proxy.previousMemoryLimit)
	}
}

// Probe instances have no TUN, listeners, direct fallback, cookies or user
// requests. Their one fixed HTTPS request is explicitly dialled THROUGH the
// candidate's validated VLESS outbound. Never relabel this duration as ICMP.
var r013Probe struct {
	sync.Mutex
	epoch  uint64
	cancel context.CancelFunc
}

//export R013ProxyProbeReset
func R013ProxyProbeReset() C.uint64_t {
	r013Probe.Lock()
	defer r013Probe.Unlock()
	if r013Probe.cancel != nil {
		r013Probe.cancel()
		r013Probe.cancel = nil
	}
	r013Probe.epoch++
	return C.uint64_t(r013Probe.epoch)
}

func clientProbeProtocol(protocol string) bool {
	switch protocol {
	case "vless", "hysteria", "trojan", "vmess", "shadowsocks", "tuic":
		return true
	}
	return false
}

//export R013ProxyProbe
func R013ProxyProbe(raw *C.char, epoch C.uint64_t) (result C.double) {
	result = -1
	defer func() {
		if recover() != nil {
			result = -1
		}
	}()
	if raw == nil {
		return
	}
	text := C.GoString(raw)
	if len(text) == 0 || len(text) > 65536 {
		return
	}
	var bounded struct {
		Inbounds  []json.RawMessage `json:"inbounds"`
		Outbounds []struct {
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
	}
	if json.Unmarshal([]byte(text), &bounded) != nil || len(bounded.Inbounds) != 0 || len(bounded.Outbounds) != 1 || !clientProbeProtocol(bounded.Outbounds[0].Protocol) {
		return
	}
	ctx, release := beginR013Probe(epoch)
	if release == nil {
		return
	}
	defer release()
	configuration, err := r013LoadPanelJSON([]byte(text))
	if err != nil || ctx.Err() != nil {
		return
	}
	instance, err := core.New(configuration)
	if instance != nil {
		defer instance.Close()
	}
	if err != nil || instance.Start() != nil || ctx.Err() != nil {
		return
	}
	return r013TunneledHTTP(ctx, instance)
}

func beginR013Probe(epoch C.uint64_t) (context.Context, func()) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	r013Probe.Lock()
	if uint64(epoch) != r013Probe.epoch || r013Probe.cancel != nil {
		r013Probe.Unlock()
		cancel()
		return nil, nil
	}
	r013Probe.cancel = cancel
	r013Probe.Unlock()
	return ctx, func() {
		cancel()
		r013Probe.Lock()
		if uint64(epoch) == r013Probe.epoch {
			r013Probe.cancel = nil
		}
		r013Probe.Unlock()
	}
}

//export R013ActiveProxyProbe
func R013ActiveProxyProbe(epoch C.uint64_t, backup C.int) (result C.double) {
	result = -1
	defer func() {
		if recover() != nil {
			result = -1
		}
	}()
	ctx, release := beginR013Probe(epoch)
	if release == nil {
		return
	}
	defer release()
	// Stop cancels the probe before taking this lock. The instance therefore
	// stays alive while this request uses its existing outbound and sessions.
	r013Proxy.Lock()
	defer r013Proxy.Unlock()
	if r013Proxy.instance == nil || ctx.Err() != nil {
		return
	}
	return r013HTTPSProbe(ctx, r013Proxy.instance, backup == 1)
}

func r013TunneledHTTP(ctx context.Context, instance *core.Instance) (result C.double) {
	return r013HTTPSProbe(ctx, instance, false)
}

func r013HTTPSProbe(ctx context.Context, instance *core.Instance, backup bool) (result C.double) {
	result = -1
	ip, name, path := "1.1.1.1", "cloudflare-dns.com", "/dns-query?name=example.com&type=A"
	if backup {
		ip, name, path = "8.8.8.8", "dns.google", "/resolve?name=example.com&type=A"
	}
	started := time.Now()
	conn, err := core.Dial(session.SetForcedOutboundTagToContext(ctx, "vpn013-proxy"), instance, xnet.TCPDestination(xnet.ParseAddress(ip), 443))
	if err != nil {
		return
	}
	defer conn.Close()
	// Xray's net.Conn may not implement SetDeadline. Closing on context expiry
	// bounds HTTP reads as well as TLS and dispatch, including cancellation.
	closeOnCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer closeOnCancel()
	secured := tls.Client(conn, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	if secured.HandshakeContext(ctx) != nil {
		return
	}
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+name+path, nil)
	request.Header.Set("Accept", "application/dns-json")
	request.Close = true
	if request.Write(secured) != nil {
		return
	}
	response, err := http.ReadResponse(bufio.NewReaderSize(io.LimitReader(secured, 8192), 4096), request)
	if err != nil {
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return
	}
	var record struct {
		Status *int
		Answer []struct {
			Type int
			Data string
		}
	}
	if json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&record) != nil || record.Status == nil || *record.Status != 0 || ctx.Err() != nil {
		return
	}
	answered := false
	for _, answer := range record.Answer {
		if answer.Type == 1 && xnet.ParseIP(answer.Data).To4() != nil {
			answered = true
			break
		}
	}
	if !answered {
		return
	}
	return C.double(float64(time.Since(started)) / float64(time.Millisecond))
}

//export R013ProxyStatistics
func R013ProxyStatistics() *C.char {
	r013Proxy.Lock()
	defer r013Proxy.Unlock()
	value := struct {
		Running bool  `json:"running"`
		RX      int64 `json:"rx"`
		TX      int64 `json:"tx"`
	}{Running: r013Proxy.instance != nil}
	if r013Proxy.instance != nil {
		if manager, ok := r013Proxy.instance.GetFeature(stats.ManagerType()).(stats.Manager); ok {
			if counter := manager.GetCounter("inbound>>>vpn013-tun>>>traffic>>>uplink"); counter != nil {
				value.TX = counter.Value()
			}
			if counter := manager.GetCounter("inbound>>>vpn013-tun>>>traffic>>>downlink"); counter != nil {
				value.RX = counter.Value()
			}
		}
	}
	raw, _ := json.Marshal(value)
	return C.CString(string(raw)) // Swift owns/free()s only this returned buffer.
}
