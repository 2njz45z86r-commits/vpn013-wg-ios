// SPDX-License-Identifier: MIT
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

// The production AWG peers bind only to loopback in this test. Their plaintext
// networks exist entirely inside the two user-space network stacks.
type loopBind struct {
	conn.Bind
	socket *net.UDPConn
}

func (b *loopBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	s, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if e != nil {
		return nil, 0, e
	}
	b.socket = s
	receive := func(p [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, addr, e := s.ReadFromUDPAddrPort(p[0])
		if e != nil {
			return 0, e
		}
		sizes[0] = n
		eps[0] = &conn.StdNetEndpoint{AddrPort: addr}
		return 1, nil
	}
	return []conn.ReceiveFunc{receive}, uint16(s.LocalAddr().(*net.UDPAddr).Port), nil
}
func (b *loopBind) BatchSize() int       { return 1 }
func (b *loopBind) SetMark(uint32) error { return nil }
func (b *loopBind) Close() error {
	if b.socket != nil {
		return b.socket.Close()
	}
	return nil
}
func (b *loopBind) Send(p [][]byte, ep conn.Endpoint) error {
	a, err := netip.ParseAddrPort(ep.DstToString())
	if err != nil || !a.Addr().IsLoopback() {
		return fmt.Errorf("invalid test peer")
	}
	for _, v := range p {
		if _, e := b.socket.WriteToUDPAddrPort(v, a); e != nil {
			return e
		}
	}
	return nil
}

func awgEndpoint(t *testing.T) (func() bool, func()) {
	t.Helper()
	var peers [2]*device.Device
	var networks [2]*netstack.Net
	var keys [2]*ecdh.PrivateKey
	var binds [2]*loopBind
	const settings = "jc=2\njmin=8\njmax=64\ns1=17\ns2=26\nh1=52\nh2=53\nh3=54\nh4=55\n"
	ips := []string{"10.170.13.1", "10.170.13.2"}
	for i := range peers {
		key, e := ecdh.X25519().GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		keys[i] = key
		iface, stack, e := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(ips[i])}, nil, 1280)
		if e != nil {
			t.Fatal(e)
		}
		binds[i] = &loopBind{Bind: conn.NewStdNetBind()}
		networks[i] = stack
		d := device.NewDevice(iface, binds[i], device.NewLogger(device.LogLevelSilent, ""))
		peers[i] = d
		t.Cleanup(d.Close)
		if e = d.IpcSet("private_key=" + hex.EncodeToString(key.Bytes()) + "\n" + settings); e != nil {
			t.Fatal(e)
		}
		if e = d.Up(); e != nil {
			t.Fatal(e)
		}
	}
	for i, d := range peers {
		j := 1 - i
		cfg := "public_key=" + hex.EncodeToString(keys[j].PublicKey().Bytes()) + "\nallowed_ip=" + ips[j] + "/32\nendpoint=" + binds[j].socket.LocalAddr().String() + "\n"
		if e := d.IpcSet(cfg); e != nil {
			t.Fatal(e)
		}
	}
	to := netip.MustParseAddrPort("10.170.13.2:8443")
	l, e := networks[1].ListenTCPAddrPort(to)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		c, e := networks[0].DialContextTCPAddrPort(ctx, to)
		if e != nil {
			return false
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		p := make([]byte, 600)
		if _, e = rand.Read(p); e != nil {
			t.Fatal(e)
		}
		got := make([]byte, len(p))
		if _, e = c.Write(p); e != nil {
			return false
		}
		_, e = io.ReadFull(c, got)
		return e == nil && bytes.Equal(p, got)
	}, func() { peers[0].Close(); peers[1].Close() }
}
func runLiveFailover(t *testing.T, driver string, primary func() bool, drop func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, driver)
	output, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	input, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	scan := bufio.NewScanner(output)
	var secondary func() bool
	var stop func()
	complete := false
	starts := 0
	for scan.Scan() {
		ok := true
		switch scan.Text() {
		case "start 0":
			starts++
		case "payload 0":
			ok = primary()
		case "interrupt 0":
			drop()
		case "stop 0":
		case "start 1":
			starts++
			secondary, stop = awgEndpoint(t)
		case "payload 1":
			ok = secondary()
		case "stop 1":
			stop()
		case "finished":
			complete = true
		default:
			t.Fatal("unexpected message")
		}
		if ok {
			fmt.Fprintln(input, "ok")
		} else {
			fmt.Fprintln(input, "failed")
		}
	}
	input.Close()
	if e = cmd.Wait(); e != nil || !complete || starts != 2 {
		t.Fatalf("failover incomplete: %v, starts %d", e, starts)
	}
	t.Log("Swift coordinator verified traffic, lost primary with engine still running, switched to authenticated AWG, stopped without restarting")
}
