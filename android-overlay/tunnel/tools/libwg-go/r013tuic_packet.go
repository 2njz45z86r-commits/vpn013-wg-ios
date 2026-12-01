// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

const tuicMaxPayload = 65507

func tuicAddress(dst xnet.Destination) ([]byte, error) {
	if !dst.IsValid() || dst.Address == nil || dst.Port == 0 {
		return nil, errTUIC
	}
	var b []byte
	if dst.Address.Family().IsDomain() {
		s := dst.Address.Domain()
		if !tuicHost(s) {
			return nil, errTUIC
		}
		b = append([]byte{0, byte(len(s))}, s...)
	} else {
		a, ok := netip.AddrFromSlice(dst.Address.IP())
		if !ok {
			return nil, errTUIC
		}
		a = a.Unmap()
		if a.Is4() {
			b = []byte{1}
		} else {
			b = []byte{2}
		}
		b = append(b, a.AsSlice()...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(dst.Port)), nil
}

func tuicReadAddr(r *bytes.Reader) (xnet.Destination, error) {
	var empty xnet.Destination
	t, e := r.ReadByte()
	if e != nil {
		return empty, e
	}
	var n int
	switch t {
	case 0:
		l, e := r.ReadByte()
		if e != nil || l == 0 {
			return empty, errTUIC
		}
		n = int(l)
	case 1:
		n = 4
	case 2:
		n = 16
	default:
		return empty, errTUIC
	}
	data := make([]byte, n)
	if _, e = io.ReadFull(r, data); e != nil {
		return empty, e
	}
	var port uint16
	if binary.Read(r, binary.BigEndian, &port) != nil || port == 0 {
		return empty, errTUIC
	}
	if t == 0 {
		if !tuicHost(string(data)) {
			return empty, errTUIC
		}
		return xnet.UDPDestination(xnet.DomainAddress(string(data)), xnet.Port(port)), nil
	}
	return xnet.UDPDestination(xnet.IPAddress(data), xnet.Port(port)), nil
}

type tuicPart struct {
	association, id uint16
	total, index    byte
	dst             xnet.Destination
	body            []byte
}

func tuicParsePacket(data []byte) (tuicPart, error) {
	var p tuicPart
	if len(data) < 11 || len(data) > tuicMaxPayload+270 || data[0] != 5 || data[1] != 2 {
		return p, errTUIC
	}
	p.association = binary.BigEndian.Uint16(data[2:4])
	p.id = binary.BigEndian.Uint16(data[4:6])
	p.total, p.index = data[6], data[7]
	if p.total == 0 || p.index >= p.total {
		return p, errTUIC
	}
	size := int(binary.BigEndian.Uint16(data[8:10]))
	r := bytes.NewReader(data[10:])
	if p.index == 0 {
		var e error
		p.dst, e = tuicReadAddr(r)
		if e != nil {
			return p, e
		}
	} else {
		t, e := r.ReadByte()
		if e != nil || t != 0xff {
			return p, errTUIC
		}
	}
	if r.Len() != size || size > tuicMaxPayload {
		return p, errTUIC
	}
	p.body = data[len(data)-size:]
	return p, nil
}
func tuicFrame(assoc, id uint16, total, index byte, addr, body []byte) []byte {
	b := make([]byte, 0, 10+len(addr)+len(body))
	b = append(b, 5, 2)
	b = binary.BigEndian.AppendUint16(b, assoc)
	b = binary.BigEndian.AppendUint16(b, id)
	b = append(b, total, index)
	b = binary.BigEndian.AppendUint16(b, uint16(len(body)))
	b = append(b, addr...)
	return append(b, body...)
}

type tuicFragments struct {
	born         time.Time
	parts        [][]byte
	count, bytes int
	dst          xnet.Destination
}
type tuicReassembler map[uint16]*tuicFragments

// Reassembly is per association; lossy links cannot grow it indefinitely.
func (pending tuicReassembler) push(p tuicPart) (xnet.Destination, []byte, bool) {
	if p.total == 1 {
		return p.dst, p.body, true
	}
	now := time.Now()
	for id, old := range pending {
		if now.Sub(old.born) > 3*time.Second {
			delete(pending, id)
		}
	}
	f := pending[p.id]
	if f == nil {
		if len(pending) >= 4 {
			return xnet.Destination{}, nil, false
		}
		f = &tuicFragments{born: now, parts: make([][]byte, int(p.total))}
		pending[p.id] = f
	}
	if len(f.parts) != int(p.total) || f.bytes+len(p.body) > tuicMaxPayload {
		delete(pending, p.id)
		return xnet.Destination{}, nil, false
	}
	if f.parts[p.index] != nil {
		return xnet.Destination{}, nil, false
	}
	f.parts[p.index] = append([]byte{}, p.body...)
	f.count++
	f.bytes += len(p.body)
	if p.index == 0 {
		f.dst = p.dst
	}
	if f.count != len(f.parts) {
		return xnet.Destination{}, nil, false
	}
	delete(pending, p.id)
	return f.dst, bytes.Join(f.parts, nil), true
}
