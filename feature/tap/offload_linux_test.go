// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package tap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
)

func tcp4EthernetFrame(t *testing.T, id uint16, seq uint32, psh bool, payload []byte) []byte {
	t.Helper()
	const l3, ipLen, tcpLen = 14, 20, 20
	frame := make([]byte, l3+ipLen+tcpLen+len(payload))
	copy(frame[:6], []byte{2, 0, 0, 0, 0, 2})
	copy(frame[6:12], []byte{2, 0, 0, 0, 0, 1})
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[l3:]
	ip[0], ip[8], ip[9] = 0x45, 64, unix.IPPROTO_TCP
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[4:6], id)
	binary.BigEndian.PutUint16(ip[6:8], 0x4000)
	src, dst := netip.MustParseAddr("192.0.2.1").As4(), netip.MustParseAddr("192.0.2.2").As4()
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	binary.BigEndian.PutUint16(ip[10:12], ^tun.Checksum(ip[:ipLen], 0))
	tcp := ip[ipLen:]
	binary.BigEndian.PutUint16(tcp[0:2], 1234)
	binary.BigEndian.PutUint16(tcp[2:4], 4321)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], 77)
	tcp[12], tcp[13] = 5<<4, 0x10
	if psh {
		tcp[13] |= 0x08
	}
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[tcpLen:], payload)
	pseudo := tun.PseudoHeaderChecksum(unix.IPPROTO_TCP, ip[12:16], ip[16:20], uint16(len(tcp)))
	binary.BigEndian.PutUint16(tcp[16:18], ^tun.Checksum(tcp, pseudo))
	return frame
}

func TestTAPTCP4Coalesce(t *testing.T) {
	payload1 := bytes.Repeat([]byte{1}, 100)
	payload2 := bytes.Repeat([]byte{2}, 100)
	frames := [][]byte{
		tcp4EthernetFrame(t, 100, 1000, false, payload1),
		tcp4EthernetFrame(t, 101, 1100, true, payload2),
	}
	d := &tapDevice{tcpGRO: true}
	d.groBufferPool.New = func() any {
		buf := make([]byte, 0, maximumTAPFrameSize+tapVirtioNetHeaderLen)
		return &buf
	}
	bufp, consumed := d.coalesceTAPTCP4(frames)
	if consumed != 2 || bufp == nil {
		t.Fatalf("coalesced %d frames, want 2", consumed)
	}
	buf := *bufp
	hdr, err := decodeTapVirtioNetHeader(buf)
	if err != nil {
		t.Fatal(err)
	}
	if hdr.gsoType != virtioNetHdrGSOTCPv4 || hdr.gsoSize != 100 || hdr.csumStart != 34 || hdr.hdrLen != 54 {
		t.Fatalf("unexpected virtio header: %+v", hdr)
	}
	frame := buf[tapVirtioNetHeaderLen:]
	out := [][]byte{make([]byte, len(frame)), make([]byte, len(frame))}
	sizes := make([]int, len(out))
	n, err := tun.GSOSplit(frame[14:], tun.GSOOptions{
		GSOType: tun.GSOTCPv4, HdrLen: hdr.hdrLen - 14, GSOSize: hdr.gsoSize,
		CsumStart: hdr.csumStart - 14, CsumOffset: hdr.csumOffset, NeedsCsum: true,
	}, out, sizes, 14)
	if err != nil || n != 2 {
		t.Fatalf("GSOSplit = %d, %v", n, err)
	}
	for i := range n {
		copy(out[i][:14], frame[:14])
		if got := out[i][:sizes[i]+14]; !bytes.Equal(got, frames[i]) {
			t.Fatalf("segment %d did not round trip", i)
		}
	}
}

func TestEthernetNetworkOffsetVLAN(t *testing.T) {
	frame := make([]byte, 22)
	binary.BigEndian.PutUint16(frame[12:14], 0x88a8)
	binary.BigEndian.PutUint16(frame[16:18], 0x8100)
	binary.BigEndian.PutUint16(frame[20:22], 0x86dd)
	offset, etherType, ok := ethernetNetworkOffset(frame)
	if !ok || offset != 22 || etherType != 0x86dd {
		t.Fatalf("offset=%d type=%#x ok=%v", offset, etherType, ok)
	}
}
