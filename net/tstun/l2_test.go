// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tstun

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/net/packet"
)

type recordingEthernetWriter struct {
	frames [][]byte
}

func TestLayer2RemovedPeerCannotRemainLearned(t *testing.T) {
	local := netip.MustParseAddr("100.64.0.1")
	removed := netip.MustParseAddr("100.64.0.2")
	member := netip.MustParseAddr("100.64.0.3")
	dstMAC := [6]byte{0x02, 0, 0, 0, 0, 2}
	frame := ethernetFrame(dstMAC, [6]byte{0x02, 0, 0, 0, 0, 1}, 0x0800, nil)

	s := newLayer2State()
	s.setPeers(local, []netip.Addr{member})
	now := time.Now()
	s.fdb[dstMAC] = layer2ForwardingEntry{peer: removed, lastSeen: now}
	s.fast.Store(&layer2FastEntry{mac: dstMAC, peer: removed, expires: now.Add(time.Minute)})

	packets := s.encapsulate(frame)
	if len(packets) != 1 {
		t.Fatalf("stale removed peer produced %d packets, want one-member flood", len(packets))
	}
	var p packet.Parsed
	p.Decode(packets[0])
	if got := p.Dst.Addr(); got != member {
		t.Fatalf("stale removed peer destination = %v, want current member %v", got, member)
	}

	delete(s.fdb, dstMAC)
	s.fast.Store(nil)
	s.learnSourceMAC(dstMAC, removed, now)
	if _, ok := s.fdb[dstMAC]; ok {
		t.Fatal("in-flight frame from removed peer repopulated forwarding table")
	}
}

func (w *recordingEthernetWriter) WriteEthernet(frame []byte) (int, error) {
	w.frames = append(w.frames, bytes.Clone(frame))
	return len(frame), nil
}

func ethernetFrame(dst, src [6]byte, etherType uint16, payload []byte) []byte {
	frame := make([]byte, minimumEthernetFrameSize+len(payload))
	copy(frame[:6], dst[:])
	copy(frame[6:12], src[:])
	frame[12] = byte(etherType >> 8)
	frame[13] = byte(etherType)
	copy(frame[minimumEthernetFrameSize:], payload)
	return frame
}

func TestLayer2LearningAndFlooding(t *testing.T) {
	local := netip.MustParseAddr("100.64.0.1")
	peer1 := netip.MustParseAddr("100.64.0.2")
	peer2 := netip.MustParseAddr("100.64.0.3")
	localMAC := [6]byte{0x02, 0, 0, 0, 0, 1}
	remoteMAC := [6]byte{0x02, 0, 0, 0, 0, 2}

	s := newLayer2State()
	s.setPeers(local, []netip.Addr{peer2, peer1})

	unknown := ethernetFrame(remoteMAC, localMAC, 0x0800, []byte("unknown unicast"))
	packets := s.encapsulate(unknown)
	if len(packets) != 2 {
		t.Fatalf("unknown unicast produced %d packets, want 2", len(packets))
	}
	for i, want := range []netip.Addr{peer1, peer2} {
		var p packet.Parsed
		p.Decode(packets[i])
		if got := p.Dst.Addr(); got != want {
			t.Errorf("flood packet %d destination = %v, want %v", i, got, want)
		}
	}

	remote := newLayer2State()
	remote.setPeers(peer1, []netip.Addr{local})
	fromRemote := ethernetFrame(localMAC, remoteMAC, 0x0806, []byte("arp"))
	encapsulated := remote.encapsulate(fromRemote)
	if len(encapsulated) != 1 {
		t.Fatalf("remote frame produced %d packets, want 1", len(encapsulated))
	}
	var inbound packet.Parsed
	inbound.Decode(encapsulated[0])
	w := new(recordingEthernetWriter)
	if !s.handleInbound(&inbound, w) {
		t.Fatal("valid Layer-2 packet was not handled")
	}
	if len(w.frames) != 1 || !bytes.Equal(w.frames[0], fromRemote) {
		t.Fatalf("written frames = %x, want %x", w.frames, fromRemote)
	}

	known := s.encapsulate(unknown)
	if len(known) != 1 {
		t.Fatalf("known unicast produced %d packets, want 1", len(known))
	}
	var routed packet.Parsed
	routed.Decode(known[0])
	if got := routed.Dst.Addr(); got != peer1 {
		t.Fatalf("known unicast destination = %v, want %v", got, peer1)
	}

	broadcastMAC := [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	if got := len(s.encapsulate(ethernetFrame(broadcastMAC, localMAC, 0x0806, nil))); got != 2 {
		t.Fatalf("broadcast produced %d packets, want 2", got)
	}
}

func TestLayer2RejectsUnknownPeer(t *testing.T) {
	local := netip.MustParseAddr("100.64.0.1")
	peer := netip.MustParseAddr("100.64.0.2")
	unknown := netip.MustParseAddr("100.64.0.99")
	frame := ethernetFrame(
		[6]byte{0x02, 0, 0, 0, 0, 1},
		[6]byte{0x02, 0, 0, 0, 0, 2},
		0x0800,
		nil,
	)

	sender := newLayer2State()
	sender.setPeers(unknown, []netip.Addr{local})
	packets := sender.encapsulate(frame)
	var p packet.Parsed
	p.Decode(packets[0])

	receiver := newLayer2State()
	receiver.setPeers(local, []netip.Addr{peer})
	w := new(recordingEthernetWriter)
	if !receiver.handleInbound(&p, w) {
		t.Fatal("protocol packet should be consumed even when its peer is unknown")
	}
	if len(w.frames) != 0 {
		t.Fatalf("unknown peer wrote %d frames, want 0", len(w.frames))
	}
}

func TestLayer2PacketInPlace(t *testing.T) {
	frame := ethernetFrame(
		[6]byte{0x02, 0, 0, 0, 0, 1},
		[6]byte{0x02, 0, 0, 0, 0, 2},
		0x0800,
		[]byte("payload"),
	)
	for _, tt := range []struct {
		name        string
		local, peer netip.Addr
	}{
		{"IPv4", netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.2")},
		{"IPv6", netip.MustParseAddr("fd7a:115c:a1e0::1"), netip.MustParseAddr("fd7a:115c:a1e0::2")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			buf := bytes.Repeat([]byte{0xff}, layer2PacketHeadroom+len(frame))
			copy(buf[layer2PacketHeadroom:], frame)
			got, ok := layer2PacketInPlace(buf, layer2PacketHeadroom, tt.local, tt.peer)
			if !ok {
				t.Fatal("layer2PacketInPlace failed with sufficient headroom")
			}
			want := layer2Packet(tt.local, tt.peer, frame)
			if !bytes.Equal(got, want) {
				t.Fatalf("in-place packet = %x, want %x", got, want)
			}
		})
	}
}
