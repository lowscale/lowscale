// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tstun

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
)

// layer2Port is the UDP port used inside WireGuard for Ethernet frame
// encapsulation. It is not the UDP port used by magicsock on the physical
// network.
const layer2Port = 41642

const (
	layer2Version               = 1
	layer2TypeEthernet          = 1
	layer2HeaderLen             = 8
	layer2IPv4UDPHeaderLen      = 28
	layer2IPv6UDPHeaderLen      = 48
	layer2PacketHeadroom        = layer2IPv6UDPHeaderLen + layer2HeaderLen
	minimumEthernetFrameSize    = 14
	maximumEthernetFrameSize    = 16 << 10
	layer2ForwardingEntryMaxAge = 5 * time.Minute
	layer2ForwardingTableMax    = 4096
)

var layer2Magic = [4]byte{'T', 'S', 'L', '2'}

type layer2Config struct {
	local   netip.Addr
	peers   []netip.Addr
	peerSet map[netip.Addr]struct{}
}

type layer2ForwardingEntry struct {
	peer     netip.Addr
	lastSeen time.Time
}

type layer2FastEntry struct {
	mac     [6]byte
	peer    netip.Addr
	expires time.Time
}

type layer2InboundBatch struct {
	cfg *layer2Config
	now time.Time

	checkedPeer           netip.Addr
	checkedPeerAuthorized bool
	learnedPeer           netip.Addr
	learnedMAC            [6]byte
	hasLearned            bool
}

// layer2State implements the Ethernet switching portion of TAP mode. Ethernet
// frames are carried as UDP packets inside WireGuard, so magicsock continues to
// provide direct paths and DERP fallback without knowing about Layer 2.
type layer2State struct {
	config atomic.Pointer[layer2Config]
	fast   atomic.Pointer[layer2FastEntry]

	mu  sync.Mutex
	fdb map[[6]byte]layer2ForwardingEntry
	now func() time.Time
}

func newLayer2State() *layer2State {
	return &layer2State{
		fdb: make(map[[6]byte]layer2ForwardingEntry),
		now: time.Now,
	}
}

func (s *layer2State) setPeers(local netip.Addr, peers []netip.Addr) {
	peerSet := make(map[netip.Addr]struct{}, len(peers))
	peers = slices.Clone(peers)
	peers = slices.DeleteFunc(peers, func(peer netip.Addr) bool {
		if !local.IsValid() || !peer.IsValid() || peer.BitLen() != local.BitLen() || peer == local {
			return true
		}
		if _, duplicate := peerSet[peer]; duplicate {
			return true
		}
		peerSet[peer] = struct{}{}
		return false
	})
	slices.SortFunc(peers, netip.Addr.Compare)
	s.config.Store(&layer2Config{local: local, peers: peers, peerSet: peerSet})

	// Forget MACs learned through peers that are no longer members.
	s.mu.Lock()
	for mac, ent := range s.fdb {
		if _, ok := peerSet[ent.peer]; !ok {
			delete(s.fdb, mac)
		}
	}
	// Clear the lock-free cache while still holding the FDB lock. An inbound
	// learner that began under the previous config either finishes before this
	// point and is cleared here, or observes the new config and rejects a
	// removed peer.
	s.fast.Store(nil)
	s.mu.Unlock()
}

// encapsulate returns one outer IP packet for every peer that should receive
// frame. Known unicast uses the forwarding database; multicast, broadcast, and
// unknown unicast are flooded to all configured Layer-2 peers.
func (s *layer2State) encapsulate(frame []byte) [][]byte {
	if len(frame) < minimumEthernetFrameSize || len(frame) > maximumEthernetFrameSize {
		return nil
	}
	cfg := s.config.Load()
	if cfg == nil || !cfg.local.IsValid() || len(cfg.peers) == 0 {
		return nil
	}

	if peer, ok := s.learnedPeerForFrame(cfg, frame, s.now()); ok {
		if packet := layer2Packet(cfg.local, peer, frame); packet != nil {
			return [][]byte{packet}
		}
		return nil
	}
	packets := make([][]byte, 0, len(cfg.peers))
	for _, peer := range cfg.peers {
		if packet := layer2Packet(cfg.local, peer, frame); packet != nil {
			packets = append(packets, packet)
		}
	}
	return packets
}

func (s *layer2State) learnedPeerForFrame(cfg *layer2Config, frame []byte, now time.Time) (netip.Addr, bool) {
	if frame[0]&1 != 0 { // group (multicast or broadcast) destination
		return netip.Addr{}, false
	}
	var dst [6]byte
	copy(dst[:], frame[:6])
	if ent := s.fast.Load(); ent != nil && ent.mac == dst && now.Before(ent.expires) {
		if _, member := cfg.peerSet[ent.peer]; member {
			return ent.peer, true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.fdb[dst]
	if !ok {
		return netip.Addr{}, false
	}
	if _, member := cfg.peerSet[ent.peer]; !member {
		delete(s.fdb, dst)
		return netip.Addr{}, false
	}
	if now.Sub(ent.lastSeen) > layer2ForwardingEntryMaxAge {
		delete(s.fdb, dst)
		return netip.Addr{}, false
	}
	s.fast.Store(&layer2FastEntry{mac: dst, peer: ent.peer, expires: ent.lastSeen.Add(layer2ForwardingEntryMaxAge)})
	return ent.peer, true
}

func layer2Packet(local, peer netip.Addr, frame []byte) []byte {
	headerLen := layer2IPv6UDPHeaderLen
	if local.Is4() {
		headerLen = layer2IPv4UDPHeaderLen
	}
	buf := make([]byte, headerLen+layer2HeaderLen+len(frame))
	copy(buf[headerLen:headerLen+4], layer2Magic[:])
	buf[headerLen+4] = layer2Version
	buf[headerLen+5] = layer2TypeEthernet
	copy(buf[headerLen+layer2HeaderLen:], frame)
	if !marshalLayer2Header(buf, local, peer) {
		return nil
	}
	return buf
}

// layer2PacketInPlace writes the outer headers into the headroom before a
// frame. It returns a packet that aliases buf, avoiding one allocation and
// full-frame copy on the steady one-peer path.
func layer2PacketInPlace(buf []byte, frameOffset int, local, peer netip.Addr) ([]byte, bool) {
	headerLen := layer2IPv6UDPHeaderLen
	if local.Is4() {
		headerLen = layer2IPv4UDPHeaderLen
	}
	start := frameOffset - layer2HeaderLen - headerLen
	if start < 0 {
		return nil, false
	}
	packet := buf[start:]
	payload := packet[headerLen:]
	copy(payload[:4], layer2Magic[:])
	payload[4] = layer2Version
	payload[5] = layer2TypeEthernet
	payload[6] = 0
	payload[7] = 0
	return packet, marshalLayer2Header(packet, local, peer)
}

func marshalLayer2Header(buf []byte, local, peer netip.Addr) bool {
	if local.Is4() {
		const headerLen = layer2IPv4UDPHeaderLen
		if len(buf) < headerLen || !peer.Is4() {
			return false
		}
		binary.BigEndian.PutUint16(buf[20:22], layer2Port)
		binary.BigEndian.PutUint16(buf[22:24], layer2Port)
		binary.BigEndian.PutUint16(buf[24:26], uint16(len(buf)-20))
		binary.BigEndian.PutUint16(buf[26:28], 0) // optional for IPv4; WireGuard authenticates the packet
		h := packet.IP4Header{IPProto: ipproto.UDP, Src: local, Dst: peer}
		return h.Marshal(buf) == nil
	}
	h := packet.UDP6Header{
		IP6Header: packet.IP6Header{Src: local, Dst: peer},
		SrcPort:   layer2Port,
		DstPort:   layer2Port,
	}
	if h.Marshal(buf) != nil {
		return false
	}
	return true
}

func (s *layer2State) appendEncapsulatedVectorBuffer(packets [][]byte, buf []byte, frameOffset int, now time.Time) [][]byte {
	frame := buf[frameOffset:]
	if len(frame) < minimumEthernetFrameSize || len(frame) > maximumEthernetFrameSize {
		return packets
	}
	cfg := s.config.Load()
	if cfg == nil || !cfg.local.IsValid() || len(cfg.peers) == 0 {
		return packets
	}
	if len(cfg.peers) == 1 {
		if packet, ok := layer2PacketInPlace(buf, frameOffset, cfg.local, cfg.peers[0]); ok {
			return append(packets, packet)
		}
		if packet := layer2Packet(cfg.local, cfg.peers[0], frame); packet != nil {
			return append(packets, packet)
		}
		return packets
	}
	if peer, ok := s.learnedPeerForFrame(cfg, frame, now); ok {
		if packet, ok := layer2PacketInPlace(buf, frameOffset, cfg.local, peer); ok {
			return append(packets, packet)
		}
		if packet := layer2Packet(cfg.local, peer, frame); packet != nil {
			return append(packets, packet)
		}
		return packets
	}
	for _, peer := range cfg.peers {
		if packet := layer2Packet(cfg.local, peer, frame); packet != nil {
			packets = append(packets, packet)
		}
	}
	return packets
}

type ethernetFrameWriter interface {
	WriteEthernet([]byte) (int, error)
}

type ethernetFrameBatchWriter interface {
	WriteEthernetBatch([][]byte) (int, error)
}

func isLayer2Envelope(p *packet.Parsed) bool {
	if p.IPProto != ipproto.UDP || p.Dst.Port() != layer2Port {
		return false
	}
	payload := p.Payload()
	return len(payload) >= len(layer2Magic) && bytes.Equal(payload[:len(layer2Magic)], layer2Magic[:])
}

// handleInbound recognizes a Layer-2 encapsulation packet, validates that it
// came from a configured peer, learns its source MAC, and writes the contained
// frame to the TAP device. handled is true for every packet bearing our magic,
// including malformed packets, so protocol traffic is never exposed to the OS.
func (s *layer2State) handleInbound(p *packet.Parsed, w ethernetFrameWriter) (handled bool) {
	frame, handled := s.inboundFrame(p)
	if handled && frame != nil && w != nil {
		w.WriteEthernet(frame)
	}
	return handled
}

// inboundFrame validates and learns from an encapsulated frame. The returned
// frame aliases p and is valid until the caller releases the packet buffer.
func (s *layer2State) inboundFrame(p *packet.Parsed) (frame []byte, handled bool) {
	return s.inboundFrameAt(p, s.now())
}

func (s *layer2State) inboundFrameAt(p *packet.Parsed, now time.Time) (frame []byte, handled bool) {
	batch := layer2InboundBatch{cfg: s.config.Load(), now: now}
	return s.inboundFrameBatch(p, &batch)
}

func (s *layer2State) inboundFrameBatch(p *packet.Parsed, batch *layer2InboundBatch) (frame []byte, handled bool) {
	if !isLayer2Envelope(p) {
		return nil, false
	}
	payload := p.Payload()
	if len(payload) < layer2HeaderLen || payload[4] != layer2Version || payload[5] != layer2TypeEthernet {
		return nil, true
	}
	frame = payload[layer2HeaderLen:]
	if len(frame) < minimumEthernetFrameSize || len(frame) > maximumEthernetFrameSize {
		return nil, true
	}
	cfg := batch.cfg
	if cfg == nil || p.Dst.Addr() != cfg.local {
		return nil, true
	}
	peer := p.Src.Addr()
	if peer != batch.checkedPeer {
		batch.checkedPeer = peer
		_, batch.checkedPeerAuthorized = cfg.peerSet[peer]
	}
	if !batch.checkedPeerAuthorized {
		return nil, true
	}

	// Ethernet source addresses must be individual addresses. Do not learn a
	// multicast source or the all-zero placeholder.
	var src [6]byte
	copy(src[:], frame[6:12])
	if src[0]&1 == 0 && src != [6]byte{} {
		if !batch.hasLearned || batch.learnedMAC != src || batch.learnedPeer != peer {
			s.learnSourceMAC(src, peer, batch.now)
			batch.learnedMAC, batch.learnedPeer, batch.hasLearned = src, peer, true
		}
	}
	return frame, true
}

func (s *layer2State) learnSourceMAC(src [6]byte, peer netip.Addr, now time.Time) {
	fast := s.fast.Load()
	if fast != nil && fast.mac == src && fast.peer == peer && now.Before(fast.expires) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// The inbound batch may have started before a membership update. Recheck
	// the current immutable configuration while holding the FDB lock so an
	// in-flight packet from a removed member cannot repopulate the table after
	// setPeers prunes it.
	cfg := s.config.Load()
	if cfg == nil {
		return
	}
	if _, member := cfg.peerSet[peer]; !member {
		return
	}
	if _, exists := s.fdb[src]; !exists && len(s.fdb) >= layer2ForwardingTableMax {
		var oldestMAC [6]byte
		oldestTime := now
		for mac, ent := range s.fdb {
			if ent.lastSeen.Before(oldestTime) {
				oldestMAC, oldestTime = mac, ent.lastSeen
			}
		}
		delete(s.fdb, oldestMAC)
	}
	s.fdb[src] = layer2ForwardingEntry{peer: peer, lastSeen: now}
	// Publish the lock-free entry before releasing the FDB lock. This keeps
	// concurrent MAC moves ordered the same way in both caches.
	s.fast.Store(&layer2FastEntry{mac: src, peer: peer, expires: now.Add(layer2ForwardingEntryMaxAge)})
}
