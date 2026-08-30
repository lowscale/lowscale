// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package magicsock

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/tailscale/wireguard-go/conn"
	"golang.org/x/crypto/curve25519"
	"tailscale.com/disco"
	"tailscale.com/envknob"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
)

var experimentalDirectQUIC = envknob.RegisterBool("TS_EXPERIMENTAL_DIRECT_QUIC")
var experimentalDirectQUICFast = envknob.RegisterBool("TS_EXPERIMENTAL_DIRECT_QUIC_FAST")

const (
	directQUICALPN         = "tailscale-wg-dgram/1"
	directQUICPacketHeader = 4
	// directQUICFastHeader fits wireguard-go's eight bytes of transport
	// headroom, preserving its zero-copy UDP batching path. The short-header
	// layout is one flags byte, a five-byte destination connection ID, and a
	// protected two-byte truncated packet number.
	directQUICFastHeader       = 8
	directQUICFragmentHeader   = 12
	directQUICMaxOuterPacket   = 2048
	directQUICMaxFragments     = 64
	directQUICMaxReassemblies  = 64
	directQUICReassemblyMaxAge = 5 * time.Second
	directQUICRetryDelay       = 10 * time.Second
	directQUICFastFallback     = 5 * time.Second
	directQUICFastRecovery     = 30 * time.Second
	directQUICFastStateMax     = 4096
	directQUICFastPNReserve    = 1 << 16
	directQUICFastPNLimit      = 1 << 62
)

var directQUICMagic = [4]byte{'T', 'S', 'Q', '1'}
var directQUICPacketMagic = [4]byte{'T', 'S', 'Q', '0'}

type directQUICFastDirection struct {
	peer   key.NodePublic
	epoch  uint64
	dcid   [8]byte
	data   cipher.Block
	header cipher.Block
	mac2   cipher.Block
	seq    atomic.Uint64
}

type directQUICFastWireCID [5]byte

type directQUICFastScratch struct {
	input [aes.BlockSize]byte
	mask  [aes.BlockSize]byte
}

var directQUICFastScratchPool = sync.Pool{New: func() any { return new(directQUICFastScratch) }}

type directQUICFastDiscoReservation struct {
	dir *directQUICFastDirection
	seq uint64
}

func (directQUICFastDiscoReservation) headerLen() int { return directQUICFastHeader }

func directQUICFastWireCIDOf(dcid [8]byte) (cid directQUICFastWireCID) {
	copy(cid[:], dcid[:])
	return cid
}

func (d *directQUICFastDirection) wireCID() (cid directQUICFastWireCID) {
	return directQUICFastWireCIDOf(d.dcid)
}

type directQUICFastContext struct {
	self   key.NodePublic
	peer   key.NodePublic
	shared [32]byte
	send   *directQUICFastDirection
	recv   *directQUICFastDirection
	prev   *directQUICFastDirection

	sendConfirmed   bool
	requireCover    bool
	negotiationFrom time.Time
	nextOffer       time.Time
	offerAttempt    int
}

// directQUICFastIdentity publishes the private and public halves as one
// immutable generation. Deriving NodePrivate.Public is an X25519 operation,
// so doing it once at key installation avoids repeating it for every packet
// batch while pointer identity still detects rotations (including A -> B -> A).
type directQUICFastIdentity struct {
	private key.NodePrivate
	public  key.NodePublic
}

type directQUICRawPacket struct {
	b    []byte
	addr netip.AddrPort
	pool *[]byte
}

// directQUICPacketConn feeds QUIC packets selected by magicsock's normal
// receive loop into quic-go. Writes still use the rebinding magicsock socket,
// preserving its NAT mapping and direct endpoint.
type directQUICPacketConn struct {
	ruc      *RebindingUDPConn
	inbound  chan directQUICRawPacket
	done     <-chan struct{}
	wake     chan struct{}
	wakeOnce sync.Once
	pool     sync.Pool
}

func (p *directQUICPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	pkt, err := p.nextPacket()
	if err != nil {
		return 0, nil, err
	}
	n := copy(b, pkt.b)
	p.putPacket(pkt)
	return n, net.UDPAddrFromAddrPort(pkt.addr), nil
}

func (p *directQUICPacketConn) clonePacket(b []byte, addr netip.AddrPort) directQUICRawPacket {
	bufp := p.pool.Get().(*[]byte)
	buf := *bufp
	if cap(buf) < len(b) {
		buf = make([]byte, len(b))
	} else {
		buf = buf[:len(b)]
	}
	copy(buf, b)
	*bufp = buf
	return directQUICRawPacket{b: buf, addr: addr, pool: bufp}
}

func (p *directQUICPacketConn) putPacket(pkt directQUICRawPacket) {
	if pkt.pool != nil {
		*pkt.pool = pkt.b[:0]
		p.pool.Put(pkt.pool)
	}
}

func (p *directQUICPacketConn) nextPacket() (directQUICRawPacket, error) {
	select {
	case pkt := <-p.inbound:
		return pkt, nil
	case <-p.wake:
		return directQUICRawPacket{}, net.ErrClosed
	case <-p.done:
		return directQUICRawPacket{}, net.ErrClosed
	}
}

func (p *directQUICPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	ap, ok := addrPortOf(addr)
	if !ok {
		return 0, errors.New("invalid UDP address")
	}
	return p.ruc.WriteToUDPAddrPort(b, ap)
}

func (p *directQUICPacketConn) Close() error                  { return nil }
func (p *directQUICPacketConn) LocalAddr() net.Addr           { return p.ruc.LocalAddr() }
func (p *directQUICPacketConn) SetDeadline(t time.Time) error { return p.SetReadDeadline(t) }
func (p *directQUICPacketConn) SetReadDeadline(t time.Time) error {
	if !t.IsZero() {
		p.wakeOnce.Do(func() { close(p.wake) })
	}
	return nil
}
func (p *directQUICPacketConn) SetWriteDeadline(time.Time) error { return nil }

type directQUICFamily struct {
	pc        *directQUICPacketConn
	transport *quic.Transport
	listener  *quic.Listener
}

type directQUICReceived struct {
	b    []byte
	addr netip.AddrPort
}

type directQUIC struct {
	c        *Conn
	ctx      context.Context
	cancel   context.CancelFunc
	v4, v6   directQUICFamily
	recv     chan directQUICReceived
	nextID   atomic.Uint32
	sent     atomic.Uint64
	received atomic.Uint64
	fastSent atomic.Uint64
	fastRecv atomic.Uint64
	fast     bool
	standard bool
	identity atomic.Pointer[directQUICFastIdentity]

	mu        sync.Mutex
	sessions  map[netip.AddrPort]*quic.Conn
	dialing   map[netip.AddrPort]bool
	retryAt   map[netip.AddrPort]time.Time
	bindDone  chan struct{}
	fastCtx   map[key.NodePublic]*directQUICFastContext
	fastByCID map[directQUICFastWireCID]*directQUICFastDirection
}

func (c *Conn) initDirectQUIC() error {
	fast := experimentalDirectQUICFast()
	standard := experimentalDirectQUIC() && !fast
	if !standard && !fast {
		return nil
	}
	ctx, cancel := context.WithCancel(c.connCtx)
	q := &directQUIC{
		c:         c,
		ctx:       ctx,
		cancel:    cancel,
		recv:      make(chan directQUICReceived, 256),
		sessions:  make(map[netip.AddrPort]*quic.Conn),
		dialing:   make(map[netip.AddrPort]bool),
		retryAt:   make(map[netip.AddrPort]time.Time),
		bindDone:  make(chan struct{}),
		fastCtx:   make(map[key.NodePublic]*directQUICFastContext),
		fastByCID: make(map[directQUICFastWireCID]*directQUICFastDirection),
		fast:      fast,
		standard:  standard,
	}
	q.setPrivateKey(c.privateKey)
	if fast {
		c.directQUIC = q
		c.logf("magicsock: experimental accelerated QUIC appearance enabled")
		return nil
	}
	cert, err := directQUICTLSCertificate()
	if err != nil {
		cancel()
		return err
	}
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{directQUICALPN},
		MinVersion:   tls.VersionTLS13,
	}
	conf := directQUICConfig()
	if err := q.initFamily(&q.v4, &c.pconn4, serverTLS, conf); err != nil {
		cancel()
		return err
	}
	if err := q.initFamily(&q.v6, &c.pconn6, serverTLS, conf); err != nil {
		q.close()
		return err
	}
	c.directQUIC = q
	c.logf("magicsock: experimental standards direct QUIC enabled")
	return nil
}

func directQUICConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:       true,
		InitialPacketSize:     1400,
		HandshakeIdleTimeout:  3 * time.Second,
		MaxIdleTimeout:        2 * time.Minute,
		KeepAlivePeriod:       20 * time.Second,
		MaxIncomingStreams:    -1,
		MaxIncomingUniStreams: -1,
	}
}

func (q *directQUIC) initFamily(f *directQUICFamily, ruc *RebindingUDPConn, tlsConfig *tls.Config, conf *quic.Config) error {
	f.pc = &directQUICPacketConn{
		ruc:     ruc,
		inbound: make(chan directQUICRawPacket, 1024),
		done:    q.ctx.Done(),
		wake:    make(chan struct{}),
	}
	f.pc.pool.New = func() any {
		b := make([]byte, 0, 2048)
		return &b
	}
	f.transport = &quic.Transport{Conn: f.pc, ConnectionIDLength: 8}
	ln, err := f.transport.Listen(tlsConfig, conf)
	if err != nil {
		return err
	}
	f.listener = ln
	go q.accept(f)
	return nil
}

func directQUICTLSCertificate() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tailscale-direct"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

func (q *directQUIC) setPrivateKey(k key.NodePrivate) {
	id := &directQUICFastIdentity{private: k}
	if !k.IsZero() {
		id.public = k.Public()
	}
	q.mu.Lock()
	q.identity.Store(id)
	clear(q.fastCtx)
	clear(q.fastByCID)
	q.mu.Unlock()
}

func (q *directQUIC) fastContext(peer key.NodePublic) (*directQUICFastContext, bool) {
	for {
		id := q.identity.Load()
		if id == nil || id.private.IsZero() || peer.IsZero() {
			return nil, false
		}
		self := id.public
		q.mu.Lock()
		if q.identity.Load() != id {
			q.mu.Unlock()
			continue
		}
		if fc := q.fastCtx[peer]; fc != nil {
			if fc.self == self {
				q.mu.Unlock()
				return fc, true
			}
			q.removeFastContextLocked(peer)
		}
		q.mu.Unlock()

		privRaw, peerRaw := id.private.Raw32(), peer.Raw32()
		shared, err := curve25519.X25519(privRaw[:], peerRaw[:])
		if err != nil {
			return nil, false
		}
		var sharedKey [32]byte
		copy(sharedKey[:], shared)
		send, ok := newDirectQUICFastDirection(sharedKey)
		if !ok {
			return nil, false
		}
		fc := &directQUICFastContext{
			self:            self,
			peer:            peer,
			shared:          sharedKey,
			send:            send,
			negotiationFrom: time.Now(),
		}
		send.peer = peer
		q.mu.Lock()
		if q.identity.Load() != id {
			q.mu.Unlock()
			continue
		}
		if old := q.fastCtx[peer]; old != nil && old.self == self {
			fc = old
		} else {
			if len(q.fastCtx) >= directQUICFastStateMax {
				for oldPeer := range q.fastCtx {
					q.removeFastContextLocked(oldPeer)
					break
				}
			}
			q.fastCtx[peer] = fc
		}
		q.mu.Unlock()
		return fc, true
	}
}

// removeFastContextLocked removes all CID demultiplexing state owned by peer.
// q.mu must be held.
func (q *directQUIC) removeFastContextLocked(peer key.NodePublic) {
	fc := q.fastCtx[peer]
	if fc != nil {
		for _, dir := range []*directQUICFastDirection{fc.recv, fc.prev} {
			if dir != nil && q.fastByCID[dir.wireCID()] == dir {
				delete(q.fastByCID, dir.wireCID())
			}
		}
	}
	delete(q.fastCtx, peer)
}

func newDirectQUICFastDirection(shared [32]byte) (*directQUICFastDirection, bool) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, false
	}
	epoch := binary.BigEndian.Uint64(random[:8])
	var dcid [8]byte
	copy(dcid[:], random[8:])
	if epoch == 0 {
		epoch = 1
	}
	if dcid == ([8]byte{}) {
		dcid[7] = 1
	}
	if directQUICFastWireCIDOf(dcid) == (directQUICFastWireCID{}) {
		dcid[4] = 1
	}
	return directQUICFastDirectionForOffer(shared, epoch, dcid), true
}

func directQUICFastDirectionForOffer(shared [32]byte, epoch uint64, dcid [8]byte) *directQUICFastDirection {
	keyFor := func(label string) cipher.Block {
		h := sha256.New()
		h.Write(shared[:])
		h.Write([]byte(label))
		var epochBytes [8]byte
		binary.BigEndian.PutUint64(epochBytes[:], epoch)
		h.Write(epochBytes[:])
		h.Write(dcid[:])
		block, err := aes.NewCipher(h.Sum(nil))
		if err != nil {
			panic(err) // SHA-256 always produces a valid AES-256 key size.
		}
		return block
	}
	return &directQUICFastDirection{
		epoch:  epoch,
		dcid:   dcid,
		data:   keyFor("tailscale-quic-fast-data-v2"),
		header: keyFor("tailscale-quic-fast-header-v2"),
		mac2:   keyFor("tailscale-quic-fast-mac2-v2"),
	}
}

// directQUICFastXORHeader hides the structured 16-byte WireGuard transport
// header. Its mask uses bytes after that header, which are unchanged
// ciphertext for every valid WireGuard packet. This keeps the operation
// stateless and reversible even though a QUIC short header carries only a
// truncated packet number.
func directQUICFastSample(payload []byte, sample *[aes.BlockSize]byte) {
	clear(sample[:])
	if len(payload) >= aes.BlockSize {
		copy(sample[:], payload[len(payload)-aes.BlockSize:])
	}
	// Cookie-less WireGuard handshake MAC2 is all-zero. Fold in MAC1 (or
	// preceding ciphertext for transport/disco packets) so ordinary distinct
	// packets do not reuse their whitening mask.
	if len(payload) >= 3*aes.BlockSize {
		for i, b := range payload[len(payload)-2*aes.BlockSize : len(payload)-aes.BlockSize] {
			sample[i] ^= b
		}
	}
}

func directQUICFastXORBlock(block cipher.Block, b []byte, blockIndex int, scratch *directQUICFastScratch) {
	start := blockIndex * aes.BlockSize
	if start >= len(b) {
		return
	}
	directQUICFastSample(b, &scratch.input)
	scratch.input[aes.BlockSize-1] ^= byte(blockIndex)
	block.Encrypt(scratch.mask[:], scratch.input[:])
	for i := range min(len(b)-start, aes.BlockSize) {
		b[start+i] ^= scratch.mask[i]
	}
}

func directQUICFastMask(block cipher.Block, payload []byte, scratch *directQUICFastScratch) [5]byte {
	directQUICFastSample(payload, &scratch.input)
	block.Encrypt(scratch.mask[:], scratch.input[:])
	var mask [5]byte
	copy(mask[:], scratch.mask[:])
	return mask
}

func directQUICFastIsHandshake(payload []byte) bool {
	if len(payload) < 4 || payload[1] != 0 || payload[2] != 0 || payload[3] != 0 {
		return false
	}
	// These are fixed WireGuard v1 protocol sizes, including MAC1 and MAC2.
	return payload[0] == 1 && len(payload) == 148 || payload[0] == 2 && len(payload) == 92
}

// directQUICFastXORMAC2 conceals the commonly all-zero final MAC2 block in a
// cookie-less WireGuard handshake. MAC1, the preceding block, remains
// unchanged and provides a per-handshake reversible PRF input.
func directQUICFastXORMAC2(block cipher.Block, payload []byte, scratch *directQUICFastScratch) {
	if len(payload) < 2*aes.BlockSize {
		return
	}
	copy(scratch.input[:], payload[len(payload)-2*aes.BlockSize:len(payload)-aes.BlockSize])
	block.Encrypt(scratch.mask[:], scratch.input[:])
	for i := range aes.BlockSize {
		payload[len(payload)-aes.BlockSize+i] ^= scratch.mask[i]
	}
}

func (q *directQUIC) accept(f *directQUICFamily) {
	for {
		qc, err := f.listener.Accept(q.ctx)
		if err != nil {
			return
		}
		go q.runConn(qc)
	}
}

func addrPortOf(addr net.Addr) (netip.AddrPort, bool) {
	if ua, ok := addr.(*net.UDPAddr); ok {
		return ua.AddrPort(), true
	}
	ap, err := netip.ParseAddrPort(addr.String())
	return ap, err == nil
}

func (q *directQUIC) runConn(qc *quic.Conn) {
	ap, ok := addrPortOf(qc.RemoteAddr())
	if !ok {
		qc.CloseWithError(1, "invalid remote address")
		return
	}
	q.c.logf("magicsock: direct QUIC session established with %v", ap)
	q.mu.Lock()
	old := q.sessions[ap]
	q.sessions[ap] = qc
	q.mu.Unlock()
	if old != nil && old != qc {
		old.CloseWithError(0, "replaced")
	}
	type assembly struct {
		created time.Time
		parts   [][]byte
		seen    int
		total   int
	}
	reassembly := make(map[uint32]*assembly)
	for {
		dgram, err := qc.ReceiveDatagram(q.ctx)
		if err != nil {
			break
		}
		if len(dgram) >= directQUICPacketHeader && bytes.Equal(dgram[:4], directQUICPacketMagic[:]) {
			q.received.Add(1)
			select {
			case q.recv <- directQUICReceived{b: dgram[directQUICPacketHeader:], addr: ap}:
			case <-q.ctx.Done():
				return
			}
			continue
		}
		if len(dgram) < directQUICFragmentHeader || !bytes.Equal(dgram[:4], directQUICMagic[:]) {
			continue
		}
		id := binary.BigEndian.Uint32(dgram[4:8])
		index := int(binary.BigEndian.Uint16(dgram[8:10]))
		count := int(binary.BigEndian.Uint16(dgram[10:12]))
		if count < 1 || count > directQUICMaxFragments || index >= count {
			continue
		}
		now := time.Now()
		for oldID, a := range reassembly {
			if now.Sub(a.created) > directQUICReassemblyMaxAge {
				delete(reassembly, oldID)
			}
		}
		a := reassembly[id]
		if a == nil {
			if len(reassembly) >= directQUICMaxReassemblies {
				continue
			}
			a = &assembly{created: now, parts: make([][]byte, count)}
			reassembly[id] = a
		}
		if len(a.parts) != count || a.parts[index] != nil {
			continue
		}
		a.parts[index] = bytes.Clone(dgram[directQUICFragmentHeader:])
		a.seen++
		a.total += len(a.parts[index])
		if a.seen != count {
			continue
		}
		pkt := make([]byte, 0, a.total)
		for _, part := range a.parts {
			pkt = append(pkt, part...)
		}
		delete(reassembly, id)
		q.received.Add(1)
		select {
		case q.recv <- directQUICReceived{b: pkt, addr: ap}:
		case <-q.ctx.Done():
			return
		}
	}
	q.mu.Lock()
	if q.sessions[ap] == qc {
		delete(q.sessions, ap)
	}
	q.mu.Unlock()
}

func (q *directQUIC) maybeDial(ap netip.AddrPort, peer key.NodePublic) {
	self := q.c.publicKeyAtomic.Load()
	if self.IsZero() || peer.IsZero() {
		return
	}
	selfRaw, peerRaw := self.Raw32(), peer.Raw32()
	if bytes.Compare(selfRaw[:], peerRaw[:]) > 0 {
		return // the peer with the smaller node key is the client
	}
	q.mu.Lock()
	if q.sessions[ap] != nil || q.dialing[ap] || time.Now().Before(q.retryAt[ap]) {
		q.mu.Unlock()
		return
	}
	q.dialing[ap] = true
	q.mu.Unlock()
	q.c.logf("magicsock: starting direct QUIC handshake with %v", ap)
	go func() {
		defer func() {
			q.mu.Lock()
			delete(q.dialing, ap)
			q.retryAt[ap] = time.Now().Add(directQUICRetryDelay)
			q.mu.Unlock()
		}()
		f := &q.v4
		if ap.Addr().Is6() {
			f = &q.v6
		}
		tlsConf := &tls.Config{
			InsecureSkipVerify: true, // the inner WireGuard packet authenticates the peer
			NextProtos:         []string{directQUICALPN},
			MinVersion:         tls.VersionTLS13,
		}
		ctx, cancel := context.WithTimeout(q.ctx, 4*time.Second)
		defer cancel()
		qc, err := f.transport.Dial(ctx, net.UDPAddrFromAddrPort(ap), tlsConf, directQUICConfig())
		if err == nil {
			go q.runConn(qc)
		} else if q.ctx.Err() == nil {
			q.c.logf("magicsock: direct QUIC handshake with %v failed: %v", ap, err)
		}
	}()
}

func directQUICShapeOf(m disco.Message) **disco.QUICShape {
	switch m := m.(type) {
	case *disco.Ping:
		return &m.QUICShape
	case *disco.Pong:
		return &m.QUICShape
	default:
		return nil
	}
}

// decorateDiscoMessage adds the local offer and the most recently
// authenticated remote offer acknowledgement. The returned message remains
// protected by disco's existing NaCl box.
func (q *directQUIC) decorateDiscoMessage(peer key.NodePublic, m disco.Message) {
	if !q.fast || peer.IsZero() {
		return
	}
	dst := directQUICShapeOf(m)
	if dst == nil {
		return
	}
	fc, ok := q.fastContext(peer)
	if !ok {
		return
	}
	q.mu.Lock()
	if q.fastCtx[peer] != fc {
		q.mu.Unlock()
		return
	}
	ext := &disco.QUICShape{Epoch: fc.send.epoch, CID: fc.send.dcid}
	if fc.recv != nil {
		ext.AckEpoch = fc.recv.epoch
		ext.AckCID = fc.recv.dcid
	}
	q.mu.Unlock()
	*dst = ext
}

// handleDiscoMessage consumes a QUIC-shape extension only after magicsock has
// opened the authenticated disco box and associated it with peer. It reports
// whether a newly learned offer needs an explicit confirmation message.
func (q *directQUIC) handleDiscoMessage(peer key.NodePublic, m disco.Message) (confirm bool) {
	if !q.fast || peer.IsZero() {
		return false
	}
	src := directQUICShapeOf(m)
	if src == nil || *src == nil {
		return false
	}
	ext := *src
	fc, ok := q.fastContext(peer)
	if !ok {
		return false
	}
	var becameConfirmed bool
	q.mu.Lock()
	if q.fastCtx[peer] != fc {
		q.mu.Unlock()
		return false
	}
	if ext.Epoch != 0 && ext.CID != ([8]byte{}) &&
		(fc.recv == nil || fc.recv.epoch != ext.Epoch || fc.recv.dcid != ext.CID) {
		wireCID := directQUICFastWireCIDOf(ext.CID)
		if wireCID != (directQUICFastWireCID{}) {
			old := q.fastByCID[wireCID]
			if old == nil || old.peer == peer {
				dir := directQUICFastDirectionForOffer(fc.shared, ext.Epoch, ext.CID)
				dir.peer = peer
				if fc.prev != nil && q.fastByCID[fc.prev.wireCID()] == fc.prev {
					delete(q.fastByCID, fc.prev.wireCID())
				}
				fc.prev = fc.recv
				fc.recv = dir
				q.fastByCID[wireCID] = dir
				confirm = true
			}
		}
	}
	if ext.AckEpoch == fc.send.epoch && ext.AckCID == fc.send.dcid && !fc.sendConfirmed {
		fc.sendConfirmed = true
		fc.requireCover = false
		fc.offerAttempt = 0
		fc.nextOffer = time.Now().Add(directQUICFastRecovery)
		becameConfirmed = true
	}
	q.mu.Unlock()
	if becameConfirmed {
		q.c.logf("magicsock: accelerated QUIC appearance authenticated with %v", peer.ShortString())
	}
	return confirm
}

func (q *directQUIC) fastPeerDERP(peer key.NodePublic) (*endpoint, netip.AddrPort, key.DiscoPublic, bool) {
	q.c.mu.Lock()
	de, ok := q.c.peerMap.endpointForNodeKey(peer)
	q.c.mu.Unlock()
	if !ok {
		return nil, netip.AddrPort{}, key.DiscoPublic{}, false
	}
	epDisco := de.disco.Load()
	if epDisco == nil {
		return nil, netip.AddrPort{}, key.DiscoPublic{}, false
	}
	de.mu.Lock()
	derp := de.derpAddr
	de.mu.Unlock()
	if !derp.IsValid() {
		return nil, netip.AddrPort{}, key.DiscoPublic{}, false
	}
	return de, derp, epDisco.key(), true
}

func (q *directQUIC) sendFastOffer(peer key.NodePublic) {
	de, derp, _, ok := q.fastPeerDERP(peer)
	if !ok {
		return
	}
	de.mu.Lock()
	de.startDiscoPingLocked(epAddr{ap: derp}, mono.Now(), pingQUICShapeBootstrap, 0, nil)
	de.mu.Unlock()
}

func (q *directQUIC) maybeStartFastOffer(peer key.NodePublic) {
	fc, ok := q.fastContext(peer)
	if !ok {
		return
	}
	now := time.Now()
	q.mu.Lock()
	if q.fastCtx[peer] != fc || now.Before(fc.nextOffer) {
		q.mu.Unlock()
		return
	}
	if fc.sendConfirmed {
		// A plain authenticated recovery offer over DERP lets a restarted peer
		// relearn our CID even when it has no outbound data of its own.
		fc.nextOffer = now.Add(directQUICFastRecovery)
		q.mu.Unlock()
		go q.sendFastOffer(peer)
		return
	}
	delays := [...]time.Duration{10 * time.Second, 30 * time.Second, time.Minute}
	attempt := fc.offerAttempt
	delay := delays[min(attempt, len(delays)-1)]
	fc.offerAttempt++
	fc.nextOffer = now.Add(delay)
	q.mu.Unlock()
	if attempt > 0 {
		// A receiver rejects a colliding five-byte wire CID without
		// acknowledging it. Rotate on retry so that even the rare collision
		// (about 7.6e-6 at the 4096-context bound) converges.
		if next, ok := newDirectQUICFastDirection(fc.shared); ok {
			next.peer = peer
			q.mu.Lock()
			if q.fastCtx[peer] == fc && !fc.sendConfirmed && fc.offerAttempt == attempt+1 {
				fc.send = next
			}
			q.mu.Unlock()
		}
	}
	go q.sendFastOffer(peer)
}

func (q *directQUIC) resetFastPeer(peer key.NodePublic) {
	if !q.fast || peer.IsZero() {
		return
	}
	q.mu.Lock()
	q.removeFastContextLocked(peer)
	q.mu.Unlock()
}

func (q *directQUIC) sendFastConfirmation(peer key.NodePublic) {
	go q.sendFastOffer(peer)
}

func (q *directQUIC) fastNegotiating(fc *directQUICFastContext) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return !fc.sendConfirmed && time.Since(fc.negotiationFrom) < directQUICFastFallback
}

// deferDirectDisco starts the authenticated DERP bootstrap and reports
// whether direct discovery should remain suppressed during its bounded
// negotiation window. Old peers resume ordinary direct discovery afterwards.
func (q *directQUIC) deferDirectDisco(peer key.NodePublic) bool {
	if !q.fast {
		return false
	}
	fc, ok := q.fastContext(peer)
	if !ok {
		return false
	}
	q.maybeStartFastOffer(peer)
	return q.fastNegotiating(fc)
}

// sendFastFallbackDERP avoids exposing a raw direct packet during the bounded
// capability negotiation window. It is not a duplicate: only DERP receives
// this copy. If DERP is unavailable, the caller immediately falls back to the
// ordinary direct path.
func (q *directQUIC) sendFastFallbackDERP(peer key.NodePublic, buffs [][]byte, offset int) (attempted bool, err error) {
	_, derp, _, ok := q.fastPeerDERP(peer)
	if !ok {
		return false, nil
	}
	for _, buf := range buffs {
		sent, sendErr := q.c.sendAddr(derp, peer, buf[offset:], false, false)
		if sendErr != nil {
			// Resume the caller's ordinary direct/DERP hedge rather than
			// dropping traffic during bootstrap. A partially sent batch can
			// be duplicated, which WireGuard safely deduplicates.
			return false, nil
		}
		if !sent {
			return false, nil
		}
	}
	return true, nil
}

func (q *directQUIC) rotateFastSend(peer key.NodePublic, fc *directQUICFastContext, old *directQUICFastDirection) {
	next, ok := newDirectQUICFastDirection(fc.shared)
	if !ok {
		return
	}
	next.peer = peer
	q.mu.Lock()
	if q.fastCtx[peer] == fc && fc.send == old {
		fc.send = next
		fc.sendConfirmed = false
		fc.requireCover = true
		fc.negotiationFrom = time.Now()
		fc.nextOffer = time.Time{}
		fc.offerAttempt = 0
	}
	q.mu.Unlock()
}

// reserveFastDisco snapshots a negotiated send direction and reserves its
// packet number. Reserving before a sized Ping is marshaled lets its padding
// account for the exact outer cover-header size without a state race.
func directQUICFastSuppressDisco(requireCover, negotiating, hasDERP bool) bool {
	return requireCover || negotiating && hasDERP
}

func (q *directQUIC) reserveFastDisco(peer key.NodePublic) (reservation directQUICFastDiscoReservation, wrap, suppressRaw bool) {
	if !q.fast || peer.IsZero() {
		return reservation, false, false
	}
	fc, ok := q.fastContext(peer)
	if !ok {
		return reservation, false, false
	}
	q.mu.Lock()
	confirmed, dir := q.fastCtx[peer] == fc && fc.sendConfirmed, fc.send
	requireCover := fc.requireCover
	negotiating := !confirmed && time.Since(fc.negotiationFrom) < directQUICFastFallback
	q.mu.Unlock()
	if !confirmed || dir == nil {
		// In the all-DERP three-way exchange, one side can confirm slightly
		// before the other. Suppress its racing direct Ping/Pong instead of
		// exposing a raw disco response when that private bootstrap route is
		// usable; without DERP, ordinary compatibility resumes immediately.
		hasDERP := false
		if (requireCover || negotiating) && q.c != nil {
			_, _, _, hasDERP = q.fastPeerDERP(peer)
		}
		suppress := directQUICFastSuppressDisco(requireCover, negotiating, hasDERP)
		if suppress && hasDERP {
			q.maybeStartFastOffer(peer)
		}
		return reservation, false, suppress
	}
	seq, err := reserveDirectQUICFastPN(dir, 1)
	if err != nil {
		q.rotateFastSend(peer, fc, dir)
		q.maybeStartFastOffer(peer)
		// Do not leak one raw direct disco packet at rollover. Data and
		// subsequent discovery remain on DERP during renegotiation.
		return reservation, false, true
	}
	return directQUICFastDiscoReservation{dir: dir, seq: seq}, true, false
}

// wrapReservedDiscoPacket applies a previously reserved short-header
// appearance to a direct disco packet. The original authenticated disco
// wrapper is merely concealed; receive processing restores it and still
// performs the normal NaCl check.
func (r directQUICFastDiscoReservation) wrap(pkt []byte) []byte {
	wrapped := make([]byte, directQUICFastHeader+len(pkt))
	copy(wrapped[directQUICFastHeader:], pkt)
	wrapDirectQUICFastPayload(r.dir, r.seq, wrapped[:directQUICFastHeader], wrapped[directQUICFastHeader:])
	return wrapped
}

// sendBatch reports used=false while a QUIC connection is unavailable, which
// tells the caller to use normal direct UDP without delaying WireGuard.
func (q *directQUIC) sendBatch(ap netip.AddrPort, peer key.NodePublic, buffs [][]byte, offset int) (used, sentDERP bool, err error) {
	q.mu.Lock()
	qc := q.sessions[ap]
	q.mu.Unlock()
	if q.fast {
		fc, ok := q.fastContext(peer)
		if ok {
			q.mu.Lock()
			confirmed, dir, requireCover := fc.sendConfirmed, fc.send, fc.requireCover
			recoveryDue := confirmed && !time.Now().Before(fc.nextOffer)
			if recoveryDue {
				fc.nextOffer = time.Now().Add(directQUICFastRecovery)
			}
			q.mu.Unlock()
			if recoveryDue {
				go q.sendFastOffer(peer)
			}
			if confirmed && dir != nil && offset >= directQUICFastHeader {
				err := q.sendFastBatch(ap, dir, buffs, offset)
				if !errors.Is(err, errDirectQUICFastPNExhausted) {
					return true, false, err
				}
				q.rotateFastSend(peer, fc, dir)
				requireCover = true
			}
			q.maybeStartFastOffer(peer)
			if q.fastNegotiating(fc) {
				if attempted, err := q.sendFastFallbackDERP(peer, buffs, offset); attempted {
					return true, true, err
				}
			}
			if requireCover {
				// This peer already authenticated the feature and is rotating its
				// packet space. Never downgrade that established flow to raw UDP;
				// the endpoint's ordinary DERP hedge can still carry the batch.
				return true, false, nil
			}
		}
	}
	if qc == nil {
		if q.standard {
			q.maybeDial(ap, peer)
		}
		return false, false, nil
	}
	for _, buf := range buffs {
		if !q.sendPacket(qc, buf, offset) {
			qc.CloseWithError(2, "datagram send failed")
			return false, false, nil
		}
	}
	return true, false, nil
}

var errDirectQUICFastPNExhausted = errors.New("fast QUIC packet number exhausted")

func reserveDirectQUICFastPN(dir *directQUICFastDirection, count int) (uint64, error) {
	if count <= 0 {
		return 0, nil
	}
	n := uint64(count)
	for {
		old := dir.seq.Load()
		if old > directQUICFastPNLimit-directQUICFastPNReserve-n {
			return 0, errDirectQUICFastPNExhausted
		}
		if dir.seq.CompareAndSwap(old, old+n) {
			return old + 1, nil
		}
	}
}

func wrapDirectQUICFastPayload(dir *directQUICFastDirection, seq uint64, header, payload []byte) {
	pn := uint16(seq)
	isDisco := disco.LooksLikeDiscoWrapper(payload)
	isHandshake := directQUICFastIsHandshake(payload)
	scratch := directQUICFastScratchPool.Get().(*directQUICFastScratch)
	if isHandshake {
		directQUICFastXORMAC2(dir.mac2, payload, scratch)
	}
	directQUICFastXORBlock(dir.data, payload, 0, scratch)
	if isDisco {
		directQUICFastXORBlock(dir.data, payload, 1, scratch)
		directQUICFastXORBlock(dir.data, payload, 2, scratch)
	}
	mask := directQUICFastMask(dir.header, payload, scratch)
	directQUICFastScratchPool.Put(scratch)
	header[0] = 0x41 ^ (mask[0] & 0x1f) // short header, fixed bit, nominal 2-byte PN
	copy(header[1:6], dir.dcid[:5])
	binary.BigEndian.PutUint16(header[6:8], pn)
	for i := range 2 {
		header[6+i] ^= mask[1+i]
	}
}

func (q *directQUIC) sendFastBatch(ap netip.AddrPort, dir *directQUICFastDirection, buffs [][]byte, offset int) error {
	first, err := reserveDirectQUICFastPN(dir, len(buffs))
	if err != nil {
		return err
	}
	var originalHeaders [conn.IdealBatchSize][16]byte
	var handshake [conn.IdealBatchSize]bool
	for i, buf := range buffs {
		seq := first + uint64(i)
		payload := buf[offset:]
		handshake[i] = directQUICFastIsHandshake(payload)
		copy(originalHeaders[i][:], payload)
		header := buf[offset-directQUICFastHeader : offset]
		wrapDirectQUICFastPayload(dir, seq, header, payload)
	}
	// endpoint.send may also use these caller-owned buffers for DERP during a
	// path race. Restore the WireGuard payload after the synchronous UDP write;
	// only the reserved prefix remains scratch space.
	defer func() {
		var scratch *directQUICFastScratch
		for i, buf := range buffs {
			if handshake[i] {
				if scratch == nil {
					scratch = directQUICFastScratchPool.Get().(*directQUICFastScratch)
				}
				directQUICFastXORMAC2(dir.mac2, buf[offset:], scratch)
			}
			copy(buf[offset:], originalHeaders[i][:])
		}
		if scratch != nil {
			directQUICFastScratchPool.Put(scratch)
		}
	}()
	ruc := &q.c.pconn4
	if ap.Addr().Is6() {
		ruc = &q.c.pconn6
	}
	if err := ruc.WriteRawBatchTo(buffs, ap, offset-directQUICFastHeader); err != nil {
		return err
	}
	q.fastSent.Add(uint64(len(buffs)))
	return nil
}

// unwrapFastPacket recognizes the negotiated accelerated data format and
// restores the original WireGuard packet in b. The QUIC-like short header is
// header-protected, and its payload remains authenticated by WireGuard.
func (q *directQUIC) unwrapFastPacket(b []byte, ap netip.AddrPort) (int, bool) {
	if !q.fast || len(b) < directQUICFastHeader+32 || b[0]&0xc0 != 0x40 {
		return 0, false
	}
	var dcid directQUICFastWireCID
	copy(dcid[:], b[1:6])
	q.mu.Lock()
	dir := q.fastByCID[dcid]
	q.mu.Unlock()
	if dir == nil || subtle.ConstantTimeCompare(dcid[:], dir.dcid[:5]) != 1 {
		return 0, false
	}
	payload := b[directQUICFastHeader:]
	scratch := directQUICFastScratchPool.Get().(*directQUICFastScratch)
	mask := directQUICFastMask(dir.header, payload, scratch)
	if b[0]^(mask[0]&0x1f) != 0x41 {
		directQUICFastScratchPool.Put(scratch)
		return 0, false
	}
	var pn [2]byte
	copy(pn[:], b[6:8])
	for i := range pn {
		pn[i] ^= mask[1+i]
	}
	_ = binary.BigEndian.Uint16(pn[:]) // QUIC receivers reconstruct the full PN.
	directQUICFastXORBlock(dir.data, payload, 0, scratch)
	whitenedBlocks := 1
	if disco.LooksLikeDiscoWrapper(payload) {
		directQUICFastXORBlock(dir.data, payload, 1, scratch)
		directQUICFastXORBlock(dir.data, payload, 2, scratch)
		whitenedBlocks = 3
	}
	isHandshake := directQUICFastIsHandshake(payload)
	if isHandshake {
		directQUICFastXORMAC2(dir.mac2, payload, scratch)
	}
	directQUICFastScratchPool.Put(scratch)
	isWG := len(payload) >= 4 && payload[0] >= 1 && payload[0] <= 4 && payload[1] == 0 && payload[2] == 0 && payload[3] == 0
	if !isWG && !disco.LooksLikeDiscoWrapper(payload) {
		scratch = directQUICFastScratchPool.Get().(*directQUICFastScratch)
		if isHandshake {
			// Recreate the on-wire tail before block0, whose sample depends
			// on that concealed tail.
			directQUICFastXORMAC2(dir.mac2, payload, scratch)
		}
		for blockIndex := range whitenedBlocks {
			directQUICFastXORBlock(dir.data, payload, blockIndex, scratch)
		}
		directQUICFastScratchPool.Put(scratch)
		return 0, false
	}
	n := copy(b, payload)
	q.fastRecv.Add(1)
	_ = ap // The authenticated inner protocol, not the source address, owns state.
	return n, true
}

func (q *directQUIC) sendPacket(qc *quic.Conn, buf []byte, offset int) bool {
	id := q.nextID.Add(1)
	pkt := buf[offset:]
	var whole []byte
	if offset >= directQUICPacketHeader {
		copy(buf[offset-directQUICPacketHeader:offset], directQUICPacketMagic[:])
		whole = buf[offset-directQUICPacketHeader:]
	} else {
		whole = make([]byte, directQUICPacketHeader+len(pkt))
		copy(whole[:4], directQUICPacketMagic[:])
		copy(whole[directQUICPacketHeader:], pkt)
	}
	if err := qc.SendDatagram(whole); err == nil {
		q.sent.Add(1)
		return true
	} else {
		var tooLarge *quic.DatagramTooLargeError
		if !errors.As(err, &tooLarge) || tooLarge.MaxDatagramPayloadSize <= directQUICFragmentHeader {
			return false
		}
		maxPayload := int(tooLarge.MaxDatagramPayloadSize) - directQUICFragmentHeader
		count := (len(pkt) + maxPayload - 1) / maxPayload
		if count > directQUICMaxFragments {
			return false
		}
		for index := range count {
			start := index * maxPayload
			end := min(start+maxPayload, len(pkt))
			frag := make([]byte, directQUICFragmentHeader+end-start)
			copy(frag[:4], directQUICMagic[:])
			binary.BigEndian.PutUint32(frag[4:8], id)
			binary.BigEndian.PutUint16(frag[8:10], uint16(index))
			binary.BigEndian.PutUint16(frag[10:12], uint16(count))
			copy(frag[directQUICFragmentHeader:], pkt[start:end])
			if err := qc.SendDatagram(frag); err != nil {
				return false
			}
		}
		q.sent.Add(1)
		return true
	}
}

func (q *directQUIC) receiveWireGuard() conn.ReceiveFunc {
	if !q.standard {
		return nil
	}
	q.mu.Lock()
	bindDone := q.bindDone
	q.mu.Unlock()
	return q.receiveFromChannel(q.recv, bindDone)
}

func (q *directQUIC) receiveFromChannel(wrapped <-chan directQUICReceived, bindDone <-chan struct{}) conn.ReceiveFunc {
	return func(buffs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		var cache epAddrEndpointCache
		out := 0
		for out < len(buffs) {
			var b []byte
			var ap netip.AddrPort
			if out == 0 {
				select {
				case p := <-wrapped:
					b, ap = p.b, p.addr
				case <-q.ctx.Done():
					return 0, net.ErrClosed
				case <-bindDone:
					return 0, net.ErrClosed
				}
			} else {
				select {
				case p := <-wrapped:
					b, ap = p.b, p.addr
				default:
					return out, nil
				}
			}
			n := copy(buffs[out], b)
			ep, size, _, ok := q.c.receiveIP(buffs[out][:n], ap, &cache)
			if !ok {
				continue
			}
			eps[out], sizes[out] = ep, size
			out++
		}
		return out, nil
	}
}

func (q *directQUIC) openBind() {
	q.mu.Lock()
	select {
	case <-q.bindDone:
		q.bindDone = make(chan struct{})
	default:
	}
	q.mu.Unlock()
}

func (q *directQUIC) closeBind() {
	q.mu.Lock()
	select {
	case <-q.bindDone:
	default:
		close(q.bindDone)
	}
	q.mu.Unlock()
}

// handlePacket diverts packets that can be QUIC into the quic-go receive
// loop. WireGuard messages start with a little-endian type in [1,4], while
// STUN and Geneve also have the fixed bit clear. Disco needs an explicit
// exclusion because its leading 'T' has the QUIC fixed bit set.
func (q *directQUIC) handlePacket(ruc *RebindingUDPConn, b []byte, ap netip.AddrPort) bool {
	if !q.standard {
		return false
	}
	if len(b) == 0 || b[0]&0x40 == 0 ||
		(len(b) >= len(disco.Magic) && string(b[:len(disco.Magic)]) == disco.Magic) {
		return false
	}
	if len(b) > directQUICMaxOuterPacket {
		return true
	}
	f := &q.v4
	if ruc == &q.c.pconn6 {
		f = &q.v6
	}
	pkt := f.pc.clonePacket(b, ap)
	select {
	case f.pc.inbound <- pkt:
	case <-q.ctx.Done():
		f.pc.putPacket(pkt)
	}
	return true
}

func (q *directQUIC) close() {
	if q == nil {
		return
	}
	q.cancel()
	q.closeBind()
	if q.v4.listener != nil {
		q.v4.listener.Close()
	}
	if q.v6.listener != nil {
		q.v6.listener.Close()
	}
	if q.v4.transport != nil {
		q.v4.transport.Close()
	}
	if q.v6.transport != nil {
		q.v6.transport.Close()
	}
}
