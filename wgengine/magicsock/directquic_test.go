// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

package magicsock

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
	"time"

	"go4.org/mem"
	"tailscale.com/disco"
	"tailscale.com/envknob"
	"tailscale.com/net/netaddr"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

func TestDirectQUICFastWireRoundTrip(t *testing.T) {
	var shared [32]byte
	shared[0] = 1
	dcid := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	dir := directQUICFastDirectionForOffer(shared, 1, dcid)
	payload := make([]byte, 96)
	payload[0] = 4 // WireGuard transport data type.
	for i := 4; i < len(payload); i++ {
		payload[i] = byte(i*17 + 3)
	}
	want := bytes.Clone(payload)
	pkt := make([]byte, directQUICFastHeader+len(payload))
	copy(pkt[directQUICFastHeader:], payload)
	// A zero truncated PN is valid after the first 65,536 packets.
	wrapDirectQUICFastPayload(dir, 0x10000, pkt[:directQUICFastHeader], pkt[directQUICFastHeader:])
	if pkt[0]&0xc0 != 0x40 {
		t.Fatalf("not a QUIC short-header form: first byte = %#x", pkt[0])
	}
	q := &directQUIC{
		fast:      true,
		fastByCID: map[directQUICFastWireCID]*directQUICFastDirection{dir.wireCID(): dir},
	}
	n, ok := q.unwrapFastPacket(pkt, netip.AddrPort{})
	if !ok {
		t.Fatal("wrapped packet was not recognized")
	}
	if got := pkt[:n]; !bytes.Equal(got, want) {
		t.Fatalf("round trip mismatch\n got: %x\nwant: %x", got, want)
	}
}

func TestDirectQUICFastInvalidPacketUnchanged(t *testing.T) {
	dir := directQUICFastDirectionForOffer([32]byte{1}, 1, [8]byte{1, 2, 3, 4, 5})
	pkt := make([]byte, directQUICFastHeader+64)
	for i := directQUICFastHeader; i < len(pkt); i++ {
		pkt[i] = byte(i*29 + 7)
	}
	pkt[directQUICFastHeader] = 0xff // neither WireGuard nor disco
	wrapDirectQUICFastPayload(dir, 1, pkt[:directQUICFastHeader], pkt[directQUICFastHeader:])
	want := bytes.Clone(pkt)
	q := &directQUIC{
		fast:      true,
		fastByCID: map[directQUICFastWireCID]*directQUICFastDirection{dir.wireCID(): dir},
	}
	if n, ok := q.unwrapFastPacket(pkt, netip.AddrPort{}); ok || n != 0 {
		t.Fatalf("invalid packet accepted: n=%d ok=%v", n, ok)
	}
	if !bytes.Equal(pkt, want) {
		t.Fatal("rejected packet buffer was mutated")
	}
}

func TestDirectQUICFastPacketNumberLimit(t *testing.T) {
	dir := directQUICFastDirectionForOffer([32]byte{1}, 1, [8]byte{1})
	dir.seq.Store(directQUICFastPNLimit - directQUICFastPNReserve)
	if _, err := reserveDirectQUICFastPN(dir, 1); !errors.Is(err, errDirectQUICFastPNExhausted) {
		t.Fatalf("reserve at limit: got %v, want %v", err, errDirectQUICFastPNExhausted)
	}
}

func TestDirectQUICFastIdentityRotation(t *testing.T) {
	q := &directQUIC{
		fast:      true,
		fastCtx:   make(map[key.NodePublic]*directQUICFastContext),
		fastByCID: make(map[directQUICFastWireCID]*directQUICFastDirection),
	}
	peer := key.NewNode().Public()
	var zero key.NodePrivate
	q.setPrivateKey(zero)
	if _, ok := q.fastContext(peer); ok {
		t.Fatal("zero private key created a fast context")
	}

	private := key.NewNode()
	q.setPrivateKey(private)
	id1 := q.identity.Load()
	if id1 == nil || !id1.private.Equal(private) || id1.public != private.Public() {
		t.Fatal("private/public identity was not published coherently")
	}
	fc1, ok := q.fastContext(peer)
	if !ok {
		t.Fatal("failed to create fast context")
	}

	// Even reinstalling the same key is a new explicit generation. It clears
	// the old negotiation state and cannot resurrect a context computed before
	// the reset.
	q.setPrivateKey(private)
	if id2 := q.identity.Load(); id2 == id1 {
		t.Fatal("same-key reset reused the old identity generation")
	}
	q.mu.Lock()
	_, oldStillPresent := q.fastCtx[peer]
	q.mu.Unlock()
	if oldStillPresent {
		t.Fatal("key reset retained old fast context")
	}
	fc2, ok := q.fastContext(peer)
	if !ok || fc2 == fc1 {
		t.Fatal("key reset did not create a fresh fast context")
	}
}

func TestDirectQUICFastDiscoReservation(t *testing.T) {
	q := &directQUIC{
		fast:      true,
		fastCtx:   make(map[key.NodePublic]*directQUICFastContext),
		fastByCID: make(map[directQUICFastWireCID]*directQUICFastDirection),
	}
	q.setPrivateKey(key.NewNode())
	peer := key.NewNode().Public()
	fc, ok := q.fastContext(peer)
	if !ok {
		t.Fatal("failed to create fast context")
	}

	// Without DERP there is no private bootstrap path, so compatibility must
	// fall back to raw direct discovery immediately.
	if _, wrap, suppress := q.reserveFastDisco(peer); wrap || suppress {
		t.Fatalf("no-DERP reservation = (wrap=%v suppress=%v), want (false, false)", wrap, suppress)
	}
	// With DERP, one side can receive the peer's acknowledgement before the
	// peer receives its confirmation. A direct Pong in that window is
	// suppressed, never emitted raw.
	if !directQUICFastSuppressDisco(false, true, true) {
		t.Fatal("asymmetric DERP confirmation did not suppress direct disco")
	}

	q.mu.Lock()
	fc.sendConfirmed = true
	q.mu.Unlock()
	if _, wrap, suppress := q.reserveFastDisco(peer); !wrap || suppress {
		t.Fatalf("confirmed reservation = (wrap=%v suppress=%v), want (true, false)", wrap, suppress)
	}

	q.mu.Lock()
	fc.sendConfirmed = false
	fc.negotiationFrom = time.Now().Add(-directQUICFastFallback - time.Second)
	q.mu.Unlock()
	if _, wrap, suppress := q.reserveFastDisco(peer); wrap || suppress {
		t.Fatalf("compatibility fallback = (wrap=%v suppress=%v), want (false, false)", wrap, suppress)
	}

	q.mu.Lock()
	fc.requireCover = true
	q.mu.Unlock()
	if _, wrap, suppress := q.reserveFastDisco(peer); wrap || !suppress {
		t.Fatalf("established rotation = (wrap=%v suppress=%v), want (false, true)", wrap, suppress)
	}
}

func TestDirectQUICFastWhiteningVaries(t *testing.T) {
	dir := directQUICFastDirectionForOffer([32]byte{1}, 1, [8]byte{1, 2, 3, 4, 5})
	tests := []struct {
		name string
		size int
		init func([]byte, byte)
	}{
		{
			name: "disco",
			size: 128,
			init: func(p []byte, variant byte) {
				copy(p, disco.Magic)
				for i := len(disco.Magic); i < len(disco.Magic)+32; i++ {
					p[i] = 0xa5 // stable sender DiscoPublic
				}
				p[len(p)-1] = variant // per-message NaCl ciphertext/tag
			},
		},
		{
			name: "cookie-less-wireguard-initiation",
			size: 148,
			init: func(p []byte, variant byte) {
				p[0] = 1
				p[len(p)-32] = variant // MAC1 varies; final MAC2 remains zero.
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var packets [2][]byte
			for i := range packets {
				packets[i] = make([]byte, directQUICFastHeader+tt.size)
				payload := packets[i][directQUICFastHeader:]
				tt.init(payload, byte(i+1))
				wrapDirectQUICFastPayload(dir, 7, packets[i][:directQUICFastHeader], payload)
			}
			compareLen := directQUICFastHeader + 16
			if tt.name == "disco" {
				compareLen = directQUICFastHeader + 48
				stableKey := bytes.Repeat([]byte{0xa5}, 22)
				for _, packet := range packets {
					if bytes.Equal(packet[directQUICFastHeader+16:directQUICFastHeader+38], stableKey) {
						t.Fatal("sender DiscoPublic tail remained visible")
					}
				}
			}
			if bytes.Equal(packets[0][:compareLen], packets[1][:compareLen]) {
				t.Fatal("distinct packets produced the same cover and whitened inner header")
			}
		})
	}
}

func TestDirectQUICFastHandshakeMAC2(t *testing.T) {
	dir := directQUICFastDirectionForOffer([32]byte{1}, 1, [8]byte{1, 2, 3, 4, 5})
	q := &directQUIC{
		fast:      true,
		fastByCID: map[directQUICFastWireCID]*directQUICFastDirection{dir.wireCID(): dir},
	}
	for _, tt := range []struct {
		name     string
		typeByte byte
		size     int
	}{
		{"initiation", 1, 148},
		{"response", 2, 92},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var wire [2][]byte
			for variant := range wire {
				want := make([]byte, tt.size)
				want[0] = tt.typeByte
				for i := tt.size - 32; i < tt.size-16; i++ {
					want[i] = byte(i + variant + 1) // per-handshake MAC1
				}
				// The final cookie-less MAC2 block intentionally remains zero.
				pkt := make([]byte, directQUICFastHeader+len(want))
				copy(pkt[directQUICFastHeader:], want)
				wrapDirectQUICFastPayload(dir, uint64(variant+1), pkt[:directQUICFastHeader], pkt[directQUICFastHeader:])
				if bytes.Equal(pkt[len(pkt)-16:], make([]byte, 16)) {
					t.Fatal("cookie-less MAC2 remained visible as zeros")
				}
				wire[variant] = bytes.Clone(pkt)
				n, ok := q.unwrapFastPacket(pkt, netip.AddrPort{})
				if !ok || n != len(want) || !bytes.Equal(pkt[:n], want) {
					t.Fatal("handshake cover round trip failed")
				}
			}
			if bytes.Equal(wire[0], wire[1]) {
				t.Fatal("distinct handshakes produced identical cover packets")
			}
		})
	}
}

func TestDirectQUICFastDiscoPingSize(t *testing.T) {
	test := func(target, cover int) {
		t.Helper()
		ping := &disco.Ping{
			NodeKey:   key.NodePublicFromRaw32(mem.B([]byte{31: 1})),
			QUICShape: &disco.QUICShape{Epoch: 1, CID: [8]byte{1}},
		}
		setDiscoPingSize(ping, target, cover)
		wrapperOverhead := discoPingSize - disco.MessageHeaderLen - disco.PingLen
		raw := make([]byte, wrapperOverhead+len(ping.AppendMarshal(nil)))
		copy(raw, disco.Magic)
		final := raw
		if cover != 0 {
			dir := directQUICFastDirectionForOffer([32]byte{1}, 1, [8]byte{1, 2, 3, 4, 5})
			final = (directQUICFastDiscoReservation{dir: dir, seq: 1}).wrap(raw)
		}
		got := len(final)
		if got != target {
			t.Fatalf("target=%d cover=%d: serialized UDP payload=%d", target, cover, got)
		}
	}
	test(1280, directQUICFastHeader)
	// Too little room for the extension must suppress it without changing the
	// exact PMTU probe size; sendDiscoMessageSized must not add it again.
	test(discoPingSize+20, directQUICFastHeader)
}

func BenchmarkDirectQUICFastPayload(b *testing.B) {
	dir := directQUICFastDirectionForOffer([32]byte{1}, 1, [8]byte{1, 2, 3, 4, 5})
	pkt := make([]byte, directQUICFastHeader+1280)
	payload := pkt[directQUICFastHeader:]
	payload[0] = 4
	for i := 16; i < len(payload); i++ {
		payload[i] = byte(i)
	}
	var original [16]byte
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		copy(original[:], payload)
		wrapDirectQUICFastPayload(dir, uint64(i+1), pkt[:directQUICFastHeader], payload)
		copy(payload, original[:])
	}
}

func BenchmarkDirectQUICFastContext(b *testing.B) {
	q := &directQUIC{
		fast:      true,
		fastCtx:   make(map[key.NodePublic]*directQUICFastContext),
		fastByCID: make(map[directQUICFastWireCID]*directQUICFastDirection),
	}
	q.setPrivateKey(key.NewNode())
	peer := key.NewNode().Public()
	if _, ok := q.fastContext(peer); !ok {
		b.Fatal("failed to create fast context")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, ok := q.fastContext(peer); !ok {
			b.Fatal("failed to load fast context")
		}
	}
}

func TestDirectQUICDatagrams(t *testing.T) {
	testDirectQUIC(t, false)
}

func TestDirectQUICFast(t *testing.T) {
	testDirectQUIC(t, true)
}

func testDirectQUIC(t *testing.T, fast bool) {
	if fast {
		envknob.SetenvForTest(t, "TS_EXPERIMENTAL_DIRECT_QUIC_FAST", "true")
	} else {
		envknob.SetenvForTest(t, "TS_EXPERIMENTAL_DIRECT_QUIC", "true")
	}

	derpMap, closeDERP := runDERPAndStun(t, t.Logf, localhostListener{}, netaddr.IPv4(127, 0, 0, 1))
	defer closeDERP()

	m1 := newMagicStack(t, logger.WithPrefix(t.Logf, "q1: "), localhostListener{}, derpMap)
	defer m1.Close()
	m2 := newMagicStack(t, logger.WithPrefix(t.Logf, "q2: "), localhostListener{}, derpMap)
	defer m2.Close()
	defer meshStacks(t.Logf, nil, m1, m2)()

	stop12 := newPinger(t, t.Logf, m1, m2)
	defer stop12()
	stop21 := newPinger(t, t.Logf, m2, m1)
	defer stop21()

	mustDirect(t, t.Logf, m1, m2)
	mustDirect(t, t.Logf, m2, m1)

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		q1, q2 := m1.conn.directQUIC, m2.conn.directQUIC
		if fast && q1.fastSent.Load()+q2.fastSent.Load() > 0 && q1.fastRecv.Load()+q2.fastRecv.Load() > 0 {
			return
		}
		if !fast && q1.sent.Load()+q2.sent.Load() > 0 && q1.received.Load()+q2.received.Load() > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("direct connection did not carry traffic in fast=%v mode (sent=%d recv=%d)", fast,
		m1.conn.directQUIC.fastSent.Load()+m2.conn.directQUIC.fastSent.Load(),
		m1.conn.directQUIC.fastRecv.Load()+m2.conn.directQUIC.fastRecv.Load())
}
