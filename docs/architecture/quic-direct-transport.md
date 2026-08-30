# Optional QUIC transport for direct paths

## Modes

There are two off-by-default direct-path experiments. DERP, peer relay, and the
existing direct UDP transport remain available as fallbacks in both. Layer-2
Ethernet encapsulation remains above WireGuard and is independent of this
choice.

- `TS_EXPERIMENTAL_DIRECT_QUIC=true` carries WireGuard packets in real QUIC v1
  RFC 9221 DATAGRAM frames with a TLS 1.3 handshake. It is standards-conforming
  but substantially slower because it adds a second encryption layer.
- `TS_EXPERIMENTAL_DIRECT_QUIC_FAST=true` uses a QUIC short-header-shaped
  envelope around the existing WireGuard ciphertext. It is intended for the
  request that traffic merely look like QUIC while retaining normal Tailscale
  speed. It is not a standards-compliant QUIC data stream and a protocol-aware
  active validator can distinguish it.

If both variables are set, the accelerated appearance mode takes precedence.

## Data-path boundary

The integration point is `wgengine/magicsock`, between WireGuard's `conn.Bind`
implementation and the physical UDP sockets:

1. `endpoint.send` selects a trusted direct address or a DERP address.
2. For a direct address with an established QUIC session, pass each WireGuard
   packet to the session as a QUIC DATAGRAM.
3. Otherwise, retain `sendUDPBatch` unchanged.
4. On receive, demultiplex QUIC packets before `receiveIP`; completed QUIC
   DATAGRAM payloads re-enter `receiveIP` as ordinary WireGuard packets with the
   authenticated peer endpoint.

The socket demultiplexer must also continue to serve STUN, disco, Geneve, and
plain WireGuard packets. DERP and peer-relay addresses must never select QUIC.

## Standards-mode negotiation and authentication

- Add a versioned QUIC-transport capability to encrypted disco messages. Do
  not infer support from a port being reachable.
- Pick the QUIC client deterministically by comparing node public keys, which
  avoids two simultaneous long-lived connections.
- Use a dedicated ALPN such as `tailscale-wg-dgram/1` and bind the TLS session
  to the expected Tailscale node identity. Inner WireGuard authentication is
  still mandatory; QUIC does not replace it.
- Continue sending plain WireGuard while QUIC is negotiating. Switch only
  after both peers confirm the session, and immediately fall back on timeout,
  socket rebind, path failure, or capability withdrawal.

## Datagram sizing

QUIC DATAGRAM frames are limited by the QUIC path's maximum datagram size. A
WireGuard transport packet may be larger, so the transport needs a small
versioned fragmentation envelope containing packet ID, fragment offset, and
total length. Reassembly must be bounded by peer, bytes, packet count, and age.
Loss remains unreliable: an incomplete packet expires rather than being
retransmitted, preserving WireGuard-over-UDP semantics.

## Rollout

Start with an experimental off-by-default preference. Record per-peer state and
metrics for negotiation success, fallback reason, handshake duration, QUIC
datagram loss, and reassembly expiry. A safe rollout order is loopback tests,
two Linux peers on a LAN, NAT traversal, network rebind/roaming, and then DERP
fallback verification. Each phase should use focused tests rather than the
repository-wide suite.

## Standards QUIC implementation

Set `TS_EXPERIMENTAL_DIRECT_QUIC=true` on both peers before starting
`tailscaled`. The implementation uses quic-go QUIC v1, TLS 1.3, the
`tailscale-wg-dgram/1` ALPN, and RFC 9221 DATAGRAM frames. It shares
magicsock's rebinding UDP sockets, so the normal endpoint mapping remains in
use. STUN, disco, Geneve, and ordinary WireGuard packets retain magicsock's
normal batched receive path. Direct traffic uses plain WireGuard UDP until a
QUIC session is ready, and DERP is unchanged.

The current experiment is deliberately not a rollout-ready negotiation or
identity design. Support is detected opportunistically, the TLS certificate
is ephemeral and not yet bound to the node key, and authentication of carried
packets still comes from inner WireGuard. Both capability advertisement in
disco and TLS-to-node-key binding remain required before enabling this outside
controlled tests.

The initial QUIC packet size is 1400 bytes so the default Tailscale MTU fits in
one DATAGRAM on ordinary 1500-byte paths. If that size cannot traverse a path,
the short handshake timeout leaves the existing direct UDP path in service.
Larger WireGuard packets use a bounded fragmentation envelope.

The two-container measurements in `tstest/l2quic/results.md` show that this
real, double-encrypted QUIC implementation does **not** yet meet the throughput
or memory acceptance targets. It remains off by default for that reason.

## Accelerated appearance implementation

Set `TS_EXPERIMENTAL_DIRECT_QUIC_FAST=true` on both peers. Each direction first
creates a random eight-byte connection ID and 64-bit epoch. A fixed 40-byte
extension on encrypted disco Ping/Pong messages carries that offer and an
acknowledgement of the last authenticated peer offer. Old clients parse the
Ping tail as padding and ignore the Pong tail.

Negotiation starts with a Ping over DERP, before public direct probing when a
DERP route is available. An offer is installed only from a Ping whose DERP
source node and disco key agree with the netmap. A Pong changes state only
after its transaction ID matches a sent Ping; a UDP Pong additionally has to
match a currently validated endpoint. The acknowledgement must exactly match
the local epoch and full eight-byte CID before that send direction is enabled.
There is no unauthenticated wire probe and no simultaneous raw and shaped copy.
During the initial five-second negotiation window WireGuard data uses DERP. If
DERP is unavailable, or the peer is old or unknown after that bound, normal raw
direct discovery and WireGuard resume immediately. If one side receives its
acknowledgement just before the peer receives the final DERP confirmation, the
racing direct Ping/Pong is suppressed instead of being sent raw.

The on-wire envelope uses all eight bytes of wireguard-go's existing headroom,
so it retains the zero-copy batched/GSO send path:

- one QUIC short-header-form/fixed-bit byte;
- the first five bytes of the negotiated per-direction CID; and
- a header-protected, two-byte truncated packet number (a valid QUIC encoding).

Receive CID-prefix collisions are rejected, and an unacknowledged sender
generates a new full CID on its next offer retry. At the 4096-context hard
bound, the birthday probability for a random 40-bit wire CID is about
`7.6e-6`. A 62-bit local sequence obeys QUIC's packet-number limit; the short
header only shows the normal truncated low 16 bits. Rollover suppresses the
racing direct disco packet and renegotiates over DERP rather than exposing it
raw.

Three domain-separated AES-256 keys are derived for every direction from the existing
node-key X25519 secret, epoch, full CID, and distinct labels. One AES key
whitens the structured first 16 bytes of a WireGuard packet; direct disco also
whitens blocks one and two with distinct input domains so no stable sender-key
tail remains visible. A control-only key whitens the commonly all-zero final
MAC2 block of WireGuard initiation/response packets from their unchanged MAC1
block. The remaining key produces short-header protection. Data and header
masks use an unchanged per-packet sample made from the on-wire final block,
XORed with the preceding block when present. Ordinary transport data still
pays for only the first-block and header AES operations; only rare handshake
and direct-disco packets pay for additional blocks. WireGuard ciphertext is not re-encrypted. The
sender restores caller-owned WireGuard bytes after the synchronous UDP batch
write, preserving ordinary DERP hedging and retries. This cover layer is not a
security boundary: WireGuard and encrypted disco continue to provide all
authentication and encryption.

State is per peer and per direction. A node-private-key or peer disco-key
change removes its CID maps. One previous receive CID is retained across a
single normal rotation, packet-number exhaustion rotates before wraparound,
and a plain authenticated DERP recovery offer becomes due every 30 seconds and
is emitted with subsequent traffic/discovery so a restarted peer can relearn state. Roaming still goes through magicsock endpoint
validation; knowing a CID never authorizes a new source address. Sized disco
MTU probes account for both the optional 40-byte extension and the eight-byte
cover header, so their final UDP payload remains the requested size.

This mode does not create TLS or a QUIC state machine. A passive classifier sees
plausible QUIC-v1 short-header bits, a stable connection-scoped CID, protected
truncated packet numbers, and ciphertext-like payload, without the former raw
duplicate oracle. It can still use packet lengths, WireGuard-like timing, lack
of QUIC ACK/flow-control behavior, Tailscale STUN/DERP context, and any bounded
raw fallback as statistical signals. An active QUIC validator will distinguish
the transport: it has no QUIC Initial/TLS handshake, valid QUIC frames,
connection migration protocol, Version Negotiation, Retry, or stateless-reset
semantics. The goal is shallow passive-DPI plausibility and near-native WAN
speed, not impersonation of a conforming QUIC endpoint.

The focused AES envelope microbenchmark on an Intel i7-10700 processes a
1280-byte payload in about 73 ns (about 17.6 GB/s) with zero allocations. This
is only the cover primitive; the real-WAN acceptance gate remains direct-path
throughput and total daemon CPU no greater than 110% of the raw L2 baseline.
