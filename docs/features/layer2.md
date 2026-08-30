# Experimental Layer-2 mode

On Linux, `tailscaled --tun=tap:TAPNAME[:BRIDGENAME]` creates a TAP interface
instead of the normal Layer-3 TUN interface. On macOS, the non-sandboxed root
daemon accepts `--tun=tap:fethN` for `feth100` through `feth4999` and creates an
ownership-fingerprinted feth pair. The host-facing member is named by the flag;
its private peer is used for batched BPF reads and AF_NDRV writes. Ethernet frames are
encapsulated in UDP packets *inside* WireGuard. The existing Tailscale data path
therefore continues to provide peer authentication, direct connections, and
DERP fallback.

Layer-2 mode maintains a five-minute MAC forwarding table. Known unicast frames
are sent to the peer that most recently advertised the source MAC. Broadcast,
multicast, and unknown unicast frames are replicated to explicitly configured
Layer-2 peers. VLAN tags and non-IP EtherTypes are retained because the
complete Ethernet frame is transported.

Every participating daemon must set `TS_EXPERIMENTAL_L2_PEERS` to a
comma-separated allowlist of the segment members' Tailscale IPv4 or IPv6
address literals. It is simplest to use the same complete list on every member;
the local address is ignored because it is not a peer. An empty value, malformed
entry, prefix, hostname, or non-Tailscale address makes the entire allowlist
empty, disabling Layer-2 peer traffic rather than widening membership.

This mode is experimental and currently has these constraints:

- Each allowlist defines one broadcast domain, but there is no authenticated
  network/segment ID in the Layer-2 envelope. Use a dedicated tailnet or tags
  and ACLs that permit UDP port 41642 only between intended members.
- Flooding is replicated at the sender and has no multicast subscription
  optimization yet.
- Encapsulated frames are not fragmented by the Layer-2 protocol. Path-MTU
  handling is a required follow-up before using jumbo frames or large bridged
  networks.
- macOS feth mode requires root and the open-source, non-sandboxed daemon. It
  does not work inside the App Store or Network Extension client. The daemon
  refuses to replace an existing feth and removes interfaces only while their
  index and hardware address still match the pair it recorded. Because another
  root process can always race interface names, cleanup prefers leaking an
  unverified interface over deleting it.
- macOS bridge attachment is not implemented. Assign an address directly to
  the host-facing feth for an endpoint experiment.
- For the real-WAN experiment, use exactly two allowlisted members and an
  isolated host-facing feth on each endpoint. Layer-2 membership grants full
  bridge-domain trust; never attach the experimental feth to a production LAN.

The optional direct transports are separate layers below WireGuard. Real QUIC
DATAGRAM is selected with `TS_EXPERIMENTAL_DIRECT_QUIC=true`; accelerated
QUIC-shaped framing is selected with `TS_EXPERIMENTAL_DIRECT_QUIC_FAST=true`.
Plain direct WireGuard UDP and DERP remain fallbacks without changing the
Ethernet encapsulation format. See `docs/architecture/quic-direct-transport.md`.

Outer TSL2 envelopes are evaluated against ACLs without generic UDP reverse
flow state. Sending one frame therefore does not implicitly authorize all
reverse-direction Ethernet traffic on the shared UDP tuple.

The Linux TAP uses virtio-net headers. Sender-side TCP GSO is split into
ordinary Ethernet frames before TSL2 encapsulation, while received TCPv4
frames are validated and coalesced back into GSO writes in 128-frame batches.
Non-candidates, VLAN traffic, and non-IP EtherTypes retain a byte-identical
fallback path. In-place encapsulation and batch-scoped MAC learning keep the
steady one-peer path allocation-light.

The macOS feth endpoint uses a 1230-byte MTU. Its 128 KiB BPF buffer can supply
roughly 100 maximum-sized records per read to the same vector path (and up to
the 128-frame batch cap for smaller records); received overlay frames are
injected through AF_NDRV. It does not depend on a kernel extension, vmnet, or
a privileged sidecar process.

The focused two-container benchmark reaches about 6.8 Gbit/s, or 90.3% of its
normal direct Tailscale reference and 95.0% of accelerated Layer 3. This is a
local screening result: it has no plain-Layer-2 comparison row, its CPU counter
includes the speed-test processes, and its daemon RSS is post-run rather than
a simultaneous peak. It therefore does not establish the real-WAN `B/A` or
resource gates. TCPv6 receive-side GRO and UDP GRO are follow-up optimizations;
those frames currently use the exact per-frame fallback.
