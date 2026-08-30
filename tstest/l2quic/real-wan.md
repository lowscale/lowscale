# Real-WAN Layer-2 and QUIC-shape trial

This runbook validates the experimental Layer-2 path without replacing or
reconfiguring an installed Tailscale daemon. It uses fresh tagged sidecar
identities, a private benchmark-only Ethernet segment, and fixed test UDP
ports. The stock daemon is read-only throughout the trial.

The accelerated transport is only QUIC-short-header-shaped. It is intended to
remove simple WireGuard and Tailscale byte signatures from an established
direct flow. It is not QUIC, does not produce a QUIC Initial or state machine,
and remains distinguishable by active validation and sufficiently detailed
traffic analysis.

## Hard gates

Do not activate the trial until all of these are true:

- Root access is available on both selected endpoints.
- The staged binary architecture and SHA-256 digest have been verified.
- A short-lived, preauthorized auth-key file with mode `0600` exists for each
  new tagged identity. Never reuse either endpoint's production state.
- The chosen state directory, socket, PID file, log, UDP port, TAP/feth names,
  and `198.18.77.0/30` are unused.
- Both production daemons are healthy. Save their PIDs, binary versions,
  `tailscale status --json`, and route tables before starting a sidecar.
- The tailnet policy permits inner `udp:41642` in both directions only between
  the two selected experimental tags. Layer-2 traffic deliberately does not
  gain generic UDP reverse-flow authorization.
- The remote host is itself a Tailscale sidecar endpoint. An address reachable
  only through an existing Layer-3 subnet router cannot join this Layer-2
  domain.

Use distinct tags for every endpoint. A three-host policy can express the two
allowed pairs without permitting the two Linux endpoints to communicate:

```hujson
"grants": [
  {
    "src": ["tag:l2wan-linux-a"],
    "dst": ["tag:l2wan-mac"],
    "ip":  ["udp:41642"],
  },
  {
    "src": ["tag:l2wan-mac"],
    "dst": ["tag:l2wan-linux-a"],
    "ip":  ["udp:41642"],
  },
  {
    "src": ["tag:l2wan-linux-b"],
    "dst": ["tag:l2wan-mac"],
    "ip":  ["udp:41642"],
  },
  {
    "src": ["tag:l2wan-mac"],
    "dst": ["tag:l2wan-linux-b"],
    "ip":  ["udp:41642"],
  },
]
```

Merge matching `tagOwners` into the existing policy and issue each auth key
for exactly its endpoint tag. Policy changes and node removal remain explicit
tailnet-administrator operations; the test scripts must not broaden them.

## Sidecar isolation

The versioned bundles include `remote/linux-sidecar.sh` or
`remote/darwin-sidecar.sh`, plus `remote/trial-gates.sh`. Prefer these
fail-closed wrappers for the lifecycle, online, and offline gates below. The lifecycle
helper uses fixed experiment-owned paths, records exact process/interface
ownership, and makes registration and activation separate phases. The gate
helper is lifecycle-independent: it reads only those fixed records, owns the
bounded capture and terminal probe-wire decode, never accepts auth material,
and never starts a sidecar or throughput process.

Use a new hostname containing the build ID, a persistent test-only state
directory, a unique Unix socket, and one fixed free high UDP port per host.
Do not use `--port=0`, because preserving the NAT mapping across A/B restarts
is part of the comparison. Every launch includes:

```text
--statedir=<test-only-dir>
--socket=<test-only-socket>
--port=<fixed-test-port>
--no-logs-no-support
```

Set both optional transport knobs explicitly for each phase:

```text
all:    TS_DEBUG_OMIT_LOCAL_ADDRS=true
plain:  TS_EXPERIMENTAL_DIRECT_QUIC=false
        TS_EXPERIMENTAL_DIRECT_QUIC_FAST=false
shaped: TS_EXPERIMENTAL_DIRECT_QUIC=false
        TS_EXPERIMENTAL_DIRECT_QUIC_FAST=true
```

Real QUIC DATAGRAM mode is not part of this trial.

`TS_DEBUG_OMIT_LOCAL_ADDRS=true` suppresses local-interface candidates from
endpoint advertisement in every registration, plain, and shaped launch. It
does not force a public route: STUN, port-mapped, or dynamically learned
candidates remain possible, and a sidecar can still choose a wrong, private,
or relayed path. Linux verifies the exact running PID's environment through
`/proc`; macOS records `omit_local=true` in its root-owned mode-`0600`
generation identity tied to the exact PID/start/binary/argv chain. The exact
public endpoint and stopped-capture checks below remain authoritative.

### Linux endpoint

Launch with `--tun=tap:tap-l2wan0` and no bridge. After the daemon has opened
the TAP, move that interface into a dedicated `l2wan` network namespace. The
daemon retains the open TAP descriptor while its control and magicsock sockets
remain in the root namespace.

Configure only the following inside the namespace:

```sh
ip netns add l2wan
ip link set tap-l2wan0 netns l2wan
ip -n l2wan link set lo up
ip -n l2wan link set tap-l2wan0 mtu 1230 up
ip -n l2wan address replace 198.18.77.1/30 dev tap-l2wan0
```

There must be no default route and no other interface in this namespace. Run
the inner ping and speed-test server with `ip netns exec l2wan ...`. If moving
the TAP causes the daemon's runtime smoke check to fail, stop; do not weaken
isolation by silently falling back to a root-namespace bridge.

### macOS endpoint

The open-source non-sandboxed daemon must run as root with
`--tun=tap:feth4100`. Preflight both `feth4100` and its private peer `feth9100`
as absent. Record their interface indexes and MAC addresses after creation,
then configure only:

```sh
/sbin/ifconfig feth4100 inet 198.18.77.2 netmask 255.255.255.252 mtu 1230 up
```

Do not attach either feth to a bridge. IPv4 and IPv6 forwarding must already
be disabled; do not change global forwarding or PF state for the trial. Check
Gatekeeper/quarantine separately before the run. The Mac runs only the
speed-test client, so all test TCP connections are outbound and do not require
an inbound application-firewall exception.

## Registration

Register each sidecar once with an empty membership value and fast mode off:

```text
TS_EXPERIMENTAL_L2_PEERS=
TS_DEBUG_OMIT_LOCAL_ADDRS=true
TS_EXPERIMENTAL_DIRECT_QUIC=false
TS_EXPERIMENTAL_DIRECT_QUIC_FAST=false
```

Use the staged CLI against only the test socket. Use `--reset`, the auth key as
`file:<path>`, a unique hostname, `--accept-dns=false`,
`--accept-routes=false`, and no advertised routes, exit node, or SSH. On Linux
also use `--netfilter-mode=off`; omit that platform-specific flag on macOS.

Record each new Tailscale IPv4 address and verify its expected tag in the
control plane. Gracefully stop the exact test PIDs and delete or revoke the
short-lived auth material. For each two-host phase, restart only those two
sidecars with the same complete allowlist, for example:

```text
TS_EXPERIMENTAL_L2_PEERS=100.x.y.a,100.x.y.b
```

An empty, malformed, non-Tailscale, mapped, or partially invalid list fails
closed to zero peers. Keep the third sidecar stopped while testing a pair.

## Direct-path and wire-image gate

After `A0` is complete and immediately before the shaped `B` activation,
start a bounded, full-probe capture on each physical test UDP port. Session
version 2 fixes the capture at 1,024 packets, 90 seconds, and snaplen 1,600. It
supplies this exact BPF as one tcpdump argument, with `EXPECTED` and
`LOCALPORT` replaced by the validated expected peer public IPv4 and persisted
sidecar port:

```text
ip and host EXPECTED and ip proto 17 and ((ip[6:2] & 0x3fff != 0) or port LOCALPORT)
```

The fragment branch deliberately includes noninitial IPv4 fragments, which
have no UDP ports, so the offline gate rejects fragmentation instead of
silently filtering it away.

Use a new phase label for each attempted fast activation. Run the gate as
cross-host barriers, not as an independent top-to-bottom sequence on one
host. For the first barrier, while both registered sidecars are stopped,
start `capture-start` on both endpoints, preferably concurrently. Supply each
physical egress interface and the expected globally routed IPv4 address of the
*opposite endpoint*:

```sh
sudo ./remote/trial-gates.sh capture-start \
  INSTANCE PHASE PHYSICAL_IF EXPECTED_PEER_PUBLIC_IPV4
```

Wait for both commands to return successfully; each return proves that the
exact tcpdump identity is live and has reached its `listening on` preamble.
Only then perform the second barrier: activate fast mode on both endpoints,
preferably concurrently, and wait for both activations to succeed before
either direct gate:

```sh
# Linux:
sudo ./remote/linux-sidecar.sh activate INSTANCE SELF_TS_IP,PEER_TS_IP fast
# macOS (instead of the Linux command):
sudo ./remote/darwin-sidecar.sh activate INSTANCE SELF_TS_IP,PEER_TS_IP fast
```

`capture-start` refuses virtual interfaces, verifies the route to the expected
public address uses the named physical interface, reads the persisted sidecar
UDP port, and records the exact tcpdump PID/start/executable/argv. The capture
must be the same live identity both when `direct-gate` enters and immediately
before that command sends TERM. Reaching either bound or otherwise exiting
early fails the phase. `capture-stop` is abort/recovery only; using it cannot
make a phase benchmarkable.

Within the bootstrap window, require this log on both endpoints:

```text
accelerated QUIC appearance authenticated
```

One endpoint's line proves that its outbound CID was acknowledged; requiring
both lines covers both directions. `direct-gate` then uses the private sidecar
socket for two separate successful invocations of
`ping --until-direct=true --c=10 --timeout=5s --size=1320`, followed by
`status --json`, and finally stops the exact capture. Both final pongs must
select the same exact expected public IPv4 and UDP port. Do not use the stock
daemon's path as proof for the sidecar.

For the third barrier, run `direct-gate` on both endpoints, preferably
concurrently, and wait for both commands to succeed and finalize their own
captures. Only then begin either offline decode. Run `offline-gate` on both as
the fourth barrier, followed by immediate `evidence` checks on both:

```sh
sudo ./remote/trial-gates.sh direct-gate \
  INSTANCE PHASE PEER_TS_IP EXPECTED_PEER_PUBLIC_IPV4
sudo ./remote/trial-gates.sh offline-gate INSTANCE PHASE
sudo ./remote/trial-gates.sh evidence INSTANCE PHASE
```

Any barrier failure aborts the pair. Use `capture-stop` only to clean up a
still-live capture from that failed attempt, never on a successful phase, and
restart both endpoints under a new `PHASE`.

Run `direct-gate` on both endpoints. It requires exactly the current fast
process/log generation, an authenticated-appearance line in that generation,
verified local endpoint advertisement suppression, an empty `PeerRelay`, and
an exact match between both probe endpoints and peer `CurAddr` at the supplied
public IPv4 and one valid UDP port. It rejects private, reserved, DERP,
peer-relay, ambiguous, stale-log, or early-capture-exit evidence. Its success
still prints `benchmark_ready=false`.

`offline-gate` is terminal and non-rerunnable for a phase. Once its preflight
has recorded `offline.started-utc`, it records either pass or failure; an
interruption also poisons that phase. Never repair, replace, refilter, merge,
or retry its artifacts. On failure, discard the phase and begin again at
`capture-start` with a new `PHASE`. Session-v1 captures, externally supplied
pcaps, and modified copies are not accepted.

Capture finalization requires exactly one recognized terminal tcpdump
statistics block, a zero value for every reported drop counter, and equality
between the captured count and the number of decoded records. The offline gate
invokes the recorded absolute tcpdump path and recorded absolute pcap path with
exactly these flags and no read-time BPF:

```text
RECORDED_TCPDUMP -nn -tt -q -x -r RECORDED_CAPTURE_PCAP
```

Decoder stdout, stderr, and return code remain separate. The parser accepts
only reviewed Linux/macOS read preambles, UDP summaries, and contiguous hex
offsets. It rejects warnings, unsupported text, truncation markers, a record
near the snapshot boundary, offset gaps or overlaps, malformed hex, extra
bytes, and incomplete records.

Every decoded record must satisfy all of these checks:

- It is one complete IPv4 UDP packet. IPv4 options are located through IHL,
  and the captured byte count, IPv4 total length, and UDP length agree exactly.
- Exactly one IP endpoint is the expected peer public IPv4. That side defines
  direction; the UDP tuple is exactly persisted local port to or from the
  gated peer port.
- The IPv4 reserved flag, MF bit, and fragment offset are all zero.
- The UDP payload is 40 through 1,320 bytes. Its first byte is `0x40..0x5f`,
  and its following five-byte CID is nonzero and stable within that direction.
- Neither the UDP payload nor the bytes immediately inside the eight-byte
  shaped header begin with a raw WireGuard type 1 through 4 followed by its
  zero bytes, or with raw Tailscale disco magic.
- There are at least two packets in each direction and at least two outbound
  records with payload 1,320, UDP length 1,328, and IPv4 total length 1,348.

A passing terminal result binds the pcap SHA-256, byte size, and device/inode
to the parser version, captured/decoded and directional counts, and both
directional CIDs. A failed attempt retains the initial pcap identity whenever
fingerprinting was reached. Evidence is private: the phase directory is
root-owned mode `0700`. After capture finalization, the pcap, logs, ping/status
records, decoder/parser stdout, stderr and return codes, terminal result,
bindings, counts, and CIDs are root-owned mode `0600`. The platform locations
are:

```text
Linux: /var/lib/tailscale-l2wan/INSTANCE/trial-gates/PHASE
Darwin: /var/db/tailscale-l2wan/INSTANCE/trial-gates/PHASE
```

These files expose endpoints, timing, and probe wire images; do not move them
to shared staging. The helper's own stdout and stderr also expose endpoints,
CIDs, and private pcap paths. Keep those streams in a restricted operator
channel, never shared CI or chat logs.

`offline-gate` prints `benchmark_ready=true` only when both gates passed and
the same live fast generation, physical route, exact gated `CurAddr`, empty
`PeerRelay`, and pcap binding are currently stable. The offline result is
immutable, but readiness is point-in-time state. `evidence` rechecks it
read-only and may later print false. Require true on both endpoints immediately
before the shaped (`B`) transfer, and run `evidence` immediately after that
transfer as well.

The direct gate uses a 1,320-byte disco payload. In fast mode this exercises
the largest untagged 1,230-MTU Layer-2 datagram used by the trial (1,280 bytes
of WireGuard plaintext, 32 bytes of WireGuard overhead, and the 8-byte shaped
header). The outer size is 1,348 bytes over IPv4 or 1,368 bytes over IPv6.
`trial-gates.sh` deliberately accepts only an expected globally routed IPv4
endpoint. If the pair's selected direct path is IPv6, this gate cannot validate
it: stop and await equivalent IPv6 endpoint support instead of benchmarking
that pair. The IPv6 size above is informational, not an accepted path claim.

Reject DERP and peer-relay measurements. The selected endpoint on both sides
must retain the same globally routed peer address and address family for an
entire A/B bracket. An endpoint such as `RFC1918_IP:port` is not proof of a
public-WAN path, regardless of local endpoint advertisement suppression.

This is a shallow passive, build-specific signature check over the two direct
gate probes, not general DPI-evasion proof. It does not inspect throughput or
later packets, accept IPv6, prove QUIC conformance, or establish resistance to
active or statistical analysis. Physical-interface tcpdump is a host-capture
view, not a universal post-NIC wire oracle. GSO, GRO, coalesced, segmented, or
otherwise unsupported link presentations fail closed, and the segmentation
or wire image of throughput traffic is not certified. Unknown tcpdump text or
link-layer presentations fail closed even if an independent analyst could
interpret the pcap.

## Minimal A/B sequence

Run one pair at a time. Use 10-second, single-stream transfers in both
directions in this order:

1. `P0`: installed production Tailscale, Layer 3.
2. `A0`: sidecar Layer 2 over ordinary direct UDP.
3. `B`: sidecar Layer 2 over accelerated QUIC-shaped UDP.
4. `A1`: plain Layer 2 again, with direction order reversed.
5. `P1`: production Layer 3 again, with direction order reversed.

Bind the Linux speed-test server exactly to its address: the production
Tailscale IPv4 on port `20333`, or `198.18.77.1` inside `l2wan` on port
`20334`. The Mac client connects to it. Default client mode measures
Linux-to-Mac; `-r` measures Mac-to-Linux. If the production ACL does not
already allow the exact baseline listener, skip `P` rather than broadening
production policy without separate approval.

Immediately before and after each shaped (`B`) transfer, run `evidence` on
both endpoints and record the selected direct endpoint, address family, relay
state, and cumulative CPU for both exact
experimental daemon PIDs. Pair CPU is the sum of those two PID deltas; report
it both as seconds and as seconds per application GiB transferred. Sample both
PIDs' RSS on the same one-second ticks and use the maximum per-tick pair sum,
not the sum of independently observed endpoint peaks. Proceed only when both
endpoints print `benchmark_ready=true` immediately before `B`; invalidate the
`B` result and bracket if either prints false afterward. Production and plain
phases cannot satisfy this fast-generation-bound evidence check. Do not
include speedtest, the installed daemon, or whole-container CPU in the sidecar
CPU/RSS gate.

For each direction calculate:

```text
P = mean(P0, P1)
A = mean(A0, A1)
B = shaped result
```

Invalidate the bracket if either reference drifts by more than 10 percent, the
endpoint/address family/relay state changes, a daemon restarts, or thermal
state changes materially. Allow one repeat only for an invalid or genuinely
near-threshold bracket.

Acceptance requires, in both directions on every valid WAN pair:

- `B/P >= 0.90` when a valid production reference is available.
- `B/A >= 0.95`.
- Pair daemon CPU for `B` is no more than `1.10 * CPU_A`.
- Pair peak daemon RSS for `B` is no more than `1.10 * RSS_A`.

For each direction, `CPU_A` and `RSS_A` are the arithmetic means of the
corresponding A0 and A1 values. If a deficient single stream is neither link-
nor daemon-CPU limited, report absolute capacity as inconclusive; do not try
multiple clients against the bundled server, which handles connections
synchronously and would silently serialize them. A concurrent aggregate needs
a separately designed multi-listener or different-tool trial. If the daemon
is CPU-bound, collect one focused six-second profile instead of running broad
repeats.

## Stop and rollback

Track every test PID. Terminate the exact speedtest process, then verify and
TERM the exact sidecar PID. Never use `pkill tailscaled` and never invoke a
generic `tailscaled --cleanup`. Use KILL only after a bounded graceful wait.

On Linux, verify the TAP vanished before removing only the now-empty `l2wan`
namespace. On macOS, graceful close should destroy the feth pair. After a crash,
destroy an interface only if its name, index, and MAC still match the recorded
fingerprint; otherwise leave it in place and report it.

Finally verify the benchmark route, socket, UDP listener, and interfaces are
gone, and that the production PID, status, and routes are unchanged. Preserve
the versioned state, logs, capture, checksums, and results for audit. Removing
the experimental nodes or policy is a separate explicit administrator action.
