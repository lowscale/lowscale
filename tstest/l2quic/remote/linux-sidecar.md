# Linux real-WAN sidecar helper

`linux-sidecar.sh` is the root-only lifecycle wrapper for the Linux endpoint
in the real-WAN Layer-2 trial. It never invokes an installed `tailscale` or
`tailscaled`, never embeds or copies an auth key, and never uses a broad
process kill or `tailscaled --cleanup`. It also disables the installed JSON
system-policy source explicitly rather than inheriting host device policy.

Use an extracted Linux bundle under a canonical directory chain owned by root
and not writable by group or other. `BIN_DIR` is its architecture directory
(`amd64` for `x86_64`, `arm64` for `aarch64`); the wrapper verifies the three
binaries against the adjacent `SHA256SUMS`. The auth-key argument must name a
canonical absolute, root-owned, non-symlink, mode-`0600` file whose entire
parent chain is also root-owned and not group/world writable. This prevents a
validated file from being replaced before use. The key itself is passed only
as `file:<path>` to the staged CLI.

After verifying the archive digest and extracting it into a new directory,
make the staged copy root-owned and remove group/other write permission before
registration; do not change any installed Tailscale path:

```sh
sudo chown -R root:root /opt/tailscale-l2wan-BUILD_ID-linux
sudo chmod -R go-w /opt/tailscale-l2wan-BUILD_ID-linux
sudo chmod 0600 /root/l2wan-linux-a.authkey
```

For example, on each selected Linux host:

```sh
sudo ./remote/linux-sidecar.sh register \
  l2wan-linux-a l2wan-linux-a-BUILD_ID 54431 \
  /opt/tailscale-l2wan-BUILD_ID-linux/amd64 \
  /root/l2wan-linux-a.authkey
sudo ./remote/linux-sidecar.sh status l2wan-linux-a
```

Record the reported sidecar IPv4 and verify its stable control-plane identity
and expected tag. Remove or revoke the short-lived auth material separately.
Do not continue until the opposite endpoint has also been registered and the
bidirectional `udp:41642` tag grants are active.

Registration records the sidecar IPv4 and stops the exact daemon automatically.
After `A0` and immediately before the shaped `B` activation, use the adjacent
gate helper to start the bounded, mode-`0600`, full-probe session-v2 capture
on the explicit physical interface and persisted UDP port. Supply the opposite
endpoint's expected public IPv4. The commands below are the Linux half of
cross-host barriers, not a block to run through independently. Use exactly the
two registered sidecar IPv4 addresses:

```sh
# Barrier 1: run capture-start on both endpoints; wait for both successes.
sudo ./remote/trial-gates.sh capture-start \
  l2wan-linux-a B-linux-mac eth0 EXPECTED_MAC_PUBLIC_IPV4
# Barrier 2: activate fast on both endpoints; wait for both successes.
sudo ./remote/linux-sidecar.sh activate \
  l2wan-linux-a 100.64.10.1,100.64.10.2 fast
# Barrier 3: run direct-gate on both endpoints; wait for both captures to stop.
sudo ./remote/trial-gates.sh direct-gate \
  l2wan-linux-a B-linux-mac 100.64.10.2 EXPECTED_MAC_PUBLIC_IPV4
# Barrier 4: only now run offline-gate, then evidence, on both endpoints.
sudo ./remote/trial-gates.sh offline-gate \
  l2wan-linux-a B-linux-mac
sudo ./remote/trial-gates.sh evidence \
  l2wan-linux-a B-linux-mac
```

Use the actual hardware-backed egress interface in place of `eth0`.
The capture is limited to 90 seconds and 1,024 packets at snaplen 1,600.
`direct-gate` must enter before either bound, requires its fingerprinted
tcpdump identity to remain live through the immediate pre-TERM check, runs two
separate successful `ping --until-direct=true --c=10 --timeout=5s
--size=1320` invocations, and stops that capture itself. Prefer concurrent
commands within each barrier. Never begin either offline decode while the
peer capture is live. Manual `capture-stop` is only abort/recovery and cannot
make the phase ready; after any barrier failure, clean up a still-live capture
and restart both endpoints under a new `PHASE`.

`offline-gate` performs the terminal probe-wire validation described in
`../real-wan.md`. It records one immutable pass or failure and refuses a
second attempt for the same phase; after a failure or interruption, use a new
`PHASE` and capture. The read-only `evidence l2wan-linux-a B-linux-mac`
rechecks the pcap binding and current exact endpoint, route, relay, and fast
generation. Readiness is point-in-time: do not start speedtest until
`offline-gate` and an immediate `evidence` check print
`benchmark_ready=true` on both endpoints.

Private evidence remains under
`/var/lib/tailscale-l2wan/INSTANCE/trial-gates/PHASE`: the phase directory is
root-owned mode `0700`, and the pcap, logs, decoder/parser artifacts, return
codes, bindings, counts, CIDs, and results are root-owned mode `0600`. Do not
move them into shared staging. Treat the gate helper's stdout and stderr as
private evidence too; retain them only in a restricted operator channel, not
shared CI or chat logs.

The wrapper refuses malformed, duplicate, or non-Tailnet addresses and a list
that omits the recorded local sidecar. It sets real QUIC mode false in every
phase. `fast` sets accelerated appearance mode true; `plain` sets it false
for the two Layer-2 reference brackets. Registration always starts with an
empty Layer-2 membership and both QUIC modes false.

Every registration, plain, and fast daemon launch also sets
`TS_DEBUG_OMIT_LOCAL_ADDRS=true`. This suppresses local-interface candidates
from endpoint advertisement; it does not force a public path. STUN,
port-mapped, or dynamically learned candidates may still be selected. The
wrapper checks the exact running PID's `/proc/<pid>/environ`, and `status`
fails if the setting is absent or changed. Only the expected-public-IP,
`CurAddr`, `PeerRelay`, physical-route, and packet-capture gates below can
establish that a trial actually uses the intended public path.

On success, namespace `l2wan` contains only `lo` and `tap-l2wan0`; the TAP is
`198.18.77.1/30`, MTU 1230, with no IPv4 or IPv6 default route. Start the
single test server only inside that namespace and bind it exactly:

```sh
sudo ip netns exec l2wan \
  /opt/tailscale-l2wan-BUILD_ID-linux/amd64/speedtest \
  -s -host 198.18.77.1:20334
```

Track that server's exact PID independently and terminate it before stopping
the sidecar; `stop` refuses to remove `l2wan` while any namespace PID remains.
Use the Mac only as the client: default mode measures Linux to
Mac, while `-r` measures Mac to Linux. The successful `direct-gate` must
already have stopped the exact capture, and the terminal `offline-gate` plus
immediate live evidence check on both endpoints must have passed before the
shaped transfer. Run `evidence` on both endpoints immediately afterward and
invalidate the transfer and bracket if either endpoint is no longer ready.

`status` verifies the recorded PID start time, exact executable and arguments,
transport environment (including local endpoint advertisement suppression),
namespace mount inode, interfaces, address, MTU, and
absence of default routes before querying the explicit sidecar socket. `stop`
signals only that verified PID, waits a bounded interval, rechecks identity
before any KILL, verifies the TAP vanished, and deletes only the same now-empty
namespace inode. Persistent state and logs are preserved.

The helper deliberately does not decide whether a path is a valid public-WAN
sample. Apply the gates in `../real-wan.md` using both sidecars' own status and
ping output: target the exact peer IPv4, require the ping route and matching
`CurAddr` to be globally routed and stable, and require `PeerRelay` to be
empty. The JSON `Relay` field is the peer's home DERP region, not proof that
the packet path is relayed; reject an actual `DERP(...)` or peer-relay ping.
An address behind a production subnet router cannot be used as this Layer-2
endpoint; the sidecar must run on that Linux host itself.
