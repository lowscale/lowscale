# Darwin real-WAN sidecar helper

`darwin-sidecar.sh` is the root-only lifecycle wrapper for the macOS endpoint
in the real-WAN Layer-2 trial. It never invokes or signals an installed
Tailscale process, uses no installed state or socket, and never changes PF,
forwarding, a bridge, or a default route. It explicitly suppresses the Darwin
disk environment and JSON system-policy files so host policy cannot replace
the experiment's fail-closed membership or transport settings.

First verify the versioned archive digest from a trusted copy of the delivery
record. Extract the Darwin archive below a canonical, root-owned directory
chain that is not writable by group or other, remove group/other write access,
and create a separate short-lived tagged auth-key file below the same kind of
trusted directory chain. The helper accepts the key only as an absolute,
root-owned, non-symlink, mode-`0600` file and passes `file:<path>` to the
private CLI; it never reads, copies, prints, or stores the key itself. A
world-writable staging directory such as `/Users/Shared` is intentionally
rejected even when the extracted leaf is root-owned.

For an Apple Silicon Mac, for example:

```sh
sudo chown -R root:wheel /private/var/root/tailscale-l2wan-BUILD_ID-darwin
sudo chmod -R go-w /private/var/root/tailscale-l2wan-BUILD_ID-darwin
sudo chmod 0600 /private/var/root/l2wan-mac.authkey

sudo ./remote/darwin-sidecar.sh register \
  l2wan-mac l2wan-mac-BUILD_ID 54432 \
  /private/var/root/tailscale-l2wan-BUILD_ID-darwin/arm64 \
  /private/var/root/l2wan-mac.authkey
```

Use `amd64` only on an `x86_64` Mac. Registration verifies all three Mach-O
binaries against the adjacent `SHA256SUMS`, copies them into a mode-`0700`
instance directory, registers with empty Layer-2 membership and both QUIC
modes false, persists the resulting sidecar IPv4, and stops the exact daemon.
Its mode-`0600` `registered-status.json` snapshot preserves the self stable ID.
Verify that IPv4's stable node identity and expected tag in the control plane,
then delete or revoke the short-lived key separately.

Do not activate until the opposite sidecar is also registered and the exact
bidirectional `udp:41642` tag grants are active. After `A0` and immediately
before the shaped `B` activation, use the adjacent gate helper to start a
bounded mode-`0600`, full-probe session-v2 capture on the explicit physical
interface and persisted UDP port. Supply the opposite endpoint's expected
public IPv4; the capture PID/start/argv and output have their own ownership
record. The commands below are the macOS half of cross-host barriers, not a
block to run through independently. Supply exactly the two registered sidecar
IPv4 addresses:

```sh
# Barrier 1: run capture-start on both endpoints; wait for both successes.
sudo ./remote/trial-gates.sh capture-start \
  l2wan-mac B-linux-mac en0 EXPECTED_LINUX_PUBLIC_IPV4
# Barrier 2: activate fast on both endpoints; wait for both successes.
sudo ./remote/darwin-sidecar.sh activate \
  l2wan-mac 100.64.10.1,100.64.10.2 fast
# Barrier 3: run direct-gate on both endpoints; wait for both captures to stop.
sudo ./remote/trial-gates.sh direct-gate \
  l2wan-mac B-linux-mac 100.64.10.1 EXPECTED_LINUX_PUBLIC_IPV4
# Barrier 4: only now run offline-gate, then evidence, on both endpoints.
sudo ./remote/trial-gates.sh offline-gate \
  l2wan-mac B-linux-mac
sudo ./remote/trial-gates.sh evidence \
  l2wan-mac B-linux-mac
```

Use the actual hardware egress interface in place of `en0`. The capture is
limited to 90 seconds and 1,024 packets at snaplen 1,600. `direct-gate` must
enter before either bound, requires its fingerprinted tcpdump identity to
remain live through the immediate pre-TERM check, runs two separate
successful `ping --until-direct=true --c=10 --timeout=5s --size=1320`
invocations, and stops that capture itself. Prefer concurrent commands within
each barrier. Never begin either offline decode while the peer capture is
live. Manual `capture-stop` is only abort/recovery and cannot make the phase
ready; after any barrier failure, clean up a still-live capture and restart
both endpoints under a new `PHASE`.

`offline-gate` performs the terminal probe-wire validation in
`../real-wan.md`. It records one immutable pass or failure and refuses another
attempt for that phase; after failure or interruption, begin again under a new
`PHASE`. The read-only `evidence l2wan-mac B-linux-mac` command rechecks the
pcap binding and current exact endpoint, route, relay, and fast generation.
Readiness is point-in-time: require `benchmark_ready=true` from `offline-gate`
and an immediate `evidence` check on both endpoints before throughput.

Private evidence remains under
`/var/db/tailscale-l2wan/INSTANCE/trial-gates/PHASE`: the phase directory is
root-owned mode `0700`, and the pcap, logs, decoder/parser artifacts, return
codes, bindings, counts, CIDs, and results are root-owned mode `0600`. Do not
move them into shared staging. Treat the gate helper's stdout and stderr as
private evidence too; retain them only in a restricted operator channel, not
shared CI or chat logs.

The helper rejects malformed, duplicate, leading-zero, or non-Tailnet IPv4s,
and rejects a pair omitting its persisted local address before starting the
daemon. `fast` means the accelerated QUIC-shaped mode: it sets accelerated
appearance mode true and real QUIC mode false. `plain` explicitly sets both
modes false for the Layer-2 A/B reference.

Every registration, plain, and fast daemon launch also sets
`TS_DEBUG_OMIT_LOCAL_ADDRS=true`. This only suppresses local-interface
candidates from endpoint advertisement; it does not force a public path.
STUN, port-mapped, or dynamically learned candidates can still win. Because
macOS has no Linux-style `/proc/<pid>/environ`, the guarded launch persists
`omit_local=true` in the same root-owned mode-`0600` generation identity that
is bound to the exact PID, start marker, binary digest, and argv. Both
`status` and `trial-gates.sh` require that record. The exact public-IP,
`CurAddr`, `PeerRelay`, physical-route, and packet-capture gates remain the
authority for whether a run uses the intended public path.

On activation, only `feth4100` receives `198.18.77.2/30` at MTU 1230;
`feth9100` remains the private frame endpoint. Both names must have been
absent. The helper records both interface indexes and MAC addresses, refuses
bridge membership, an overlapping route, enabled IPv4/IPv6 forwarding, a
default route on either feth, and any pre-existing use of the fixed UDP port.
It does not alter the failed precondition.

`activate` is not a benchmark-readiness gate. `status` deliberately prints
`benchmark_ready=false`. Before throughput, apply the capture,
authenticated-shape, public-direct, and terminal offline gates from
`../real-wan.md` on both endpoints. Only passed online and offline results plus
the currently stable fast generation, physical route, exact `CurAddr`, and
empty `PeerRelay` can print `benchmark_ready=true`. The JSON `Relay` field
merely names the peer's home DERP region and may remain nonempty on a direct
path.

After both endpoints report ready immediately before the shaped transfer, the
private staged client is:

```sh
sudo /var/db/tailscale-l2wan/l2wan-mac/bin/speedtest \
  -t 10s -host 198.18.77.1:20334
sudo /var/db/tailscale-l2wan/l2wan-mac/bin/speedtest \
  -r -t 10s -host 198.18.77.1:20334
```

The default direction measures Linux to Mac; `-r` measures Mac to Linux.
Run only the minimal bracket in `../real-wan.md`. A successful `direct-gate`
already stopped the exact capture; do not manually stop it as part of a
successful sequence. Run read-only evidence immediately after each shaped
transfer and invalidate the result if either endpoint is no longer ready.

Inspect or stop the instance with:

```sh
sudo ./remote/darwin-sidecar.sh status l2wan-mac
sudo ./remote/darwin-sidecar.sh stop l2wan-mac
```

Every CLI operation uses the explicit private socket. `status` validates PID,
start marker, exact argv, binary digests, recorded peer set and transport
flags, local endpoint advertisement suppression, UDP-port ownership, feth
ownership, address, MTU, bridge, forwarding,
and route invariants. `stop` signals only that identity, waits a bounded
interval, revalidates before any KILL, and destroys crash residue only while
both feth index/MAC fingerprints still match. Each root-owned phase identity
is archived beside its log, including empty/false registration settings and
the exact plain/fast peer and flag settings. State, logs, binaries, and
fingerprints remain for audit.
