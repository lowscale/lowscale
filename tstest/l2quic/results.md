# Focused benchmark results

## Real-WAN staging status

The authoritative helper/document supplement is
`tailscale-l2wan-20260830T062915Z-idcache-controls-v3r2-publicpath-wiregate-config.tar.gz`
(SHA-256
`dbb28a3460d8a906314a1772a6d64bdf95a31956bf2d325b12258a30cd415fb3`).
Its companion release record has SHA-256
`1c120f8f426517046794a1b911861a0ddcf394bf5a03c243e5e1b9f64b7c633a`
and binds it to the approved Darwin and Linux binary archives. Independent
script, parser, documentation, manifest, source-equality, archive-structure,
mode, and secret/address audits all returned GO. The initially built
`controls-v3-publicpath-wiregate` candidate was rejected before delivery
because a warning retained an observed private endpoint literal. It was not
overwritten or delivered. The `controls-v1` and `controls-v2-publicpath`
supplements are also superseded and must not be activated.

At 2026-08-30 18:06 JST, Taildrop accepted the v3r2 supplement and release
record on `hattori-macmini`, `alibj`, and `utmowrt`. Delivery to `utmowrt` is
staging on the subnet gateway only; it is not delivery to or activation on
`192.168.50.104`. The local route to `.104` still selects the ordinary
`lowertier` interface rather than Tailscale, and `.104` is not a Taildrop peer.
The current netmap does authorize `utmowrt` as the sole primary router for
`192.168.50.0/24`, but local `RouteAll=false` excludes that subnet from table
52 and the WireGuard peer routes. Enabling advertised routes globally would
also install `192.168.40.0/24`, `192.168.51.0/24`, and `172.25.0.0/16`; it was
therefore not changed implicitly. The previously delivered Darwin and Linux
binary archives remain bound by the new release record.

No endpoint was activated. A bounded two-packet production check reached
`alibj` directly at `39.106.72.208:41641` twice in 24 ms, so it is currently a
viable public-direct endpoint candidate. Hattori initially bootstrapped through
DERP/peer-relay and dynamically learned private-looking gateway endpoints, but
a later bounded probe at 18:11 JST succeeded directly through global endpoint
`217.178.105.142:24309` in 136 ms with empty `PeerRelay`. The production path
is therefore publicly viable but flappy; a sidecar result remains invalid
unless both exact runtime gates pass. Endpoint-side root/auth-key access
remains unavailable. One bounded, noninteractive `alibj` SSH check rejected
the sole existing RSA agent identity; no alternate user, password, or
additional key was attempted. The prior rejected Hattori SSH authentication
was not retried. No macOS, same-city public-WAN, or cross-country throughput
claim has been established.

## Synthetic WAN campaign: 2026-08-30

The single permitted seeded `metro24` qualifier finished
`INVALID_REFERENCE_DRIFT`; it was not rerun, and `cross136` was not started.
The raw log is currently `/tmp/ts-l2q-wan-metro24-seeded-30s.log`, 68,277
bytes, SHA-256
`6e2f760caa6d2641618324787d90274daa37715012aa636164759739cbe5a81e`.
The run used Linux `6.8.0-137-generic`, iproute2 `6.1.0`, Go `1.27.0`, Docker
`29.1.3`, two two-CPU/768-MiB containers, 30-second single-TCP transfers, and
receiver-facing netem qdiscs with UDP GSO/GRO/TSO disabled.

`metro24` imposed a 1-Gbit/s cap and, in each direction, 12 ms one-way delay
with 1 ms 99%-correlated paretonormal jitter plus a seeded Gilbert-Elliott
loss model (`0.002% 50% 50% 0.001%`). Every reseed succeeded on the first
quiet attempt and retained the same non-seed option hash,
`2e7cd53bc14eb166bea4224af625b0ae229c062b18ddc3e22cf5aef6cf0ed11f`.

| Row | Path | Forward Mbit/s | Reverse Mbit/s | Forward CPU s/GiB | Reverse CPU s/GiB |
| --- | --- | ---: | ---: | ---: | ---: |
| P0 | Plain Layer 3 | 680.0829 | 533.8798 | 23.517503 | 23.820068 |
| A0 | Plain Layer 2 | 674.1082 | 686.4144 | 24.934017 | 24.607692 |
| B | QUIC-shaped Layer 2 | 686.9850 | 675.3640 | 25.204550 | 25.146490 |
| A1 | Plain Layer 2 | 701.2542 | 688.9489 | 24.726947 | 24.607560 |
| P1 | Plain Layer 3 | 667.2649 | 649.9865 | 23.627473 | 23.583701 |

The treatment comparison itself was stable and cleared every descriptive
threshold. B was 99.90%/98.21% of mean A throughput, used 1.51%/2.19% more
CPU per application GiB, and retained 94,467,608 bytes of pair Go heap versus
the 95,566,256-byte A mean (98.85%). A0/A1 throughput spread was 1.0403
forward and 1.0037 reverse; retained-heap spread was 1.0026. Pair peak RSS was
also below the A mean in both directions, although peak RSS remains telemetry
rather than the hard memory gate.

The formal bracket is nevertheless invalid because P0/P1 reverse throughput
spread was 1.2175, above the precommitted 1.10 reference limit. This is not a
product failure and must not be relabeled as a pass. The packet evidence is
consistent with a shared deterministic loss prefix rather than an option or
seed failure: P0 reverse transmitted 1,631,356/700,061 data/ACK-direction
netem packets with 62/9 drops, while P1 transmitted 1,986,682/852,568 with
72/14 drops. Once closed-loop TCP pacing diverges, the same packet-ordinal
random stream no longer places losses at the same elapsed time or congestion
state.

Two further confounds were found. P0 was the only daemon/path initialized
before impairment was installed, and it was also the only measured
first-registration lifecycle. Linux TCP destination metrics persisted in the
containers across daemon restarts. In addition, Linux v6.8 resets the main
netem PRNG from `TCA_NETEM_PRNG_SEED`, but rebuilding the correlation option
initializes its `last` value from kernel entropy. The 99%-correlated initial
effect decays quickly, but it covers the first RTTs and prevents claiming an
exact delay replay. See the upstream
[netem correlation initialization](https://github.com/torvalds/linux/blob/v6.8/net/sched/sch_netem.c#L162-L186)
and [change path](https://github.com/torvalds/linux/blob/v6.8/net/sched/sch_netem.c#L926-L994).

### Precommitted v2 causal profiles

No v2 throughput data has been run. `metro24v2` and `cross136v2` are now
reserved for a fresh causal campaign. They use fixed 12/68 ms one-way delay,
the same 1-Gbit/s/500-Mbit/s caps and Gilbert-Elliott loss parameters as v1,
and no jitter or delay distribution. The older `metro24` and `cross136`
profiles remain available only as nonqualifying correlated-jitter realism
experiments.

V2 performs an unmeasured bootstrap/login after installing impairment, then
restarts into P0 so every measured row uses persisted registration and starts
under impairment. Before every transfer it deletes and verifies absence of
the exact peer TCP destination metric in both network namespaces. The measured
order remains P0/A0/B/A1/P1 with reversed direction order in A1/P1 and no
retry. A valid metro v2 PASS is required before one cross136v2 run.

The v2 gates are precommitted as follows:

- A0/A1 throughput and CPU-seconds-per-GiB spread must each be at most 1.10 in
  both directions; A0/A1 retained-heap spread must be at most 1.10.
- B must reach at least 0.90 times the larger observed P0/P1 result and 0.95
  times mean A in each direction.
- B CPU seconds per application GiB and pair retained heap must each be at
  most 1.10 times A.
- P0/P1 spread is diagnostic rather than invalidating. The maximum-P guard is
  deliberately conservative but bounds only these two observations, not a
  population or general Internet performance.

Fresh seeds were mechanically derived without screening from the first 15
hexadecimal digits of SHA-256 over the exact ASCII, no-newline input
`tailscale-l2quic-wan-v2-fixed|BASEPROFILE|DIRECTION|rx-SIDE`:

| Base profile | Direction | Receiver | SHA-256 | Seed |
| --- | --- | --- | --- | ---: |
| metro24 | forward | A | `a43a74f0fe6c860628127bb4c2dce031cec3adb294733473d9d5612d47eb5b2a` | 739618721829931104 |
| metro24 | forward | B | `12bc5322662d9a80b1420c943e08b5e92ddaedbf1ebec4c4180bd75463105b93` | 84377837219535272 |
| metro24 | reverse | A | `b3ca9aaedbf503e14961a4ba6bf2382555a9c9a6cdc0a44f5c30445783db0068` | 809708584618119230 |
| metro24 | reverse | B | `238b3c7ea0ff7ea335f3ffb03ac8df34cd4bbdba3a94f748136fa5638e5b2d2a` | 160075457978431466 |
| cross136 | forward | A | `1ee866f0c5152822e07e06c0ca754b99579c97b1a1ea920048a85f5490bbb4fd` | 139196450001212034 |
| cross136 | forward | B | `dc329afd32458b41495c0baec42bb5df16608a2c9224395e86aca5afec56b869` | 991682178090031284 |
| cross136 | reverse | A | `986facb8fab4593dfd23c4d49af42e9001f6aa85148d2c77284ebfd3f1fdb550` | 686511745416250771 |
| cross136 | reverse | B | `c53a68efd140af8a033bec53c546f2ce3aca3b0dbc52832830ea7b9b82960e9b` | 888236684583635704 |

These synthetic results do not establish macOS performance, a public-WAN
path, cross-country throughput, or resistance to real DPI. Those claims remain
blocked on authorized endpoint execution and packet capture.

## Local bridge screening

Measured on 2026-08-30 with Docker 29.1.3 and the existing `ubuntu:22.04`
image. The harness used exactly two containers at a time. Each had two CPUs,
768 MiB of memory, a 256 PID limit, `NET_ADMIN`, and `/dev/net/tun`. Transfers
ran for five seconds over a Docker bridge.

## Accelerated path

| Path | Throughput | Pair container CPU | Pair post-run `tailscaled` RSS |
| --- | ---: | ---: | ---: |
| Normal direct Tailscale | 7,505.7 Mbit/s | 19,301,057 us | 192,852 KiB |
| Accelerated QUIC appearance | 7,136.5 Mbit/s | 19,229,613 us | 168,160 KiB |
| Layer 2 over accelerated appearance | 6,778.6 Mbit/s | 19,214,151 us | 105,560 KiB |

Accelerated direct throughput is 95.1% of normal, pair container CPU is 99.6%,
and combined post-run daemon RSS is 87.2%. This clears the local throughput
screen and shows no gross resource regression, but it is not the real-WAN
resource gate described below.

Layer 2 reaches 90.3% of the normal direct reference and 95.0% of accelerated
Layer 3. Pair container CPU is 99.5% of normal and combined post-run daemon
RSS is 54.7%. The local harness does not include an ordinary-UDP Layer-2 row,
so this result does not establish the WAN `B/A` requirement (shaped Layer 2
versus plain Layer 2). The improvement from 1.8 Gbit/s comes
from Linux TAP virtio-GSO/GRO, 128-frame receive batching, in-place TSL2
encapsulation, pooled vector scratch, stateless outer-envelope ACL batching,
and a 1230-byte benchmark MTU. The L2 row was measured in a later focused
invocation with the same host, image, caps, and five-second workload as the
direct reference.

The accelerated rows include the immutable local node-identity cache. A
focused profile before that fix found repeated `NodePrivate.Public` derivation
in the send hot path; after the fix, the direct A/B profiles contained no
hot-path X25519 derivation.

CPU is read from each container cgroup and therefore includes both `tailscaled`
and the speed-test process. RSS is read from each daemon's `/proc` status after
the speed-test server has stopped, rather than sampled for a simultaneous
pair peak. Container memory is also printed by the harness, but is not used
because it includes test programs, socket memory, and page cache. The WAN gate
instead uses exact sidecar-PID CPU deltas and simultaneous one-Hz pair-RSS
samples. These are development-machine screening measurements, not portable
product claims.

## Standards QUIC reference

An earlier run of the real RFC 9221 DATAGRAM mode measured 1,792.9 Mbit/s,
19,437,680 us pair CPU, and 253.9 MiB post-run container memory, versus a
7,594.1 Mbit/s / 19,458,822 us / 135.2 MiB normal baseline. Real double
encryption therefore remains available as an experiment but does not meet the
performance gate.

Run `./tstest/l2quic/benchmark.sh` to reproduce the focused comparison without
pulling or building a Docker image.
