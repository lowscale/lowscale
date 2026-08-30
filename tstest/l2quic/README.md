# Two-container L2 and QUIC benchmark

`benchmark.sh` builds the current tree and runs three focused five-second
measurements: normal direct Tailscale, accelerated QUIC appearance, and Layer 2
over that accelerated path. Use `direct`, `fast`, or `l2` to select a smaller
subset. It uses the existing `ubuntu:22.04` image, creates exactly two
containers at a time, and gives each container two CPUs, 768 MiB of memory,
`NET_ADMIN`, and `/dev/net/tun`.

The script refuses to pull or build an image. It removes its two named
containers and Docker network on exit.

For the isolated sidecar layout, wire-image gate, minimal public-WAN A/B
sequence, and exact rollback conditions, see [real-wan.md](real-wan.md).
`build-wan-bundles.sh` creates versioned, non-installing Darwin and Linux
archives for that procedure; it refuses to overwrite an existing archive.
`build-wan-config.sh` creates a much smaller, secret-free archive containing
the reviewed endpoint helpers and the same operator documentation, so helper
updates can be delivered without retransmitting the binaries.
The cross-platform `remote/trial-gates.sh` owns the bounded capture, online
authenticated/public-direct proof, and terminal offline analysis of the two
sized probe flows. It deliberately does not capture or certify throughput
traffic and does not run throughput tests; resource and A/B acceptance remain
in `real-wan.md`.

## Synthetic WAN profiles

`benchmark.sh wan PROFILE` runs the P0/A0/B/A1/P1 bracket in both directions
with 30-second transfers. The qualifying profiles are `metro24v2` (24 ms RTT,
1 Gbit/s) and `cross136v2` (136 ms RTT, 500 Mbit/s). Both use fixed delay and
fresh seeded Gilbert-Elliott burst loss. Fixed delay is intentional: Linux can
seed netem's packet-ordinal loss PRNG, but the initial state of correlated
jitter is independently randomized by the kernel. At these packet rates,
independent millisecond jitter would instead create artificial reordering.

Before every v2 transfer the harness verifies the direct path and qdiscs,
deletes the exact peer TCP destination metric in each container network
namespace, verifies it is absent, reseeds both quiet qdiscs, and then starts
the client without another network probe. It bootstraps registration once
under impairment and restarts before measured P0, so all measured daemon
lifecycles use persisted state.

The older `metro24` and `cross136` profiles retain 99%-correlated
paretonormal jitter for nonqualifying realism experiments. They replay seeded
loss by outer-packet ordinal, not an exact elapsed-time TCP trace, and can emit
only `PASS_NONQUALIFYING_REALISM` on success.

The 2026-08-30 v1 metro qualifier is permanently recorded as
`INVALID_REFERENCE_DRIFT`; it was not rerun and cross136 was not attempted.
Fresh v2 seeds and gates are precommitted in [results.md](results.md). No v2
throughput seed has been exercised yet. Run at most one `metro24v2` qualifier;
run `cross136v2` only after a valid metro PASS.

Set `TS_L2Q_PROFILE_PREFIX=/path/prefix` to capture opt-in `tailscaled` heap
profiles after each measurement. Set
`TS_L2Q_CPU_PROFILE_PREFIX=/path/prefix` to capture six-second per-node CPU
profiles around a transfer. The default benchmark does not profile.
