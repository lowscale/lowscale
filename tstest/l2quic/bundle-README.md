# Experimental Layer-2 WAN bundle

The full Darwin or Linux archive contains cgo-free experimental binaries for
one operating system in separate `amd64` and `arm64` directories. Select the
directory matching `uname -m` (`x86_64` means `amd64`; `arm64` or `aarch64`
means `arm64`). A smaller archive whose name ends in `-config.tar.gz` contains
only reviewed helpers and documentation; pair it with the separately verified
versioned binary archive and never treat it as a binary replacement. Its
`BINARY-BUNDLE-SHA256SUMS` names the only Darwin and Linux binary archives
approved for those helpers; reject a missing, differently named, or
digest-mismatched binary archive.

The config build also emits a companion
`tailscale-l2wan-*-RELEASE-SHA256SUMS` covering both binary archives and the
config archive itself. Obtain that record through the trusted handoff and
verify all three outer archives before extraction. After moving, recursively
chowning, and removing group/other write access from each extracted tree, run
its internal `SHA256SUMS` check again before invoking a helper.

Verify `SHA256SUMS` before execution. On Linux use `sha256sum -c
SHA256SUMS`; on macOS use `shasum -a 256 -c SHA256SUMS`. The binaries are not
notarized. Check Gatekeeper/quarantine on macOS and obtain explicit approval
before changing it.

Before invoking any helper with `sudo`, move both extracted trees beneath a
root-controlled path, recursively change their owner to root, and remove all
group/other write permission. Never execute a helper from Taildrop, a download
directory, or another user-writable parent. The platform usage document gives
the exact Linux and macOS paths and commands; each helper fails closed if its
binary/key trust chain is not root-controlled.

The archive is for a parallel, tagged sidecar trial. Do not copy these files
over an installed Tailscale application or daemon, and do not reuse the
production state directory or socket. Read `real-wan.md` completely before
activation. It defines the access-policy prerequisite, isolated TAP/feth
layout, authenticated-shape and public-direct gates, minimal A/B sequence, and
rollback rules.

The `remote/` directory contains one or both OS-specific root-only lifecycle
helpers, their usage documents, and the cross-platform `trial-gates.sh`. Each
lifecycle helper verifies architecture and bundle checksums, uses fixed
test-only state and runtime paths, registers with no Layer-2 peers, and stops
automatically before an exact two-member activation. Darwin stages private
binary copies; Linux executes the persisted checksum-verified bundle path
beneath a fully root-controlled directory chain. The gate helper owns the
bounded session-v2 capture, online authenticated/public-direct evidence, and
terminal offline analysis of the two sized probe flows. It deliberately does
not capture or certify throughput traffic; the A/B resource gates remain in
`real-wan.md`. Neither a successful `activate` nor the online gate alone is
benchmark readiness.

Programs in the paired binary archive:

- `tailscaled`: experimental sidecar daemon.
- `tailscale`: CLI; always point it at the sidecar's explicit `--socket`.
- `speedtest`: single-stream test client/server used by the A/B protocol.

Layer-2 mode and accelerated appearance mode are experimental and off by
default. The cover transport is not standards-compliant QUIC and must not be
represented as resistant to active protocol validation.
