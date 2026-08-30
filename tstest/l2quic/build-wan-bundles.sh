#!/bin/sh
set -eu

# Cross-build versioned, non-installing archives for the real-WAN sidecar
# trial. This script never modifies an installed Tailscale daemon or service.

umask 022
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
output_parent=${1:-${TMPDIR:-/tmp}/tailscale-l2wan-artifacts}
build_id=${TS_L2WAN_BUILD_ID:-$(date -u +%Y%m%dT%H%M%SZ)}

case "$build_id" in
	*[!A-Za-z0-9._-]*|'')
		echo "invalid build ID: $build_id" >&2
		exit 2
		;;
esac

mkdir -p "$output_parent"
for archive in \
	"$output_parent/tailscale-l2wan-$build_id-darwin.tar.gz" \
	"$output_parent/tailscale-l2wan-$build_id-linux.tar.gz"; do
	if [ -e "$archive" ]; then
		echo "refusing to overwrite $archive" >&2
		exit 1
	fi
done

work=$(mktemp -d "${TMPDIR:-/tmp}/tailscale-l2wan-build.XXXXXX")
cleanup() {
	rm -rf -- "$work"
}
trap cleanup EXIT INT TERM

cd "$root"
for os in darwin linux; do
	package="$work/tailscale-l2wan-$build_id-$os"
	mkdir -p "$package"
	cp "$root/tstest/l2quic/bundle-README.md" "$package/README.md"
	cp "$root/tstest/l2quic/real-wan.md" "$package/real-wan.md"
	cp "$root/docs/features/layer2.md" "$package/layer2.md"
	cp "$root/docs/architecture/quic-direct-transport.md" "$package/quic-direct-transport.md"
	cp "$root/LICENSE" "$root/VERSION.txt" "$package/"
	mkdir -p "$package/remote"
	cp "$root/tstest/l2quic/remote/$os-sidecar.sh" "$package/remote/"
	cp "$root/tstest/l2quic/remote/$os-sidecar.md" "$package/remote/"
	cp "$root/tstest/l2quic/remote/trial-gates.sh" "$package/remote/"
	chmod 0755 "$package" "$package/remote" \
		"$package/remote/$os-sidecar.sh" "$package/remote/trial-gates.sh"
	chmod 0644 "$package/remote/$os-sidecar.md" "$package/"*.md \
		"$package/LICENSE" "$package/VERSION.txt"

	for arch in amd64 arm64; do
		bin="$package/$arch"
		mkdir -p "$bin"
		CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" "$root/tool/go" build -trimpath -o "$bin/tailscaled" tailscale.com/cmd/tailscaled
		CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" "$root/tool/go" build -trimpath -o "$bin/tailscale" tailscale.com/cmd/tailscale
		CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" "$root/tool/go" build -trimpath -o "$bin/speedtest" tailscale.com/cmd/speedtest
		chmod 0755 "$bin" "$bin/tailscaled" "$bin/tailscale" "$bin/speedtest"
	done

	(
		cd "$package"
		find . -type f ! -path ./SHA256SUMS -print | LC_ALL=C sort | xargs sha256sum >SHA256SUMS
		chmod 0644 SHA256SUMS
	)
	tar -C "$work" -czf "$output_parent/tailscale-l2wan-$build_id-$os.tar.gz" "$(basename "$package")"
done

echo "$output_parent/tailscale-l2wan-$build_id-darwin.tar.gz"
echo "$output_parent/tailscale-l2wan-$build_id-linux.tar.gz"
