#!/bin/sh
set -eu

# Package only the reviewed endpoint helpers and operator documentation. This
# small archive can be delivered independently of the versioned binaries and
# deliberately contains no auth keys, state, captures, logs, or addresses.

umask 022
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
output_parent=${1:-${TMPDIR:-/tmp}/tailscale-l2wan-artifacts}
build_id=${TS_L2WAN_BUILD_ID:-$(date -u +%Y%m%dT%H%M%SZ)}
darwin_bundle=${TS_L2WAN_DARWIN_BUNDLE:-}
linux_bundle=${TS_L2WAN_LINUX_BUNDLE:-}

case "$build_id" in
	*[!A-Za-z0-9._-]*|'')
		echo "invalid build ID: $build_id" >&2
		exit 2
		;;
esac

validate_bundle_path() {
	bundle_os=$1
	bundle_path=$2
	bundle_env=$3
	case "$bundle_path" in
		/*) ;;
		*) echo "$bundle_env must be an absolute archive path" >&2; exit 2 ;;
	esac
	[ -f "$bundle_path" ] && [ ! -L "$bundle_path" ] || {
		echo "missing or symlinked approved $bundle_os archive: $bundle_path" >&2
		exit 1
	}
	bundle_name=${bundle_path##*/}
	case "$bundle_name" in
		tailscale-l2wan-*-${bundle_os}.tar.gz) ;;
		*) echo "unexpected $bundle_os archive name: $bundle_name" >&2; exit 2 ;;
	esac
}

validate_bundle_path darwin "$darwin_bundle" TS_L2WAN_DARWIN_BUNDLE
darwin_name=$bundle_name
darwin_sha=$(sha256sum "$darwin_bundle" | awk '{print $1}')
validate_bundle_path linux "$linux_bundle" TS_L2WAN_LINUX_BUNDLE
linux_name=$bundle_name
linux_sha=$(sha256sum "$linux_bundle" | awk '{print $1}')
[ "$darwin_name" != "$linux_name" ] || {
	echo "approved Darwin and Linux archive names must differ" >&2
	exit 2
}

archive="$output_parent/tailscale-l2wan-$build_id-config.tar.gz"
release_sums="$output_parent/tailscale-l2wan-$build_id-RELEASE-SHA256SUMS"
for output_file in "$archive" "$release_sums"; do
	if [ -e "$output_file" ]; then
		echo "refusing to overwrite $output_file" >&2
		exit 1
	fi
done
for remote_file in \
	linux-sidecar.sh linux-sidecar.md \
	darwin-sidecar.sh darwin-sidecar.md \
	trial-gates.sh; do
	remote_path=$root/tstest/l2quic/remote/$remote_file
	if [ ! -f "$remote_path" ] || [ -L "$remote_path" ]; then
		echo "missing, non-regular, or symlinked reviewed helper: $remote_path" >&2
		exit 1
	fi
done

mkdir -p "$output_parent"
work=$(mktemp -d "${TMPDIR:-/tmp}/tailscale-l2wan-config.XXXXXX")
cleanup() {
	rm -rf -- "$work"
}
trap cleanup EXIT INT TERM

package="$work/tailscale-l2wan-$build_id-config"
mkdir -p "$package/remote"
cp "$root/tstest/l2quic/remote/linux-sidecar.sh" "$package/remote/"
cp "$root/tstest/l2quic/remote/linux-sidecar.md" "$package/remote/"
cp "$root/tstest/l2quic/remote/darwin-sidecar.sh" "$package/remote/"
cp "$root/tstest/l2quic/remote/darwin-sidecar.md" "$package/remote/"
cp "$root/tstest/l2quic/remote/trial-gates.sh" "$package/remote/"
chmod 0755 "$package" "$package/remote" "$package/remote/"*.sh
chmod 0644 "$package/remote/"*.md
cp "$root/tstest/l2quic/real-wan.md" "$package/"
cp "$root/tstest/l2quic/bundle-README.md" "$package/README.md"
cp "$root/docs/features/layer2.md" "$package/"
cp "$root/docs/architecture/quic-direct-transport.md" "$package/"
cp "$root/LICENSE" "$root/VERSION.txt" "$package/"
{
	printf '%s  %s\n' "$darwin_sha" "$darwin_name"
	printf '%s  %s\n' "$linux_sha" "$linux_name"
} >"$package/BINARY-BUNDLE-SHA256SUMS"
chmod 0644 "$package/"*.md "$package/LICENSE" "$package/VERSION.txt" \
	"$package/BINARY-BUNDLE-SHA256SUMS"

(
	cd "$package"
	find . -type f ! -path ./SHA256SUMS -print | LC_ALL=C sort | xargs sha256sum >SHA256SUMS
	chmod 0644 SHA256SUMS
)
tar -C "$work" -czf "$archive" "$(basename "$package")"
config_sha=$(sha256sum "$archive" | awk '{print $1}')
{
	printf '%s  %s\n' "$darwin_sha" "$darwin_name"
	printf '%s  %s\n' "$linux_sha" "$linux_name"
	printf '%s  %s\n' "$config_sha" "${archive##*/}"
} >"$release_sums"
chmod 0644 "$release_sums"
echo "$archive"
echo "$release_sums"
