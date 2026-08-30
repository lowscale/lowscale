#!/bin/sh
# Root-only lifecycle helper for the isolated Darwin Layer-2 WAN sidecar.
# It never changes the installed Tailscale service, PF, forwarding, bridges,
# default routes, or any path outside its fixed experiment-owned directories.

set -eu
set -f
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
LC_ALL=C
export LC_ALL

prog=${0##*/}
state_base=/var/db/tailscale-l2wan
run_base=/var/run/tailscale-l2wan
log_base=/var/log/tailscale-l2wan
host_if=feth4100
peer_if=feth9100
l2_addr=198.18.77.2
l2_mask=255.255.255.252
l2_mtu=1230

usage() {
	cat >&2 <<EOF
usage:
  $prog register INSTANCE HOSTNAME PORT BIN_DIR AUTH_KEY_FILE
  $prog activate INSTANCE PEER_TS_IP_A,PEER_TS_IP_B [plain|fast]
  $prog status INSTANCE
  $prog stop INSTANCE

register starts the sidecar with an empty Layer-2 membership and both QUIC
modes disabled. activate requires exactly two distinct canonical Tailscale
IPv4 addresses, including this sidecar's address. Its default mode is fast;
plain exists only for the A/B reference phase. Registration stops the sidecar
after recording its address, so membership can be checked before activation.
EOF
	exit 2
}

die() {
	echo "$prog: $*" >&2
	exit 1
}

need_root_darwin() {
	[ "$(/usr/bin/id -u)" = 0 ] || die "must run as root"
	[ "$(/usr/bin/uname -s)" = Darwin ] || die "this helper is Darwin-only"
}

validate_instance() {
	instance=$1
	[ -n "$instance" ] || die "INSTANCE is empty"
	[ "${#instance}" -le 64 ] || die "INSTANCE is longer than 64 characters"
	case "$instance" in
		*[!A-Za-z0-9._-]*) die "INSTANCE contains an unsafe character" ;;
	esac
	case "$instance" in
		.*|-*) die "INSTANCE must not begin with dot or hyphen" ;;
	esac

	state_dir=$state_base/$instance
	run_dir=$run_base/$instance
	log_dir=$log_base/$instance
	bin_dir=$state_dir/bin
	daemon=$bin_dir/tailscaled
	cli=$bin_dir/tailscale
	speedtest=$bin_dir/speedtest
	config=$state_dir/instance.conf
	registered_status=$state_dir/registered-status.json
	fingerprint=$state_dir/feth.fingerprint
	pidfile=$run_dir/tailscaled.pid
	identity=$run_dir/tailscaled.identity
	socket=$run_dir/tailscaled.sock
}

reject_newline() {
	case "$1" in
		*'
'*) die "$2 contains a newline" ;;
	esac
}

validate_hostname() {
	hostname=$1
	[ -n "$hostname" ] || die "HOSTNAME is empty"
	[ "${#hostname}" -le 63 ] || die "HOSTNAME is longer than 63 characters"
	case "$hostname" in
		*[!A-Za-z0-9-]*|-*|*-) die "HOSTNAME must contain only letters, digits, and interior hyphens" ;;
	esac
}

validate_port() {
	port=$1
	case "$port" in
		''|*[!0-9]*) die "PORT must be a decimal integer" ;;
	esac
	[ "$port" -ge 49152 ] 2>/dev/null && [ "$port" -le 65535 ] 2>/dev/null ||
		die "PORT must be a fixed high port in 49152..65535"
}

mode_bits() {
	/usr/bin/stat -f '%Lp' "$1" 2>/dev/null || die "cannot stat permissions for $1"
}

owner_uid() {
	/usr/bin/stat -f '%u' "$1" 2>/dev/null || die "cannot stat owner for $1"
}

require_root_private_dir() {
	path=$1
	[ -d "$path" ] && [ ! -L "$path" ] || die "$path is not a non-symlink directory"
	[ "$(owner_uid "$path")" = 0 ] || die "$path is not owned by root"
	case "$(mode_bits "$path")" in
		700|0700) ;;
		*) die "$path must have mode 0700" ;;
	esac
}

make_root_private_dir() {
	path=$1
	if [ -e "$path" ] || [ -L "$path" ]; then
		require_root_private_dir "$path"
	else
		/bin/mkdir -m 700 "$path" || die "cannot create $path"
		require_root_private_dir "$path"
	fi
}

require_regular_nonsymlink() {
	path=$1
	[ -f "$path" ] && [ ! -L "$path" ] || die "$path must be a regular non-symlink file"
}

require_root_not_writable_by_others() {
	path=$1
	[ "$(owner_uid "$path")" = 0 ] || die "$path is not owned by root"
	permissions=$(mode_bits "$path")
	echo "$permissions" | /usr/bin/awk '
		length($0) < 3 { exit 1 }
		{
			group = substr($0, length($0)-1, 1)
			other = substr($0, length($0), 1)
			if (group ~ /[2367]/ || other ~ /[2367]/) exit 1
		}
	' || die "$path is writable by group or other"
}

require_root_trusted_directory_chain() {
	path=$1
	case "$path" in
		/*) ;;
		*) die "trusted directory path must be absolute: $path" ;;
	esac
	[ "$(CDPATH= cd -P "$path" 2>/dev/null && pwd)" = "$path" ] ||
		die "trusted directory path must be canonical: $path"
	while :; do
		[ -d "$path" ] && [ ! -L "$path" ] || die "$path is not a non-symlink directory"
		[ "$(owner_uid "$path")" = 0 ] || die "$path is not owned by root"
		permissions=$(mode_bits "$path")
		[ $((0$permissions & 022)) -eq 0 ] || die "$path is writable by group or other"
		[ "$path" = / ] && break
		path=${path%/*}
		[ -n "$path" ] || path=/
	done
}

sha256_file() {
	/usr/bin/shasum -a 256 "$1" | /usr/bin/awk 'NF >= 1 { print $1; exit }'
}

manifest_hash() {
	manifest=$1
	rel=$2
	require_regular_nonsymlink "$manifest"
	/usr/bin/awk -v f="$rel" '
		$2 == f { n++; hash = $1 }
		END {
			if (n != 1 || length(hash) != 64 || hash ~ /[^0-9a-fA-F]/) exit 1
			print tolower(hash)
		}' "$manifest" || die "missing or ambiguous checksum for $rel in $manifest"
}

stage_binaries() {
	source_arg=$1
	reject_newline "$source_arg" BIN_DIR
	[ -d "$source_arg" ] && [ ! -L "$source_arg" ] ||
		die "BIN_DIR must be a non-symlink directory"
	source_bin=$(CDPATH= cd -P "$source_arg" && pwd) || die "cannot resolve BIN_DIR"
	case "$source_bin" in
		/Applications/Tailscale.app/*|/Library/*|/System/*|/usr/*|/bin/*|/sbin/*|/opt/homebrew/*)
			die "refusing a production or system BIN_DIR: $source_bin"
		;;
	esac

	source_daemon=$source_bin/tailscaled
	source_cli=$source_bin/tailscale
	source_speedtest=$source_bin/speedtest
	require_root_not_writable_by_others "$source_bin"
	require_regular_nonsymlink "$source_daemon"
	require_regular_nonsymlink "$source_cli"
	require_regular_nonsymlink "$source_speedtest"
	require_root_not_writable_by_others "$source_daemon"
	require_root_not_writable_by_others "$source_cli"
	require_root_not_writable_by_others "$source_speedtest"
	[ -x "$source_daemon" ] && [ -x "$source_cli" ] && [ -x "$source_speedtest" ] || die "bundle binaries are not executable"

	bundle_root=$(CDPATH= cd -P "$source_bin/.." && pwd) || die "cannot resolve bundle root"
	require_root_trusted_directory_chain "$bundle_root"
	require_root_trusted_directory_chain "$source_bin"
	require_root_not_writable_by_others "$bundle_root"
	arch=${source_bin##*/}
	case "$arch" in
		amd64)
			[ "$(/usr/bin/uname -m)" = x86_64 ] || die "amd64 bundle does not match this Mac"
			/usr/bin/file -b "$source_daemon" | /usr/bin/grep -q '^Mach-O 64-bit executable x86_64' || die "tailscaled is not a Darwin amd64 executable"
			/usr/bin/file -b "$source_cli" | /usr/bin/grep -q '^Mach-O 64-bit executable x86_64' || die "tailscale is not a Darwin amd64 executable"
			/usr/bin/file -b "$source_speedtest" | /usr/bin/grep -q '^Mach-O 64-bit executable x86_64' || die "speedtest is not a Darwin amd64 executable"
		;;
		arm64)
			[ "$(/usr/bin/uname -m)" = arm64 ] || die "arm64 bundle does not match this Mac"
			/usr/bin/file -b "$source_daemon" | /usr/bin/grep -q '^Mach-O 64-bit executable arm64' || die "tailscaled is not a Darwin arm64 executable"
			/usr/bin/file -b "$source_cli" | /usr/bin/grep -q '^Mach-O 64-bit executable arm64' || die "tailscale is not a Darwin arm64 executable"
			/usr/bin/file -b "$source_speedtest" | /usr/bin/grep -q '^Mach-O 64-bit executable arm64' || die "speedtest is not a Darwin arm64 executable"
		;;
		*) die "BIN_DIR basename must be amd64 or arm64" ;;
	esac
	manifest=$bundle_root/SHA256SUMS
	require_root_not_writable_by_others "$manifest"
	want_daemon=$(manifest_hash "$manifest" "./$arch/tailscaled")
	want_cli=$(manifest_hash "$manifest" "./$arch/tailscale")
	want_speedtest=$(manifest_hash "$manifest" "./$arch/speedtest")
	[ "$(sha256_file "$source_daemon")" = "$want_daemon" ] || die "tailscaled checksum does not match SHA256SUMS"
	[ "$(sha256_file "$source_cli")" = "$want_cli" ] || die "tailscale checksum does not match SHA256SUMS"
	[ "$(sha256_file "$source_speedtest")" = "$want_speedtest" ] || die "speedtest checksum does not match SHA256SUMS"

	/bin/mkdir -m 700 "$bin_dir" || die "cannot create private binary directory"
	/bin/cp "$source_daemon" "$daemon"
	/bin/cp "$source_cli" "$cli"
	/bin/cp "$source_speedtest" "$speedtest"
	/usr/sbin/chown 0:wheel "$daemon" "$cli" "$speedtest"
	/bin/chmod 500 "$daemon" "$cli" "$speedtest"
	require_regular_nonsymlink "$daemon"
	require_regular_nonsymlink "$cli"
	require_regular_nonsymlink "$speedtest"
	[ "$(owner_uid "$daemon")" = 0 ] && [ "$(owner_uid "$cli")" = 0 ] && [ "$(owner_uid "$speedtest")" = 0 ] || die "private binary copies are not root-owned"
	[ "$(sha256_file "$daemon")" = "$want_daemon" ] || die "private tailscaled copy changed during staging"
	[ "$(sha256_file "$cli")" = "$want_cli" ] || die "private tailscale copy changed during staging"
	[ "$(sha256_file "$speedtest")" = "$want_speedtest" ] || die "private speedtest copy changed during staging"
	daemon_sha=$want_daemon
	cli_sha=$want_cli
	speedtest_sha=$want_speedtest
}

meta_get() {
	key=$1
	/usr/bin/awk -v key="$key" '
		index($0, key "=") == 1 { n++; value = substr($0, length(key) + 2) }
		END { if (n != 1) exit 1; print value }
	' "$config" || die "invalid or missing $key in $config"
}

load_config() {
	require_root_private_dir "$state_base"
	require_root_private_dir "$run_base"
	require_root_private_dir "$log_base"
	require_root_private_dir "$state_dir"
	require_root_private_dir "$run_dir"
	require_root_private_dir "$log_dir"
	require_root_private_dir "$bin_dir"
	require_regular_nonsymlink "$config"
	[ "$(owner_uid "$config")" = 0 ] || die "$config is not root-owned"
	case "$(mode_bits "$config")" in 600|0600) ;; *) die "$config must have mode 0600" ;; esac
	if [ -e "$fingerprint" ] || [ -L "$fingerprint" ]; then
		require_regular_nonsymlink "$fingerprint"
		[ "$(owner_uid "$fingerprint")" = 0 ] || die "$fingerprint is not root-owned"
		case "$(mode_bits "$fingerprint")" in 600|0600) ;; *) die "$fingerprint must have mode 0600" ;; esac
	fi
	if [ -e "$registered_status" ] || [ -L "$registered_status" ]; then
		require_regular_nonsymlink "$registered_status"
		[ "$(owner_uid "$registered_status")" = 0 ] || die "$registered_status is not root-owned"
		case "$(mode_bits "$registered_status")" in 600|0600) ;; *) die "$registered_status must have mode 0600" ;; esac
	fi
	[ "$(meta_get version)" = 1 ] || die "unsupported instance configuration version"
	port=$(meta_get port)
	validate_port "$port"
	registered_self=$(meta_get self_ipv4)
	if [ -n "$registered_self" ]; then
		registered_self_canonical=$(canonical_ts_ipv4 "$registered_self") || die "invalid registered self IPv4 in $config"
		[ "$registered_self" = "$registered_self_canonical" ] || die "non-canonical registered self IPv4 in $config"
	fi
	daemon_sha=$(meta_get daemon_sha256)
	cli_sha=$(meta_get cli_sha256)
	speedtest_sha=$(meta_get speedtest_sha256)
	require_regular_nonsymlink "$daemon"
	require_regular_nonsymlink "$cli"
	require_regular_nonsymlink "$speedtest"
	[ "$(owner_uid "$daemon")" = 0 ] && [ "$(owner_uid "$cli")" = 0 ] && [ "$(owner_uid "$speedtest")" = 0 ] || die "private binaries are not root-owned"
	case "$(mode_bits "$daemon")" in 500|0500) ;; *) die "$daemon must have mode 0500" ;; esac
	case "$(mode_bits "$cli")" in 500|0500) ;; *) die "$cli must have mode 0500" ;; esac
	case "$(mode_bits "$speedtest")" in 500|0500) ;; *) die "$speedtest must have mode 0500" ;; esac
	[ "$(sha256_file "$daemon")" = "$daemon_sha" ] || die "private tailscaled checksum changed"
	[ "$(sha256_file "$cli")" = "$cli_sha" ] || die "private tailscale checksum changed"
	[ "$(sha256_file "$speedtest")" = "$speedtest_sha" ] || die "private speedtest checksum changed"
}

interface_exists() {
	/sbin/ifconfig "$1" >/dev/null 2>&1
}

address_in_use() {
	/sbin/ifconfig -a inet 2>/dev/null | /usr/bin/awk -v ip="$l2_addr" '$1 == "inet" && $2 == ip { found = 1 } END { exit !found }'
}

benchmark_route_in_use() {
	/usr/sbin/netstat -rn -f inet 2>/dev/null | /usr/bin/awk '
		function pow2(n, out, i) { out = 1; for (i = 0; i < n; i++) out *= 2; return out }
		function overlaps_target(text, parts, addr, prefix, n, count, first, size, last) {
			if (text == "default" || text !~ /^[0-9]/) return 0
			count = split(text, parts, "/")
			addr = parts[1]
			if (count == 2) {
				prefix = parts[2] + 0
				if (parts[2] !~ /^[0-9]+$/ || prefix < 0 || prefix > 32) return 0
			} else {
				prefix = 32
			}
			n = split(addr, parts, ".")
			if (n < 1 || n > 4) return 0
			first = 0
			for (i = 1; i <= 4; i++) {
				value = i <= n ? parts[i] + 0 : 0
				if (i <= n && (parts[i] !~ /^[0-9]+$/ || value > 255)) return 0
				first = first * 256 + value
			}
			if (count == 1 && n < 4) prefix = n * 8
			size = pow2(32-prefix)
			first = int(first / size) * size
			last = first + size - 1
			return first <= 3323088131 && last >= 3323088128
		}
		NR > 1 && overlaps_target($1) { found = 1 }
		END { exit !found }
	'
}

assert_forwarding_off() {
	[ "$(/usr/sbin/sysctl -n net.inet.ip.forwarding)" = 0 ] || die "IPv4 forwarding is enabled; refusing to change it"
	[ "$(/usr/sbin/sysctl -n net.inet6.ip6.forwarding)" = 0 ] || die "IPv6 forwarding is enabled; refusing to change it"
}

assert_not_bridged() {
	check_if=$1
	for bridge in $(/sbin/ifconfig -g bridge 2>/dev/null || true); do
		if /sbin/ifconfig "$bridge" 2>/dev/null | /usr/bin/awk -v i="$check_if" '$1 == "member:" && $2 == i { found = 1 } END { exit !found }'; then
			die "$check_if is a member of $bridge"
		fi
	done
}

assert_no_default_on_feth() {
	for route_if in "$host_if" "$peer_if"; do
		for family in inet inet6; do
			if /usr/sbin/netstat -rn -f "$family" 2>/dev/null | /usr/bin/awk -v i="$route_if" '
				$1 == "default" { for (n = 1; n <= NF; n++) if ($n == i) found = 1 }
				END { exit !found }
			'; then
				die "a $family default route uses $route_if"
			fi
		done
	done
}

assert_port_free() {
	/usr/sbin/lsof -nP -iUDP:"$port" >/dev/null 2>&1 && die "UDP port $port is already in use"
}

preflight_start() {
	[ ! -e "$pidfile" ] && [ ! -L "$pidfile" ] || die "PID path already exists: $pidfile"
	[ ! -e "$identity" ] && [ ! -L "$identity" ] || die "process identity path already exists: $identity"
	[ ! -e "$socket" ] && [ ! -L "$socket" ] || die "socket path already exists: $socket"
	interface_exists "$host_if" && die "$host_if already exists"
	interface_exists "$peer_if" && die "$peer_if already exists"
	address_in_use && die "$l2_addr is already assigned"
	benchmark_route_in_use && die "an existing route overlaps 198.18.77.0/30"
	assert_forwarding_off
	assert_port_free
}

interface_index() {
	/sbin/ifconfig -v "$1" 2>/dev/null | /usr/bin/awk '
		NR == 1 { for (n = 1; n < NF; n++) if ($n == "index" && $(n+1) ~ /^[0-9]+$/) { print $(n+1); exit } }
	'
}

interface_mac() {
	/sbin/ifconfig "$1" 2>/dev/null | /usr/bin/awk '
		$1 == "ether" && $2 ~ /^([0-9a-fA-F][0-9a-fA-F]:){5}[0-9a-fA-F][0-9a-fA-F]$/ { print tolower($2); exit }
	'
}

record_fingerprint() {
	host_index=$(interface_index "$host_if")
	host_mac=$(interface_mac "$host_if")
	peer_index=$(interface_index "$peer_if")
	peer_mac=$(interface_mac "$peer_if")
	[ -n "$host_index" ] && [ -n "$host_mac" ] && [ -n "$peer_index" ] && [ -n "$peer_mac" ] ||
		die "could not fingerprint both feth interfaces"
	if [ -e "$fingerprint" ] || [ -L "$fingerprint" ]; then
		require_regular_nonsymlink "$fingerprint"
		[ "$(owner_uid "$fingerprint")" = 0 ] || die "old feth fingerprint is not root-owned"
		archive=$log_dir/$stamp-previous.feth.fingerprint
		[ ! -e "$archive" ] && [ ! -L "$archive" ] || die "fingerprint archive already exists"
		/bin/mv "$fingerprint" "$archive"
	fi
	fingerprint_new=$state_dir/.feth.fingerprint.$$
	[ ! -e "$fingerprint_new" ] && [ ! -L "$fingerprint_new" ] || die "temporary fingerprint path exists"
	{
		echo "$host_if $host_index $host_mac"
		echo "$peer_if $peer_index $peer_mac"
	} >"$fingerprint_new"
	/usr/sbin/chown 0:wheel "$fingerprint_new"
	/bin/chmod 600 "$fingerprint_new"
	/bin/mv "$fingerprint_new" "$fingerprint"
}

fingerprint_field() {
	name=$1
	field=$2
	/usr/bin/awk -v name="$name" -v field="$field" '$1 == name && NF == 3 { n++; value = $field } END { if (n != 1) exit 1; print value }' "$fingerprint"
}

fingerprints_match() {
	require_regular_nonsymlink "$fingerprint"
	[ "$(owner_uid "$fingerprint")" = 0 ] || return 1
	case "$(mode_bits "$fingerprint")" in 600|0600) ;; *) return 1 ;; esac
	for check_if in "$host_if" "$peer_if"; do
		interface_exists "$check_if" || return 1
		want_index=$(fingerprint_field "$check_if" 2) || return 1
		want_mac=$(fingerprint_field "$check_if" 3) || return 1
		[ "$(interface_index "$check_if")" = "$want_index" ] || return 1
		[ "$(interface_mac "$check_if")" = "$want_mac" ] || return 1
	done
	return 0
}

assert_daemon_owns_port() {
	check_pid=$1
	/usr/sbin/lsof -nP -a -p "$check_pid" -iUDP:"$port" >/dev/null 2>&1 ||
		die "recorded sidecar PID $check_pid does not own UDP port $port"
}

assert_feth_configuration() {
	fingerprints_match || die "feth ownership fingerprint changed"
	assert_not_bridged "$host_if"
	assert_not_bridged "$peer_if"
	assert_no_default_on_feth
	assert_forwarding_off

	mtu=$(/sbin/ifconfig "$host_if" | /usr/bin/awk 'NR == 1 { for (n = 1; n < NF; n++) if ($n == "mtu") { print $(n+1); exit } }')
	[ "$mtu" = "$l2_mtu" ] || die "$host_if MTU is $mtu, expected $l2_mtu"
	peer_mtu=$(/sbin/ifconfig "$peer_if" | /usr/bin/awk 'NR == 1 { for (n = 1; n < NF; n++) if ($n == "mtu") { print $(n+1); exit } }')
	[ "$peer_mtu" = "$l2_mtu" ] || die "$peer_if MTU is $peer_mtu, expected $l2_mtu"
	inet_count=$(/sbin/ifconfig "$host_if" | /usr/bin/awk '$1 == "inet" { n++ } END { print n+0 }')
	[ "$inet_count" = 1 ] || die "$host_if must have exactly one IPv4 address"
	/sbin/ifconfig "$host_if" | /usr/bin/awk -v ip="$l2_addr" '$1 == "inet" && $2 == ip && $4 == "0xfffffffc" { found = 1 } END { exit !found }' ||
		die "$host_if does not have exactly $l2_addr/30"
	peer_inet_count=$(/sbin/ifconfig "$peer_if" | /usr/bin/awk '$1 == "inet" { n++ } END { print n+0 }')
	[ "$peer_inet_count" = 0 ] || die "$peer_if unexpectedly has an IPv4 address"
}

wait_for_feth_and_socket() {
	n=0
	while [ "$n" -lt 150 ]; do
		if ! /bin/kill -0 "$sidecar_pid" 2>/dev/null; then
			die "sidecar exited during startup; inspect $sidecar_log"
		fi
		if interface_exists "$host_if" && interface_exists "$peer_if" && [ -S "$socket" ]; then
			return 0
		fi
		n=$((n + 1))
		/bin/sleep 0.1
	done
	die "timed out waiting for sidecar socket and feth pair; inspect $sidecar_log"
}

normalized_start_time() {
	/bin/ps -ww -p "$1" -o lstart= 2>/dev/null | /usr/bin/awk '{$1=$1; print}'
}

current_command() {
	/bin/ps -ww -p "$1" -o command= 2>/dev/null
}

identity_get() {
	key=$1
	/usr/bin/awk -v key="$key" '
		index($0, key "=") == 1 { n++; value = substr($0, length(key) + 2) }
		END { if (n != 1) exit 1; print value }
	' "$identity"
}

pid_is_owned_sidecar() {
	check_pid=$1
	/bin/kill -0 "$check_pid" 2>/dev/null || return 1
	require_regular_nonsymlink "$identity"
	[ "$(owner_uid "$identity")" = 0 ] || return 1
	case "$(mode_bits "$identity")" in 600|0600) ;; *) return 1 ;; esac
	[ "$(identity_get pid)" = "$check_pid" ] || return 1
	[ "$(normalized_start_time "$check_pid")" = "$(identity_get start)" ] || return 1
	[ "$(current_command "$check_pid")" = "$(identity_get command)" ] || return 1
	[ "$(identity_get daemon_sha256)" = "$daemon_sha" ] || return 1
	[ "$(sha256_file "$daemon")" = "$daemon_sha" ] || return 1
	return 0
}

write_process_identity() {
	sidecar_start=$(normalized_start_time "$sidecar_pid")
	actual_command=$(current_command "$sidecar_pid")
	[ -n "$sidecar_start" ] || die "could not read sidecar start marker"
	[ "$sidecar_start" = "$spawn_start" ] || die "sidecar process generation changed before identity was recorded"
	[ "$actual_command" = "$expected_command" ] || die "unexpected sidecar command line: $actual_command"
	{
		echo "pid=$sidecar_pid"
		echo "start=$sidecar_start"
		echo "command=$expected_command"
		echo "daemon_sha256=$daemon_sha"
		echo "mode=$sidecar_mode"
		echo "peers=$peers"
		echo "direct_quic=false"
		echo "fast=$fast"
		echo "omit_local=true"
		echo "log=$sidecar_log"
	} >"$identity"
	echo "$sidecar_pid" >"$pidfile"
	/usr/sbin/chown 0:wheel "$identity" "$pidfile"
	/bin/chmod 600 "$identity" "$pidfile"
}

read_pid() {
	require_regular_nonsymlink "$pidfile"
	[ "$(owner_uid "$pidfile")" = 0 ] || die "$pidfile is not root-owned"
	case "$(mode_bits "$pidfile")" in 600|0600) ;; *) die "$pidfile must have mode 0600" ;; esac
	pid=$(/bin/cat "$pidfile")
	case "$pid" in
		''|*[!0-9]*) die "invalid PID file $pidfile" ;;
	esac
	[ "$pid" -gt 1 ] || die "unsafe PID $pid"
}

destroy_feth_if_still_owned() {
	host_present=false
	peer_present=false
	interface_exists "$host_if" && host_present=true
	interface_exists "$peer_if" && peer_present=true
	if [ "$host_present" = false ] && [ "$peer_present" = false ]; then
		return 0
	fi
	[ "$host_present" = true ] && [ "$peer_present" = true ] ||
		die "only one feth interface remains; refusing cleanup"
	fingerprints_match || die "feth fingerprint changed; refusing cleanup"
	assert_not_bridged "$host_if"
	assert_not_bridged "$peer_if"
	assert_no_default_on_feth
	# A Darwin feth peer survives destruction of its partner. Recheck each
	# recorded identity immediately before destroying that exact interface.
	want_peer_index=$(fingerprint_field "$peer_if" 2)
	want_peer_mac=$(fingerprint_field "$peer_if" 3)
	[ "$(interface_index "$peer_if")" = "$want_peer_index" ] &&
		[ "$(interface_mac "$peer_if")" = "$want_peer_mac" ] ||
		die "$peer_if changed before cleanup"
	/sbin/ifconfig "$peer_if" destroy || die "could not destroy owned $peer_if"
	want_host_index=$(fingerprint_field "$host_if" 2)
	want_host_mac=$(fingerprint_field "$host_if" 3)
	[ "$(interface_index "$host_if")" = "$want_host_index" ] &&
		[ "$(interface_mac "$host_if")" = "$want_host_mac" ] ||
		die "$host_if changed before cleanup"
	/sbin/ifconfig "$host_if" destroy || die "could not destroy owned $host_if"
	! interface_exists "$host_if" && ! interface_exists "$peer_if" || die "owned feth pair remains after destroy"
}

remove_runtime_files() {
	if [ -e "$socket" ] || [ -L "$socket" ]; then
		[ -S "$socket" ] && [ ! -L "$socket" ] || die "refusing to remove non-socket path $socket"
		/bin/rm "$socket"
	fi
	[ ! -e "$pidfile" ] || /bin/rm "$pidfile"
	[ ! -e "$identity" ] || /bin/rm "$identity"
}

archive_runtime_identity() {
	[ -e "$identity" ] && [ ! -L "$identity" ] || return 0
	require_regular_nonsymlink "$identity"
	[ "$(owner_uid "$identity")" = 0 ] || die "$identity is not root-owned"
	case "$(mode_bits "$identity")" in 600|0600) ;; *) die "$identity must have mode 0600" ;; esac
	identity_log=$(identity_get log) || die "runtime identity has no log path"
	case "$identity_log" in
		"$log_dir"/*.log) ;;
		*) die "runtime identity contains an unsafe log path" ;;
	esac
	identity_archive=$identity_log.identity
	if [ -e "$identity_archive" ] || [ -L "$identity_archive" ]; then
		require_regular_nonsymlink "$identity_archive"
		[ "$(owner_uid "$identity_archive")" = 0 ] || die "$identity_archive is not root-owned"
		case "$(mode_bits "$identity_archive")" in 600|0600) ;; *) die "$identity_archive must have mode 0600" ;; esac
		/usr/bin/cmp -s "$identity" "$identity_archive" || die "existing runtime identity archive differs"
	else
		/bin/cp "$identity" "$identity_archive"
		/usr/sbin/chown 0:wheel "$identity_archive"
		/bin/chmod 600 "$identity_archive"
	fi
}

stop_owned_sidecar() {
	if [ -e "$pidfile" ] || [ -L "$pidfile" ]; then
		read_pid
		if /bin/kill -0 "$pid" 2>/dev/null; then
			pid_is_owned_sidecar "$pid" || die "PID $pid is not the recorded sidecar; refusing to signal it"
			/bin/kill -TERM "$pid"
			n=0
			while /bin/kill -0 "$pid" 2>/dev/null && [ "$n" -lt 100 ]; do
				n=$((n + 1))
				/bin/sleep 0.1
			done
			if /bin/kill -0 "$pid" 2>/dev/null; then
				pid_is_owned_sidecar "$pid" || die "PID identity changed after TERM; refusing KILL"
				/bin/kill -KILL "$pid"
				n=0
				while /bin/kill -0 "$pid" 2>/dev/null && [ "$n" -lt 20 ]; do
					n=$((n + 1))
					/bin/sleep 0.1
				done
				! /bin/kill -0 "$pid" 2>/dev/null || die "sidecar PID $pid did not exit"
			fi
		fi
	elif [ -e "$identity" ] || [ -L "$identity" ]; then
		die "process identity exists without a PID file"
	fi
	archive_runtime_identity
	destroy_feth_if_still_owned
	remove_runtime_files
	/usr/sbin/lsof -nP -iUDP:"$port" >/dev/null 2>&1 && die "UDP port $port is still in use after sidecar stop"
}

start_guard_exit() {
	rc=$?
	trap - EXIT HUP INT TERM
	if [ "${start_guard:-off}" = armed ]; then
		# Once the identity files exist, normal teardown validates PID, process
		# start time, exact argv, and binary digest before signaling. If startup
		# failed earlier, signal only the just-spawned PID whose argv still
		# exactly matches what this invocation launched.
		if [ -e "$pidfile" ] || [ -L "$pidfile" ]; then
			( stop_owned_sidecar ) || echo "$prog: automatic sidecar cleanup failed; inspect exact recorded PID and feth fingerprints" >&2
		elif [ -n "${sidecar_pid:-}" ] && /bin/kill -0 "$sidecar_pid" 2>/dev/null; then
			if [ -n "${spawn_start:-}" ] &&
				[ "$(normalized_start_time "$sidecar_pid")" = "$spawn_start" ] &&
				[ "$(current_command "$sidecar_pid")" = "$expected_command" ]; then
				/bin/kill -TERM "$sidecar_pid" 2>/dev/null || true
			fi
		fi
	fi
	exit "$rc"
}

arm_start_guard() {
	start_guard=armed
	trap start_guard_exit EXIT
	trap 'exit 129' HUP
	trap 'exit 130' INT
	trap 'exit 143' TERM
}

disarm_start_guard() {
	start_guard=off
	trap - EXIT HUP INT TERM
}

start_sidecar() {
	sidecar_mode=$1
	peers=$2
	preflight_start

	stamp=$(/bin/date -u +%Y%m%dT%H%M%SZ)
	sidecar_log=$log_dir/$stamp-$sidecar_mode.log
	[ ! -e "$sidecar_log" ] && [ ! -L "$sidecar_log" ] || die "log path already exists: $sidecar_log"
	: >"$sidecar_log"
	/usr/sbin/chown 0:wheel "$sidecar_log"
	/bin/chmod 600 "$sidecar_log"

	case "$sidecar_mode" in
		register|plain)
			fast=false
		;;
		fast)
			fast=true
		;;
		*) die "invalid internal sidecar mode $sidecar_mode" ;;
	esac

	expected_command="$daemon --tun=tap:$host_if --statedir=$state_dir --socket=$socket --port=$port --syspolicy-file= --no-logs-no-support"
	arm_start_guard
	/usr/bin/nohup /usr/bin/env -i \
		PATH=/usr/bin:/bin:/usr/sbin:/sbin \
		LC_ALL=C \
		TS_DEBUG_ENV_FILE=/dev/null \
		TS_DEBUG_OMIT_LOCAL_ADDRS=true \
		TS_EXPERIMENTAL_L2_PEERS="$peers" \
		TS_EXPERIMENTAL_DIRECT_QUIC=false \
		TS_EXPERIMENTAL_DIRECT_QUIC_FAST="$fast" \
		"$daemon" \
		"--tun=tap:$host_if" \
		"--statedir=$state_dir" \
		"--socket=$socket" \
		"--port=$port" \
		--syspolicy-file= \
		--no-logs-no-support </dev/null >>"$sidecar_log" 2>&1 &
	sidecar_pid=$!
	spawn_start=''
	n=0
	while [ "$n" -lt 20 ]; do
		/bin/kill -0 "$sidecar_pid" 2>/dev/null || die "sidecar exited before process identity was recorded; inspect $sidecar_log"
		candidate_start=$(normalized_start_time "$sidecar_pid")
		if [ -n "$candidate_start" ] && [ "$(current_command "$sidecar_pid")" = "$expected_command" ]; then
			spawn_start=$candidate_start
			break
		fi
		n=$((n + 1))
		/bin/sleep 0.1
	done
	[ -n "$spawn_start" ] && [ "$(current_command "$sidecar_pid")" = "$expected_command" ] ||
		die "sidecar did not reach its expected process identity; inspect $sidecar_log"

	# From this point, any failure must stop only the process just started. The
	# identity file is written before configuration so teardown can defend PID
	# reuse with PID, start marker, exact argv, and binary digest.
	write_process_identity
	assert_recorded_transport
	wait_for_feth_and_socket
	assert_daemon_owns_port "$sidecar_pid"
	record_fingerprint
	/sbin/ifconfig "$host_if" inet "$l2_addr" netmask "$l2_mask" mtu "$l2_mtu" up
	assert_feth_configuration
}

validate_auth_key_file() {
	auth_arg=$1
	reject_newline "$auth_arg" AUTH_KEY_FILE
	case "$auth_arg" in
		/*) ;;
		*) die "AUTH_KEY_FILE must be an absolute path" ;;
	esac
	auth_parent_arg=${auth_arg%/*}
	[ -n "$auth_parent_arg" ] || auth_parent_arg=/
	auth_leaf=${auth_arg##*/}
	[ -n "$auth_leaf" ] || die "AUTH_KEY_FILE must name a file"
	auth_parent=$(CDPATH= cd -P "$auth_parent_arg" 2>/dev/null && pwd) ||
		die "cannot resolve AUTH_KEY_FILE parent"
	if [ "$auth_parent" = / ]; then
		auth_file=/$auth_leaf
	else
		auth_file=$auth_parent/$auth_leaf
	fi
	require_root_trusted_directory_chain "$auth_parent"
	require_regular_nonsymlink "$auth_file"
	[ "$(owner_uid "$auth_file")" = 0 ] || die "AUTH_KEY_FILE must be owned by root"
	case "$(mode_bits "$auth_file")" in
		600|0600) ;;
		*) die "AUTH_KEY_FILE must have mode 0600" ;;
	esac
	[ -s "$auth_file" ] || die "AUTH_KEY_FILE is empty"
}

canonical_ts_ipv4() {
	echo "$1" | /usr/bin/awk -F. '
		NF != 4 { exit 1 }
		{
			for (n = 1; n <= 4; n++) {
				if ($n !~ /^[0-9]+$/ || $n ~ /^0[0-9]+$/ || $n + 0 > 255) exit 1
			}
			if ($1 != 100 || $2 + 0 < 64 || $2 + 0 > 127) exit 1
			print $1 "." $2 "." $3 "." $4
		}'
}

validate_exact_pair() {
	pair=$1
	reject_newline "$pair" PEER_LIST
	case "$pair" in
		*,*) ;;
		*) die "peer list must contain exactly one comma" ;;
	esac
	first=${pair%%,*}
	second=${pair#*,}
	case "$second" in
		*,*) die "peer list must contain exactly two addresses" ;;
	esac
	first_canonical=$(canonical_ts_ipv4 "$first") || die "invalid canonical Tailscale IPv4: $first"
	second_canonical=$(canonical_ts_ipv4 "$second") || die "invalid canonical Tailscale IPv4: $second"
	[ "$first" = "$first_canonical" ] && [ "$second" = "$second_canonical" ] || die "peer addresses are not canonical"
	[ "$first" != "$second" ] || die "peer addresses must be distinct"
	peers=$first,$second
}

assert_recorded_transport() {
	recorded_mode=$(identity_get mode) || die "runtime identity has no mode"
	recorded_peers=$(identity_get peers) || die "runtime identity has no peer set"
	recorded_direct=$(identity_get direct_quic) || die "runtime identity has no real-QUIC setting"
	recorded_fast=$(identity_get fast) || die "runtime identity has no accelerated setting"
	recorded_omit_local=$(identity_get omit_local) || die "runtime identity has no local-advertisement setting"
	[ "$recorded_direct" = false ] || die "runtime identity unexpectedly enabled real QUIC"
	[ "$recorded_omit_local" = true ] || die "runtime identity does not suppress local endpoint advertisement"
	case "$recorded_mode" in
		register)
			[ -z "$recorded_peers" ] && [ "$recorded_fast" = false ] || die "invalid registration transport record"
		;;
		plain)
			[ "$recorded_fast" = false ] || die "plain mode transport record says fast=$recorded_fast"
			validate_exact_pair "$recorded_peers"
		;;
		fast)
			[ "$recorded_fast" = true ] || die "fast mode transport record says fast=$recorded_fast"
			validate_exact_pair "$recorded_peers"
		;;
		*) die "invalid recorded transport mode $recorded_mode" ;;
	esac
	if [ "$recorded_mode" != register ]; then
		[ "$peers" = "$recorded_peers" ] || die "runtime peer record is not canonical"
		case ",$recorded_peers," in
			*,"$registered_self",*) ;;
			*) die "runtime peer record omits registered self address $registered_self" ;;
		esac
	fi
}

run_cli() {
	/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C "$cli" --socket="$socket" "$@"
}

wait_for_running_and_own_ip() {
	n=0
	while [ "$n" -lt 60 ]; do
		if ! pid_is_owned_sidecar "$sidecar_pid"; then
			die "sidecar stopped before it obtained its Tailscale address"
		fi
		own_ip=$(run_cli ip -4 2>/dev/null | /usr/bin/awk 'NF == 1 { print; exit }' || true)
		backend_running=false
		if run_cli status --json 2>/dev/null | /usr/bin/grep -Eq '"BackendState"[[:space:]]*:[[:space:]]*"Running"'; then
			backend_running=true
		fi
		if [ -n "$own_ip" ] && [ "$backend_running" = true ]; then
			own_canonical=$(canonical_ts_ipv4 "$own_ip") || die "sidecar returned invalid Tailscale IPv4 $own_ip"
			[ "$own_ip" = "$own_canonical" ] || die "sidecar returned non-canonical Tailscale IPv4 $own_ip"
			return 0
		fi
		n=$((n + 1))
		/bin/sleep 0.5
	done
	die "timed out waiting for the sidecar Tailscale address"
}

persist_registered_self() {
	self_ip=$1
	config_new=$state_dir/.instance.conf.$$
	[ ! -e "$config_new" ] && [ ! -L "$config_new" ] || die "temporary config path exists"
	/usr/bin/awk -v ip="$self_ip" '
		index($0, "self_ipv4=") == 1 { n++; print "self_ipv4=" ip; next }
		{ print }
		END { if (n != 1) exit 1 }
	' "$config" >"$config_new" || die "could not persist registered self IPv4"
	/usr/sbin/chown 0:wheel "$config_new"
	/bin/chmod 600 "$config_new"
	/bin/mv "$config_new" "$config"
}

persist_registered_status() {
	status_new=$state_dir/.registered-status.$$
	[ ! -e "$status_new" ] && [ ! -L "$status_new" ] || die "temporary registered status path exists"
	[ ! -e "$registered_status" ] && [ ! -L "$registered_status" ] || die "registered status path already exists"
	run_cli status --json >"$status_new" || die "could not save registered sidecar status"
	/usr/sbin/chown 0:wheel "$status_new"
	/bin/chmod 600 "$status_new"
	/bin/mv "$status_new" "$registered_status"
}

register_phase() {
	[ "$#" = 5 ] || usage
	validate_instance "$1"
	validate_hostname "$2"
	validate_port "$3"
	source_bin_arg=$4
	auth_file=$5
	validate_auth_key_file "$auth_file"

	make_root_private_dir "$state_base"
	make_root_private_dir "$run_base"
	make_root_private_dir "$log_base"
	[ ! -e "$state_dir" ] && [ ! -L "$state_dir" ] || die "instance state already exists; use a new INSTANCE"
	[ ! -e "$run_dir" ] && [ ! -L "$run_dir" ] || die "instance runtime directory already exists"
	[ ! -e "$log_dir" ] && [ ! -L "$log_dir" ] || die "instance log directory already exists"
	/bin/mkdir -m 700 "$state_dir" "$run_dir" "$log_dir"
	require_root_private_dir "$state_dir"
	require_root_private_dir "$run_dir"
	require_root_private_dir "$log_dir"
	stage_binaries "$source_bin_arg"

	{
		echo version=1
		echo "port=$port"
		echo "hostname=$hostname"
		echo self_ipv4=
		echo "daemon_sha256=$daemon_sha"
		echo "cli_sha256=$cli_sha"
		echo "speedtest_sha256=$speedtest_sha"
	} >"$config"
	/usr/sbin/chown 0:wheel "$config"
	/bin/chmod 600 "$config"

	start_sidecar register ''
	if ! run_cli up \
		--reset \
		--timeout=30s \
		--auth-key="file:$auth_file" \
		--hostname="$hostname" \
		--accept-dns=false \
		--accept-routes=false \
		--exit-node= \
		--exit-node-allow-lan-access=false \
		--shields-up=false \
		--ssh=false \
		--advertise-routes= \
		--advertise-exit-node=false \
		--advertise-connector=false \
		--report-posture=false; then
		stop_owned_sidecar
		die "sidecar registration failed; state and logs were preserved"
	fi
	wait_for_running_and_own_ip
	assert_feth_configuration
	registered_ip=$own_ip
	persist_registered_self "$registered_ip"
	persist_registered_status
	stop_owned_sidecar
	disarm_start_guard
	echo "registered and stopped sidecar Tailscale IPv4: $registered_ip"
	echo "verify its stable node identity and expected tag in the control plane before activation"
	echo "registration status snapshot: $registered_status"
	echo "delete or revoke the short-lived auth key separately; this helper never removes it"
}

activate_phase() {
	[ "$#" = 2 ] || [ "$#" = 3 ] || usage
	validate_instance "$1"
	validate_exact_pair "$2"
	activation_mode=${3:-fast}
	case "$activation_mode" in
		plain|fast) ;;
		*) die "activation mode must be plain or fast" ;;
	esac
	load_config
	[ -n "$registered_self" ] || die "registration did not persist a self IPv4; refuse activation and use a new INSTANCE"
	case ",$peers," in
		*,"$registered_self",*) ;;
		*) die "exact membership $peers does not include registered self address $registered_self" ;;
	esac
	start_sidecar "$activation_mode" "$peers"
	wait_for_running_and_own_ip
	[ "$own_ip" = "$registered_self" ] || die "sidecar address changed from registered $registered_self to $own_ip"
	assert_recorded_transport
	disarm_start_guard
	echo "activated $activation_mode sidecar PID $sidecar_pid with exact membership $peers"
	echo "use only $cli --socket=$socket for this sidecar"
}

status_phase() {
	[ "$#" = 1 ] || usage
	validate_instance "$1"
	if [ ! -e "$state_dir" ] && [ ! -L "$state_dir" ]; then
		echo "instance $instance does not exist"
		return 0
	fi
	load_config
	if [ ! -e "$pidfile" ] && [ ! -L "$pidfile" ]; then
		echo "instance $instance is stopped; registered_self=${registered_self:-pending}"
		if interface_exists "$host_if" || interface_exists "$peer_if"; then
			echo "warning: one or both reserved feth names exist; stop will clean them only if both ownership fingerprints match" >&2
		fi
		return 0
	fi
	read_pid
	pid_is_owned_sidecar "$pid" || die "recorded PID $pid is absent or no longer matches the sidecar identity"
	assert_recorded_transport
	assert_daemon_owns_port "$pid"
	assert_feth_configuration
	echo "instance=$instance pid=$pid mode=$recorded_mode peers=$recorded_peers direct_quic=$recorded_direct fast=$recorded_fast omit_local=$recorded_omit_local port=$port log=$(identity_get log)"
	echo "tailscale_ipv4=$(run_cli ip -4)"
	echo "benchmark_ready=false (run the separate first-packet/authenticated-public-direct gate before throughput)"
	run_cli status --json
}

stop_phase() {
	[ "$#" = 1 ] || usage
	validate_instance "$1"
	if [ ! -e "$state_dir" ] && [ ! -L "$state_dir" ]; then
		echo "instance $instance does not exist; already stopped"
		return 0
	fi
	load_config
	stop_owned_sidecar
	echo "instance $instance stopped; state, logs, and fingerprints preserved"
}

need_root_darwin
[ "$#" -ge 1 ] || usage
verb=$1
shift
case "$verb" in
	register) register_phase "$@" ;;
	activate) activate_phase "$@" ;;
	status) status_phase "$@" ;;
	stop) stop_phase "$@" ;;
	*) usage ;;
esac
