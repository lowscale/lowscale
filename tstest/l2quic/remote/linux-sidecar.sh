#!/bin/sh
# Launch a Linux Layer-2 WAN sidecar without touching an installed Tailscale.

set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LC_ALL=C
export LC_ALL
umask 077

STATE_BASE=/var/lib/tailscale-l2wan
RUN_BASE=/run/tailscale-l2wan
LOG_BASE=/var/log/tailscale-l2wan
NETNS=l2wan
NETNS_PATH=/run/netns/$NETNS
TAP=tap-l2wan0
INNER_CIDR=198.18.77.1/30
MTU=1230

die() {
	echo "linux-sidecar: $*" >&2
	exit 1
}

usage() {
	cat >&2 <<'EOF'
usage:
  linux-sidecar.sh register INSTANCE HOSTNAME UDP_PORT BIN_DIR AUTH_KEY_FILE
  linux-sidecar.sh activate INSTANCE TS_IPV4_A,TS_IPV4_B [plain|fast]
  linux-sidecar.sh status INSTANCE
  linux-sidecar.sh stop INSTANCE

register creates a fresh test-only identity with empty Layer-2 membership,
records its Tailnet IPv4, and stops it. Before activate fast, start the bounded
packet capture on the persisted UDP port so the first direct packet is
included. Activation defaults to fast; plain is only for the A/B reference.
EOF
	exit 2
}

require_root_and_tools() {
	[ "$(id -u)" = 0 ] || die "must run as root"
	[ "$(uname -s)" = Linux ] || die "Linux only"
	[ -r /proc/self/stat ] || die "/proc is required for PID-reuse protection"
	for l2_tool in \
		awk cat chmod date env grep id ip kill mkdir readlink rm rmdir sed setsid \
		sha256sum sleep sort ss stat tr uname wc; do
		command -v "$l2_tool" >/dev/null 2>&1 || die "required tool not found: $l2_tool"
	done
}

validate_instance() {
	[ -n "$1" ] || die "empty instance name"
	[ "${#1}" -le 32 ] || die "instance name is longer than 32 characters"
	case "$1" in
		[A-Za-z0-9]* ) ;;
		* ) die "instance must start with an ASCII letter or digit" ;;
	esac
	case "$1" in
		*[!A-Za-z0-9._-]* ) die "invalid instance name: $1" ;;
	esac
}

validate_hostname() {
	[ -n "$1" ] || die "empty sidecar hostname"
	[ "${#1}" -le 63 ] || die "sidecar hostname is longer than 63 characters"
	case "$1" in
		[A-Za-z0-9]*[A-Za-z0-9] | [A-Za-z0-9] ) ;;
		* ) die "hostname must start and end with an ASCII letter or digit" ;;
	esac
	case "$1" in
		*[!A-Za-z0-9-]* ) die "hostname must be a single DNS label" ;;
	esac
}

validate_port() {
	case "$1" in
		'' | *[!0-9]* ) die "UDP port must be decimal" ;;
	esac
	[ "$1" -ge 49152 ] 2>/dev/null && [ "$1" -le 65535 ] 2>/dev/null ||
		die "UDP port must be a fixed high port in 49152..65535"
}

validate_ts_ipv4() {
	l2_ip=$1
	case "$l2_ip" in
		*.*.*.* ) ;;
		* ) return 1 ;;
	esac
	l2_old_ifs=$IFS
	IFS=.
	set -- $l2_ip
	IFS=$l2_old_ifs
	[ "$#" -eq 4 ] || return 1
	for l2_octet in "$@"; do
		case "$l2_octet" in
			0 | [1-9] | [1-9][0-9] | 1[0-9][0-9] | 2[0-4][0-9] | 25[0-5] ) ;;
			* ) return 1 ;;
		esac
	done
	[ "$1" = 100 ] || return 1
	[ "$2" -ge 64 ] && [ "$2" -le 127 ] || return 1
	return 0
}

parse_peers() {
	l2_peer_list=$1
	case "$l2_peer_list" in
		*,* ) ;;
		* ) die "membership must contain exactly two comma-separated Tailnet IPv4s" ;;
	esac
	case "${l2_peer_list#*,}" in
		*,* ) die "membership must contain exactly two Tailnet IPv4s" ;;
	esac
	PEER_A=${l2_peer_list%%,*}
	PEER_B=${l2_peer_list#*,}
	validate_ts_ipv4 "$PEER_A" || die "invalid canonical Tailnet IPv4: $PEER_A"
	validate_ts_ipv4 "$PEER_B" || die "invalid canonical Tailnet IPv4: $PEER_B"
	[ "$PEER_A" != "$PEER_B" ] || die "the two Layer-2 members must be distinct"
	[ "$l2_peer_list" = "$PEER_A,$PEER_B" ] || die "non-canonical Layer-2 membership"
}

secure_base_dir() {
	l2_dir=$1
	if [ -L "$l2_dir" ]; then
		die "refusing symlink directory: $l2_dir"
	fi
	if [ ! -e "$l2_dir" ]; then
		mkdir -m 0700 "$l2_dir"
	fi
	[ -d "$l2_dir" ] || die "not a directory: $l2_dir"
	[ "$(stat -Lc %u "$l2_dir")" = 0 ] || die "directory is not owned by root: $l2_dir"
	[ "$(stat -Lc %a "$l2_dir")" = 700 ] || die "directory must have mode 0700: $l2_dir"
}

secure_instance_dir() {
	l2_dir=$1
	[ ! -L "$l2_dir" ] && [ -d "$l2_dir" ] || die "unsafe instance directory: $l2_dir"
	[ "$(stat -Lc %u "$l2_dir")" = 0 ] || die "instance directory is not root-owned: $l2_dir"
	[ "$(stat -Lc %a "$l2_dir")" = 700 ] || die "instance directory must have mode 0700: $l2_dir"
}

secure_metadata_file() {
	l2_file=$1
	[ ! -L "$l2_file" ] && [ -f "$l2_file" ] || die "unsafe metadata file: $l2_file"
	[ "$(stat -Lc %u "$l2_file")" = 0 ] || die "metadata is not root-owned: $l2_file"
	[ "$(stat -Lc %a "$l2_file")" = 600 ] || die "metadata must have mode 0600: $l2_file"
}

secure_manifest_file() {
	l2_file=$1
	[ ! -L "$l2_file" ] && [ -f "$l2_file" ] || die "unsafe manifest file: $l2_file"
	[ "$(stat -Lc %u "$l2_file")" = 0 ] || die "manifest is not root-owned: $l2_file"
	l2_mode=$(stat -Lc %a "$l2_file")
	[ $((0$l2_mode & 022)) -eq 0 ] || die "manifest is group/world writable: $l2_file"
}

secure_root_directory_chain() {
	l2_chain_dir=$1
	case "$l2_chain_dir" in
		/* ) ;;
		* ) die "directory chain must be absolute: $l2_chain_dir" ;;
	esac
	[ "$(readlink -f "$l2_chain_dir" 2>/dev/null || true)" = "$l2_chain_dir" ] ||
		die "directory chain must exist and contain no symlink: $l2_chain_dir"
	while :; do
		[ ! -L "$l2_chain_dir" ] && [ -d "$l2_chain_dir" ] ||
			die "unsafe directory in trusted path: $l2_chain_dir"
		[ "$(stat -Lc %u "$l2_chain_dir")" = 0 ] ||
			die "directory in trusted path is not root-owned: $l2_chain_dir"
		l2_chain_mode=$(stat -Lc %a "$l2_chain_dir")
		[ $((0$l2_chain_mode & 022)) -eq 0 ] ||
			die "directory in trusted path is group/world writable: $l2_chain_dir"
		[ "$l2_chain_dir" = / ] && break
		l2_chain_dir=${l2_chain_dir%/*}
		[ -n "$l2_chain_dir" ] || l2_chain_dir=/
	done
}

write_metadata() {
	l2_file=$1
	l2_value=$2
	case "$l2_value" in
		*'
'* ) die "metadata values may not contain newlines" ;;
	esac
	[ ! -e "$l2_file" ] && [ ! -L "$l2_file" ] || die "refusing to overwrite metadata: $l2_file"
	printf '%s\n' "$l2_value" >"$l2_file"
	chmod 0600 "$l2_file"
}

read_metadata() {
	l2_file=$1
	secure_metadata_file "$l2_file"
	[ "$(wc -l <"$l2_file")" -eq 1 ] || die "metadata must contain exactly one line: $l2_file"
	IFS= read -r METADATA_VALUE <"$l2_file" || die "cannot read metadata: $l2_file"
}

validate_binary_file() {
	l2_file=$1
	[ ! -L "$l2_file" ] && [ -f "$l2_file" ] && [ -x "$l2_file" ] ||
		die "missing, symlinked, or non-executable staged binary: $l2_file"
	[ "$(stat -Lc %u "$l2_file")" = 0 ] || die "staged binary is not root-owned: $l2_file"
	l2_mode=$(stat -Lc %a "$l2_file")
	[ $((0$l2_mode & 022)) -eq 0 ] || die "staged binary is group/world writable: $l2_file"
}

validate_bundle() {
	l2_requested_bin_dir=$1
	case "$l2_requested_bin_dir" in
		/* ) ;;
		* ) die "BIN_DIR must be absolute" ;;
	esac
	[ ! -L "$l2_requested_bin_dir" ] && [ -d "$l2_requested_bin_dir" ] ||
		die "BIN_DIR must be a real directory, not a symlink"
	BIN_DIR=$(readlink -f "$l2_requested_bin_dir")
	[ "$BIN_DIR" = "$l2_requested_bin_dir" ] || die "BIN_DIR must already be canonical: $l2_requested_bin_dir"
	PACKAGE_DIR=${BIN_DIR%/*}
	secure_root_directory_chain "$PACKAGE_DIR"
	secure_root_directory_chain "$BIN_DIR"
	case "$BIN_DIR" in
		/usr/bin | /usr/sbin | /usr/local/bin | /usr/local/sbin | \
		/var/lib/tailscale | /var/lib/tailscale/* | /run/tailscale | /run/tailscale/* | \
		/Applications/Tailscale.app | /Applications/Tailscale.app/* )
			die "refusing a known production install/state path: $BIN_DIR"
			;;
	esac

	case "$(uname -m)" in
		x86_64 ) l2_expected_arch=amd64 ;;
		aarch64 | arm64 ) l2_expected_arch=arm64 ;;
		* ) die "unsupported machine architecture: $(uname -m)" ;;
	esac
	[ "${BIN_DIR##*/}" = "$l2_expected_arch" ] ||
		die "BIN_DIR architecture ${BIN_DIR##*/} does not match $l2_expected_arch"

	TAILSCALED=$BIN_DIR/tailscaled
	TAILSCALE=$BIN_DIR/tailscale
	SPEEDTEST=$BIN_DIR/speedtest
	validate_binary_file "$TAILSCALED"
	validate_binary_file "$TAILSCALE"
	validate_binary_file "$SPEEDTEST"

	SUMS=$PACKAGE_DIR/SHA256SUMS
	secure_manifest_file "$SUMS"
	for l2_program in tailscaled tailscale speedtest; do
		l2_relative=./$l2_expected_arch/$l2_program
		l2_expected=$(awk -v path="$l2_relative" '$2 == path { print $1 }' "$SUMS")
		case "$l2_expected" in
			*[!0-9a-f]* | '' )
				die "missing or malformed SHA-256 entry for $l2_relative"
				;;
		esac
		[ "${#l2_expected}" -eq 64 ] || die "malformed SHA-256 entry for $l2_relative"
		l2_actual=$(sha256sum "$BIN_DIR/$l2_program" | awk '{print $1}')
		[ "$l2_actual" = "$l2_expected" ] || die "SHA-256 mismatch for $l2_relative"
	done

	for l2_prod in /usr/bin/tailscaled /usr/sbin/tailscaled /usr/local/bin/tailscaled /usr/local/sbin/tailscaled; do
		if [ -e "$l2_prod" ] && [ "$(readlink -f "$l2_prod")" = "$TAILSCALED" ]; then
			die "staged daemon resolves to production binary $l2_prod"
		fi
	done
}

validate_auth_key_file() {
	l2_requested_auth_key_file=$1
	case "$l2_requested_auth_key_file" in
		/* ) ;;
		* ) die "AUTH_KEY_FILE must be absolute" ;;
	esac
	AUTH_KEY_FILE=$(readlink -f "$l2_requested_auth_key_file" 2>/dev/null || true)
	[ "$AUTH_KEY_FILE" = "$l2_requested_auth_key_file" ] ||
		die "AUTH_KEY_FILE must exist at a canonical, non-symlink path"
	l2_auth_parent=${AUTH_KEY_FILE%/*}
	[ -n "$l2_auth_parent" ] || l2_auth_parent=/
	secure_root_directory_chain "$l2_auth_parent"
	[ ! -L "$AUTH_KEY_FILE" ] && [ -f "$AUTH_KEY_FILE" ] ||
		die "auth key must be a regular file, not a symlink"
	[ "$(stat -Lc %u "$AUTH_KEY_FILE")" = 0 ] || die "auth key must be root-owned"
	[ "$(stat -Lc %a "$AUTH_KEY_FILE")" = 600 ] || die "auth key must have mode 0600"
}

set_instance_paths() {
	INSTANCE=$1
	validate_instance "$INSTANCE"
	STATE_DIR=$STATE_BASE/$INSTANCE
	RUN_DIR=$RUN_BASE/$INSTANCE
	LOG_FILE=$LOG_BASE/$INSTANCE.log
	SOCKET=$RUN_DIR/tailscaled.sock
	PID_FILE=$RUN_DIR/tailscaled.pid
	START_FILE=$RUN_DIR/tailscaled.starttime
	EXE_FILE=$RUN_DIR/tailscaled.exe
	PHASE_FILE=$RUN_DIR/phase
	PEERS_FILE=$RUN_DIR/peers
	NETNS_ID_FILE=$RUN_DIR/netns.inode
}

write_config() {
	write_metadata "$STATE_DIR/config.version" 1
	write_metadata "$STATE_DIR/config.bin-dir" "$BIN_DIR"
	write_metadata "$STATE_DIR/config.port" "$UDP_PORT"
	write_metadata "$STATE_DIR/config.hostname" "$HOSTNAME"
}

load_config() {
	secure_instance_dir "$STATE_DIR"
	read_metadata "$STATE_DIR/config.version"
	[ "$METADATA_VALUE" = 1 ] || die "unsupported instance metadata version"
	read_metadata "$STATE_DIR/config.bin-dir"
	validate_bundle "$METADATA_VALUE"
	read_metadata "$STATE_DIR/config.port"
	UDP_PORT=$METADATA_VALUE
	validate_port "$UDP_PORT"
	read_metadata "$STATE_DIR/config.hostname"
	HOSTNAME=$METADATA_VALUE
	validate_hostname "$HOSTNAME"
}

port_is_free() {
	l2_bound=$(ss -H -lun "sport = :$UDP_PORT" 2>/dev/null) ||
		die "ss could not inspect UDP port $UDP_PORT"
	[ -z "$l2_bound" ] ||
		die "UDP port $UDP_PORT is already bound"
}

namespace_exists() {
	[ -e "$NETNS_PATH" ] || ip netns list | awk '{print $1}' | grep -Fx "$NETNS" >/dev/null 2>&1
}

preflight_network_names() {
	if namespace_exists; then
		die "network namespace $NETNS already exists; inspect it instead of replacing it"
	fi
	if ip link show dev "$TAP" >/dev/null 2>&1; then
		die "interface $TAP already exists"
	fi
	if ip -o -4 address show | awk '{print $4}' | grep -Eq '^198\.18\.77\.[0-3]/'; then
		die "198.18.77.0/30 is already assigned in the root namespace"
	fi
	l2_all_routes=$(ip -o -4 route show table all) ||
		die "could not inspect root-namespace routes"
	if printf '%s\n' "$l2_all_routes" | awk '
		function pow2(n, out, i) { out = 1; for (i = 0; i < n; i++) out *= 2; return out }
		function overlaps_target(text, parts, addr, prefix, count, first, size, last, i, value) {
			if (text == "default" || text !~ /^[0-9]/) return 0
			count = split(text, parts, "/")
			addr = parts[1]
			if (count == 2) {
				prefix = parts[2] + 0
				if (parts[2] !~ /^[0-9]+$/ || prefix < 0 || prefix > 32) return 0
			} else {
				prefix = 32
			}
			if (split(addr, parts, ".") != 4) return 0
			first = 0
			for (i = 1; i <= 4; i++) {
				value = parts[i] + 0
				if (parts[i] !~ /^[0-9]+$/ || value > 255) return 0
				first = first * 256 + value
			}
			size = pow2(32-prefix)
			first = int(first / size) * size
			last = first + size - 1
			return first <= 3323088131 && last >= 3323088128
		}
		{
			dst = $1
			if ($1 ~ /^(local|broadcast|unreachable|blackhole|prohibit|throw|nat|multicast|anycast)$/) dst = $2
			if (overlaps_target(dst)) found = 1
		}
		END { exit !found }
	'; then
		die "an existing route overlaps 198.18.77.0/30"
	fi
	port_is_free
}

no_staged_daemon_running() {
	for l2_proc_exe in /proc/[0-9]*/exe; do
		[ -e "$l2_proc_exe" ] || continue
		l2_running_exe=$(readlink -f "$l2_proc_exe" 2>/dev/null || true)
		l2_running_pid=${l2_proc_exe#/proc/}
		l2_running_pid=${l2_running_pid%/exe}
		[ "$l2_running_exe" != "$TAILSCALED" ] ||
			die "the staged daemon is already running as PID $l2_running_pid"
	done
}

proc_starttime() {
	l2_pid=$1
	[ -r "/proc/$l2_pid/stat" ] || return 1
	l2_stat_tail=$(sed 's/^.*) //' "/proc/$l2_pid/stat") || return 1
	set -- $l2_stat_tail
	[ "$#" -ge 20 ] || return 1
	printf '%s\n' "${20}"
}

proc_has_arg() {
	l2_pid=$1
	l2_want=$2
	[ -r "/proc/$l2_pid/cmdline" ] || return 1
	tr '\000' '\n' <"/proc/$l2_pid/cmdline" | grep -Fx -- "$l2_want" >/dev/null 2>&1
}

pid_identity_matches_values() {
	l2_pid=$1
	l2_start=$2
	l2_exe=$3
	case "$l2_pid:$l2_start" in
		*[!0-9:]* | :* | *: ) return 1 ;;
	esac
	kill -0 "$l2_pid" 2>/dev/null || return 1
	[ "$(proc_starttime "$l2_pid" 2>/dev/null || true)" = "$l2_start" ] || return 1
	[ "$(readlink -f "/proc/$l2_pid/exe" 2>/dev/null || true)" = "$l2_exe" ] || return 1
	proc_has_arg "$l2_pid" "--statedir=$STATE_DIR" || return 1
	proc_has_arg "$l2_pid" "--socket=$SOCKET" || return 1
	proc_has_arg "$l2_pid" "--port=$UDP_PORT" || return 1
	proc_has_arg "$l2_pid" "--tun=tap:$TAP" || return 1
	proc_has_arg "$l2_pid" "--no-logs-no-support" || return 1
	proc_has_arg "$l2_pid" "--syspolicy-file=" || return 1
	return 0
}

load_runtime_identity() {
	secure_instance_dir "$RUN_DIR"
	read_metadata "$PID_FILE"
	DAEMON_PID=$METADATA_VALUE
	read_metadata "$START_FILE"
	DAEMON_START=$METADATA_VALUE
	read_metadata "$EXE_FILE"
	DAEMON_EXE=$METADATA_VALUE
	read_metadata "$PHASE_FILE"
	DAEMON_PHASE=$METADATA_VALUE
	read_metadata "$PEERS_FILE"
	DAEMON_PEERS=$METADATA_VALUE
	read_metadata "$NETNS_ID_FILE"
	DAEMON_NETNS_ID=$METADATA_VALUE
	case "$DAEMON_PID:$DAEMON_START" in
		*[!0-9:]* | :* | *: ) die "invalid runtime PID identity" ;;
	esac
	[ "$DAEMON_EXE" = "$TAILSCALED" ] || die "runtime executable differs from staged binary"
}

verify_process_environment() {
	l2_expected_fast=false
	[ "$DAEMON_PHASE" = fast ] && l2_expected_fast=true
	[ -r "/proc/$DAEMON_PID/environ" ] || die "cannot inspect sidecar environment"
	tr '\000' '\n' <"/proc/$DAEMON_PID/environ" | grep -Fx "TS_EXPERIMENTAL_L2_PEERS=$DAEMON_PEERS" >/dev/null ||
		die "running sidecar Layer-2 membership differs from recorded phase"
	tr '\000' '\n' <"/proc/$DAEMON_PID/environ" | grep -Fx 'TS_EXPERIMENTAL_DIRECT_QUIC=false' >/dev/null ||
		die "real QUIC mode is not explicitly disabled"
	tr '\000' '\n' <"/proc/$DAEMON_PID/environ" | grep -Fx "TS_EXPERIMENTAL_DIRECT_QUIC_FAST=$l2_expected_fast" >/dev/null ||
		die "accelerated appearance mode differs from recorded phase"
	tr '\000' '\n' <"/proc/$DAEMON_PID/environ" | grep -Fx 'TS_DEBUG_OMIT_LOCAL_ADDRS=true' >/dev/null ||
		die "running sidecar does not suppress local endpoint advertisement"
}

verify_udp_port_owner() {
	l2_pid=$1
	l2_sockets=$(ss -H -lunp "sport = :$UDP_PORT" 2>/dev/null) ||
		die "ss could not inspect the sidecar UDP socket"
	[ -n "$l2_sockets" ] || die "sidecar did not bind fixed UDP port $UDP_PORT"
	printf '%s\n' "$l2_sockets" | grep -F "pid=$l2_pid," >/dev/null ||
		die "fixed UDP port $UDP_PORT is not owned by sidecar PID $l2_pid"
	l2_other_socket_pids=$(printf '%s\n' "$l2_sockets" | grep -Eo 'pid=[0-9]+' |
		grep -Fvx "pid=$l2_pid" || true)
	[ -z "$l2_other_socket_pids" ] || die "fixed UDP port $UDP_PORT has another process owner"
}

netns_inode() {
	[ -e "$NETNS_PATH" ] || return 1
	stat -Lc '%d:%i' "$NETNS_PATH"
}

verify_namespace_layout() {
	l2_expected_inode=$1
	[ "$(netns_inode 2>/dev/null || true)" = "$l2_expected_inode" ] ||
		die "network namespace identity changed"
	l2_names=$(ip -n "$NETNS" -o link show | awk -F': ' '{name=$2; sub(/@.*/, "", name); print name}' | sort)
	l2_expected_names=$(printf '%s\n%s' lo "$TAP" | sort)
	[ "$l2_names" = "$l2_expected_names" ] ||
		die "namespace must contain only lo and $TAP"
	ip -n "$NETNS" -o link show dev lo | grep -Eq '<[^>]*UP[^>]*>' || die "namespace loopback is down"
	ip -n "$NETNS" -o link show dev "$TAP" | grep -Eq '<[^>]*UP[^>]*>' || die "$TAP is down"
	l2_tap_mtu=$(ip -n "$NETNS" -o link show dev "$TAP" | awk '{for (i=1; i<=NF; i++) if ($i == "mtu") print $(i+1)}')
	[ "$l2_tap_mtu" = "$MTU" ] || die "$TAP MTU is not $MTU"
	l2_tap_v4=$(ip -n "$NETNS" -o -4 address show dev "$TAP" scope global | awk '{print $4}')
	[ "$l2_tap_v4" = "$INNER_CIDR" ] || die "$TAP must have only $INNER_CIDR as its global IPv4"
	[ -z "$(ip -n "$NETNS" -4 route show default)" ] || die "IPv4 default route exists in $NETNS"
	[ -z "$(ip -n "$NETNS" -6 route show default)" ] || die "IPv6 default route exists in $NETNS"
}

sidecar_localapi_responds() {
	"$TAILSCALE" --socket="$SOCKET" status --json >/dev/null 2>&1
}

sidecar_is_running() {
	"$TAILSCALE" --socket="$SOCKET" status --json 2>/dev/null |
		grep -Eq '"BackendState"[[:space:]]*:[[:space:]]*"Running"'
}

wait_for_localapi() {
	l2_count=0
	while [ "$l2_count" -lt 100 ]; do
		pid_identity_matches_values "$START_PID" "$START_TICKS" "$START_EXE" ||
			die "sidecar exited or changed identity during startup"
		if [ -S "$SOCKET" ] && sidecar_localapi_responds; then
			return 0
		fi
		l2_count=$((l2_count + 1))
		sleep 0.1
	done
	die "sidecar LocalAPI did not become ready within 10 seconds"
}

wait_for_running() {
	l2_count=0
	while [ "$l2_count" -lt 300 ]; do
		pid_identity_matches_values "$START_PID" "$START_TICKS" "$START_EXE" ||
			die "sidecar exited or changed identity while joining"
		if sidecar_is_running; then
			return 0
		fi
		l2_count=$((l2_count + 1))
		sleep 0.1
	done
	die "sidecar did not reach Running within 30 seconds"
}

terminate_pid_values() {
	l2_pid=$1
	l2_start=$2
	l2_exe=$3
	if ! pid_identity_matches_values "$l2_pid" "$l2_start" "$l2_exe"; then
		return 1
	fi
	kill -TERM "$l2_pid"
	l2_count=0
	while [ "$l2_count" -lt 100 ]; do
		if ! kill -0 "$l2_pid" 2>/dev/null; then
			return 0
		fi
		if [ "$(proc_starttime "$l2_pid" 2>/dev/null || true)" != "$l2_start" ]; then
			return 0
		fi
		l2_count=$((l2_count + 1))
		sleep 0.1
	done
	if pid_identity_matches_values "$l2_pid" "$l2_start" "$l2_exe"; then
		kill -KILL "$l2_pid"
	fi
	l2_count=0
	while [ "$l2_count" -lt 50 ]; do
		if ! kill -0 "$l2_pid" 2>/dev/null ||
			[ "$(proc_starttime "$l2_pid" 2>/dev/null || true)" != "$l2_start" ]; then
			return 0
		fi
		l2_count=$((l2_count + 1))
		sleep 0.1
	done
	return 1
}

namespace_empty_after_tap() {
	l2_expected_inode=$1
	[ "$(netns_inode 2>/dev/null || true)" = "$l2_expected_inode" ] || return 1
	if ip -n "$NETNS" link show dev "$TAP" >/dev/null 2>&1; then
		return 1
	fi
	l2_non_lo=$(ip -n "$NETNS" -o link show | awk -F': ' '{name=$2; sub(/@.*/, "", name); if (name != "lo") print name}')
	[ -z "$l2_non_lo" ] || return 1
	l2_netns_pids=$(ip netns pids "$NETNS") || return 1
	[ -z "$l2_netns_pids" ]
}

remove_owned_namespace() {
	l2_expected_inode=$1
	if [ ! -e "$NETNS_PATH" ]; then
		return 0
	fi
	[ "$(netns_inode 2>/dev/null || true)" = "$l2_expected_inode" ] ||
		die "refusing to remove a replaced network namespace"
	l2_count=0
	while [ "$l2_count" -lt 50 ]; do
		if ! ip -n "$NETNS" link show dev "$TAP" >/dev/null 2>&1; then
			break
		fi
		l2_count=$((l2_count + 1))
		sleep 0.1
	done
	namespace_empty_after_tap "$l2_expected_inode" ||
		die "refusing to remove non-empty namespace or persistent $TAP"
	ip netns del "$NETNS"
	[ ! -e "$NETNS_PATH" ] || die "namespace mount remained after deletion"
}

STARTING=false
START_PID=
START_TICKS=
START_EXE=
START_NETNS_ID=

startup_abort() {
	l2_rc=$1
	trap - EXIT HUP INT TERM 2>/dev/null || true
	if [ "$STARTING" = true ]; then
		if [ -n "$START_PID" ] && [ -n "$START_TICKS" ] && [ -n "$START_EXE" ]; then
			terminate_pid_values "$START_PID" "$START_TICKS" "$START_EXE" >/dev/null 2>&1 || true
		fi
		if [ -n "$START_NETNS_ID" ] && [ "$(netns_inode 2>/dev/null || true)" = "$START_NETNS_ID" ]; then
			if namespace_empty_after_tap "$START_NETNS_ID"; then
				ip netns del "$NETNS" >/dev/null 2>&1 || true
			fi
		fi
	fi
	exit "$l2_rc"
}

create_runtime_dir() {
	[ ! -e "$RUN_DIR" ] && [ ! -L "$RUN_DIR" ] ||
		die "runtime directory already exists; use status/stop, never overwrite it"
	mkdir -m 0700 "$RUN_DIR"
	secure_instance_dir "$RUN_DIR"
}

launch_sidecar() {
	l2_phase=$1
	l2_peers=$2
	l2_fast=$3
	preflight_network_names
	no_staged_daemon_running
	create_runtime_dir

	if [ -L "$LOG_FILE" ] || { [ -e "$LOG_FILE" ] && [ ! -f "$LOG_FILE" ]; }; then
		die "unsafe log path: $LOG_FILE"
	fi
	if [ -e "$LOG_FILE" ]; then
		[ "$(stat -Lc %u "$LOG_FILE")" = 0 ] || die "log is not root-owned"
		[ "$(stat -Lc %a "$LOG_FILE")" = 600 ] || die "log must have mode 0600"
	else
		: >"$LOG_FILE"
		chmod 0600 "$LOG_FILE"
	fi
	printf '\n=== %s phase %s UTC ===\n' "$l2_phase" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"$LOG_FILE"

	STARTING=true
	trap 'startup_abort $?' EXIT
	trap 'exit 129' HUP
	trap 'exit 130' INT
	trap 'exit 143' TERM

	setsid env -i \
		PATH=/usr/sbin:/usr/bin:/sbin:/bin \
		LANG=C \
		TS_DEBUG_OMIT_LOCAL_ADDRS=true \
		TS_EXPERIMENTAL_L2_PEERS="$l2_peers" \
		TS_EXPERIMENTAL_DIRECT_QUIC=false \
		TS_EXPERIMENTAL_DIRECT_QUIC_FAST="$l2_fast" \
		"$TAILSCALED" \
		--statedir="$STATE_DIR" \
		--socket="$SOCKET" \
		--port="$UDP_PORT" \
		--tun="tap:$TAP" \
		--syspolicy-file= \
		--no-logs-no-support \
		</dev/null >>"$LOG_FILE" 2>&1 &
	START_PID=$!
	START_EXE=$TAILSCALED

	l2_count=0
	while [ "$l2_count" -lt 50 ]; do
		START_TICKS=$(proc_starttime "$START_PID" 2>/dev/null || true)
		if [ -n "$START_TICKS" ] &&
			[ "$(readlink -f "/proc/$START_PID/exe" 2>/dev/null || true)" = "$START_EXE" ]; then
			break
		fi
		kill -0 "$START_PID" 2>/dev/null || die "sidecar exited before recording its identity"
		l2_count=$((l2_count + 1))
		sleep 0.1
	done
	[ -n "$START_TICKS" ] || die "could not fingerprint sidecar PID"
	pid_identity_matches_values "$START_PID" "$START_TICKS" "$START_EXE" ||
		die "sidecar command line differs from the isolated launch contract"

	write_metadata "$PID_FILE" "$START_PID"
	write_metadata "$START_FILE" "$START_TICKS"
	write_metadata "$EXE_FILE" "$START_EXE"
	write_metadata "$PHASE_FILE" "$l2_phase"
	write_metadata "$PEERS_FILE" "$l2_peers"

	l2_count=0
	while [ "$l2_count" -lt 100 ]; do
		pid_identity_matches_values "$START_PID" "$START_TICKS" "$START_EXE" ||
			die "sidecar exited before creating $TAP"
		if ip link show dev "$TAP" >/dev/null 2>&1; then
			break
		fi
		l2_count=$((l2_count + 1))
		sleep 0.1
	done
	ip link show dev "$TAP" >/dev/null 2>&1 || die "$TAP was not created within 10 seconds"

	ip netns add "$NETNS"
	START_NETNS_ID=$(netns_inode)
	write_metadata "$NETNS_ID_FILE" "$START_NETNS_ID"
	ip link set dev "$TAP" netns "$NETNS"
	ip -n "$NETNS" link set lo up
	ip -n "$NETNS" link set "$TAP" mtu "$MTU" up
	ip -n "$NETNS" address add "$INNER_CIDR" dev "$TAP"
	verify_namespace_layout "$START_NETNS_ID"
	wait_for_localapi
	pid_identity_matches_values "$START_PID" "$START_TICKS" "$START_EXE" ||
		die "sidecar failed after moving the TAP"

	DAEMON_PID=$START_PID
	DAEMON_START=$START_TICKS
	DAEMON_EXE=$START_EXE
	DAEMON_PHASE=$l2_phase
	DAEMON_PEERS=$l2_peers
	DAEMON_NETNS_ID=$START_NETNS_ID
	verify_process_environment
	verify_udp_port_owner "$DAEMON_PID"
}

finish_startup() {
	STARTING=false
	trap - EXIT HUP INT TERM 2>/dev/null || true
}

register_instance() {
	[ "$#" -eq 5 ] || usage
	set_instance_paths "$1"
	HOSTNAME=$2
	UDP_PORT=$3
	validate_hostname "$HOSTNAME"
	validate_port "$UDP_PORT"
	validate_bundle "$4"
	validate_auth_key_file "$5"

	secure_base_dir "$STATE_BASE"
	secure_base_dir "$RUN_BASE"
	secure_base_dir "$LOG_BASE"
	[ ! -e "$STATE_DIR" ] && [ ! -L "$STATE_DIR" ] ||
		die "state already exists; registration requires a fresh instance"
	[ ! -e "$RUN_DIR" ] && [ ! -L "$RUN_DIR" ] || die "runtime path already exists"
	[ ! -e "$LOG_FILE" ] && [ ! -L "$LOG_FILE" ] || die "log path already exists"
	mkdir -m 0700 "$STATE_DIR"
	secure_instance_dir "$STATE_DIR"
	write_config

	launch_sidecar register '' false
	"$TAILSCALE" --socket="$SOCKET" up \
		--reset \
		--auth-key="file:$AUTH_KEY_FILE" \
		--hostname="$HOSTNAME" \
		--accept-dns=false \
		--accept-routes=false \
		--advertise-routes= \
		--advertise-exit-node=false \
		--exit-node= \
		--ssh=false \
		--netfilter-mode=off \
		--timeout=30s
	wait_for_running
	SELF_IPV4=$("$TAILSCALE" --socket="$SOCKET" ip -4 | tr -d ' \t\r\n')
	validate_ts_ipv4 "$SELF_IPV4" || die "sidecar did not report one canonical Tailnet IPv4"
	write_metadata "$STATE_DIR/self-ipv4" "$SELF_IPV4"
	write_metadata "$STATE_DIR/registered" yes
	finish_startup
	stop_instance "$INSTANCE"
	echo "registered-and-stopped instance=$INSTANCE tailscale_ipv4=$SELF_IPV4 udp_port=$UDP_PORT"
	echo "verify the expected control-plane tag before activation"
	echo "delete or revoke the short-lived auth key separately; it was not copied"
}

activate_instance() {
	[ "$#" -ge 2 ] && [ "$#" -le 3 ] || usage
	set_instance_paths "$1"
	parse_peers "$2"
	l2_mode=${3:-fast}
	case "$l2_mode" in
		plain ) l2_fast=false ;;
		fast ) l2_fast=true ;;
		* ) die "activation mode must be plain or fast" ;;
	esac
	secure_base_dir "$STATE_BASE"
	secure_base_dir "$RUN_BASE"
	secure_base_dir "$LOG_BASE"
	load_config
	read_metadata "$STATE_DIR/registered"
	[ "$METADATA_VALUE" = yes ] || die "instance registration is incomplete"
	read_metadata "$STATE_DIR/self-ipv4"
	SELF_IPV4=$METADATA_VALUE
	validate_ts_ipv4 "$SELF_IPV4" || die "stored self IPv4 is invalid"
	if [ "$PEER_A" != "$SELF_IPV4" ] && [ "$PEER_B" != "$SELF_IPV4" ]; then
		die "exact two-member allowlist does not include this sidecar ($SELF_IPV4)"
	fi
	[ ! -e "$RUN_DIR" ] && [ ! -L "$RUN_DIR" ] ||
		die "instance is already active or has unreviewed runtime state; use status/stop"

	launch_sidecar "$l2_mode" "$PEER_A,$PEER_B" "$l2_fast"
	wait_for_running
	l2_current_ip=$("$TAILSCALE" --socket="$SOCKET" ip -4 | tr -d ' \t\r\n')
	[ "$l2_current_ip" = "$SELF_IPV4" ] ||
		die "sidecar IPv4 changed; stop and register a new exact membership"
	verify_namespace_layout "$DAEMON_NETNS_ID"
	verify_process_environment
	finish_startup
	echo "active instance=$INSTANCE phase=$l2_mode pid=$DAEMON_PID udp_port=$UDP_PORT peers=$DAEMON_PEERS omit_local=true"
	echo "namespace $NETNS contains only lo and $TAP ($INNER_CIDR, MTU $MTU); no default route"
}

status_instance() {
	[ "$#" -eq 1 ] || usage
	set_instance_paths "$1"
	secure_base_dir "$STATE_BASE"
	secure_base_dir "$RUN_BASE"
	secure_base_dir "$LOG_BASE"
	load_config
	echo "instance=$INSTANCE hostname=$HOSTNAME udp_port=$UDP_PORT state=$STATE_DIR socket=$SOCKET log=$LOG_FILE"
	if [ ! -e "$PID_FILE" ] && [ ! -L "$PID_FILE" ]; then
		if [ -e "$RUN_DIR" ] || namespace_exists || ip link show dev "$TAP" >/dev/null 2>&1; then
			die "stopped instance has unexpected runtime/network artifacts; inspect before cleanup"
		fi
		echo "phase=stopped"
		return 0
	fi
	load_runtime_identity
	pid_identity_matches_values "$DAEMON_PID" "$DAEMON_START" "$DAEMON_EXE" ||
		die "PID identity mismatch or stale runtime metadata; no process was signaled"
	verify_process_environment
	verify_udp_port_owner "$DAEMON_PID"
	verify_namespace_layout "$DAEMON_NETNS_ID"
	echo "phase=$DAEMON_PHASE pid=$DAEMON_PID peers=$DAEMON_PEERS omit_local=true netns_inode=$DAEMON_NETNS_ID"
	"$TAILSCALE" --socket="$SOCKET" status --json
}

stop_instance() {
	[ "$#" -eq 1 ] || usage
	set_instance_paths "$1"
	secure_base_dir "$STATE_BASE"
	secure_base_dir "$RUN_BASE"
	secure_base_dir "$LOG_BASE"
	load_config
	if [ ! -e "$PID_FILE" ] && [ ! -L "$PID_FILE" ]; then
		if [ -e "$RUN_DIR" ] || namespace_exists || ip link show dev "$TAP" >/dev/null 2>&1; then
			die "no owned PID identity exists; refusing to clean unknown runtime/network artifacts"
		fi
		echo "already stopped instance=$INSTANCE"
		return 0
	fi
	load_runtime_identity

	if kill -0 "$DAEMON_PID" 2>/dev/null; then
		pid_identity_matches_values "$DAEMON_PID" "$DAEMON_START" "$DAEMON_EXE" ||
			die "PID $DAEMON_PID was reused or changed; refusing to signal it"
		verify_process_environment
		terminate_pid_values "$DAEMON_PID" "$DAEMON_START" "$DAEMON_EXE" ||
			die "exact sidecar PID did not stop after bounded TERM/KILL"
	fi
	remove_owned_namespace "$DAEMON_NETNS_ID"
	if ip link show dev "$TAP" >/dev/null 2>&1; then
		die "$TAP remains in the root namespace; refusing generic cleanup"
	fi
	if [ -e "$SOCKET" ] || [ -L "$SOCKET" ]; then
		[ ! -L "$SOCKET" ] && [ -S "$SOCKET" ] || die "refusing to remove unexpected socket path"
		rm -f -- "$SOCKET"
	fi
	for l2_runtime_file in "$PID_FILE" "$START_FILE" "$EXE_FILE" "$PHASE_FILE" "$PEERS_FILE" "$NETNS_ID_FILE"; do
		secure_metadata_file "$l2_runtime_file"
		rm -f -- "$l2_runtime_file"
	done
	rmdir "$RUN_DIR"
	echo "stopped exact sidecar; preserved state=$STATE_DIR log=$LOG_FILE"
}

require_root_and_tools
[ "$#" -ge 1 ] || usage
COMMAND=$1
shift
case "$COMMAND" in
	register ) register_instance "$@" ;;
	activate ) activate_instance "$@" ;;
	status ) status_instance "$@" ;;
	stop ) stop_instance "$@" ;;
	* ) usage ;;
esac
