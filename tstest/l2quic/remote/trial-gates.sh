#!/bin/sh
# Fail-closed capture, public-direct, and offline wire gates for the real-WAN L2 trial.
# This helper never reads auth material, changes tailnet policy, starts a
# sidecar, or runs a throughput test.

set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LC_ALL=C
export LC_ALL
umask 077

prog=${0##*/}
session_version=2
wire_parser_version=l2wan-wire-v1
snaplen=1600
max_packets=1024
max_seconds=90
ping_payload_size=1320
shape_log_text='accelerated QUIC appearance authenticated'

die() {
	echo "$prog: $*" >&2
	exit 1
}

usage() {
	cat >&2 <<EOF
usage:
  $prog capture-start INSTANCE PHASE PHYSICAL_IF EXPECTED_PEER_PUBLIC_IPV4
  $prog capture-stop  INSTANCE PHASE
  $prog direct-gate   INSTANCE PHASE PEER_TS_IPV4 EXPECTED_PEER_PUBLIC_IPV4
  $prog offline-gate  INSTANCE PHASE
  $prog evidence      INSTANCE PHASE

capture-start must run while the registered sidecar is stopped and before a
fast activation. It captures at most $max_packets packets for at most
$max_seconds seconds, with snaplen $snaplen, on the exact peer/public-IP and
persisted-port filter recorded in session version $session_version.
direct-gate uses only the private sidecar socket, runs two independent sized
direct probes, records status, then stops that exact capture. offline-gate is
terminal and non-rerunnable for a phase: it validates every stopped packet and
the capture counters, then binds its result to the immutable pcap identity.
A benchmark is ready only while both gates have passed and the same live fast
generation, physical route, exact CurAddr, and empty PeerRelay remain stable.
The active-generation check requires local endpoint advertisement suppression.
That suppression does not force a public path: the exact expected public IPv4,
CurAddr, PeerRelay, route, and capture checks remain authoritative.
This helper is deliberately IPv4-only. Do not benchmark a pair whose selected
direct path is IPv6 until an equivalent IPv6 endpoint gate is implemented.
EOF
	exit 2
}

reject_newline() {
	case "$1" in
		*'
'*) die "$2 contains a newline" ;;
	esac
}

validate_name() {
	tg_name=$1
	tg_label=$2
	[ -n "$tg_name" ] || die "$tg_label is empty"
	[ "${#tg_name}" -le 48 ] || die "$tg_label is longer than 48 characters"
	case "$tg_name" in
		*[!A-Za-z0-9._-]*) die "$tg_label contains an unsafe character" ;;
		.*|-*) die "$tg_label must not begin with dot or hyphen" ;;
	esac
}

canonical_ipv4() {
	printf '%s\n' "$1" | awk -F. '
		NF != 4 { exit 1 }
		{
			for (n = 1; n <= 4; n++) {
				if ($n !~ /^[0-9]+$/ || $n ~ /^0[0-9]+$/ || $n + 0 > 255) exit 1
			}
			print $1 "." $2 "." $3 "." $4
		}'
}

validate_ts_ipv4() {
	tg_ip=$(canonical_ipv4 "$1") || die "invalid canonical peer Tailscale IPv4: $1"
	[ "$tg_ip" = "$1" ] || die "non-canonical peer Tailscale IPv4: $1"
	printf '%s\n' "$tg_ip" | awk -F. '
		$1 == 100 && $2 + 0 >= 64 && $2 + 0 <= 127 { ok = 1 }
		END { exit !ok }
	' || die "peer address is outside Tailscale IPv4 space: $tg_ip"
}

validate_global_ipv4() {
	tg_ip=$(canonical_ipv4 "$1") || die "invalid canonical expected public IPv4: $1"
	[ "$tg_ip" = "$1" ] || die "non-canonical expected public IPv4: $1"
	printf '%s\n' "$tg_ip" | awk -F. '
		{
			a=$1+0; b=$2+0; c=$3+0; d=$4+0
			bad = 0
			if (a == 0 || a == 10 || a == 127) bad = 1
			if (a == 100 && b >= 64 && b <= 127) bad = 1
			if (a == 169 && b == 254) bad = 1
			if (a == 172 && b >= 16 && b <= 31) bad = 1
			if (a == 192 && b == 0 && c == 0) bad = 1
			if (a == 192 && b == 0 && c == 2) bad = 1
			if (a == 192 && b == 88 && c == 99) bad = 1
			if (a == 192 && b == 168) bad = 1
			if (a == 198 && (b == 18 || b == 19)) bad = 1
			if (a == 198 && b == 51 && c == 100) bad = 1
			if (a == 203 && b == 0 && c == 113) bad = 1
			if (a >= 224) bad = 1
			exit bad
		}' || die "expected peer IPv4 is not globally routed: $tg_ip"
}

validate_port_any() {
	case "$1" in
		''|*[!0-9]*) return 1 ;;
	esac
	[ "$1" -ge 1 ] 2>/dev/null && [ "$1" -le 65535 ] 2>/dev/null
}

detect_platform() {
	[ "$(id -u)" = 0 ] || die "must run as root"
	os=$(uname -s)
	case "$os" in
		Linux)
			state_base=/var/lib/tailscale-l2wan
			run_base=/run/tailscale-l2wan
			log_base=/var/log/tailscale-l2wan
			tcpdump=/usr/bin/tcpdump
			[ -x "$tcpdump" ] || tcpdump=/usr/sbin/tcpdump
			sha256_tool=/usr/bin/sha256sum
			[ -x "$sha256_tool" ] || sha256_tool=/bin/sha256sum
			;;
		Darwin)
			state_base=/var/db/tailscale-l2wan
			run_base=/var/run/tailscale-l2wan
			log_base=/var/log/tailscale-l2wan
			tcpdump=/usr/sbin/tcpdump
			sha256_tool=/usr/bin/shasum
			;;
		*) die "supported only on Linux and Darwin" ;;
	esac
	[ -x "$tcpdump" ] && [ -f "$tcpdump" ] && [ ! -L "$tcpdump" ] ||
		die "required tcpdump is missing, symlinked, or non-executable: $tcpdump"
	validate_executable "$tcpdump"
	[ -x "$sha256_tool" ] && [ -f "$sha256_tool" ] && [ ! -L "$sha256_tool" ] ||
		die "required SHA-256 tool is missing, symlinked, or non-executable: $sha256_tool"
	validate_executable "$sha256_tool"
	for tg_tool in awk chmod chown date dd dirname env grep id kill mkdir nohup ps sed sleep sort stat tail tr uname wc; do
		command -v "$tg_tool" >/dev/null 2>&1 || die "required tool not found: $tg_tool"
	done
	if [ "$os" = Linux ]; then
		for tg_tool in ip readlink ss; do
			command -v "$tg_tool" >/dev/null 2>&1 || die "required Linux tool not found: $tg_tool"
		done
	else
		[ -x /usr/sbin/lsof ] || die "required Darwin tool not found: /usr/sbin/lsof"
	fi
}

mode_bits() {
	if [ "$os" = Linux ]; then
		stat -Lc %a "$1" 2>/dev/null
	else
		stat -f %Lp "$1" 2>/dev/null
	fi
}

owner_uid() {
	if [ "$os" = Linux ]; then
		stat -Lc %u "$1" 2>/dev/null
	else
		stat -f %u "$1" 2>/dev/null
	fi
}

file_size() {
	if [ "$os" = Linux ]; then
		stat -Lc %s "$1" 2>/dev/null
	else
		stat -f %z "$1" 2>/dev/null
	fi
}

file_devino() {
	if [ "$os" = Linux ]; then
		stat -Lc '%d:%i' "$1" 2>/dev/null
	else
		stat -f '%d:%i' "$1" 2>/dev/null
	fi
}

sha256_file() {
	if [ "$os" = Linux ]; then
		tg_sha_line=$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
			"$sha256_tool" "$1") || return 1
	else
		tg_sha_line=$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
			"$sha256_tool" -a 256 "$1") || return 1
	fi
	tg_sha=${tg_sha_line%% *}
	[ "${#tg_sha}" -eq 64 ] || return 1
	case "$tg_sha" in *[!0-9a-f]*) return 1 ;; esac
	printf '%s\n' "$tg_sha"
}

require_root_private_dir() {
	[ -d "$1" ] && [ ! -L "$1" ] || die "unsafe directory: $1"
	[ "$(owner_uid "$1")" = 0 ] || die "directory is not root-owned: $1"
	case "$(mode_bits "$1")" in
		700|0700) ;;
		*) die "directory must have mode 0700: $1" ;;
	esac
}

make_root_private_dir() {
	if [ -e "$1" ] || [ -L "$1" ]; then
		require_root_private_dir "$1"
	else
		mkdir -m 700 "$1" || die "cannot create directory: $1"
		require_root_private_dir "$1"
	fi
}

require_secure_metadata() {
	[ -f "$1" ] && [ ! -L "$1" ] || die "unsafe metadata file: $1"
	[ "$(owner_uid "$1")" = 0 ] || die "metadata is not root-owned: $1"
	case "$(mode_bits "$1")" in
		600|0600) ;;
		*) die "metadata must have mode 0600: $1" ;;
	esac
}

require_secure_artifact() {
	[ -f "$1" ] && [ ! -L "$1" ] || die "unsafe evidence artifact: $1"
	case "$(mode_bits "$1")" in
		600|0600) ;;
		*) die "evidence artifact must have mode 0600: $1" ;;
	esac
}

require_root_artifact() {
	require_secure_artifact "$1"
	[ "$(owner_uid "$1")" = 0 ] || die "evidence artifact is not root-owned: $1"
}

create_root_artifact() {
	[ ! -e "$1" ] && [ ! -L "$1" ] || die "refusing to overwrite evidence artifact: $1"
	: >"$1"
	chmod 600 "$1"
	require_root_artifact "$1"
}

write_meta() {
	tg_meta=$evidence_dir/$1
	tg_value=$2
	reject_newline "$tg_value" "metadata value"
	[ ! -e "$tg_meta" ] && [ ! -L "$tg_meta" ] || die "refusing to overwrite metadata: $tg_meta"
	printf '%s\n' "$tg_value" >"$tg_meta"
	chmod 600 "$tg_meta"
	require_secure_metadata "$tg_meta"
}

read_meta() {
	tg_meta=$evidence_dir/$1
	require_secure_metadata "$tg_meta"
	[ "$(wc -l <"$tg_meta")" -eq 1 ] || die "metadata must contain exactly one line: $tg_meta"
	IFS= read -r META <"$tg_meta" || die "cannot read metadata: $tg_meta"
}

config_one_line() {
	require_secure_metadata "$1"
	[ "$(wc -l <"$1")" -eq 1 ] || die "configuration must contain exactly one line: $1"
	IFS= read -r CONFIG_VALUE <"$1" || die "cannot read configuration: $1"
}

config_key() {
	require_secure_metadata "$1"
	CONFIG_VALUE=$(awk -v key="$2" '
		index($0, key "=") == 1 { n++; value=substr($0, length(key)+2) }
		END { if (n != 1) exit 1; print value }
	' "$1") || die "missing or duplicate $2 in $1"
}

set_paths() {
	instance=$1
	phase=$2
	validate_name "$instance" INSTANCE
	validate_name "$phase" PHASE
	state_dir=$state_base/$instance
	run_dir=$run_base/$instance
	if [ "$os" = Linux ]; then
		config=$state_dir/config.version
		port_config=$state_dir/config.port
		bin_config=$state_dir/config.bin-dir
		self_config=$state_dir/self-ipv4
		socket=$run_dir/tailscaled.sock
		daemon_pidfile=$run_dir/tailscaled.pid
		daemon_phasefile=$run_dir/phase
		sidecar_log=$log_base/$instance.log
	else
		config=$state_dir/instance.conf
		port_config=$config
		bin_config=
		self_config=$config
		socket=$run_dir/tailscaled.sock
		daemon_pidfile=$run_dir/tailscaled.pid
		daemon_phasefile=$run_dir/tailscaled.identity
		log_dir=$log_base/$instance
	fi
	evidence_base=$state_dir/trial-gates
	evidence_dir=$evidence_base/$phase
	pcap=$evidence_dir/capture.pcap
	capture_log=$evidence_dir/capture.log
	ping1_log=$evidence_dir/ping.1.log
	ping2_log=$evidence_dir/ping.2.log
	status_json=$evidence_dir/status.json
	offline_log=$evidence_dir/offline.log
	decode_stdout=$evidence_dir/offline.tcpdump.stdout
	decode_stderr=$evidence_dir/offline.tcpdump.stderr
	parse_stdout=$evidence_dir/offline.parser.stdout
	parse_stderr=$evidence_dir/offline.parser.stderr
	stats_stdout=$evidence_dir/offline.capture-stats.stdout
	stats_stderr=$evidence_dir/offline.capture-stats.stderr
}

validate_executable() {
	[ -f "$1" ] && [ ! -L "$1" ] && [ -x "$1" ] || die "unsafe executable: $1"
	[ "$(owner_uid "$1")" = 0 ] || die "executable is not root-owned: $1"
	printf '%s\n' "$(mode_bits "$1")" | awk '
		{
			m=$0
			if (length(m) < 3) exit 1
			g=substr(m,length(m)-1,1)+0
			o=substr(m,length(m),1)+0
			if (g == 2 || g == 3 || g == 6 || g == 7 || o == 2 || o == 3 || o == 6 || o == 7) exit 1
		}' || die "executable is writable by group or other: $1"
}

load_instance() {
	require_root_private_dir "$state_base"
	require_root_private_dir "$state_dir"
	if [ "$os" = Linux ]; then
		config_one_line "$config"
		[ "$CONFIG_VALUE" = 1 ] || die "unsupported Linux instance configuration"
		config_one_line "$port_config"
		port=$CONFIG_VALUE
		config_one_line "$bin_config"
		bin_dir=$CONFIG_VALUE
		case "$bin_dir" in /*) ;; *) die "stored BIN_DIR is not absolute" ;; esac
		[ -d "$bin_dir" ] && [ ! -L "$bin_dir" ] || die "stored BIN_DIR is unsafe"
		cli=$bin_dir/tailscale
		daemon=$bin_dir/tailscaled
		config_one_line "$self_config"
		self_ip=$CONFIG_VALUE
	else
		config_key "$config" version
		[ "$CONFIG_VALUE" = 1 ] || die "unsupported Darwin instance configuration"
		config_key "$port_config" port
		port=$CONFIG_VALUE
		config_key "$self_config" self_ipv4
		self_ip=$CONFIG_VALUE
		cli=$state_dir/bin/tailscale
		daemon=$state_dir/bin/tailscaled
	fi
	validate_port_any "$port" || die "invalid persisted UDP port: $port"
	[ "$port" -ge 49152 ] 2>/dev/null || die "persisted sidecar port is not a fixed high port"
	validate_ts_ipv4 "$self_ip"
	validate_executable "$cli"
	validate_executable "$daemon"
}

load_session() {
	require_root_private_dir "$evidence_base"
	require_root_private_dir "$evidence_dir"
	read_meta session.version
	[ "$META" = "$session_version" ] || die "unsupported trial-gate evidence version"
	read_meta capture.port
	[ "$META" = "$port" ] || die "capture port differs from persisted sidecar port"
	read_meta capture.interface
	capture_if=$META
	read_meta capture.expected-ip
	capture_expected_ip=$META
	validate_global_ipv4 "$capture_expected_ip"
	read_meta capture.pid
	capture_pid=$META
	read_meta capture.start
	capture_start=$META
	read_meta capture.exe
	capture_exe=$META
	read_meta capture.command
	capture_command=$META
	read_meta capture.started-utc
	capture_started_utc=$META
	read_meta capture.bounds
	[ "$META" = "snaplen=$snaplen packets=$max_packets seconds=$max_seconds" ] ||
		die "capture bounds differ from trial-gate session version $session_version"
	[ "$capture_exe" = "$tcpdump" ] || die "recorded capture executable differs from validated tcpdump"
	[ "$capture_command" = "$(expected_capture_command)" ] ||
		die "recorded capture command differs from the exact session-v2 argv"
}

validate_interface() {
	tg_if=$1
	[ -n "$tg_if" ] && [ "${#tg_if}" -le 32 ] || die "invalid physical interface name"
	case "$tg_if" in *[!A-Za-z0-9._:-]*) die "unsafe physical interface name" ;; esac
	case "$tg_if" in lo|lo0|tailscale*|tap*|tun*|utun*|feth*|bridge*|br-*|docker*|veth*|virbr*)
		die "refusing loopback or virtual interface as physical capture interface: $tg_if"
		;;
	esac
	if [ "$os" = Linux ]; then
		[ -d "/sys/class/net/$tg_if" ] || die "capture interface does not exist: $tg_if"
		# A physical NIC's class entry has a device link. Virtual interfaces
		# such as namespaces, bridges, and software tunnels do not.
		[ -e "/sys/class/net/$tg_if/device" ] || die "interface is not hardware-backed: $tg_if"
		ip link show dev "$tg_if" >/dev/null 2>&1 || die "capture interface does not exist: $tg_if"
	else
		/sbin/ifconfig "$tg_if" >/dev/null 2>&1 || die "capture interface does not exist: $tg_if"
		case "$tg_if" in awdl*|llw*|gif*|stf*|vmenet*|vmnet*)
			die "refusing non-physical Darwin capture interface: $tg_if"
			;;
		esac
	fi
}

assert_route_interface() {
	tg_if=$1
	tg_public=$2
	if [ "$os" = Linux ]; then
		tg_route=$(ip -4 route get "$tg_public" 2>/dev/null) || die "cannot resolve route to expected peer IPv4"
		printf '%s\n' "$tg_route" | awk -v want="$tg_if" '
			{ for (n=1; n<NF; n++) if ($n == "dev" && $(n+1) == want) ok=1 }
			END { exit !ok }
		' || die "route to $tg_public does not use explicit physical interface $tg_if"
	else
		tg_route=$(/sbin/route -n get "$tg_public" 2>/dev/null) || die "cannot resolve route to expected peer IPv4"
		printf '%s\n' "$tg_route" | awk -v want="$tg_if" '
			$1 == "interface:" && $2 == want { ok=1 }
			END { exit !ok }
		' || die "route to $tg_public does not use explicit physical interface $tg_if"
	fi
}

assert_sidecar_stopped() {
	if [ -e "$daemon_pidfile" ] || [ -L "$daemon_pidfile" ] || [ -e "$socket" ] || [ -L "$socket" ]; then
		die "sidecar must be stopped before capture-start"
	fi
	if [ "$os" = Linux ]; then
		[ ! -e "$run_dir" ] && [ ! -L "$run_dir" ] || die "unexpected Linux runtime directory while stopped"
	else
		require_root_private_dir "$run_dir"
		[ ! -e "$daemon_phasefile" ] && [ ! -L "$daemon_phasefile" ] || die "unexpected Darwin process identity while stopped"
	fi
	if [ "$os" = Linux ]; then
		tg_bound=$(ss -H -lunp "sport = :$port" 2>/dev/null) || die "cannot inspect persisted UDP port"
		[ -z "$tg_bound" ] || die "persisted UDP port is already owned before activation"
	else
		tg_lsof_rc=0
		/usr/sbin/lsof -nP -iUDP:"$port" >/dev/null 2>&1 || tg_lsof_rc=$?
		if [ "$tg_lsof_rc" -eq 0 ]; then
			die "persisted UDP port is already owned before activation"
		fi
		[ "$tg_lsof_rc" -eq 1 ] || die "cannot inspect persisted UDP port"
	fi
}

read_runtime_line() {
	require_secure_metadata "$1"
	[ "$(wc -l <"$1")" -eq 1 ] || die "runtime metadata must contain exactly one line: $1"
	IFS= read -r RUNTIME_VALUE <"$1" || die "cannot read runtime metadata: $1"
}

proc_has_arg() {
	tg_pid=$1
	tg_want=$2
	[ -r "/proc/$tg_pid/cmdline" ] || return 1
	tr '\000' '\n' <"/proc/$tg_pid/cmdline" | grep -Fx -- "$tg_want" >/dev/null 2>&1
}

validate_runtime_pair() {
	tg_pair=$1
	case "$tg_pair" in *,*) ;; *) die "runtime membership is not an exact pair" ;; esac
	tg_first=${tg_pair%%,*}
	tg_second=${tg_pair#*,}
	case "$tg_second" in *,*) die "runtime membership has more than two peers" ;; esac
	validate_ts_ipv4 "$tg_first"
	validate_ts_ipv4 "$tg_second"
	[ "$tg_first" != "$tg_second" ] || die "runtime membership contains a duplicate peer"
	case ",$tg_pair," in *,"$self_ip",*) ;; *) die "runtime membership omits this sidecar" ;; esac
	case ",$tg_pair," in *,"$gate_peer",*) ;; *) die "runtime membership omits the exact gate peer" ;; esac
}

assert_udp_port_owner() {
	tg_pid=$1
	if [ "$os" = Linux ]; then
		tg_sockets=$(ss -H -lunp "sport = :$port" 2>/dev/null) || die "cannot inspect sidecar UDP port"
		[ -n "$tg_sockets" ] || die "sidecar UDP port is not bound"
		printf '%s\n' "$tg_sockets" | grep -F "pid=$tg_pid," >/dev/null ||
			die "fixed UDP port is not owned by the recorded sidecar PID"
		tg_other_pids=$(printf '%s\n' "$tg_sockets" | grep -Eo 'pid=[0-9]+' |
			grep -Fvx "pid=$tg_pid" || true)
		[ -z "$tg_other_pids" ] || die "fixed UDP port has another process owner"
	else
		tg_owners=$(/usr/sbin/lsof -nP -t -iUDP:"$port" 2>/dev/null | sort -u) ||
			die "cannot inspect sidecar UDP port"
		[ "$tg_owners" = "$tg_pid" ] || die "fixed UDP port is not exclusively owned by the recorded sidecar PID"
	fi
}

assert_active_sidecar_identity() {
	[ -S "$socket" ] && [ ! -L "$socket" ] || die "private sidecar socket is absent or unsafe"
	if [ "$os" = Linux ]; then
		require_root_private_dir "$run_dir"
		read_runtime_line "$daemon_pidfile"
		daemon_pid=$RUNTIME_VALUE
		case "$daemon_pid" in ''|*[!0-9]*) die "invalid Linux sidecar PID" ;; esac
		read_runtime_line "$run_dir/tailscaled.starttime"
		daemon_start=$RUNTIME_VALUE
		read_runtime_line "$run_dir/tailscaled.exe"
		[ "$RUNTIME_VALUE" = "$daemon" ] || die "Linux runtime executable differs from staged daemon"
		kill -0 "$daemon_pid" 2>/dev/null || die "recorded Linux sidecar PID is absent"
		[ "$(process_start_marker "$daemon_pid" 2>/dev/null || true)" = "$daemon_start" ] ||
			die "Linux sidecar PID start marker changed"
		[ "$(readlink -f "/proc/$daemon_pid/exe" 2>/dev/null || true)" = "$daemon" ] ||
			die "Linux sidecar executable identity changed"
		proc_has_arg "$daemon_pid" "--statedir=$state_dir" || die "Linux sidecar argv lacks exact statedir"
		proc_has_arg "$daemon_pid" "--socket=$socket" || die "Linux sidecar argv lacks exact socket"
		proc_has_arg "$daemon_pid" "--port=$port" || die "Linux sidecar argv lacks exact UDP port"
		proc_has_arg "$daemon_pid" '--tun=tap:tap-l2wan0' || die "Linux sidecar argv lacks exact TAP"
		read_runtime_line "$run_dir/peers"
		runtime_peers=$RUNTIME_VALUE
		validate_runtime_pair "$runtime_peers"
		[ -r "/proc/$daemon_pid/environ" ] || die "cannot inspect Linux sidecar environment"
		tr '\000' '\n' <"/proc/$daemon_pid/environ" | grep -Fx "TS_EXPERIMENTAL_L2_PEERS=$runtime_peers" >/dev/null ||
			die "Linux running membership differs from runtime record"
		tr '\000' '\n' <"/proc/$daemon_pid/environ" | grep -Fx 'TS_EXPERIMENTAL_DIRECT_QUIC=false' >/dev/null ||
			die "Linux sidecar did not explicitly disable real QUIC"
		tr '\000' '\n' <"/proc/$daemon_pid/environ" | grep -Fx 'TS_EXPERIMENTAL_DIRECT_QUIC_FAST=true' >/dev/null ||
			die "Linux sidecar did not explicitly enable accelerated appearance"
		tr '\000' '\n' <"/proc/$daemon_pid/environ" | grep -Fx 'TS_DEBUG_OMIT_LOCAL_ADDRS=true' >/dev/null ||
			die "Linux sidecar does not suppress local endpoint advertisement"
	else
		require_root_private_dir "$run_dir"
		require_secure_metadata "$daemon_pidfile"
		require_secure_metadata "$daemon_phasefile"
		read_runtime_line "$daemon_pidfile"
		daemon_pid=$RUNTIME_VALUE
		case "$daemon_pid" in ''|*[!0-9]*) die "invalid Darwin sidecar PID" ;; esac
		runtime_value "$daemon_phasefile" pid
		[ "$RUNTIME_VALUE" = "$daemon_pid" ] || die "Darwin PID and identity records differ"
		runtime_value "$daemon_phasefile" start
		daemon_start=$RUNTIME_VALUE
		runtime_value "$daemon_phasefile" command
		daemon_command=$RUNTIME_VALUE
		expected_daemon_command="$daemon --tun=tap:feth4100 --statedir=$state_dir --socket=$socket --port=$port --syspolicy-file= --no-logs-no-support"
		[ "$daemon_command" = "$expected_daemon_command" ] || die "Darwin recorded sidecar argv is unexpected"
		kill -0 "$daemon_pid" 2>/dev/null || die "recorded Darwin sidecar PID is absent"
		[ "$(process_start_marker "$daemon_pid" 2>/dev/null || true)" = "$daemon_start" ] ||
			die "Darwin sidecar PID start marker changed"
		[ "$(ps -ww -p "$daemon_pid" -o command= 2>/dev/null)" = "$daemon_command" ] ||
			die "Darwin sidecar argv identity changed"
		runtime_value "$daemon_phasefile" mode
		[ "$RUNTIME_VALUE" = fast ] || die "Darwin current sidecar mode is not fast"
		runtime_value "$daemon_phasefile" direct_quic
		[ "$RUNTIME_VALUE" = false ] || die "Darwin sidecar did not explicitly disable real QUIC"
		runtime_value "$daemon_phasefile" fast
		[ "$RUNTIME_VALUE" = true ] || die "Darwin sidecar did not explicitly enable accelerated appearance"
		runtime_value "$daemon_phasefile" omit_local
		[ "$RUNTIME_VALUE" = true ] || die "Darwin sidecar identity does not suppress local endpoint advertisement"
		runtime_value "$daemon_phasefile" peers
		runtime_peers=$RUNTIME_VALUE
		validate_runtime_pair "$runtime_peers"
	fi
	assert_udp_port_owner "$daemon_pid"
	# Close the inspection window before trusting this process generation.
	if [ "$os" = Linux ]; then
		[ "$(process_start_marker "$daemon_pid" 2>/dev/null || true)" = "$daemon_start" ] &&
			[ "$(readlink -f "/proc/$daemon_pid/exe" 2>/dev/null || true)" = "$daemon" ] ||
			die "Linux sidecar identity changed during gate inspection"
	else
		[ "$(process_start_marker "$daemon_pid" 2>/dev/null || true)" = "$daemon_start" ] &&
			[ "$(ps -ww -p "$daemon_pid" -o command= 2>/dev/null)" = "$daemon_command" ] ||
			die "Darwin sidecar identity changed during gate inspection"
	fi
}

process_start_marker() {
	tg_pid=$1
	if [ "$os" = Linux ]; then
		[ -r "/proc/$tg_pid/stat" ] || return 1
		tg_tail=$(sed 's/^.*) //' "/proc/$tg_pid/stat") || return 1
		set -- $tg_tail
		[ "$#" -ge 20 ] || return 1
		printf '%s\n' "${20}"
	else
		ps -ww -p "$tg_pid" -o lstart= 2>/dev/null | awk '{$1=$1; if (NF) print}'
	fi
}

capture_filter() {
	printf '%s\n' "ip and host $capture_expected_ip and ip proto 17 and ((ip[6:2] & 0x3fff != 0) or port $port)"
}

expected_capture_command() {
	printf '%s\n' "$tcpdump -nn -U -i $capture_if -s $snaplen -c $max_packets -G $max_seconds -W 1 -w $pcap $(capture_filter)"
}

linux_capture_argv() {
	tg_pid=$1
	[ -r "/proc/$tg_pid/cmdline" ] || return 1
	tr '\000' '\n' <"/proc/$tg_pid/cmdline"
}

expected_capture_argv() {
	printf '%s\n' \
		"$tcpdump" -nn -U -i "$capture_if" -s "$snaplen" -c "$max_packets" \
		-G "$max_seconds" -W 1 -w "$pcap" "$(capture_filter)"
}

capture_identity_matches_values() {
	tg_pid=$1
	tg_start=$2
	tg_exe=$3
	tg_command=$4
	case "$tg_pid" in ''|*[!0-9]*) return 1 ;; esac
	[ "$tg_pid" -gt 1 ] 2>/dev/null || return 1
	kill -0 "$tg_pid" 2>/dev/null || return 1
	[ "$(process_start_marker "$tg_pid" 2>/dev/null || true)" = "$tg_start" ] || return 1
	[ "$tg_exe" = "$tcpdump" ] || return 1
	[ "$tg_command" = "$(expected_capture_command)" ] || return 1
	if [ "$os" = Linux ]; then
		[ "$(readlink -f "/proc/$tg_pid/exe" 2>/dev/null || true)" = "$tcpdump" ] || return 1
		[ "$(linux_capture_argv "$tg_pid" 2>/dev/null || true)" = "$(expected_capture_argv)" ] || return 1
	else
		[ "$(ps -ww -p "$tg_pid" -o command= 2>/dev/null)" = "$tg_command" ] || return 1
	fi
	return 0
}

capture_identity_matches() {
	capture_identity_matches_values "$capture_pid" "$capture_start" "$capture_exe" "$capture_command"
}

inventory_darwin_logs() {
	tg_out=$1
	[ ! -e "$tg_out" ] && [ ! -L "$tg_out" ] || die "refusing to overwrite log inventory: $tg_out"
	require_root_private_dir "$log_dir"
	: >"$tg_out"
	for tg_file in "$log_dir"/*.log; do
		[ -e "$tg_file" ] || continue
		[ -f "$tg_file" ] && [ ! -L "$tg_file" ] || die "unsafe Darwin phase log: $tg_file"
		printf '%s\n' "${tg_file##*/}" >>"$tg_out"
	done
	sort -o "$tg_out" "$tg_out"
	chmod 600 "$tg_out"
	require_secure_metadata "$tg_out"
}

capture_start_abort() {
	tg_rc=$?
	trap - EXIT HUP INT TERM
	if [ "${capture_guard:-off}" = armed ] && [ -n "${new_capture_pid:-}" ] &&
		capture_identity_matches_values "$new_capture_pid" "$new_capture_start" "$tcpdump" "$new_capture_command"; then
		kill -TERM "$new_capture_pid" 2>/dev/null || true
	fi
	exit "$tg_rc"
}

capture_start_cmd() {
	[ "$#" -eq 4 ] || usage
	set_paths "$1" "$2"
	capture_if=$3
	expected_public=$4
	validate_interface "$capture_if"
	validate_global_ipv4 "$expected_public"
	load_instance
	capture_expected_ip=$expected_public
	assert_route_interface "$capture_if" "$expected_public"
	assert_sidecar_stopped

	make_root_private_dir "$evidence_base"
	[ ! -e "$evidence_dir" ] && [ ! -L "$evidence_dir" ] ||
		die "phase evidence already exists; use a new PHASE, never overwrite it"
	mkdir -m 700 "$evidence_dir"
	require_root_private_dir "$evidence_dir"

	: >"$pcap"
	: >"$capture_log"
	chmod 600 "$pcap" "$capture_log"
	require_root_artifact "$pcap"
	require_root_artifact "$capture_log"

	if [ "$os" = Linux ]; then
		require_secure_metadata "$sidecar_log"
		linux_log_devino=$(file_devino "$sidecar_log") || die "cannot fingerprint Linux sidecar log"
		linux_log_offset=$(file_size "$sidecar_log") || die "cannot read Linux sidecar log size"
	else
		inventory_darwin_logs "$evidence_dir/darwin.logs-before"
	fi

	new_capture_pid=
	new_capture_start=
	new_capture_command=$(expected_capture_command)
	capture_guard=armed
	trap capture_start_abort EXIT
	trap 'exit 129' HUP
	trap 'exit 130' INT
	trap 'exit 143' TERM

	nohup env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
		"$tcpdump" -nn -U -i "$capture_if" -s "$snaplen" -c "$max_packets" \
		-G "$max_seconds" -W 1 -w "$pcap" "$(capture_filter)" \
		</dev/null >>"$capture_log" 2>&1 &
	new_capture_pid=$!

	tg_n=0
	while [ "$tg_n" -lt 20 ]; do
		kill -0 "$new_capture_pid" 2>/dev/null || die "tcpdump exited during startup; inspect $capture_log"
		candidate_capture_start=$(process_start_marker "$new_capture_pid" 2>/dev/null || true)
		if [ -n "$candidate_capture_start" ] &&
			capture_identity_matches_values "$new_capture_pid" "$candidate_capture_start" "$tcpdump" "$new_capture_command"; then
			new_capture_start=$candidate_capture_start
			break
		fi
		new_capture_start=
		tg_n=$((tg_n + 1))
		sleep 0.1
	done
	[ -n "$new_capture_start" ] &&
		capture_identity_matches_values "$new_capture_pid" "$new_capture_start" "$tcpdump" "$new_capture_command" ||
		die "could not fingerprint the bounded tcpdump process"
	tg_n=0
	while [ "$tg_n" -lt 50 ]; do
		capture_identity_matches_values "$new_capture_pid" "$new_capture_start" "$tcpdump" "$new_capture_command" ||
			die "tcpdump identity changed before capture readiness"
		if grep -F "listening on $capture_if" "$capture_log" >/dev/null 2>&1; then
			break
		fi
		tg_n=$((tg_n + 1))
		sleep 0.1
	done
	grep -F "listening on $capture_if" "$capture_log" >/dev/null 2>&1 ||
		die "tcpdump did not become ready within five seconds"
	# Some tcpdump privilege-separation builds temporarily chown an open
	# savefile to their capture account. The root-owned 0700 parent prevents
	# that account (or anyone else) from traversing/replacing it. The shell-opened
	# log must remain root-owned; capture-stop returns the pcap to root ownership.
	require_secure_artifact "$pcap"
	require_root_artifact "$capture_log"

	write_meta session.version "$session_version"
	write_meta capture.pid "$new_capture_pid"
	write_meta capture.start "$new_capture_start"
	write_meta capture.exe "$tcpdump"
	write_meta capture.command "$new_capture_command"
	write_meta capture.interface "$capture_if"
	write_meta capture.port "$port"
	write_meta capture.expected-ip "$expected_public"
	write_meta capture.started-utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	write_meta capture.bounds "snaplen=$snaplen packets=$max_packets seconds=$max_seconds"
	if [ "$os" = Linux ]; then
		write_meta linux.log-devino "$linux_log_devino"
		write_meta linux.log-offset "$linux_log_offset"
	fi

	capture_guard=off
	trap - EXIT HUP INT TERM
	echo "capture_started=true instance=$instance phase=$phase pid=$new_capture_pid interface=$capture_if udp_port=$port"
	echo "pcap=$pcap bounds=snaplen:$snaplen,packets:$max_packets,seconds:$max_seconds"
	echo "next=activate the exact sidecar in fast mode, then run direct-gate before the capture bound expires"
}

stop_capture_internal() {
	tg_require_live=${1:-false}
	if [ -e "$evidence_dir/capture.stopped-utc" ] || [ -L "$evidence_dir/capture.stopped-utc" ]; then
		[ "$tg_require_live" = false ] ||
			die "capture was already stopped before the direct gate could terminate it"
		read_meta capture.stopped-utc
		require_root_artifact "$pcap"
		require_root_artifact "$capture_log"
		return 0
	fi
	if kill -0 "$capture_pid" 2>/dev/null; then
		# This is deliberately the last operation before TERM. The direct gate
		# never treats a bounded/early tcpdump exit as a completed capture.
		capture_identity_matches || die "capture PID was reused or its identity changed; refusing to signal it"
		kill -TERM "$capture_pid"
		tg_n=0
		while kill -0 "$capture_pid" 2>/dev/null && [ "$tg_n" -lt 50 ]; do
			[ "$(process_start_marker "$capture_pid" 2>/dev/null || true)" = "$capture_start" ] || break
			tg_n=$((tg_n + 1))
			sleep 0.1
		done
		if kill -0 "$capture_pid" 2>/dev/null &&
			[ "$(process_start_marker "$capture_pid" 2>/dev/null || true)" = "$capture_start" ]; then
			capture_identity_matches || die "capture identity changed after TERM; refusing KILL"
			kill -KILL "$capture_pid"
			tg_n=0
			while kill -0 "$capture_pid" 2>/dev/null && [ "$tg_n" -lt 20 ]; do
				[ "$(process_start_marker "$capture_pid" 2>/dev/null || true)" = "$capture_start" ] || break
				tg_n=$((tg_n + 1))
				sleep 0.1
			done
		fi
		if kill -0 "$capture_pid" 2>/dev/null &&
			[ "$(process_start_marker "$capture_pid" 2>/dev/null || true)" = "$capture_start" ]; then
			die "exact capture PID did not stop after bounded TERM/KILL"
		fi
	elif [ "$tg_require_live" = true ]; then
		die "capture exited before the direct gate could stop it"
	fi
	chown 0 "$pcap" "$capture_log"
	chmod 600 "$pcap" "$capture_log"
	require_root_artifact "$pcap"
	require_root_artifact "$capture_log"
	write_meta capture.stopped-utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	write_meta capture.bytes "$(file_size "$pcap")"
}

capture_stop_cmd() {
	[ "$#" -eq 2 ] || usage
	set_paths "$1" "$2"
	load_instance
	load_session
	stop_capture_internal
	read_meta capture.stopped-utc
	echo "capture_stopped=true instance=$instance phase=$phase stopped_utc=$META pcap=$pcap"
}

runtime_value() {
	require_secure_metadata "$1"
	RUNTIME_VALUE=$(awk -v key="$2" '
		index($0, key "=") == 1 { n++; value=substr($0, length(key)+2) }
		END { if (n != 1) exit 1; print value }
	' "$1") || die "missing or duplicate runtime field $2"
}

assert_active_fast_generation() {
	assert_active_sidecar_identity
	if [ "$os" = Linux ]; then
		require_secure_metadata "$daemon_phasefile"
		config_one_line "$daemon_phasefile"
		[ "$CONFIG_VALUE" = fast ] || die "current sidecar phase is not fast"
		read_meta linux.log-devino
		[ "$(file_devino "$sidecar_log")" = "$META" ] || die "Linux sidecar log identity changed after capture-start"
		read_meta linux.log-offset
		log_offset=$META
		case "$log_offset" in ''|*[!0-9]*) die "invalid recorded Linux log offset" ;; esac
		[ "$(file_size "$sidecar_log")" -ge "$log_offset" ] || die "Linux sidecar log was truncated after capture-start"
		phase_markers=$(dd if="$sidecar_log" bs=1 skip="$log_offset" 2>/dev/null |
			grep -c '^=== .* phase ' || true)
		fast_markers=$(dd if="$sidecar_log" bs=1 skip="$log_offset" 2>/dev/null |
			grep -c '^=== fast phase ' || true)
		[ "$phase_markers" -eq 1 ] && [ "$fast_markers" -eq 1 ] ||
			die "capture does not precede exactly one current fast Linux activation"
		current_phase_log=$sidecar_log
	else
		require_secure_metadata "$daemon_phasefile"
		runtime_value "$daemon_phasefile" mode
		[ "$RUNTIME_VALUE" = fast ] || die "current sidecar phase is not fast"
		runtime_value "$daemon_phasefile" log
		current_phase_log=$RUNTIME_VALUE
		case "$current_phase_log" in "$log_dir/"*) ;; *) die "current Darwin phase log escaped fixed log directory" ;; esac
		require_secure_metadata "$current_phase_log"
		before=$evidence_dir/darwin.logs-before
		require_secure_metadata "$before"
		new_count=0
		new_log=
		for tg_file in "$log_dir"/*.log; do
			[ -e "$tg_file" ] || continue
			tg_base=${tg_file##*/}
			if ! grep -Fx "$tg_base" "$before" >/dev/null 2>&1; then
				new_count=$((new_count + 1))
				new_log=$tg_file
			fi
		done
		[ "$new_count" -eq 1 ] && [ "$new_log" = "$current_phase_log" ] ||
			die "capture does not precede exactly one current Darwin activation log"
	fi
}

run_cli() {
	env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C "$cli" --socket="$socket" "$@"
}

extract_peer_status() {
	tg_status_file=$1
	tg_peer=$2
	awk -v target="$tg_peer" '
		function json_string(line, prefix, value) {
			prefix="      \"" field "\": \""
			if (index(line,prefix) != 1) return ""
			value=substr(line,length(prefix)+1)
			sub(/",?$/, "", value)
			return value
		}
		/^    "[^"]+": \{$/ {
			inpeer=1; inips=0; matched=0; curseen=0; relayseen=0; cur=""; relay=""
			next
		}
		inpeer && /^      "TailscaleIPs": \[$/ { inips=1; next }
		inpeer && inips && /^      \],?$/ { inips=0; next }
		inpeer && inips {
			value=$0
			sub(/^[[:space:]]*"/, "", value)
			sub(/",?[[:space:]]*$/, "", value)
			if (value == target) matched=1
			next
		}
		inpeer && /^      "CurAddr": "/ {
			field="CurAddr"; cur=json_string($0); curseen++; next
		}
		inpeer && /^      "PeerRelay": "/ {
			field="PeerRelay"; relay=json_string($0); relayseen++; next
		}
		inpeer && /^    },?$/ {
			if (matched) {
				found++
				foundcur=cur; foundrelay=relay
				foundcurseen=curseen; foundrelayseen=relayseen
			}
			inpeer=0; inips=0
		}
		END {
			if (found != 1 || foundcurseen != 1 || foundrelayseen != 1) exit 1
			print foundcur "|" foundrelay
		}
	' "$tg_status_file"
}

current_log_auth_count() {
	if [ "$os" = Linux ]; then
		dd if="$current_phase_log" bs=1 skip="$log_offset" 2>/dev/null |
			grep -F -c "$shape_log_text" || true
	else
		grep -F -c "$shape_log_text" "$current_phase_log" || true
	fi
}

gate_fail() {
	tg_reason=$1
	write_meta gate.failure "$tg_reason"
	write_meta gate.result failed
	die "direct gate failed after stopping capture: $tg_reason; inspect $ping1_log, $ping2_log, and $status_json"
}

parse_final_ping_endpoint() {
	tg_ping_file=$1
	tg_ping_label=$2
	tg_last_pong=$(awk '/^pong from / { line=$0 } END { print line }' "$tg_ping_file")
	[ -n "$tg_last_pong" ] || gate_fail "$tg_ping_label ping emitted no pong route"
	case "$tg_last_pong" in
		*"($peer_ip)"*|*"($peer_ip, "*) ;;
		*) gate_fail "$tg_ping_label final pong did not identify the exact peer Tailscale IPv4" ;;
	esac
	tg_ping_endpoint=$(printf '%s\n' "$tg_last_pong" |
		sed -n 's/^pong from .* via \([^ ]*\) in [^ ]*$/\1/p')
	case "$tg_ping_endpoint" in
		DERP\(*|peer-relay\(*|'') gate_fail "$tg_ping_label final route was DERP, peer-relay, or missing" ;;
	esac
	case "$tg_ping_endpoint" in
		"$expected_public":*) tg_ping_port=${tg_ping_endpoint#"$expected_public":} ;;
		*) gate_fail "$tg_ping_label endpoint did not use the explicitly expected public IPv4" ;;
	esac
	validate_port_any "$tg_ping_port" || gate_fail "$tg_ping_label endpoint had an invalid UDP port"
	PING_ENDPOINT=$tg_ping_endpoint
	PING_PORT=$tg_ping_port
}

direct_gate_cmd() {
	[ "$#" -eq 4 ] || usage
	set_paths "$1" "$2"
	peer_ip=$3
	gate_peer=$peer_ip
	expected_public=$4
	validate_ts_ipv4 "$peer_ip"
	validate_global_ipv4 "$expected_public"
	load_instance
	[ "$peer_ip" != "$self_ip" ] || die "peer Tailscale IPv4 equals this sidecar"
	load_session
	[ "$expected_public" = "$capture_expected_ip" ] || die "expected public IPv4 differs from capture-start"
	[ ! -e "$evidence_dir/gate.result" ] && [ ! -L "$evidence_dir/gate.result" ] ||
		die "gate already has a terminal result; use evidence, never overwrite it"
	capture_identity_matches ||
		die "capture is not the exact live process recorded at direct-gate entry"
	assert_route_interface "$capture_if" "$expected_public"
	assert_active_fast_generation

	write_meta gate.peer-ts-ip "$peer_ip"
	write_meta gate.expected-public-ip "$expected_public"
	write_meta gate.omit-local-advertisement true
	[ ! -e "$ping1_log" ] && [ ! -L "$ping1_log" ] || die "refusing to overwrite first ping evidence"
	[ ! -e "$ping2_log" ] && [ ! -L "$ping2_log" ] || die "refusing to overwrite second ping evidence"
	[ ! -e "$status_json" ] && [ ! -L "$status_json" ] || die "refusing to overwrite status evidence"
	: >"$ping1_log"
	: >"$ping2_log"
	: >"$status_json"
	chmod 600 "$ping1_log" "$ping2_log" "$status_json"

	ping1_rc=0
	run_cli ping --until-direct=true --c=10 --timeout=5s \
		--size="$ping_payload_size" "$peer_ip" >"$ping1_log" 2>&1 || ping1_rc=$?
	ping2_rc=0
	run_cli ping --until-direct=true --c=10 --timeout=5s \
		--size="$ping_payload_size" "$peer_ip" >"$ping2_log" 2>&1 || ping2_rc=$?
	status_rc=0
	run_cli status --json >"$status_json" 2>&1 || status_rc=$?
	stop_capture_internal true
	# Reclose process/log and physical-route TOCTOU windows only after the
	# capture is safely stopped, so any failure cannot authorize throughput.
	assert_active_fast_generation
	assert_route_interface "$capture_if" "$expected_public"
	require_root_artifact "$ping1_log"
	require_root_artifact "$ping2_log"
	require_root_artifact "$status_json"

	[ "$ping1_rc" -eq 0 ] || gate_fail "first sidecar ping did not establish a direct path"
	[ "$ping2_rc" -eq 0 ] || gate_fail "second sidecar ping did not establish a direct path"
	[ "$status_rc" -eq 0 ] || gate_fail "sidecar status query failed"
	grep -Eq '"BackendState"[[:space:]]*:[[:space:]]*"Running"' "$status_json" ||
		gate_fail "sidecar was not Running after ping"

	parse_final_ping_endpoint "$ping1_log" first
	ping1_endpoint=$PING_ENDPOINT
	ping1_port=$PING_PORT
	parse_final_ping_endpoint "$ping2_log" second
	ping2_endpoint=$PING_ENDPOINT
	ping2_port=$PING_PORT
	[ "$ping1_endpoint" = "$ping2_endpoint" ] ||
		gate_fail "the two independent pings selected different final endpoints"
	[ "$ping1_port" = "$ping2_port" ] ||
		gate_fail "the two independent pings selected different remote UDP ports"
	ping_endpoint=$ping2_endpoint
	ping_port=$ping2_port

	peer_state=$(extract_peer_status "$status_json" "$peer_ip") ||
		gate_fail "could not select exactly one peer record from sidecar status"
	status_curaddr=${peer_state%%|*}
	status_peerrelay=${peer_state#*|}
	[ -z "$status_peerrelay" ] || gate_fail "sidecar status reported an active PeerRelay"
	[ "$status_curaddr" = "$ping_endpoint" ] ||
		gate_fail "sidecar CurAddr did not exactly match the direct ping endpoint"

	auth_count=$(current_log_auth_count)
	case "$auth_count" in ''|*[!0-9]*) gate_fail "could not count authenticated-shape lines" ;; esac
	[ "$auth_count" -ge 1 ] || gate_fail "current fast generation lacks authenticated appearance confirmation"
	pcap_bytes=$(file_size "$pcap") || gate_fail "could not read stopped pcap size"
	[ "$pcap_bytes" -gt 24 ] || gate_fail "capture contains no packet records"

	write_meta gate.endpoint "$ping_endpoint"
	write_meta gate.remote-port "$ping_port"
	write_meta gate.ping1.endpoint "$ping1_endpoint"
	write_meta gate.ping2.endpoint "$ping2_endpoint"
	write_meta gate.successful-probes 2
	write_meta gate.auth-lines "$auth_count"
	write_meta gate.ping-payload-size "$ping_payload_size"
	write_meta gate.checked-utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	write_meta gate.offline-wire-image-required true
	write_meta gate.result passed
	echo "online_direct_gate=passed instance=$instance phase=$phase peer=$peer_ip endpoint=$ping_endpoint successful_sized_probes=2 omit_local_advertisement=true"
	echo "capture_stopped=true pcap=$pcap authenticated_shape_lines=$auth_count ping_payload_size=$ping_payload_size"
	echo "benchmark_ready=false next=offline-gate probe_wire_image_only=true"
}

parse_capture_stats() {
	awk -v want_if="$capture_if" -v want_snap="$snaplen" '
		# CAPTURE_STATS_AWK_BEGIN
		function bad(message) {
			print "capture statistics: " message > "/dev/stderr"
			failed=1
			exit 1
		}
		function uint(value) {
			return value ~ /^(0|[1-9][0-9]*)$/
		}
		function packet_word(value, word) {
			return (value == "1" && word == "packet") ||
			       (value != "1" && word == "packets")
		}
		BEGIN {
			state=0
			verbose_seen=0
			listening_seen=0
			captured_seen=0
			received_seen=0
			drop_lines=0
			drop_total=0
		}
		{
			line=$0
			if (line == "") bad("blank or unexpected line")
			if (state == 0 &&
			    (line == "tcpdump: verbose output suppressed, use -v[v]... for full protocol decode" ||
			     line == "tcpdump: verbose output suppressed, use -v or -vv for full protocol decode")) {
				if (++verbose_seen != 1) bad("duplicate verbose preamble")
				next
			}
			prefix1="tcpdump: listening on " want_if ", "
			prefix2="listening on " want_if ", "
			if (state == 0 && (index(line,prefix1) == 1 || index(line,prefix2) == 1)) {
				if (++listening_seen != 1) bad("duplicate listening preamble")
				if (index(line,prefix1) == 1) rest=substr(line,length(prefix1)+1)
				else rest=substr(line,length(prefix2)+1)
				want="link-type EN10MB (Ethernet), snapshot length " want_snap " bytes"
				if (rest != want) bad("unsupported link type or snapshot preamble")
				state=1
				next
			}
			n=split(line,field,/ +/)
			if (state == 1 && n == 3 && uint(field[1]) &&
			    packet_word(field[1],field[2]) && field[3] == "captured") {
				if (++captured_seen != 1) bad("duplicate captured counter")
				captured=field[1]+0
				state=2
				next
			}
			if (state == 2 && n == 5 && uint(field[1]) &&
			    packet_word(field[1],field[2]) &&
			    field[3] == "received" && field[4] == "by" && field[5] == "filter") {
				if (++received_seen != 1) bad("duplicate received counter")
				received=field[1]+0
				state=3
				next
			}
			if (state >= 3 && n == 5 && uint(field[1]) &&
			    packet_word(field[1],field[2]) &&
			    field[3] == "dropped" && field[4] == "by" &&
			    (field[5] == "kernel" || field[5] == "interface")) {
				label=field[5]
				if (++drop_seen[label] != 1) bad("duplicate " label " drop counter")
				drop_lines++
				drop_total+=field[1]+0
				if (field[1]+0 != 0) bad("nonzero " label " drop counter")
				state=4
				next
			}
			bad("unknown, out-of-order, or nonterminal text")
		}
		END {
			if (failed) exit 1
			if (listening_seen != 1 || captured_seen != 1 || received_seen != 1 ||
			    drop_lines < 1 || state != 4) bad("incomplete terminal statistics block")
			if (!("kernel" in drop_seen)) bad("missing kernel drop counter")
			print "captured_packets=" captured
			print "received_by_filter=" received
			print "drop_counters=" drop_lines
			print "drop_total=" drop_total
		}
		# CAPTURE_STATS_AWK_END
	' "$capture_log"
}

validate_decode_preamble() {
	awk -v platform="$os" -v pcap="$pcap" -v snap="$snaplen" '
		BEGIN {
			base="reading from file " pcap ", link-type EN10MB (Ethernet)"
			if (platform == "Linux") want=base ", snapshot length " snap
			else if (platform == "Darwin") want=base
			else exit 1
		}
		{
			if (NR != 1 || ($0 != want && $0 != "tcpdump: " want)) {
				print "wire parser: unsupported tcpdump preamble, warning, or extra stderr text" > "/dev/stderr"
				failed=1
				exit 1
			}
		}
		END {
			if (failed || NR != 1) {
				if (!failed) print "wire parser: missing tcpdump read preamble" > "/dev/stderr"
				exit 1
			}
		}
	' "$decode_stderr"
}

parse_wire_decode() {
	awk -v expected="$capture_expected_ip" -v local_port="$port" \
		-v remote_port="$offline_remote_port" -v snap="$snaplen" \
		-v parser_version="$wire_parser_version" '
		# WIRE_PARSER_AWK_BEGIN
		function bad(message) {
			print "wire parser: record " (records+1) ": " message > "/dev/stderr"
			failed=1
			exit 1
		}
		function digits(value) {
			return value ~ /^[0-9]+$/
		}
		function canonical_uint(value) {
			return value ~ /^(0|[1-9][0-9]*)$/
		}
		function hex_digit(char, pos) {
			char=tolower(char)
			pos=index("0123456789abcdef",char)
			return pos ? pos-1 : -1
		}
		function hex_value(value, n, answer, digit) {
			if (value == "") return -1
			answer=0
			for (n=1; n<=length(value); n++) {
				digit=hex_digit(substr(value,n,1))
				if (digit < 0) return -1
				answer=answer*16+digit
			}
			return answer
		}
		function endpoint_value(value, part, n, i, ip, p) {
			n=split(value,part,/[.]/)
			if (n != 5) return ""
			ip=""
			for (i=1; i<=4; i++) {
				if (!canonical_uint(part[i]) || part[i]+0 > 255 || sprintf("%d",part[i]+0) != part[i]) return ""
				ip=ip (i == 1 ? "" : ".") part[i]
			}
			p=part[5]
			if (!canonical_uint(p) || p+0 > 65535 || sprintf("%d",p+0) != p) return ""
			return ip "|" p
		}
		function parse_summary(line, field, stamp, endpoint, pair, n) {
			if (line ~ /warning|Warning|WARNING|truncated|TRUNCATED|missing|\[\|/) bad("warning or truncation marker")
			n=split(line,field,/ +/)
			if (n != 8 || field[2] != "IP" || field[4] != ">" ||
			    field[6] != "UDP," || field[7] != "length") bad("unsupported packet summary grammar")
			if (split(field[1],stamp,/[.]/) != 2 || !digits(stamp[1]) || !digits(stamp[2])) bad("invalid -tt timestamp")
			endpoint=endpoint_value(field[3])
			if (endpoint == "" || split(endpoint,pair,/[|]/) != 2) bad("invalid source summary endpoint")
			sum_src=pair[1]
			sum_sport=pair[2]+0
			if (substr(field[5],length(field[5]),1) != ":") bad("missing destination summary colon")
			field[5]=substr(field[5],1,length(field[5])-1)
			endpoint=endpoint_value(field[5])
			if (endpoint == "" || split(endpoint,pair,/[|]/) != 2) bad("invalid destination summary endpoint")
			sum_dst=pair[1]
			sum_dport=pair[2]+0
			if (!canonical_uint(field[8])) bad("invalid summary UDP payload length")
			sum_payload=field[8]+0
		}
		function clear_bytes(key) {
			for (key in octet) delete octet[key]
			byte_count=0
			odd_word_seen=0
			last_row_bytes=0
		}
		function parse_hex_line(line, colon, offset_text, offset, body, word, n, i, j, width, value, row_start) {
			if (odd_word_seen) bad("hex row follows a terminal odd byte")
			if (last_row_bytes != 0 && last_row_bytes != 16) bad("hex row follows a short nonterminal row")
			sub(/^[[:space:]]+/,"",line)
			colon=index(line,":")
			if (colon != 7) bad("malformed hex offset prefix")
			offset_text=substr(line,1,colon-1)
			if (substr(offset_text,1,2) != "0x" || length(offset_text) != 6) bad("malformed hex offset")
			offset=hex_value(substr(offset_text,3))
			if (offset < 0 || offset != byte_count) bad("non-contiguous hex offset")
			body=substr(line,colon+1)
			sub(/^[[:space:]]+/,"",body)
			sub(/[[:space:]]+$/,"",body)
			if (body == "") bad("empty hex row")
			n=split(body,word,/[[:space:]]+/)
			if (n < 1 || n > 8) bad("hex row has an unsupported word count")
			row_start=byte_count
			for (i=1; i<=n; i++) {
				width=length(word[i])
				if (width != 4 && !(width == 2 && i == n)) bad("malformed or odd-position hex word")
				if (width == 2) odd_word_seen=1
				if (hex_value(word[i]) < 0) bad("non-hexadecimal packet byte")
				for (j=1; j<=width; j+=2) {
					value=hex_value(substr(word[i],j,2))
					if (value < 0) bad("non-hexadecimal packet byte")
					octet[byte_count++]=value
				}
			}
			last_row_bytes=byte_count-row_start
		}
		function ip_string(at) {
			return octet[at] "." octet[at+1] "." octet[at+2] "." octet[at+3]
		}
		function five_byte_cid(at) {
			return sprintf("%02x%02x%02x%02x%02x",octet[at],octet[at+1],octet[at+2],octet[at+3],octet[at+4])
		}
		function raw_wg_at(at) {
			return octet[at] >= 1 && octet[at] <= 4 &&
			       octet[at+1] == 0 && octet[at+2] == 0 && octet[at+3] == 0
		}
		function raw_disco_at(at) {
			return sprintf("%02x%02x%02x%02x%02x%02x",octet[at],octet[at+1],octet[at+2],octet[at+3],octet[at+4],octet[at+5]) == "5453f09f92ac"
		}
		function finish_record(version, ihl, ip_len, frag, proto, src, dst, src_expected, dst_expected,
		                       udp_at, sport, dport, udp_len, payload_len, payload_at, cid, direction) {
			if (!record_open) return
			if (byte_count == 0) bad("summary has no hex body")
			if (byte_count >= snap-64) bad("record reaches the conservative snapshot boundary")
			version=int(octet[0]/16)
			ihl=(octet[0]%16)*4
			if (version != 4 || ihl < 20 || ihl > 60 || ihl > byte_count) bad("invalid IPv4 version or IHL")
			ip_len=octet[2]*256+octet[3]
			if (ip_len != byte_count) bad("captured hex length does not exactly equal IPv4 total length")
			proto=octet[9]
			if (proto != 17) bad("IPv4 protocol is not UDP")
			frag=octet[6]*256+octet[7]
			if (int(frag/32768)%2 != 0 || int(frag/8192)%2 != 0 || frag%8192 != 0) bad("reserved, MF, or fragment-offset bits are set")
			src=ip_string(12)
			dst=ip_string(16)
			if (src != sum_src || dst != sum_dst) bad("summary IPv4 endpoints differ from packet bytes")
			src_expected=(src == expected)
			dst_expected=(dst == expected)
			if (src_expected+dst_expected != 1) bad("expected public IPv4 is not exactly one packet endpoint")
			udp_at=ihl
			if (ip_len < udp_at+8) bad("incomplete UDP header")
			sport=octet[udp_at]*256+octet[udp_at+1]
			dport=octet[udp_at+2]*256+octet[udp_at+3]
			udp_len=octet[udp_at+4]*256+octet[udp_at+5]
			if (sport != sum_sport || dport != sum_dport) bad("summary UDP ports differ from packet bytes")
			if (udp_len != ip_len-ihl || udp_len < 8) bad("UDP length does not exactly fill the IPv4 payload")
			payload_len=udp_len-8
			if (payload_len != sum_payload) bad("summary UDP length differs from packet bytes")
			if (payload_len < 40 || payload_len > 1320) bad("UDP payload length is outside 40..1320")
			payload_at=udp_at+8
			if (raw_wg_at(payload_at) || raw_wg_at(payload_at+8)) bad("raw WireGuard message prefix at payload offset 0 or 8")
			if (raw_disco_at(payload_at) || raw_disco_at(payload_at+8)) bad("raw Tailscale disco magic at payload offset 0 or 8")
			if (octet[payload_at] < 64 || octet[payload_at] > 95) bad("first payload byte is outside 0x40..0x5f")
			cid=five_byte_cid(payload_at+1)
			if (cid == "0000000000") bad("zero five-byte CID")
			if (dst_expected) {
				direction="outbound"
				if (sport != local_port || dport != remote_port) bad("outbound UDP tuple differs from local-port to gated-port")
				outbound++
				if (outbound_cid == "") outbound_cid=cid
				else if (outbound_cid != cid) bad("outbound CID changed")
				if (payload_len == 1320 && udp_len == 1328 && ip_len == 1348) outbound_1320++
			} else {
				direction="inbound"
				if (sport != remote_port || dport != local_port) bad("inbound UDP tuple differs from gated-port to local-port")
				inbound++
				if (inbound_cid == "") inbound_cid=cid
				else if (inbound_cid != cid) bad("inbound CID changed")
			}
			records++
			record_open=0
			clear_bytes()
		}
		BEGIN {
			records=0
			outbound=0
			inbound=0
			outbound_1320=0
			record_open=0
			failed=0
		}
		{
			line=$0
			if (line ~ /^[[:space:]]*0x[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]:/) {
				if (!record_open) bad("hex row without a packet summary")
				parse_hex_line(line)
				next
			}
			if (record_open) finish_record()
			if (line == "") bad("blank line or incomplete record boundary")
			clear_bytes()
			parse_summary(line)
			record_open=1
		}
		END {
			if (failed) exit 1
			if (record_open) finish_record()
			if (failed) exit 1
			if (records < 1) bad("no decoded packet records")
			if (outbound < 2 || inbound < 2) bad("fewer than two packets in each direction")
			if (outbound_1320 < 2) bad("fewer than two exact outbound 1320/1328/1348 probes")
			print "parser_version=" parser_version
			print "decoded_packets=" records
			print "outbound_packets=" outbound
			print "inbound_packets=" inbound
			print "outbound_1320_packets=" outbound_1320
			print "outbound_cid=" outbound_cid
			print "inbound_cid=" inbound_cid
		}
		# WIRE_PARSER_AWK_END
	' "$decode_stdout"
}

assert_offline_binding() {
	require_root_artifact "$pcap"
	read_meta offline.pcap-devino
	tg_bind_devino=$META
	read_meta offline.pcap-bytes
	tg_bind_bytes=$META
	read_meta offline.pcap-sha256
	tg_bind_sha=$META
	[ "$(file_devino "$pcap")" = "$tg_bind_devino" ] || die "pcap device/inode changed after offline analysis"
	[ "$(file_size "$pcap")" = "$tg_bind_bytes" ] || die "pcap size changed after offline analysis"
	[ "$(sha256_file "$pcap")" = "$tg_bind_sha" ] || die "pcap SHA-256 changed after offline analysis"
}

offline_gate_core() {
	read_meta gate.result
	[ "$META" = passed ] || die "online direct gate did not pass"
	read_meta gate.offline-wire-image-required
	[ "$META" = true ] || die "online gate lacks the offline-analysis requirement"
	read_meta gate.peer-ts-ip
	offline_peer=$META
	validate_ts_ipv4 "$offline_peer"
	read_meta gate.expected-public-ip
	[ "$META" = "$capture_expected_ip" ] || die "gate expected public IPv4 differs from capture"
	read_meta gate.ping-payload-size
	[ "$META" = "$ping_payload_size" ] || die "gate used an unexpected ping payload size"
	read_meta gate.successful-probes
	[ "$META" = 2 ] || die "gate lacks two successful sized probes"
	read_meta gate.endpoint
	offline_endpoint=$META
	case "$offline_endpoint" in
		"$capture_expected_ip":*) offline_endpoint_port=${offline_endpoint#"$capture_expected_ip":} ;;
		*) die "gated endpoint does not use the captured expected public IPv4" ;;
	esac
	validate_port_any "$offline_endpoint_port" || die "gated endpoint has an invalid UDP port"
	read_meta gate.remote-port
	offline_remote_port=$META
	[ "$offline_remote_port" = "$offline_endpoint_port" ] || die "stored gated UDP port differs from endpoint"
	read_meta gate.ping1.endpoint
	[ "$META" = "$offline_endpoint" ] || die "first probe endpoint differs from gated endpoint"
	read_meta gate.ping2.endpoint
	[ "$META" = "$offline_endpoint" ] || die "second probe endpoint differs from gated endpoint"
	read_meta capture.bounds
	[ "$META" = "snaplen=$snaplen packets=$max_packets seconds=$max_seconds" ] || die "capture bounds differ from session-v2 constants"
	read_meta capture.stopped-utc
	require_root_artifact "$pcap"
	require_root_artifact "$capture_log"
	read_meta capture.bytes
	pcap_bytes_before=$META
	case "$pcap_bytes_before" in ''|*[!0-9]*) die "invalid stopped pcap size metadata" ;; esac
	[ "$pcap_bytes_before" -gt 24 ] || die "stopped pcap contains no packet records"
	[ "$(file_size "$pcap")" = "$pcap_bytes_before" ] || die "stopped pcap size differs from capture metadata"
	pcap_devino_before=$(file_devino "$pcap") || die "cannot fingerprint stopped pcap"
	pcap_sha_before=$(sha256_file "$pcap") || die "cannot hash stopped pcap"
	# Bind even a later terminal rejection to the exact artifact it examined.
	write_meta offline.attempt-pcap-sha256 "$pcap_sha_before"
	write_meta offline.attempt-pcap-bytes "$pcap_bytes_before"
	write_meta offline.attempt-pcap-devino "$pcap_devino_before"

	create_root_artifact "$stats_stdout"
	create_root_artifact "$stats_stderr"
	stats_rc=0
	parse_capture_stats >"$stats_stdout" 2>"$stats_stderr" || stats_rc=$?
	write_meta offline.capture-stats.rc "$stats_rc"
	require_root_artifact "$stats_stdout"
	require_root_artifact "$stats_stderr"
	[ "$stats_rc" -eq 0 ] || die "capture log lacks one valid zero-drop terminal statistics block"
	[ "$(wc -l <"$stats_stdout")" -eq 4 ] || die "capture statistics parser emitted an unexpected field count"
	config_key "$stats_stdout" captured_packets
	captured_packets=$CONFIG_VALUE
	config_key "$stats_stdout" received_by_filter
	received_packets=$CONFIG_VALUE
	config_key "$stats_stdout" drop_counters
	drop_counters=$CONFIG_VALUE
	config_key "$stats_stdout" drop_total
	drop_total=$CONFIG_VALUE
	[ "$drop_total" -eq 0 ] 2>/dev/null || die "capture statistics contain a nonzero drop total"

	create_root_artifact "$decode_stdout"
	create_root_artifact "$decode_stderr"
	decode_rc=0
	env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
		"$tcpdump" -nn -tt -q -x -r "$pcap" >"$decode_stdout" 2>"$decode_stderr" || decode_rc=$?
	write_meta offline.tcpdump.rc "$decode_rc"
	require_root_artifact "$decode_stdout"
	require_root_artifact "$decode_stderr"
	[ "$decode_rc" -eq 0 ] || die "offline tcpdump decode returned nonzero"
	[ "$(file_devino "$pcap")" = "$pcap_devino_before" ] &&
		[ "$(file_size "$pcap")" = "$pcap_bytes_before" ] &&
		[ "$(sha256_file "$pcap")" = "$pcap_sha_before" ] ||
		die "pcap identity changed during tcpdump decode"

	create_root_artifact "$parse_stdout"
	create_root_artifact "$parse_stderr"
	parse_rc=0
	validate_decode_preamble 2>>"$parse_stderr" || parse_rc=$?
	if [ "$parse_rc" -eq 0 ]; then
		parse_wire_decode >"$parse_stdout" 2>>"$parse_stderr" || parse_rc=$?
	fi
	write_meta offline.parser.rc "$parse_rc"
	require_root_artifact "$parse_stdout"
	require_root_artifact "$parse_stderr"
	[ "$parse_rc" -eq 0 ] || die "strict offline wire-image parser rejected the decode"
	[ "$(wc -l <"$parse_stdout")" -eq 7 ] || die "wire parser emitted an unexpected field count"
	config_key "$parse_stdout" parser_version
	parsed_version=$CONFIG_VALUE
	[ "$parsed_version" = "$wire_parser_version" ] || die "wire parser version mismatch"
	config_key "$parse_stdout" decoded_packets
	decoded_packets=$CONFIG_VALUE
	config_key "$parse_stdout" outbound_packets
	outbound_packets=$CONFIG_VALUE
	config_key "$parse_stdout" inbound_packets
	inbound_packets=$CONFIG_VALUE
	config_key "$parse_stdout" outbound_1320_packets
	outbound_1320_packets=$CONFIG_VALUE
	config_key "$parse_stdout" outbound_cid
	outbound_cid=$CONFIG_VALUE
	config_key "$parse_stdout" inbound_cid
	inbound_cid=$CONFIG_VALUE
	[ "$captured_packets" = "$decoded_packets" ] || die "captured packet count differs from decoded record count"
	[ "$(file_devino "$pcap")" = "$pcap_devino_before" ] &&
		[ "$(file_size "$pcap")" = "$pcap_bytes_before" ] &&
		[ "$(sha256_file "$pcap")" = "$pcap_sha_before" ] ||
		die "pcap identity changed during strict parsing"

	write_meta offline.parser-version "$parsed_version"
	write_meta offline.pcap-sha256 "$pcap_sha_before"
	write_meta offline.pcap-bytes "$pcap_bytes_before"
	write_meta offline.pcap-devino "$pcap_devino_before"
	write_meta offline.captured-packets "$captured_packets"
	write_meta offline.decoded-packets "$decoded_packets"
	write_meta offline.received-by-filter "$received_packets"
	write_meta offline.drop-counters "$drop_counters"
	write_meta offline.drop-total "$drop_total"
	write_meta offline.outbound-packets "$outbound_packets"
	write_meta offline.inbound-packets "$inbound_packets"
	write_meta offline.outbound-1320-packets "$outbound_1320_packets"
	write_meta offline.outbound-cid "$outbound_cid"
	write_meta offline.inbound-cid "$inbound_cid"
	write_meta offline.scope probe-only
	write_meta offline.checked-utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	assert_offline_binding
}

offline_gate_abort() {
	tg_rc=$?
	trap - EXIT HUP INT TERM
	if [ "${offline_guard:-off}" = armed ] &&
		[ ! -e "$evidence_dir/offline.result" ] && [ ! -L "$evidence_dir/offline.result" ]; then
		write_meta offline.failure "offline gate interrupted before a terminal result; discard this phase"
		write_meta offline.result failed
	fi
	exit "$tg_rc"
}

offline_gate_cmd() {
	[ "$#" -eq 2 ] || usage
	set_paths "$1" "$2"
	load_instance
	load_session
	[ ! -e "$evidence_dir/offline.started-utc" ] && [ ! -L "$evidence_dir/offline.started-utc" ] &&
		[ ! -e "$evidence_dir/offline.result" ] && [ ! -L "$evidence_dir/offline.result" ] ||
		die "offline gate is terminal and was already attempted; use a new PHASE"
	write_meta offline.started-utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	offline_guard=armed
	trap offline_gate_abort EXIT
	trap 'exit 129' HUP
	trap 'exit 130' INT
	trap 'exit 143' TERM
	create_root_artifact "$offline_log"

	offline_rc=0
	( offline_gate_core ) >>"$offline_log" 2>&1 || offline_rc=$?
	if [ "$offline_rc" -eq 0 ]; then
		( assert_offline_binding ) >>"$offline_log" 2>&1 || offline_rc=$?
	fi
	if [ "$offline_rc" -ne 0 ]; then
		offline_reason=$(tail -n 1 "$offline_log" 2>/dev/null || true)
		[ -n "$offline_reason" ] || offline_reason="offline wire-image validation failed"
		write_meta offline.failure "$offline_reason"
		write_meta offline.result failed
		offline_guard=off
		trap - EXIT HUP INT TERM
		die "offline gate failed terminally; discard phase $phase and inspect $offline_log"
	fi
	write_meta offline.result passed
	offline_guard=off
	trap - EXIT HUP INT TERM
	read_meta offline.decoded-packets
	offline_decoded=$META
	read_meta offline.outbound-cid
	offline_out_cid=$META
	read_meta offline.inbound-cid
	offline_in_cid=$META
	echo "offline_wire_gate=passed instance=$instance phase=$phase decoded_packets=$offline_decoded scope=probe-only"
	echo "directional_cids=outbound:$offline_out_cid,inbound:$offline_in_cid pcap=$pcap"
	# Readiness still depends on a live point-in-time path check.
	evidence_cmd "$instance" "$phase"
}

evidence_cmd() {
	[ "$#" -eq 2 ] || usage
	set_paths "$1" "$2"
	load_instance
	load_session
	benchmark_ready=false
	gate_result=not-run
	offline_result=not-run
	offline_binding_ok=false
	live_stable=false
	echo "instance=$instance phase=$phase interface=$capture_if udp_port=$port expected_public_ipv4=$capture_expected_ip"
	echo "capture_pid=$capture_pid capture_started_utc=$capture_started_utc pcap=$pcap"
	if [ -e "$evidence_dir/capture.stopped-utc" ] && [ ! -L "$evidence_dir/capture.stopped-utc" ]; then
		read_meta capture.stopped-utc
		require_root_artifact "$pcap"
		require_root_artifact "$capture_log"
		echo "capture_state=stopped stopped_utc=$META pcap_bytes=$(file_size "$pcap")"
	elif kill -0 "$capture_pid" 2>/dev/null; then
		if capture_identity_matches; then
			echo "capture_state=running bounds=packets:$max_packets,seconds:$max_seconds"
		else
			echo "capture_state=identity-mismatch no_signal_sent=true"
		fi
	else
		echo "capture_state=bounded-exit-not-finalized run_capture_stop=true"
	fi

	if [ -e "$evidence_dir/gate.result" ] && [ ! -L "$evidence_dir/gate.result" ]; then
		read_meta gate.result
		gate_result=$META
		echo "online_direct_gate=$gate_result"
		if [ "$gate_result" = failed ]; then
			read_meta gate.failure
			echo "gate_failure=$META"
		elif [ "$gate_result" = passed ]; then
			read_meta gate.omit-local-advertisement
			[ "$META" = true ] || die "passed gate lacks local-advertisement suppression evidence"
			read_meta gate.peer-ts-ip
			gate_peer=$META
			validate_ts_ipv4 "$gate_peer"
			read_meta gate.expected-public-ip
			[ "$META" = "$capture_expected_ip" ] || die "passed gate expected IP differs from capture"
			read_meta gate.endpoint
			gate_endpoint=$META
			case "$gate_endpoint" in
				"$capture_expected_ip":*) gate_remote_port=${gate_endpoint#"$capture_expected_ip":} ;;
				*) die "passed gate endpoint differs from expected public IPv4" ;;
			esac
			validate_port_any "$gate_remote_port" || die "passed gate endpoint has an invalid UDP port"
			read_meta gate.remote-port
			[ "$META" = "$gate_remote_port" ] || die "passed gate remote port differs from endpoint"
			read_meta gate.auth-lines
			gate_auth_lines=$META
			case "$gate_auth_lines" in ''|*[!0-9]*) die "passed gate has invalid authenticated-shape count" ;; esac
			[ "$gate_auth_lines" -ge 1 ] || die "passed gate lacks authenticated-shape confirmation"
			echo "peer=$gate_peer gated_endpoint=$gate_endpoint authenticated_shape_lines=$gate_auth_lines"
			read_meta gate.ping-payload-size
			[ "$META" = "$ping_payload_size" ] || die "passed gate used an unexpected ping payload size"
			read_meta gate.successful-probes
			[ "$META" = 2 ] || die "passed gate lacks two successful sized probes"
			read_meta gate.ping1.endpoint
			[ "$META" = "$gate_endpoint" ] || die "passed gate first endpoint differs"
			read_meta gate.ping2.endpoint
			[ "$META" = "$gate_endpoint" ] || die "passed gate second endpoint differs"
			echo "ping_payload_size=$ping_payload_size successful_sized_probes=2"
			if [ -S "$socket" ] && [ ! -L "$socket" ] &&
				( assert_active_fast_generation && assert_route_interface "$capture_if" "$capture_expected_ip" ) >/dev/null 2>&1; then
				current_json=$(run_cli status --json 2>/dev/null || true)
				if [ -n "$current_json" ] &&
					printf '%s\n' "$current_json" | grep -Eq '"BackendState"[[:space:]]*:[[:space:]]*"Running"' &&
					( assert_active_fast_generation && assert_route_interface "$capture_if" "$capture_expected_ip" ) >/dev/null 2>&1; then
					current_state=$(printf '%s\n' "$current_json" |
					awk -v target="$gate_peer" '
						/^    "[^"]+": \{$/ { rec=1; ips=0; match=0; cur=""; relay=""; curseen=0; relayseen=0; next }
						rec && /^      "TailscaleIPs": \[$/ { ips=1; next }
						rec && ips && /^      \],?$/ { ips=0; next }
						rec && ips {
							v=$0; sub(/^[[:space:]]*"/,"",v); sub(/",?[[:space:]]*$/,"",v)
							if (v == target) match=1
							next
						}
						rec && /^      "CurAddr": "/ { v=$0; sub(/^      "CurAddr": "/,"",v); sub(/",?$/,"",v); cur=v; curseen++ }
						rec && /^      "PeerRelay": "/ { v=$0; sub(/^      "PeerRelay": "/,"",v); sub(/",?$/,"",v); relay=v; relayseen++ }
						rec && /^    },?$/ { if (match) { n++; fcur=cur; frelay=relay; fcurseen=curseen; frelayseen=relayseen }; rec=0 }
						END { if (n != 1 || fcurseen != 1 || frelayseen != 1) exit 1; print fcur "|" frelay }
					' || true)
				else
					current_state=
				fi
				if [ -n "$current_state" ]; then
					current_curaddr=${current_state%%|*}
					current_peerrelay=${current_state#*|}
					[ "$current_curaddr" = "$gate_endpoint" ] && [ -z "$current_peerrelay" ] && live_stable=true
					echo "current_curaddr=$current_curaddr current_peerrelay=${current_peerrelay:-none} exact_endpoint_stable=$live_stable"
				else
					echo "current_path_state=unavailable_or_ambiguous"
				fi
			else
				echo "current_path_state=sidecar-stopped-or-identity-unverified"
			fi
		fi
	else
		echo "online_direct_gate=not-run"
	fi

	if [ -e "$evidence_dir/offline.result" ] && [ ! -L "$evidence_dir/offline.result" ]; then
		read_meta offline.result
		offline_result=$META
		echo "offline_wire_gate=$offline_result"
		if [ "$offline_result" = failed ]; then
			read_meta offline.failure
			echo "offline_failure=$META"
		elif [ "$offline_result" = passed ]; then
			read_meta offline.scope
			[ "$META" = probe-only ] || die "passed offline gate has an unexpected scope"
			read_meta offline.parser-version
			[ "$META" = "$wire_parser_version" ] || die "passed offline gate has an unexpected parser version"
			read_meta offline.decoded-packets
			offline_decoded=$META
			read_meta offline.outbound-packets
			offline_outbound=$META
			read_meta offline.inbound-packets
			offline_inbound=$META
			read_meta offline.outbound-1320-packets
			offline_large=$META
			read_meta offline.outbound-cid
			offline_out_cid=$META
			read_meta offline.inbound-cid
			offline_in_cid=$META
			if ( assert_offline_binding ) >/dev/null 2>&1; then
				offline_binding_ok=true
			fi
			echo "offline_scope=probe-only parser_version=$wire_parser_version decoded_packets=$offline_decoded outbound_packets=$offline_outbound inbound_packets=$offline_inbound outbound_1320_packets=$offline_large"
			echo "directional_cids=outbound:$offline_out_cid,inbound:$offline_in_cid pcap_binding_stable=$offline_binding_ok"
		else
			die "invalid offline gate result: $offline_result"
		fi
	elif [ -e "$evidence_dir/offline.started-utc" ] && [ ! -L "$evidence_dir/offline.started-utc" ]; then
		offline_result=interrupted-terminal-failure
		echo "offline_wire_gate=$offline_result discard_phase=true"
	else
		echo "offline_wire_gate=not-run"
	fi

	if [ "$gate_result" = passed ] && [ "$offline_result" = passed ] &&
		[ "$offline_binding_ok" = true ] && [ "$live_stable" = true ]; then
		benchmark_ready=true
	fi
	echo "benchmark_ready=$benchmark_ready scope=probe-only live_fast_route_endpoint_relay_stable=$live_stable"
}

detect_platform
[ "$#" -ge 1 ] || usage
verb=$1
shift
case "$verb" in
	capture-start) capture_start_cmd "$@" ;;
	capture-stop) capture_stop_cmd "$@" ;;
	direct-gate) direct_gate_cmd "$@" ;;
	offline-gate) offline_gate_cmd "$@" ;;
	evidence) evidence_cmd "$@" ;;
	*) usage ;;
esac
