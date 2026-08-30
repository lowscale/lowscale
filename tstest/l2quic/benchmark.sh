#!/bin/sh
set -eu

# A focused A/B harness for the experimental direct QUIC transport and L2
# data path. It never runs more than two containers and never builds or pulls
# an image. ubuntu:22.04 must already be present locally.

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
bin_dir=${TMPDIR:-/tmp}/tailscale-l2quic-bin
image=ubuntu:22.04
network=ts-l2q-net
node_a=ts-l2q-a
node_b=ts-l2q-b

docker_cmd="sudo -n docker"

wan_if_a=
wan_if_b=
wan_if_a_index=
wan_if_b_index=
wan_container_pid_a=
wan_container_pid_b=
wan_tmp_dir=
wan_qdisc_active=false
wan_qdisc_a_owned=false
wan_qdisc_b_owned=false
wan_logged_in=false
wan_last_packets_a=
wan_last_packets_b=
wan_last_bytes_a=
wan_last_bytes_b=
wan_current_phase=
wan_rss_sample_seconds=1
wan_diag_dir=
wan_gate_reported=false
wan_transfer_duration=30s
wan_transfer_timeout=45s
wan_reseed_attempts=3
wan_methodology=
wan_profile_base=
wan_seed_domain=
wan_delay_correlation=0

dump_wan_logs() {
	for node in "$node_a" "$node_b"; do
		echo "$node WAN tailscaled logs:" >&2
		$docker_cmd exec "$node" sh -c '
			for log in /run/tailscaled-*.log; do
				[ -f "$log" ] || continue
				echo "[$log]"
				tail -80 "$log"
			done
		' >&2 || true
	done
}

cleanup_wan_qdiscs() {
	[ "$wan_qdisc_active" = true ] || return 0
	for side in a b; do
		eval "owned=\$wan_qdisc_${side}_owned"
		[ "$owned" = true ] || continue
		eval "iface=\$wan_if_$side"
		eval "expected_index=\$wan_if_${side}_index"
		[ -n "$iface" ] && [ -n "$expected_index" ] || continue
		[ -r "/sys/class/net/$iface/ifindex" ] || continue
		[ "$(cat "/sys/class/net/$iface/ifindex")" = "$expected_index" ] || continue
		case $(sudo -n /usr/sbin/tc qdisc show dev "$iface" root 2>/dev/null || true) in
			qdisc\ prio\ 1:*) sudo -n /usr/sbin/tc qdisc del dev "$iface" root 2>/dev/null || true ;;
		esac
	done
	wan_qdisc_active=false
	wan_qdisc_a_owned=false
	wan_qdisc_b_owned=false
}

cleanup_nodes() {
	$docker_cmd rm -f "$node_a" "$node_b" >/dev/null 2>&1 || true
}

cleanup() {
	status=$?
	if [ "$status" -ne 0 ] && [ "$wan_gate_reported" != true ]; then
		dump_wan_logs
	fi
	cleanup_wan_qdiscs
	cleanup_nodes
	$docker_cmd network rm "$network" >/dev/null 2>&1 || true
	if [ -n "$wan_tmp_dir" ] && [ -d "$wan_tmp_dir" ]; then
		case $wan_tmp_dir in
			/tmp/ts-l2q-wan.*) rm -r -- "$wan_tmp_dir" ;;
			*) echo "refusing to remove unexpected WAN temporary path: $wan_tmp_dir" >&2 ;;
		esac
	fi
	exit "$status"
}
trap cleanup EXIT INT TERM

if ! $docker_cmd image inspect "$image" >/dev/null 2>&1; then
	echo "$image is not present; refusing to pull another image" >&2
	exit 1
fi
if $docker_cmd container inspect "$node_a" >/dev/null 2>&1 ||
	$docker_cmd container inspect "$node_b" >/dev/null 2>&1; then
	echo "benchmark container names already exist; remove them explicitly first" >&2
	exit 1
fi

mkdir -p "$bin_dir"
cd "$root"
CGO_ENABLED=0 ./tool/go build -o "$bin_dir/tailscaled" ./cmd/tailscaled
CGO_ENABLED=0 ./tool/go build -o "$bin_dir/tailscale" ./cmd/tailscale
CGO_ENABLED=0 ./tool/go build -o "$bin_dir/testcontrol" ./cmd/testcontrol
CGO_ENABLED=0 ./tool/go build -o "$bin_dir/speedtest" ./cmd/speedtest
CGO_ENABLED=0 ./tool/go build -o "$bin_dir/l2setup" ./tstest/l2quic/l2setup
CGO_ENABLED=0 ./tool/go build -o "$bin_dir/netemseed" ./tstest/l2quic/netemseed

$docker_cmd network create --driver bridge --subnet 172.30.42.0/24 "$network" >/dev/null

start_container() {
	name=$1
	ip=$2
	mode=$3
	env_arg="-e TS_EXPERIMENTAL_L2_PEERS=100.64.0.1,100.64.0.2"
	if [ "$mode" = real ]; then
		env_arg="$env_arg -e TS_EXPERIMENTAL_DIRECT_QUIC=true"
	elif [ "$mode" = fast ]; then
		env_arg="$env_arg -e TS_EXPERIMENTAL_DIRECT_QUIC_FAST=true"
	fi
	# shellcheck disable=SC2086
	$docker_cmd run -d --name "$name" --hostname "$name" \
		--network "$network" --ip "$ip" \
		--cpus=2 --memory=768m --pids-limit=256 \
		--cap-add=NET_ADMIN --device=/dev/net/tun \
		--tmpfs /run:size=16m --tmpfs /var/lib/tailscale:size=64m \
		$env_arg -v "$bin_dir:/opt/ts:ro" "$image" sleep infinity >/dev/null
}

wait_for_daemons() {
	for _ in $(seq 1 300); do
		if $docker_cmd exec "$node_a" sh -c '[ -S /run/tailscaled.sock ]' &&
			$docker_cmd exec "$node_b" sh -c '[ -S /run/tailscaled.sock ]'; then
			return
		fi
		sleep 0.1
	done
	echo "tailscaled did not become ready" >&2
	$docker_cmd exec "$node_a" sh -c 'cat /run/tailscaled.log 2>/dev/null || true' >&2 || true
	$docker_cmd exec "$node_b" sh -c 'cat /run/tailscaled.log 2>/dev/null || true' >&2 || true
	exit 1
}

wait_for_login() {
	for _ in $(seq 1 200); do
		ipa=$($docker_cmd exec "$node_a" /opt/ts/tailscale --socket=/run/tailscaled.sock ip -4 2>/dev/null || true)
		ipb=$($docker_cmd exec "$node_b" /opt/ts/tailscale --socket=/run/tailscaled.sock ip -4 2>/dev/null || true)
		if [ -n "$ipa" ] && [ -n "$ipb" ]; then
			return
		fi
		sleep 0.1
	done
	echo "nodes did not log in" >&2
	dump_wan_logs
	exit 1
}

wait_for_ping() {
	node=$1
	shift
	for _ in $(seq 1 10); do
		if $docker_cmd exec "$node" /opt/ts/tailscale --socket=/run/tailscaled.sock ping \
			--until-direct=false --timeout=2s -c 1 "$@" >/dev/null 2>&1; then
			return
		fi
	done
	echo "peer ping did not succeed: $node $*" >&2
	return 1
}

wait_for_direct_ping() {
	node=$1
	peer=$2
	for _ in $(seq 1 10); do
		if $docker_cmd exec "$node" /opt/ts/tailscale --socket=/run/tailscaled.sock ping \
			--until-direct=true --timeout=2s -c 1 "$peer" >/dev/null 2>&1; then
			return
		fi
	done
	echo "direct peer ping did not succeed: $node $peer" >&2
	return 1
}

cpu_usage() {
	$docker_cmd exec "$1" sh -c "awk '/usage_usec/ {print \$2; exit}' /sys/fs/cgroup/cpu.stat"
}

tailscaled_rss_kib() {
	$docker_cmd exec "$1" sh -c '
		for proc_dir in /proc/[0-9]*; do
			[ "$(cat "$proc_dir/comm" 2>/dev/null)" = tailscaled ] || continue
			awk "/VmRSS:/ {print \$2; exit}" "$proc_dir/status"
			exit
		done
	'
}

tailscaled_pid() {
	node=$1
	pids=$($docker_cmd exec "$node" sh -c '
		for proc_dir in /proc/[0-9]*; do
			[ "$(cat "$proc_dir/comm" 2>/dev/null)" = tailscaled ] || continue
			printf "%s\n" "${proc_dir#/proc/}"
		done
	')
	set -- $pids
	if [ "$#" -ne 1 ]; then
		echo "expected exactly one tailscaled PID in $node, found $#" >&2
		return 1
	fi
	printf '%s\n' "$1"
}

tailscaled_host_pid() {
	node=$1
	pids=$($docker_cmd top "$node" -eo pid,comm | /usr/bin/awk '$2 == "tailscaled" { print $1 }')
	set -- $pids
	if [ "$#" -ne 1 ]; then
		echo "expected exactly one host tailscaled PID for $node, found $#" >&2
		return 1
	fi
	printf '%s\n' "$1"
}

tailscaled_cpu_ticks() {
	node=$1
	pid=$2
	$docker_cmd exec "$node" awk '{print $14+$15}' "/proc/$pid/stat"
}

tailscaled_start_ticks() {
	node=$1
	pid=$2
	$docker_cmd exec "$node" awk '{print $22}' "/proc/$pid/stat"
}

tailscaled_pid_rss_kib() {
	node=$1
	pid=$2
	$docker_cmd exec "$node" awk '/VmRSS:/ {print $2; exit}' "/proc/$pid/status"
}

tailscaled_host_pid_rss_kib() {
	pid=$1
	/usr/bin/awk '
		/^Name:/ { name=$2 }
		/^VmRSS:/ { rss=$2 }
		END { if (name == "tailscaled" && rss ~ /^[0-9]+$/) print rss; else exit 1 }
	' "/proc/$pid/status"
}

stop_speedtest_server() {
	$docker_cmd exec "$node_a" sh -c '
		for proc_dir in /proc/[0-9]*; do
			[ "$(cat "$proc_dir/comm" 2>/dev/null)" = speedtest ] || continue
			kill "${proc_dir#/proc/}"
		done
	' >/dev/null 2>&1 || true
}

start_pair() {
	mode=$1
	l2=$2
	start_container "$node_a" 172.30.42.2 "$mode"
	start_container "$node_b" 172.30.42.3 "$mode"
	if [ "$l2" = true ]; then
		$docker_cmd exec "$node_a" /opt/ts/l2setup -address=192.168.77.1/24
		$docker_cmd exec "$node_b" /opt/ts/l2setup -address=192.168.77.2/24
		tun=tap:tap0:br-l2
	else
		tun=tailscale0
	fi
	$docker_cmd exec -d "$node_a" /opt/ts/testcontrol \
		-listen 0.0.0.0:9911 -base-url http://172.30.42.2:9911 -auth-key bench \
		-derp-ip=172.30.42.2
	$docker_cmd exec -d "$node_a" sh -c "exec /opt/ts/tailscaled --state=/var/lib/tailscale/state --socket=/run/tailscaled.sock --tun=$tun >/run/tailscaled.log 2>&1"
	$docker_cmd exec -d "$node_b" sh -c "exec /opt/ts/tailscaled --state=/var/lib/tailscale/state --socket=/run/tailscaled.sock --tun=$tun >/run/tailscaled.log 2>&1"
	wait_for_daemons
	$docker_cmd exec -d "$node_a" /opt/ts/tailscale --socket=/run/tailscaled.sock up \
		--login-server=http://172.30.42.2:9911 --auth-key=bench --hostname="$node_a" \
		--accept-dns=false --netfilter-mode=off
	$docker_cmd exec -d "$node_b" /opt/ts/tailscale --socket=/run/tailscaled.sock up \
		--login-server=http://172.30.42.2:9911 --auth-key=bench --hostname="$node_b" \
		--accept-dns=false --netfilter-mode=off
	wait_for_login
	wait_for_ping "$node_b" 100.64.0.1
	wait_for_ping "$node_a" 100.64.0.2
	wait_for_ping "$node_b" --tsmp 100.64.0.1
	wait_for_ping "$node_a" --tsmp 100.64.0.2
	if [ "$mode" = fast ]; then
		negotiated=false
		for _ in $(seq 1 100); do
			if $docker_cmd exec "$node_a" sh -c "grep -q 'accelerated QUIC appearance authenticated' /run/tailscaled.log" &&
				$docker_cmd exec "$node_b" sh -c "grep -q 'accelerated QUIC appearance authenticated' /run/tailscaled.log"; then
				negotiated=true
				break
			fi
			sleep 0.1
		done
		if [ "$negotiated" != true ]; then
			echo "accelerated QUIC negotiation did not complete" >&2
			$docker_cmd exec "$node_a" sh -c "grep -E 'direct QUIC|accelerated QUIC|experimental direct' /run/tailscaled.log || true" >&2 || true
			$docker_cmd exec "$node_b" sh -c "grep -E 'direct QUIC|accelerated QUIC|experimental direct' /run/tailscaled.log || true" >&2 || true
			exit 1
		fi
	fi
	# The local DERP server is required for authenticated fast-mode bootstrap,
	# so every measurement must separately prove that both data paths became
	# direct before speedtest starts.
	wait_for_direct_ping "$node_b" 100.64.0.1
	wait_for_direct_ping "$node_a" 100.64.0.2
}

start_testcontrol() {
	$docker_cmd exec -d "$node_a" /opt/ts/testcontrol \
		-listen 0.0.0.0:9911 -base-url http://172.30.42.2:9911 \
		-derp-ip=172.30.42.2
}

stop_wan_daemons() {
	for node in "$node_a" "$node_b"; do
		pids=$($docker_cmd exec "$node" sh -c '
			for proc_dir in /proc/[0-9]*; do
				[ "$(cat "$proc_dir/comm" 2>/dev/null)" = tailscaled ] || continue
				printf "%s\n" "${proc_dir#/proc/}"
			done
		')
		set -- $pids
		if [ "$#" -gt 1 ]; then
			echo "refusing to stop multiple tailscaled processes in $node" >&2
			exit 1
		fi
		[ "$#" -eq 1 ] || continue
		pid=$1
		$docker_cmd exec "$node" kill -TERM "$pid"
		stopped=false
		for _ in $(seq 1 100); do
			if ! $docker_cmd exec "$node" test -d "/proc/$pid"; then
				stopped=true
				break
			fi
			sleep 0.1
		done
		if [ "$stopped" != true ]; then
			echo "tailscaled PID $pid in $node did not stop" >&2
			exit 1
		fi
		$docker_cmd exec "$node" rm -f /run/tailscaled.sock
	done
}

verify_wan_socket() {
	node=$1
	container_pid=$($docker_cmd inspect -f '{{.State.Pid}}' "$node")
	host_pid=$(tailscaled_host_pid "$node")
	if ! sudo -n /usr/bin/nsenter -t "$container_pid" -n /usr/bin/ss -H -u -a -n -p 2>/dev/null |
		grep -Eq "[:.]41641[[:space:]].*tailscaled.*pid=$host_pid"; then
		echo "$node tailscaled host PID $host_pid is not visibly bound to UDP 41641" >&2
		exit 1
	fi
}

verify_wan_endpoint() {
	node=$1
	peer_ip=$2
	expected=$3
	cur=$($docker_cmd exec "$node" /opt/ts/tailscale --socket=/run/tailscaled.sock status --json |
		/usr/bin/jq -er --arg peer "$peer_ip" '
			[.Peer[] | select((.TailscaleIPs // []) | index($peer)) | .CurAddr]
			| if length == 1 then .[0] else error("peer count was not one") end
		') || {
		echo "could not resolve the unique $peer_ip CurAddr from $node" >&2
		exit 1
	}
	if [ "$cur" != "$expected" ]; then
		echo "$node CurAddr for $peer_ip is $cur, want $expected" >&2
		exit 1
	fi
}

verify_wan_direct_path() {
	wait_for_direct_ping "$node_b" 100.64.0.1
	wait_for_direct_ping "$node_a" 100.64.0.2
	verify_wan_path_state
}

verify_wan_path_state() {
	verify_wan_socket "$node_a"
	verify_wan_socket "$node_b"
	verify_wan_endpoint "$node_a" 100.64.0.2 172.30.42.3:41641
	verify_wan_endpoint "$node_b" 100.64.0.1 172.30.42.2:41641
}

start_wan_daemons() {
	phase=$1
	mode=$2
	l2=$3
	wan_current_phase=$phase
	stop_wan_daemons
	if [ "$l2" = true ]; then
		tun=tap:tap0:br-l2
	else
		tun=tailscale0
	fi
	for node in "$node_a" "$node_b"; do
		log="/run/tailscaled-$phase.log"
		if [ "$mode" = fast ]; then
			$docker_cmd exec -d "$node" sh -c "exec env TS_EXPERIMENTAL_DIRECT_QUIC= TS_EXPERIMENTAL_DIRECT_QUIC_FAST=true /opt/ts/tailscaled --port=41641 --state=/var/lib/tailscale/state --socket=/run/tailscaled.sock --tun=$tun >$log 2>&1"
		else
			$docker_cmd exec -d "$node" sh -c "exec env TS_EXPERIMENTAL_DIRECT_QUIC= TS_EXPERIMENTAL_DIRECT_QUIC_FAST= /opt/ts/tailscaled --port=41641 --state=/var/lib/tailscale/state --socket=/run/tailscaled.sock --tun=$tun >$log 2>&1"
		fi
	done
	wait_for_daemons
	if [ "$wan_logged_in" != true ]; then
		$docker_cmd exec "$node_a" /opt/ts/tailscale --socket=/run/tailscaled.sock up \
			--login-server=http://172.30.42.2:9911 --auth-key=bench --hostname="$node_a" \
			--accept-dns=false --netfilter-mode=off
		$docker_cmd exec "$node_b" /opt/ts/tailscale --socket=/run/tailscaled.sock up \
			--login-server=http://172.30.42.2:9911 --auth-key=bench --hostname="$node_b" \
			--accept-dns=false --netfilter-mode=off
		wan_logged_in=true
	fi
	wait_for_login
	wait_for_ping "$node_b" 100.64.0.1
	wait_for_ping "$node_a" 100.64.0.2
	wait_for_ping "$node_b" --tsmp 100.64.0.1
	wait_for_ping "$node_a" --tsmp 100.64.0.2
	verify_wan_direct_path
	if [ "$mode" = fast ]; then
		negotiated=false
		for _ in $(seq 1 100); do
			if $docker_cmd exec "$node_a" grep -q 'accelerated QUIC appearance authenticated' "/run/tailscaled-$phase.log" &&
				$docker_cmd exec "$node_b" grep -q 'accelerated QUIC appearance authenticated' "/run/tailscaled-$phase.log"; then
				negotiated=true
				break
			fi
			sleep 0.1
		done
		if [ "$negotiated" != true ]; then
			echo "accelerated QUIC negotiation did not complete in WAN phase $phase" >&2
			exit 1
		fi
	fi
}

host_veth_for_container() {
	node=$1
	iflink=$($docker_cmd exec "$node" cat /sys/class/net/eth0/iflink)
	case $iflink in
		''|*[!0-9]*) echo "invalid eth0 iflink for $node: $iflink" >&2; return 1 ;;
	esac
	iface=$(/usr/sbin/ip -o link show | /usr/bin/awk -F': ' -v wanted_index="$iflink" '
		$1 == wanted_index { name=$2; sub(/@.*/, "", name); print name }
	')
	set -- $iface
	if [ "$#" -ne 1 ]; then
		echo "could not uniquely map $node eth0 iflink $iflink to a host interface" >&2
		return 1
	fi
	iface=$1
	[ "$(cat "/sys/class/net/$iface/ifindex")" = "$iflink" ] || return 1
	/usr/sbin/ethtool -i "$iface" 2>/dev/null | grep -Eq '^driver: veth$' || {
		echo "$iface is not a veth" >&2
		return 1
	}
	printf '%s %s\n' "$iface" "$iflink"
}

verify_offload_text() {
	label=$1
	output=$2
	for feature in tcp-segmentation-offload generic-segmentation-offload generic-receive-offload tx-udp-segmentation; do
		state=$(printf '%s\n' "$output" | sed -n "s/^[[:space:]]*$feature: \\([^[:space:]]*\\).*/\\1/p")
		if [ "$state" != off ]; then
			echo "$label $feature is ${state:-missing}, want off" >&2
			exit 1
		fi
	done
}

disable_wan_offloads() {
	for node in "$node_a" "$node_b"; do
		pid=$($docker_cmd inspect -f '{{.State.Pid}}' "$node")
		sudo -n /usr/bin/nsenter -t "$pid" -n /usr/sbin/ethtool -K eth0 \
			tso off gso off gro off tx-udp-segmentation off
	done
	for iface in "$wan_if_a" "$wan_if_b"; do
		sudo -n /usr/sbin/ethtool -K "$iface" tso off gso off gro off tx-udp-segmentation off
	done
	verify_wan_offloads
	echo "WAN offloads verified off: tso gso gro tx-udp-segmentation (both eth0s and host veths)"
}

verify_wan_offloads() {
	for node in "$node_a" "$node_b"; do
		pid=$($docker_cmd inspect -f '{{.State.Pid}}' "$node")
		features=$(sudo -n /usr/bin/nsenter -t "$pid" -n /usr/sbin/ethtool -k eth0)
		verify_offload_text "$node/eth0" "$features"
	done
	for iface in "$wan_if_a" "$wan_if_b"; do
		features=$(/usr/sbin/ethtool -k "$iface")
		verify_offload_text "host/$iface" "$features"
	done
}

verify_wan_fingerprint() {
	[ "$($docker_cmd inspect -f '{{.State.Pid}}' "$node_a")" = "$wan_container_pid_a" ] || {
		echo "$node_a container PID changed during WAN bracket" >&2
		exit 1
	}
	[ "$($docker_cmd inspect -f '{{.State.Pid}}' "$node_b")" = "$wan_container_pid_b" ] || {
		echo "$node_b container PID changed during WAN bracket" >&2
		exit 1
	}
	[ "$(cat "/sys/class/net/$wan_if_a/ifindex")" = "$wan_if_a_index" ] || {
		echo "$wan_if_a identity changed during WAN bracket" >&2
		exit 1
	}
	[ "$(cat "/sys/class/net/$wan_if_b/ifindex")" = "$wan_if_b_index" ] || {
		echo "$wan_if_b identity changed during WAN bracket" >&2
		exit 1
	}
}

install_one_wan_qdisc() {
	iface=$1
	src=$2
	dst=$3
	case $(sudo -n /usr/sbin/tc qdisc show dev "$iface" root 2>/dev/null) in
		qdisc\ noqueue\ 0:*) ;;
		*) echo "$iface already has a non-default root qdisc; refusing to replace it" >&2; exit 1 ;;
	esac
	sudo -n /usr/sbin/tc qdisc add dev "$iface" root handle 1: prio bands 2 \
		priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
	if [ "$iface" = "$wan_if_a" ]; then
		wan_qdisc_a_owned=true
	elif [ "$iface" = "$wan_if_b" ]; then
		wan_qdisc_b_owned=true
	else
		echo "refusing to mark an unexpected qdisc as owned: $iface" >&2
		exit 1
	fi
	# The profile strings below are fixed in this script, not caller input.
	# shellcheck disable=SC2086
	sudo -n /usr/sbin/tc qdisc add dev "$iface" parent 1:2 handle 20: netem $wan_netem_args
	sudo -n /usr/sbin/tc filter add dev "$iface" protocol ip parent 1: priority 1 flower \
		ip_proto udp src_ip "$src" dst_ip "$dst" src_port 41641 dst_port 41641 \
		classid 1:2
}

verify_one_wan_qdisc() {
	iface=$1
	src=$2
	dst=$3
	qdisc_json=$(sudo -n /usr/sbin/tc -j -d qdisc show dev "$iface")
	printf '%s\n' "$qdisc_json" | /usr/bin/jq -e \
		--argjson limit "$wan_limit" \
		--argjson delay "$wan_delay_seconds" \
		--argjson jitter "$wan_jitter_seconds" \
		--argjson correlation "$wan_delay_correlation" \
		--argjson loss_p "$wan_loss_p" \
		--argjson loss_r "$wan_loss_r" \
		--argjson loss_h "$wan_loss_h" \
		--argjson loss_k "$wan_loss_k" \
		--argjson rate "$wan_rate_bytes" '
		def near($a; $b): (($a - $b) | fabs) < 0.000000001;
		(length == 2)
		and
		([.[] | select(.kind == "prio" and .handle == "1:" and .root == true
			and .options.bands == 2
			and .options.priomap == [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0])] | length == 1)
		and
		([.[] | select(.kind == "netem" and .handle == "20:" and .parent == "1:2"
			and .options.limit == $limit
			and near(.options.delay.delay; $delay)
			and near(.options.delay.jitter; $jitter)
			and near(.options.delay.correlation; $correlation)
			and near(.options["loss-gemodel"].p; $loss_p)
			and near(.options["loss-gemodel"].r; $loss_r)
			and near(.options["loss-gemodel"]["1-h"]; $loss_h)
			and near(.options["loss-gemodel"]["1-k"]; $loss_k)
			and .options.rate.rate == $rate
			and .options.rate.packetoverhead == 0
			and .options.rate.cellsize == 0
			and .options.rate.celloverhead == 0
			and (.options | has("loss-random") | not)
			and (.options | has("loss-state") | not)
			and (.options | has("duplicate") | not)
			and (.options | has("reorder") | not)
			and (.options | has("corrupt") | not)
			and (.options | has("slot") | not)
			and .options.ecn == false and .options.gap == 0)] | length == 1)
	' >/dev/null || {
		echo "$iface qdisc readback does not match the selected WAN profile" >&2
		echo "$qdisc_json" >&2
		exit 1
	}
	filter_json=$(sudo -n /usr/sbin/tc -j -d filter show dev "$iface" parent 1:)
	printf '%s\n' "$filter_json" | /usr/bin/jq -e --arg src "$src" --arg dst "$dst" '
		[.[] | select(.options != null)] as $configured
		| [.[] | select(.kind == "flower" and .options != null)] as $filters
		| (($configured | length) == 1)
		and (($filters | length) == 1)
		and ($filters[0].protocol == "ip")
		and ($filters[0].pref == 1)
		and ($filters[0].options.classid == "1:2")
		and ($filters[0].options.keys == {
			"eth_type":"ipv4", "ip_proto":"udp", "src_ip":$src,
			"dst_ip":$dst, "src_port":41641, "dst_port":41641
		})
		and ($filters[0].options | has("actions") | not)
	' >/dev/null || {
		echo "$iface flower readback does not match the exact peer UDP tuple" >&2
		echo "$filter_json" >&2
		exit 1
	}
}

verify_wan_qdiscs() {
	verify_one_wan_qdisc "$wan_if_a" 172.30.42.3 172.30.42.2
	verify_one_wan_qdisc "$wan_if_b" 172.30.42.2 172.30.42.3
}

install_wan_qdiscs() {
	profile=$1
	# Every seed below was precommitted without screening as the first 15
	# hexadecimal digits of SHA-256(seed-domain|BASEPROFILE|DIRECTION|rx-SIDE),
	# interpreted as a big-endian nonzero uint64. BASEPROFILE omits the v2
	# suffix so the full input string is unambiguous in the result log.
	case $profile in
		metro24)
			wan_methodology=v1-correlated-jitter-realism
			wan_profile_base=metro24
			wan_seed_domain=tailscale-l2quic-wan-v1
			wan_netem_args='limit 16384 delay 12ms 1ms 99% distribution paretonormal loss gemodel 0.002% 50% 50% 0.001% rate 1gbit'
			wan_expected_rtt=24ms
			wan_limit=16384
			wan_delay_seconds=0.012
			wan_jitter_seconds=0.001
			wan_delay_correlation=0.99
			wan_loss_p=0.00002
			wan_loss_r=0.5
			wan_loss_h=0.5
			wan_loss_k=0.00001
			wan_rate_bytes=125000000
			wan_rate_mbps=1000
			wan_seed_forward_a=382517360433995746
			wan_seed_forward_b=695689064344835002
			wan_seed_reverse_a=373756471992040560
			wan_seed_reverse_b=957878142775235628
			;;
		cross136)
			wan_methodology=v1-correlated-jitter-realism
			wan_profile_base=cross136
			wan_seed_domain=tailscale-l2quic-wan-v1
			wan_netem_args='limit 32768 delay 68ms 6ms 99% distribution paretonormal loss gemodel 0.01% 25% 75% 0.002% rate 500mbit'
			wan_expected_rtt=136ms
			wan_limit=32768
			wan_delay_seconds=0.068
			wan_jitter_seconds=0.006
			wan_delay_correlation=0.99
			wan_loss_p=0.0001
			wan_loss_r=0.25
			wan_loss_h=0.75
			wan_loss_k=0.00002
			wan_rate_bytes=62500000
			wan_rate_mbps=500
			wan_seed_forward_a=301356525457448113
			wan_seed_forward_b=857318097906400316
			wan_seed_reverse_a=390867826810137657
			wan_seed_reverse_b=505003971285389626
			;;
		metro24v2)
			wan_methodology=v2-fixed-causal
			wan_profile_base=metro24
			wan_seed_domain=tailscale-l2quic-wan-v2-fixed
			wan_netem_args='limit 16384 delay 12ms loss gemodel 0.002% 50% 50% 0.001% rate 1gbit'
			wan_expected_rtt=24ms
			wan_limit=16384
			wan_delay_seconds=0.012
			wan_jitter_seconds=0
			wan_delay_correlation=0
			wan_loss_p=0.00002
			wan_loss_r=0.5
			wan_loss_h=0.5
			wan_loss_k=0.00001
			wan_rate_bytes=125000000
			wan_rate_mbps=1000
			wan_seed_forward_a=739618721829931104
			wan_seed_forward_b=84377837219535272
			wan_seed_reverse_a=809708584618119230
			wan_seed_reverse_b=160075457978431466
			;;
		cross136v2)
			wan_methodology=v2-fixed-causal
			wan_profile_base=cross136
			wan_seed_domain=tailscale-l2quic-wan-v2-fixed
			wan_netem_args='limit 32768 delay 68ms loss gemodel 0.01% 25% 75% 0.002% rate 500mbit'
			wan_expected_rtt=136ms
			wan_limit=32768
			wan_delay_seconds=0.068
			wan_jitter_seconds=0
			wan_delay_correlation=0
			wan_loss_p=0.0001
			wan_loss_r=0.25
			wan_loss_h=0.75
			wan_loss_k=0.00002
			wan_rate_bytes=62500000
			wan_rate_mbps=500
			wan_seed_forward_a=139196450001212034
			wan_seed_forward_b=991682178090031284
			wan_seed_reverse_a=686511745416250771
			wan_seed_reverse_b=888236684583635704
			;;
		*)
			echo "unknown WAN profile: $profile (want metro24, cross136, metro24v2, or cross136v2)" >&2
			exit 2
			;;
	esac
	verify_wan_fingerprint
	wan_qdisc_active=true
	install_one_wan_qdisc "$wan_if_a" 172.30.42.3 172.30.42.2
	install_one_wan_qdisc "$wan_if_b" 172.30.42.2 172.30.42.3
	verify_wan_qdiscs
	echo "WAN profile=$profile base_profile=$wan_profile_base methodology=$wan_methodology expected_RTT=$wan_expected_rtt"
	echo "WAN random_seed='fixed per direction and receiver; replayed across P0/A0/B/A1/P1'"
	echo "WAN seed_derivation='SHA-256 first 15 hex digits of $wan_seed_domain|$wan_profile_base|DIRECTION|rx-SIDE; big-endian uint64; unscreened'"
	echo "WAN seeds: forward_receiver_a=$wan_seed_forward_a forward_receiver_b=$wan_seed_forward_b reverse_receiver_a=$wan_seed_reverse_a reverse_receiver_b=$wan_seed_reverse_b"
	echo "WAN netem options: $wan_netem_args"
	if [ "$wan_methodology" = v2-fixed-causal ]; then
		echo "WAN replay_scope='fixed delay plus seeded packet-ordinal GE loss; not an elapsed-time loss trace' qualifying=true"
	else
		echo "WAN replay_scope='seeded packet-ordinal GE loss; correlated-jitter initial state is kernel-random' qualifying=false"
		echo "WAN delay_distribution=paretonormal install=successful readback=not_exposed_by_tc_6.1"
	fi
}

netem_counters() {
	iface=$1
	sudo -n /usr/sbin/tc -s qdisc show dev "$iface" | /usr/bin/awk '
		/^qdisc netem 20:/ { netem=1; next }
		netem && /^[[:space:]]*Sent / { print $2, $4; exit }
	'
}

parse_wan_reseed_result() {
	file=$1
	iface_a=$2
	ifindex_a=$3
	seed_a=$4
	iface_b=$5
	ifindex_b=$6
	seed_b=$7
	/usr/bin/awk \
		-v iface_a="$iface_a" -v ifindex_a="$ifindex_a" -v seed_a="$seed_a" \
		-v iface_b="$iface_b" -v ifindex_b="$ifindex_b" -v seed_b="$seed_b" \
		-v max_attempts="$wan_reseed_attempts" '
		function reject(message) {
			print "invalid netemseed success output: " message > "/dev/stderr"
			exit 1
		}
		function decimal(value) { return value ~ /^[0-9]+$/ }
		{
			if (NR > 2 || $1 != "NETEMSEED" || NF != 13)
				reject("unexpected record shape")
			for (key in field)
				delete field[key]
			for (i = 2; i <= NF; i++) {
				separator = index($i, "=")
				if (separator <= 1)
					reject("malformed field")
				key = substr($i, 1, separator - 1)
				value = substr($i, separator + 1)
				if (key in field)
					reject("duplicate field " key)
				field[key] = value
			}
			expected_iface = (NR == 1 ? iface_a : iface_b)
			expected_ifindex = (NR == 1 ? ifindex_a : ifindex_b)
			expected_seed = (NR == 1 ? seed_a : seed_b)
			if (("x" field["interface"]) != ("x" expected_iface))
				reject("wrong interface or target order")
			if (!decimal(field["ifindex"]) || ("x" field["ifindex"]) != ("x" expected_ifindex))
				reject("wrong ifindex")
			if (field["old_seed"] != "none" && !decimal(field["old_seed"]))
				reject("malformed old seed")
			if (!decimal(field["requested_seed"]) || ("x" field["requested_seed"]) != ("x" expected_seed))
				reject("wrong requested seed")
			if (!decimal(field["verified_seed"]) || ("x" field["verified_seed"]) != ("x" expected_seed))
				reject("wrong verified seed")
			if (!decimal(field["bytes"]) || !decimal(field["packets"]) || !decimal(field["drops"]))
				reject("malformed counters")
			if (field["qlen"] != "0" || field["backlog"] != "0")
				reject("non-empty qdisc")
			if (length(field["options_sha256"]) != 64 || field["options_sha256"] !~ /^[0-9a-f]+$/)
				reject("malformed options hash")
			if (!decimal(field["attempt"]) || field["attempt"] < 1 || field["attempt"] > max_attempts)
				reject("invalid attempt")
			hashes[NR] = field["options_sha256"]
			attempts[NR] = field["attempt"]
			counters[NR] = field["bytes"] " " field["packets"] " " field["drops"]
		}
		END {
			if (NR != 2)
				reject("expected exactly two target records")
			if (hashes[1] != hashes[2])
				reject("non-seed options differ between receivers")
			if (attempts[1] != attempts[2])
				reject("receivers report different attempts")
			print counters[1], counters[2]
		}
	' "$file"
}

reseed_wan_qdiscs() {
	row=$1
	direction=$2
	case $direction in
		forward)
			seed_a=$wan_seed_forward_a
			seed_b=$wan_seed_forward_b
			;;
		reverse)
			seed_a=$wan_seed_reverse_a
			seed_b=$wan_seed_reverse_b
			;;
		*)
			echo "invalid WAN transfer direction for reseed: $direction" >&2
			return 1
			;;
	esac
	reseed_file="$wan_tmp_dir/$row-$direction.netemseed"
	if ! sudo -n "$bin_dir/netemseed" -attempts="$wan_reseed_attempts" \
		-target "$wan_if_a=$seed_a" -target "$wan_if_b=$seed_b" >"$reseed_file"; then
		echo "netemseed could not establish a quiet dual-qdisc replay boundary for $row/$direction" >&2
		[ ! -s "$reseed_file" ] || cat "$reseed_file" >&2
		return 1
	fi
	cat "$reseed_file"
	counters=$(parse_wan_reseed_result "$reseed_file" \
		"$wan_if_a" "$wan_if_a_index" "$seed_a" \
		"$wan_if_b" "$wan_if_b_index" "$seed_b") || return 1
	set -- $counters
	if [ "$#" -ne 6 ]; then
		echo "netemseed did not return two complete counter baselines" >&2
		return 1
	fi
	before_a_bytes=$1
	before_a_packets=$2
	before_a_drops=$3
	before_b_bytes=$4
	before_b_packets=$5
	before_b_drops=$6
}

print_wan_stats() {
	when=$1
	verify_wan_fingerprint
	verify_wan_qdiscs
	echo "WAN_QDISC_STATS $when receiver=a interface=$wan_if_a"
	sudo -n /usr/sbin/tc -s -d qdisc show dev "$wan_if_a"
	sudo -n /usr/sbin/tc -s -d filter show dev "$wan_if_a" parent 1:
	echo "WAN_QDISC_STATS $when receiver=b interface=$wan_if_b"
	sudo -n /usr/sbin/tc -s -d qdisc show dev "$wan_if_b"
	sudo -n /usr/sbin/tc -s -d filter show dev "$wan_if_b" parent 1:
}

sample_pair_rss() {
	host_pid_a=$1
	host_pid_b=$2
	stop_dir=$3
	interval=$4
	started_ms=$(date +%s%3N)
	while [ ! -d "$stop_dir" ]; do
		rss_a=$(tailscaled_host_pid_rss_kib "$host_pid_a") || return 1
		rss_b=$(tailscaled_host_pid_rss_kib "$host_pid_b") || return 1
		now_ms=$(date +%s%3N)
		printf '%s %s %s %s\n' "$((now_ms - started_ms))" "$rss_a" "$rss_b" "$((rss_a + rss_b))"
		sleep "$interval"
	done
}

print_wan_smaps_summary() {
	label=$1
	file=$2
	values=$(/usr/bin/awk '
		/^(Rss|Pss|Private_Clean|Private_Dirty|Anonymous|AnonHugePages|Swap):/ {
			key=$1
			sub(/:$/, "", key)
			printf "%s%s_kib=%s", sep, tolower(key), $2
			sep=" "
		}
	' "$file")
	echo "WAN_MEMORY_SMAPS $label $values"
}

capture_wan_memory() {
	row=$1
	[ -n "$wan_diag_dir" ] || {
		echo "WAN memory capture requested without an artifact directory" >&2
		exit 1
	}
	for node in "$node_a" "$node_b"; do
		host_pid=$(tailscaled_host_pid "$node")
		base="$wan_diag_dir/$row-$node"
		sudo -n /bin/cat "/proc/$host_pid/smaps_rollup" >"$base-pre.smaps"
		sudo -n /bin/cat "/proc/$host_pid/status" >"$base-pre.status"
		print_wan_smaps_summary "row=$row node=$node point=pre" "$base-pre.smaps"
		$docker_cmd exec "$node" /opt/ts/tailscale --socket=/run/tailscaled.sock \
			debug --mem-profile=- >"$base-pre.pprof"
		$docker_cmd exec "$node" /opt/ts/tailscale --socket=/run/tailscaled.sock \
			debug localapi '/localapi/v0/pprof?name=heap&gc=1' >"$base-gc1.pprof"
		$docker_cmd exec "$node" /opt/ts/tailscale --socket=/run/tailscaled.sock \
			debug localapi '/localapi/v0/pprof?name=heap&gc=1' >"$base-gc2.pprof"
		[ "$(tailscaled_host_pid "$node")" = "$host_pid" ] || {
			echo "$node tailscaled restarted during memory capture" >&2
			exit 1
		}
		sudo -n /bin/cat "/proc/$host_pid/smaps_rollup" >"$base-post2gc.smaps"
		sudo -n /bin/cat "/proc/$host_pid/status" >"$base-post2gc.status"
		print_wan_smaps_summary "row=$row node=$node point=post2gc" "$base-post2gc.smaps"
	done
}

extract_wan_memstat() {
	file=$1
	field=$2
	values=$(/usr/bin/awk -v field="$field" '
		$1 == "#" && $2 == field && $3 == "=" { print $4 }
	' "$file")
	set -- $values
	if [ "$#" -ne 1 ]; then
		echo "expected exactly one runtime.MemStats $field value in $file" >&2
		exit 1
	fi
	case $1 in
		''|*[!0-9]*) echo "invalid runtime.MemStats $field value in $file: $1" >&2; exit 1 ;;
	esac
	printf '%s\n' "$1"
}

extract_wan_stack_inuse() {
	file=$1
	values=$(/usr/bin/awk '
		$1 == "#" && $2 == "Stack" && $3 == "=" && $5 == "/" { print $4 }
	' "$file")
	set -- $values
	if [ "$#" -ne 1 ]; then
		echo "expected exactly one runtime.MemStats Stack in-use value in $file" >&2
		exit 1
	fi
	case $1 in
		''|*[!0-9]*) echo "invalid runtime.MemStats Stack in-use value in $file: $1" >&2; exit 1 ;;
	esac
	printf '%s\n' "$1"
}

measure_wan_retained_heap() {
	row=$1
	pair_heap_alloc=0
	pair_heap_inuse=0
	pair_stack_inuse=0
	for node in "$node_a" "$node_b"; do
		host_pid=$(tailscaled_host_pid "$node")
		# One GC moves current sync.Pool entries to the victim generation; the
		# second drops those victims. debug=1 reports exact runtime.MemStats,
		# read before the profile formatter performs its own allocations.
		$docker_cmd exec "$node" /opt/ts/tailscale --socket=/run/tailscaled.sock \
			debug localapi '/localapi/v0/pprof?name=heap&gc=1' >/dev/null
		memstats_file="$wan_tmp_dir/$row-$node-post2gc.heap.txt"
		$docker_cmd exec "$node" /opt/ts/tailscale --socket=/run/tailscaled.sock \
			debug localapi '/localapi/v0/pprof?name=heap&gc=1&debug=1' >"$memstats_file"
		[ "$(tailscaled_host_pid "$node")" = "$host_pid" ] || {
			echo "$node tailscaled restarted during retained-heap measurement" >&2
			exit 1
		}
		heap_alloc=$(extract_wan_memstat "$memstats_file" HeapAlloc)
		heap_inuse=$(extract_wan_memstat "$memstats_file" HeapInuse)
		stack_inuse=$(extract_wan_stack_inuse "$memstats_file")
		num_gc=$(extract_wan_memstat "$memstats_file" NumGC)
		num_forced_gc=$(extract_wan_memstat "$memstats_file" NumForcedGC)
		echo "WAN_RETAINED_LIVE_GO_HEAP profile_phase=$row node=$node post2gc_heap_alloc_bytes=$heap_alloc post2gc_heap_inuse_bytes=$heap_inuse post2gc_stack_inuse_bytes=$stack_inuse num_gc=$num_gc num_forced_gc=$num_forced_gc"
		pair_heap_alloc=$((pair_heap_alloc + heap_alloc))
		pair_heap_inuse=$((pair_heap_inuse + heap_inuse))
		pair_stack_inuse=$((pair_stack_inuse + stack_inuse))
	done
	echo "WAN_RETAINED_LIVE_GO_HEAP profile_phase=$row pair_post2gc_heap_alloc_bytes=$pair_heap_alloc pair_post2gc_heap_inuse_bytes=$pair_heap_inuse pair_post2gc_stack_inuse_bytes=$pair_stack_inuse"
	eval "wan_${row}_retained_heap_alloc=\$pair_heap_alloc"
}

record_wan_metric() {
	row=$1
	direction=$2
	metric=$3
	value=$4
	eval "wan_${row}_${direction}_${metric}=\$value"
}

abort_wan_reseed() {
	reason=$1
	mkdir "$stop_dir" 2>/dev/null || true
	wait "$rss_job" 2>/dev/null || true
	stop_speedtest_server
	wan_gate_reported=true
	echo "WAN_GATE_RESULT profile=$profile INVALID_INFRASTRUCTURE row=$row direction=$direction reason=$reason" >&2
	exit 1
}

reset_one_wan_tcp_metric() {
	wan_tcp_node=$1
	wan_tcp_container_pid=$2
	wan_tcp_destination=$3
	wan_tcp_row=$4
	wan_tcp_direction=$5
	wan_tcp_json=$(sudo -n /usr/bin/nsenter -t "$wan_tcp_container_pid" -n \
		/usr/sbin/ip -j tcp_metrics show) || {
		echo "could not dump TCP metrics in $wan_tcp_node" >&2
		exit 1
	}
	wan_tcp_count=$(printf '%s\n' "$wan_tcp_json" | /usr/bin/jq -er \
		--arg destination "$wan_tcp_destination" '
			if type != "array" then error("TCP metrics dump is not an array")
			else [.[] | select(.dst == $destination)] | length end
		') || {
		echo "could not count TCP metrics for $wan_tcp_destination in $wan_tcp_node" >&2
		exit 1
	}
	case $wan_tcp_count in
		''|*[!0-9]*) echo "invalid TCP metric count for $wan_tcp_node: $wan_tcp_count" >&2; exit 1 ;;
	esac
	if [ "$wan_tcp_count" -gt 0 ]; then
		sudo -n /usr/bin/nsenter -t "$wan_tcp_container_pid" -n \
			/usr/sbin/ip tcp_metrics delete address "$wan_tcp_destination" >/dev/null || {
			echo "could not delete TCP metrics for $wan_tcp_destination in $wan_tcp_node" >&2
			exit 1
		}
	fi
	wan_tcp_json=$(sudo -n /usr/bin/nsenter -t "$wan_tcp_container_pid" -n \
		/usr/sbin/ip -j tcp_metrics show) || {
		echo "could not verify TCP metrics in $wan_tcp_node" >&2
		exit 1
	}
	wan_tcp_remaining=$(printf '%s\n' "$wan_tcp_json" | /usr/bin/jq -er \
		--arg destination "$wan_tcp_destination" '
			if type != "array" then error("TCP metrics dump is not an array")
			else [.[] | select(.dst == $destination)] | length end
		') || {
		echo "could not verify TCP metric absence for $wan_tcp_destination in $wan_tcp_node" >&2
		exit 1
	}
	[ "$wan_tcp_remaining" = 0 ] || {
		echo "TCP metrics for $wan_tcp_destination remain in $wan_tcp_node after delete" >&2
		exit 1
	}
	wan_tcp_cc=$(sudo -n /usr/bin/nsenter -t "$wan_tcp_container_pid" -n \
		/bin/cat /proc/sys/net/ipv4/tcp_congestion_control)
	wan_tcp_no_save=$(sudo -n /usr/bin/nsenter -t "$wan_tcp_container_pid" -n \
		/bin/cat /proc/sys/net/ipv4/tcp_no_metrics_save)
	case $wan_tcp_cc in ''|*[!A-Za-z0-9_-]*) echo "invalid congestion control in $wan_tcp_node: $wan_tcp_cc" >&2; exit 1 ;; esac
	case $wan_tcp_no_save in 0|1) ;; *) echo "invalid tcp_no_metrics_save in $wan_tcp_node: $wan_tcp_no_save" >&2; exit 1 ;; esac
	echo "WAN_TCP_METRICS_RESET profile=$profile row=$wan_tcp_row direction=$wan_tcp_direction node=$wan_tcp_node destination=$wan_tcp_destination removed=$wan_tcp_count remaining=0 congestion_control=$wan_tcp_cc tcp_no_metrics_save=$wan_tcp_no_save"
}

reset_wan_tcp_metrics() {
	wan_tcp_row=$1
	wan_tcp_direction=$2
	wan_tcp_host=$3
	case $wan_tcp_host in
		100.64.0.1)
			wan_tcp_destination_a=100.64.0.2
			wan_tcp_destination_b=100.64.0.1
			;;
		192.168.77.1)
			wan_tcp_destination_a=192.168.77.2
			wan_tcp_destination_b=192.168.77.1
			;;
		*)
			echo "no TCP-metrics mapping for WAN host $wan_tcp_host" >&2
			exit 1
			;;
	esac
	reset_one_wan_tcp_metric "$node_a" "$wan_container_pid_a" \
		"$wan_tcp_destination_a" "$wan_tcp_row" "$wan_tcp_direction"
	reset_one_wan_tcp_metric "$node_b" "$wan_container_pid_b" \
		"$wan_tcp_destination_b" "$wan_tcp_row" "$wan_tcp_direction"
}

run_wan_speed() {
	row=$1
	direction=$2
	host=$3
	profile=$4
	verify_wan_fingerprint
	verify_wan_offloads
	verify_wan_direct_path
	pid_a=$(tailscaled_pid "$node_a")
	pid_b=$(tailscaled_pid "$node_b")
	host_pid_a=$(tailscaled_host_pid "$node_a")
	host_pid_b=$(tailscaled_host_pid "$node_b")
	start_a=$(tailscaled_start_ticks "$node_a" "$pid_a")
	start_b=$(tailscaled_start_ticks "$node_b" "$pid_b")
	print_wan_stats "profile=$profile row=$row direction=$direction before"
	# All network probes happen above. Reset only local kernel TCP history here,
	# before starting the server and before the quiet reseed boundary.
	reset_wan_tcp_metrics "$row" "$direction" "$host"
	result_file="$wan_tmp_dir/$row-$direction.result"
	if [ -n "$wan_diag_dir" ]; then
		rss_file="$wan_diag_dir/$row-$direction.rss.tsv"
	else
		rss_file="$wan_tmp_dir/$row-$direction.rss.tsv"
	fi
	stop_dir="$wan_tmp_dir/$row-$direction.done"
	$docker_cmd exec -d "$node_a" /opt/ts/speedtest -s -host "$host:20333"
	sleep 0.2
	ticks_a0=$(tailscaled_cpu_ticks "$node_a" "$pid_a")
	ticks_b0=$(tailscaled_cpu_ticks "$node_b" "$pid_b")
	sample_pair_rss "$host_pid_a" "$host_pid_b" "$stop_dir" "$wan_rss_sample_seconds" >"$rss_file" &
	rss_job=$!
	if ! reseed_wan_qdiscs "$row" "$direction"; then
		abort_wan_reseed NETEM_RESEED_QUIET_BARRIER
	fi
	if [ -n "$wan_last_packets_a" ] &&
		{ [ "$before_a_packets" -lt "$wan_last_packets_a" ] || [ "$before_a_bytes" -lt "$wan_last_bytes_a" ]; }; then
		echo "$wan_if_a netem counters reset between WAN rows" >&2
		abort_wan_reseed NETEM_COUNTER_CONTINUITY
	fi
	if [ -n "$wan_last_packets_b" ] &&
		{ [ "$before_b_packets" -lt "$wan_last_packets_b" ] || [ "$before_b_bytes" -lt "$wan_last_bytes_b" ]; }; then
		echo "$wan_if_b netem counters reset between WAN rows" >&2
		abort_wan_reseed NETEM_COUNTER_CONTINUITY
	fi
	echo "WAN_TRANSFER profile=$profile row=$row direction=$direction duration=$wan_transfer_duration host=$host"
	if [ "$direction" = reverse ]; then
		if /usr/bin/timeout --signal=TERM "$wan_transfer_timeout" $docker_cmd exec "$node_b" /opt/ts/speedtest -r -host "$host:20333" -t "$wan_transfer_duration" >"$result_file" 2>&1; then
			transfer_status=0
		else
			transfer_status=$?
		fi
	else
		if /usr/bin/timeout --signal=TERM "$wan_transfer_timeout" $docker_cmd exec "$node_b" /opt/ts/speedtest -host "$host:20333" -t "$wan_transfer_duration" >"$result_file" 2>&1; then
			transfer_status=0
		else
			transfer_status=$?
		fi
	fi
	ticks_a1=$(tailscaled_cpu_ticks "$node_a" "$pid_a")
	ticks_b1=$(tailscaled_cpu_ticks "$node_b" "$pid_b")
	set -- $(netem_counters "$wan_if_a")
	[ "$#" -eq 2 ] || { echo "could not read $wan_if_a post-transfer counters" >&2; exit 1; }
	after_a_bytes=$1
	after_a_packets=$2
	set -- $(netem_counters "$wan_if_b")
	[ "$#" -eq 2 ] || { echo "could not read $wan_if_b post-transfer counters" >&2; exit 1; }
	after_b_bytes=$1
	after_b_packets=$2
	for value in "$after_a_bytes" "$after_a_packets" "$after_b_bytes" "$after_b_packets"; do
		case $value in ''|*[!0-9]*) echo "malformed post-transfer netem counter: $value" >&2; exit 1 ;; esac
	done
	mkdir "$stop_dir"
	if ! wait "$rss_job"; then
		echo "RSS sampler failed during $row/$direction" >&2
		exit 1
	fi
	cat "$result_file"
	stop_speedtest_server
	[ "$transfer_status" -eq 0 ] || exit "$transfer_status"
	[ "$(tailscaled_pid "$node_a")" = "$pid_a" ] || {
		echo "$node_a tailscaled restarted during transfer" >&2; exit 1;
	}
	[ "$(tailscaled_pid "$node_b")" = "$pid_b" ] || {
		echo "$node_b tailscaled restarted during transfer" >&2; exit 1;
	}
	[ "$(tailscaled_start_ticks "$node_a" "$pid_a")" = "$start_a" ] || {
		echo "$node_a tailscaled PID identity changed during transfer" >&2; exit 1;
	}
	[ "$(tailscaled_start_ticks "$node_b" "$pid_b")" = "$start_b" ] || {
		echo "$node_b tailscaled PID identity changed during transfer" >&2; exit 1;
	}
	if [ "$after_a_packets" -le "$before_a_packets" ] || [ "$after_b_packets" -le "$before_b_packets" ]; then
		echo "exact-tuple netem counters did not increase in both directions" >&2
		exit 1
	fi
	set -- $(/usr/bin/awk '$2 == "sec" && $4 == "MBits" { mbits=$3; mbps=$5 } END { if (mbits != "") print mbits, mbps }' "$result_file")
	if [ "$#" -ne 2 ]; then
		echo "could not parse total speedtest result for $row/$direction" >&2
		exit 1
	fi
	mbits=$1
	mbps=$2
	app_bytes=$(/usr/bin/awk -v mbits="$mbits" 'BEGIN { printf "%.0f", mbits * 1000000 / 8 }')
	delta_a_bytes=$((after_a_bytes - before_a_bytes))
	delta_b_bytes=$((after_b_bytes - before_b_bytes))
	delta_a_packets=$((after_a_packets - before_a_packets))
	delta_b_packets=$((after_b_packets - before_b_packets))
	if [ "$direction" = forward ]; then
		data_delta_bytes=$delta_b_bytes
	else
		data_delta_bytes=$delta_a_bytes
	fi
	if [ "$data_delta_bytes" -lt "$app_bytes" ]; then
		echo "data-direction exact-tuple qdisc bytes $data_delta_bytes are below application bytes $app_bytes" >&2
		exit 1
	fi
	if ! /usr/bin/awk -v mbps="$mbps" -v cap="$wan_rate_mbps" 'BEGIN { exit !(mbps <= cap * 1.05) }'; then
		echo "measured $mbps Mbit/s exceeds the $wan_rate_mbps Mbit/s profile cap tolerance" >&2
		exit 1
	fi
	print_wan_stats "profile=$profile row=$row direction=$direction after"
	wan_last_bytes_a=$after_a_bytes
	wan_last_packets_a=$after_a_packets
	wan_last_bytes_b=$after_b_bytes
	wan_last_packets_b=$after_b_packets
	# Inspect state without a ping here: a ping could repair a path that failed
	# during the measured transfer. The qdisc byte gate above binds the bulk flow
	# to the exact direct UDP tuple.
	verify_wan_path_state
	cpu_ticks=$((ticks_a1 - ticks_a0 + ticks_b1 - ticks_b0))
	cpu_seconds=$(/usr/bin/awk -v ticks="$cpu_ticks" -v hz="$wan_clock_ticks" 'BEGIN { printf "%.6f", ticks / hz }')
	app_gib=$(/usr/bin/awk -v mbits="$mbits" 'BEGIN { printf "%.6f", mbits * 1000000 / 8 / 1073741824 }')
	cpu_per_gib=$(/usr/bin/awk -v cpu="$cpu_seconds" -v gib="$app_gib" 'BEGIN { if (gib <= 0) exit 1; printf "%.6f", cpu / gib }') || {
		echo "invalid application GiB for $row/$direction" >&2
		exit 1
	}
	set -- $(/usr/bin/awk '
		NR == 1 { baseline_a=$2; baseline_b=$3; baseline_pair=$4 }
		$2 > peak_a { peak_a=$2 }
		$3 > peak_b { peak_b=$3 }
		$4 > peak_pair { peak_pair=$4 }
		END {
			if (baseline_pair > 0 && peak_pair > 0)
				print baseline_a, baseline_b, baseline_pair, peak_a, peak_b, peak_pair
			else
				exit 1
		}
	' "$rss_file") || {
		echo "no valid pair RSS samples for $row/$direction" >&2
		exit 1
	}
	[ "$#" -eq 6 ] || { echo "malformed RSS summary for $row/$direction" >&2; exit 1; }
	baseline_rss_a=$1
	baseline_rss_b=$2
	baseline_pair_rss=$3
	peak_rss_a=$4
	peak_rss_b=$5
	peak_rss=$6
	echo "WAN_RESULT profile=$profile row=$row direction=$direction mbits=$mbits mbps=$mbps cpu_seconds=$cpu_seconds app_gib=$app_gib cpu_seconds_per_gib=$cpu_per_gib baseline_rss_a_kib=$baseline_rss_a baseline_rss_b_kib=$baseline_rss_b baseline_pair_rss_kib=$baseline_pair_rss peak_rss_a_kib=$peak_rss_a peak_rss_b_kib=$peak_rss_b peak_pair_rss_kib=$peak_rss netem_bytes_a=$delta_a_bytes netem_packets_a=$delta_a_packets netem_bytes_b=$delta_b_bytes netem_packets_b=$delta_b_packets"
	record_wan_metric "$row" "$direction" mbps "$mbps"
	record_wan_metric "$row" "$direction" cpu_per_gib "$cpu_per_gib"
	record_wan_metric "$row" "$direction" rss "$peak_rss"
}

wan_mean() {
	/usr/bin/awk -v a="$1" -v b="$2" 'BEGIN { printf "%.6f", (a + b) / 2 }'
}

wan_max() {
	/usr/bin/awk -v a="$1" -v b="$2" 'BEGIN { if (a > b) printf "%.6f", a; else printf "%.6f", b }'
}

wan_ratio() {
	/usr/bin/awk -v numerator="$1" -v denominator="$2" 'BEGIN { if (denominator <= 0) exit 1; printf "%.6f", numerator / denominator }'
}

wan_spread_ratio() {
	/usr/bin/awk -v a="$1" -v b="$2" '
		BEGIN {
			if (a <= 0 || b <= 0) exit 1
			if (a > b) printf "%.6f", a / b
			else printf "%.6f", b / a
		}
	'
}

evaluate_wan_results() {
	profile=$1
	failed=false
	drift_failed=false
	for direction in forward reverse; do
		eval "p0=\$wan_P0_${direction}_mbps"
		eval "p1=\$wan_P1_${direction}_mbps"
		eval "a0=\$wan_A0_${direction}_mbps"
		eval "a1=\$wan_A1_${direction}_mbps"
		eval "b=\$wan_B_${direction}_mbps"
		p_mean=$(wan_mean "$p0" "$p1")
		a_mean=$(wan_mean "$a0" "$a1")
		p_spread=$(wan_spread_ratio "$p0" "$p1")
		a_spread=$(wan_spread_ratio "$a0" "$a1")
		if [ "$wan_methodology" = v2-fixed-causal ]; then
			p_reference=$(wan_max "$p0" "$p1")
			p_reference_rule=max_observed_two_sample
		else
			p_reference=$p_mean
			p_reference_rule=mean
		fi
		bp=$(wan_ratio "$b" "$p_reference")
		ba=$(wan_ratio "$b" "$a_mean")

		eval "a0_cpu=\$wan_A0_${direction}_cpu_per_gib"
		eval "a1_cpu=\$wan_A1_${direction}_cpu_per_gib"
		eval "b_cpu=\$wan_B_${direction}_cpu_per_gib"
		a_cpu_mean=$(wan_mean "$a0_cpu" "$a1_cpu")
		a_cpu_spread=$(wan_spread_ratio "$a0_cpu" "$a1_cpu")
		cpu_ratio=$(wan_ratio "$b_cpu" "$a_cpu_mean")

		eval "a0_rss=\$wan_A0_${direction}_rss"
		eval "a1_rss=\$wan_A1_${direction}_rss"
		eval "b_rss=\$wan_B_${direction}_rss"
		a_rss_mean=$(wan_mean "$a0_rss" "$a1_rss")
		rss_ratio=$(wan_ratio "$b_rss" "$a_rss_mean")

		echo "WAN_GATE profile=$profile methodology=$wan_methodology direction=$direction P_mean_mbps=$p_mean P_spread=$p_spread P_reference_mbps=$p_reference P_reference_rule=$p_reference_rule A_mean_mbps=$a_mean A_spread=$a_spread A_cpu_per_gib_spread=$a_cpu_spread B_mbps=$b B_over_P_reference=$bp B_over_A=$ba B_cpu_per_gib_over_A=$cpu_ratio B_peak_pair_rss_over_A_observation=$rss_ratio"
		if ! /usr/bin/awk -v value="$p_spread" 'BEGIN { exit !(value <= 1.10) }'; then
			if [ "$wan_methodology" = v2-fixed-causal ]; then
				echo "WAN_REFERENCE_DIAGNOSTIC profile=$profile direction=$direction P_spread=$p_spread status=UNSTABLE_NONINVALIDATING"
			else
				failed=true
				drift_failed=true
			fi
		fi
		if ! /usr/bin/awk -v value="$a_spread" 'BEGIN { exit !(value <= 1.10) }'; then
			failed=true
			drift_failed=true
		fi
		if [ "$wan_methodology" = v2-fixed-causal ] &&
			! /usr/bin/awk -v value="$a_cpu_spread" 'BEGIN { exit !(value <= 1.10) }'; then
			failed=true
			drift_failed=true
		fi
		/usr/bin/awk -v value="$bp" 'BEGIN { exit !(value >= 0.90) }' || failed=true
		/usr/bin/awk -v value="$ba" 'BEGIN { exit !(value >= 0.95) }' || failed=true
		/usr/bin/awk -v value="$cpu_ratio" 'BEGIN { exit !(value <= 1.10) }' || failed=true
	done
	a_heap_mean=$(wan_mean "$wan_A0_retained_heap_alloc" "$wan_A1_retained_heap_alloc")
	a_heap_spread=$(wan_spread_ratio "$wan_A0_retained_heap_alloc" "$wan_A1_retained_heap_alloc")
	b_heap_ratio=$(wan_ratio "$wan_B_retained_heap_alloc" "$a_heap_mean")
	echo "WAN_RETAINED_LIVE_GO_HEAP_GATE profile=$profile A0_pair_bytes=$wan_A0_retained_heap_alloc A1_pair_bytes=$wan_A1_retained_heap_alloc A_mean_bytes=$a_heap_mean A_spread=$a_heap_spread B_pair_bytes=$wan_B_retained_heap_alloc B_over_A=$b_heap_ratio"
	if ! /usr/bin/awk -v value="$a_heap_spread" 'BEGIN { exit !(value <= 1.10) }'; then
		failed=true
		drift_failed=true
	fi
	/usr/bin/awk -v value="$b_heap_ratio" 'BEGIN { exit !(value <= 1.10) }' || failed=true
	if [ "$drift_failed" = true ]; then
		wan_gate_reported=true
		echo "WAN_GATE_RESULT profile=$profile INVALID_REFERENCE_DRIFT" >&2
		return 1
	fi
	if [ "$failed" = true ]; then
		wan_gate_reported=true
		echo "WAN_GATE_RESULT profile=$profile FAIL" >&2
		return 1
	fi
	wan_gate_reported=true
	if [ "$wan_methodology" = v2-fixed-causal ]; then
		echo "WAN_GATE_RESULT profile=$profile PASS"
	else
		echo "WAN_GATE_RESULT profile=$profile PASS_NONQUALIFYING_REALISM"
	fi
}

run_wan_bracket() {
	profile=$1
	case $profile in
		metro24|cross136|metro24v2|cross136v2) ;;
		*) echo "WAN profile must be metro24, cross136, metro24v2, or cross136v2" >&2; exit 2 ;;
	esac
	wan_tmp_dir=$(mktemp -d /tmp/ts-l2q-wan.XXXXXX)
	wan_clock_ticks=$(/usr/bin/getconf CLK_TCK)
	case $wan_clock_ticks in
		''|*[!0-9]*) echo "invalid CLK_TCK: $wan_clock_ticks" >&2; exit 1 ;;
	esac
	start_container "$node_a" 172.30.42.2 normal
	start_container "$node_b" 172.30.42.3 normal
	$docker_cmd exec "$node_a" /opt/ts/l2setup -address=192.168.77.1/24
	$docker_cmd exec "$node_b" /opt/ts/l2setup -address=192.168.77.2/24
	start_testcontrol

	wan_container_pid_a=$($docker_cmd inspect -f '{{.State.Pid}}' "$node_a")
	wan_container_pid_b=$($docker_cmd inspect -f '{{.State.Pid}}' "$node_b")
	veth_info=$(host_veth_for_container "$node_a") || exit 1
	set -- $veth_info
	[ "$#" -eq 2 ] || { echo "invalid $node_a host-veth result" >&2; exit 1; }
	wan_if_a=$1
	wan_if_a_index=$2
	veth_info=$(host_veth_for_container "$node_b") || exit 1
	set -- $veth_info
	[ "$#" -eq 2 ] || { echo "invalid $node_b host-veth result" >&2; exit 1; }
	wan_if_b=$1
	wan_if_b_index=$2
	echo "WAN topology: $node_a pid=$wan_container_pid_a receiver_veth=$wan_if_a ifindex=$wan_if_a_index; $node_b pid=$wan_container_pid_b receiver_veth=$wan_if_b ifindex=$wan_if_b_index"
	disable_wan_offloads
	install_wan_qdiscs "$profile"
	# First registration is deliberately unmeasured. P0, like every later row,
	# starts from persisted registration and initializes its path under netem.
	start_wan_daemons BOOTSTRAP normal false
	start_wan_daemons P0 normal false
	verify_wan_direct_path
	if [ "${TS_L2Q_WAN_RSS_DIAG:-}" = true ]; then
		wan_rss_sample_seconds=0.25
		wan_diag_dir=$(mktemp -d /tmp/ts-l2q-wan-rss-diag.XXXXXX)
		/bin/cp "$bin_dir/tailscaled" "$wan_diag_dir/tailscaled"
		echo "WAN_RSS_DIAG_ARTIFACT_DIR=$wan_diag_dir"
		start_wan_daemons A0 normal true
		run_wan_speed A0 forward 192.168.77.1 "$profile"
		run_wan_speed A0 reverse 192.168.77.1 "$profile"
		capture_wan_memory A0
		start_wan_daemons B fast true
		run_wan_speed B forward 192.168.77.1 "$profile"
		run_wan_speed B reverse 192.168.77.1 "$profile"
		capture_wan_memory B
		throughput_ratio=$(wan_ratio "$wan_B_reverse_mbps" "$wan_A0_reverse_mbps")
		rss_ratio=$(wan_ratio "$wan_B_reverse_rss" "$wan_A0_reverse_rss")
		echo "WAN_RSS_DIAG_GATE profile=$profile B_reverse_over_A0_reverse_mbps=$throughput_ratio B_reverse_peak_pair_rss_over_A0_reverse=$rss_ratio"
		if ! /usr/bin/awk -v value="$throughput_ratio" 'BEGIN { exit !(value >= 0.90 && value <= 1.10) }'; then
			echo "WAN_RSS_DIAG_RESULT profile=$profile INVALID_THROUGHPUT_MATCH" >&2
			exit 1
		fi
		if /usr/bin/awk -v value="$rss_ratio" 'BEGIN { exit !(value <= 1.10) }'; then
			echo "WAN_RSS_DIAG_RESULT profile=$profile PEAK_REGRESSION_NOT_REPRODUCED"
		else
			echo "WAN_RSS_DIAG_RESULT profile=$profile PEAK_REGRESSION_REPRODUCED"
		fi
		return
	fi
	if [ "${TS_L2Q_WAN_TRANSITION_ONLY:-}" = true ]; then
		start_wan_daemons A0 normal true
		start_wan_daemons B fast true
		start_wan_daemons A1 normal true
		start_wan_daemons P1 normal false
		echo "WAN_TRANSITION_SMOKE profile=$profile BOOTSTRAP_P0_A0_B_A1_P1=PASS"
		return
	fi

	run_wan_speed P0 forward 100.64.0.1 "$profile"
	run_wan_speed P0 reverse 100.64.0.1 "$profile"

	start_wan_daemons A0 normal true
	run_wan_speed A0 forward 192.168.77.1 "$profile"
	run_wan_speed A0 reverse 192.168.77.1 "$profile"
	measure_wan_retained_heap A0

	start_wan_daemons B fast true
	run_wan_speed B forward 192.168.77.1 "$profile"
	run_wan_speed B reverse 192.168.77.1 "$profile"
	measure_wan_retained_heap B

	start_wan_daemons A1 normal true
	run_wan_speed A1 reverse 192.168.77.1 "$profile"
	run_wan_speed A1 forward 192.168.77.1 "$profile"
	measure_wan_retained_heap A1

	start_wan_daemons P1 normal false
	run_wan_speed P1 reverse 100.64.0.1 "$profile"
	run_wan_speed P1 forward 100.64.0.1 "$profile"

	evaluate_wan_results "$profile"
}

run_speed() {
	label=$1
	host=$2
	tag=$3
	$docker_cmd exec -d "$node_a" /opt/ts/speedtest -s -host "$host:20333"
	sleep 0.2
	cpu_profile_jobs=
	if [ -n "${TS_L2Q_CPU_PROFILE_PREFIX:-}" ]; then
		for node in "$node_a" "$node_b"; do
			$docker_cmd exec "$node" /opt/ts/tailscale --socket=/run/tailscaled.sock \
				debug --cpu-profile=- --profile-seconds=6 \
				>"${TS_L2Q_CPU_PROFILE_PREFIX}-${tag}-${node}.pprof" 2>/dev/null &
			cpu_profile_jobs="$cpu_profile_jobs $!"
		done
		sleep 0.5
	fi
	a0=$(cpu_usage "$node_a")
	b0=$(cpu_usage "$node_b")
	echo "$label"
	$docker_cmd exec "$node_b" /opt/ts/speedtest -host "$host:20333" -t 5s
	a1=$(cpu_usage "$node_a")
	b1=$(cpu_usage "$node_b")
	for job in $cpu_profile_jobs; do
		wait "$job"
	done
	echo "container CPU usec: a=$((a1-a0)) b=$((b1-b0)) total=$((a1-a0+b1-b0))"
	stop_speedtest_server
	sleep 0.2
	echo "tailscaled RSS KiB: a=$(tailscaled_rss_kib "$node_a") b=$(tailscaled_rss_kib "$node_b")"
	$docker_cmd stats --no-stream --format '{{.Name}} memory={{.MemUsage}} pids={{.PIDs}}' "$node_a" "$node_b"
	if [ -n "${TS_L2Q_PROFILE_PREFIX:-}" ]; then
		for node in "$node_a" "$node_b"; do
			$docker_cmd exec "$node" /opt/ts/tailscale --socket=/run/tailscaled.sock \
				debug --mem-profile=- >"${TS_L2Q_PROFILE_PREFIX}-${tag}-${node}.pprof"
		done
	fi
}

case ${1:-all} in
	fast)
		start_pair fast false
		run_speed "accelerated QUIC-appearance direct Tailscale" 100.64.0.1 fast
		;;
	l2)
		start_pair fast true
		run_speed "Layer-2 over accelerated QUIC appearance" 192.168.77.1 l2
		;;
	l2plain)
		start_pair normal true
		run_speed "Layer-2 over normal direct Tailscale" 192.168.77.1 l2plain
		;;
	wan)
		run_wan_bracket "${2:-}"
		;;
	direct)
		start_pair normal false
		run_speed "normal direct Tailscale" 100.64.0.1 normal
		cleanup_nodes

		start_pair fast false
		run_speed "accelerated QUIC-appearance direct Tailscale" 100.64.0.1 fast
		;;
	all)
		start_pair normal false
		run_speed "normal direct Tailscale" 100.64.0.1 normal
		cleanup_nodes

		start_pair fast false
		run_speed "accelerated QUIC-appearance direct Tailscale" 100.64.0.1 fast
		cleanup_nodes

		start_pair fast true
		run_speed "Layer-2 over accelerated QUIC appearance" 192.168.77.1 l2
		;;
	*)
		echo "usage: $0 [all|direct|fast|l2|l2plain|wan {metro24|cross136|metro24v2|cross136v2}]" >&2
		exit 2
		;;
esac
