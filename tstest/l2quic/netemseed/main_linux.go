// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Program netemseed reseeds an existing, exactly identified netem qdisc.
// It is intentionally specific to the l2quic WAN benchmark topology.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

const maxQuietAttempts = 3

type targetFlag []target

func (f *targetFlag) String() string {
	var values []string
	for _, t := range *f {
		values = append(values, fmt.Sprintf("%s=%#x", t.name, t.seed))
	}
	return strings.Join(values, ",")
}

func (f *targetFlag) Set(v string) error {
	name, seedText, ok := strings.Cut(v, "=")
	if !ok || name == "" || seedText == "" {
		return fmt.Errorf("want IFACE=UINT64, got %q", v)
	}
	seed, err := strconv.ParseUint(seedText, 0, 64)
	if err != nil {
		return fmt.Errorf("parse seed in %q: %w", v, err)
	}
	*f = append(*f, target{name: name, seed: seed})
	return nil
}

func main() {
	log.SetFlags(0)
	var targets targetFlag
	attempts := flag.Int("attempts", maxQuietAttempts, "quiet reseed attempts (1-3)")
	flag.Var(&targets, "target", "netem target as IFACE=UINT64; repeat for an atomic batch")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatalf("netemseed: unexpected positional arguments: %q", flag.Args())
	}
	if len(targets) == 0 {
		log.Fatal("netemseed: at least one -target IFACE=UINT64 is required")
	}
	if len(targets) > 2 {
		log.Fatal("netemseed: at most two -target values are permitted")
	}
	if *attempts < 1 || *attempts > maxQuietAttempts {
		log.Fatalf("netemseed: -attempts must be between 1 and %d", maxQuietAttempts)
	}
	if err := resolveTargets(targets); err != nil {
		log.Fatalf("netemseed: %v", err)
	}

	conn, err := netlink.Dial(unix.NETLINK_ROUTE, &netlink.Config{Strict: true})
	if err != nil {
		log.Fatalf("netemseed: dial route netlink: %v", err)
	}
	defer conn.Close()

	results, err := reseedQuiet(conn, targets, *attempts)
	if err != nil {
		log.Fatalf("netemseed: %v", err)
	}
	for _, r := range results {
		oldSeed := "none"
		if r.oldSeed != nil {
			oldSeed = strconv.FormatUint(*r.oldSeed, 10)
		}
		fmt.Printf("NETEMSEED interface=%s ifindex=%d old_seed=%s requested_seed=%d verified_seed=%d bytes=%d packets=%d drops=%d qlen=%d backlog=%d options_sha256=%x attempt=%d\n",
			r.name, r.ifIndex, oldSeed, r.newSeed, r.verifiedSeed,
			r.stats.bytes, r.stats.packets, r.stats.drops, r.stats.qlen,
			r.stats.backlog, r.optionsHash, r.attempt)
	}
}

func resolveTargets(targets []target) error {
	names := make(map[string]bool)
	indices := make(map[int]string)
	for i := range targets {
		t := &targets[i]
		if names[t.name] {
			return fmt.Errorf("duplicate interface %q", t.name)
		}
		names[t.name] = true
		iface, err := net.InterfaceByName(t.name)
		if err != nil {
			return fmt.Errorf("resolve interface %q: %w", t.name, err)
		}
		if previous, ok := indices[iface.Index]; ok {
			return fmt.Errorf("interfaces %q and %q resolve to the same ifindex %d", previous, t.name, iface.Index)
		}
		indices[iface.Index] = t.name
		t.ifIndex = iface.Index
	}
	return nil
}
