// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Program l2setup creates the small, isolated Ethernet segment used by the
// two-container Layer-2 benchmark. It avoids installing iproute2 in the test
// containers.
package main

import (
	"flag"
	"log"

	"github.com/tailscale/netlink"
)

var (
	bridgeName = flag.String("bridge", "br-l2", "bridge interface name")
	appName    = flag.String("app", "app-l2", "application-side veth name")
	lanName    = flag.String("lan", "lan-l2", "bridge-side veth name")
	address    = flag.String("address", "", "application-side CIDR address")
	mtu        = flag.Int("mtu", 1230, "Layer-2 application MTU")
)

func main() {
	flag.Parse()
	if *address == "" {
		log.Fatal("-address is required")
	}

	bridge := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: *bridgeName}}
	if err := netlink.LinkAdd(bridge); err != nil {
		log.Fatalf("create bridge: %v", err)
	}
	if err := netlink.LinkSetUp(bridge); err != nil {
		log.Fatalf("bring bridge up: %v", err)
	}
	if err := netlink.LinkSetMTU(bridge, *mtu); err != nil {
		log.Fatalf("set bridge MTU: %v", err)
	}

	app := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: *appName},
		PeerName:  *lanName,
	}
	if err := netlink.LinkAdd(app); err != nil {
		log.Fatalf("create veth pair: %v", err)
	}
	appLink, err := netlink.LinkByName(*appName)
	if err != nil {
		log.Fatal(err)
	}
	lanLink, err := netlink.LinkByName(*lanName)
	if err != nil {
		log.Fatal(err)
	}
	if err := netlink.LinkSetMaster(lanLink, bridge); err != nil {
		log.Fatalf("attach veth to bridge: %v", err)
	}
	if err := netlink.LinkSetMTU(appLink, *mtu); err != nil {
		log.Fatalf("set application MTU: %v", err)
	}
	if err := netlink.LinkSetMTU(lanLink, *mtu); err != nil {
		log.Fatalf("set bridge-side MTU: %v", err)
	}
	addr, err := netlink.ParseAddr(*address)
	if err != nil {
		log.Fatalf("parse address: %v", err)
	}
	if err := netlink.AddrAdd(appLink, addr); err != nil {
		log.Fatalf("assign address: %v", err)
	}
	if err := netlink.LinkSetUp(lanLink); err != nil {
		log.Fatal(err)
	}
	if err := netlink.LinkSetUp(appLink); err != nil {
		log.Fatal(err)
	}
}
