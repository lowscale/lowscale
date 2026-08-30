// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build js

package magicsock

import (
	"net/netip"

	"github.com/tailscale/wireguard-go/conn"
	"tailscale.com/disco"
	"tailscale.com/types/key"
)

type directQUIC struct{}
type directQUICFamily struct{}
type directQUICFastDiscoReservation struct{}

func (directQUICFastDiscoReservation) headerLen() int         { return 0 }
func (directQUICFastDiscoReservation) wrap(pkt []byte) []byte { return pkt }

func (c *Conn) initDirectQUIC() error                  { return nil }
func (*directQUIC) receiveWireGuard() conn.ReceiveFunc { return nil }
func (*directQUIC) sendBatch(netip.AddrPort, key.NodePublic, [][]byte, int) (bool, bool, error) {
	return false, false, nil
}
func (*directQUIC) handlePacket(*RebindingUDPConn, []byte, netip.AddrPort) bool { return false }
func (*directQUIC) unwrapFastPacket([]byte, netip.AddrPort) (int, bool)         { return 0, false }
func (*directQUIC) decorateDiscoMessage(key.NodePublic, disco.Message)          {}
func (*directQUIC) handleDiscoMessage(key.NodePublic, disco.Message) bool       { return false }
func (*directQUIC) sendFastConfirmation(key.NodePublic)                         {}
func (*directQUIC) reserveFastDisco(key.NodePublic) (directQUICFastDiscoReservation, bool, bool) {
	return directQUICFastDiscoReservation{}, false, false
}
func (*directQUIC) deferDirectDisco(key.NodePublic) bool { return false }
func (*directQUIC) resetFastPeer(key.NodePublic)         {}
func (*directQUIC) setPrivateKey(key.NodePrivate)        {}
func (*directQUIC) openBind()                            {}
func (*directQUIC) closeBind()                           {}
func (*directQUIC) close()                               {}
