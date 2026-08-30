// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package magicsock

import (
	"errors"
	"net"
	"syscall"

	"golang.org/x/net/ipv4"
)

// These methods preserve quic-go's Linux UDP GSO send path even though
// magicsock, rather than quic-go, owns physical reads from the shared socket.
// The receive-side batch is populated from magicsock's demultiplexing queue.

func (p *directQUICPacketConn) SyscallConn() (syscall.RawConn, error) {
	c, ok := p.ruc.currentConn().(interface {
		SyscallConn() (syscall.RawConn, error)
	})
	if !ok {
		return nil, errors.New("UDP socket does not expose SyscallConn")
	}
	return c.SyscallConn()
}

func (p *directQUICPacketConn) SetReadBuffer(bytes int) error {
	c, ok := p.ruc.currentConn().(interface{ SetReadBuffer(int) error })
	if !ok {
		return errors.New("UDP socket does not expose SetReadBuffer")
	}
	return c.SetReadBuffer(bytes)
}

func (p *directQUICPacketConn) ReadMsgUDP(b, _ []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	pkt, err := p.nextPacket()
	if err != nil {
		return 0, 0, 0, nil, err
	}
	n = copy(b, pkt.b)
	p.putPacket(pkt)
	return n, 0, 0, net.UDPAddrFromAddrPort(pkt.addr), nil
}

func (p *directQUICPacketConn) ReadBatch(msgs []ipv4.Message, _ int) (int, error) {
	for i := range msgs {
		var pkt directQUICRawPacket
		var err error
		if i == 0 {
			pkt, err = p.nextPacket()
		} else {
			select {
			case pkt = <-p.inbound:
			default:
				return i, nil
			}
		}
		if err != nil {
			return i, err
		}
		msgs[i].N = copy(msgs[i].Buffers[0], pkt.b)
		msgs[i].NN = 0
		msgs[i].Flags = 0
		msgs[i].Addr = net.UDPAddrFromAddrPort(pkt.addr)
		p.putPacket(pkt)
	}
	return len(msgs), nil
}

func (p *directQUICPacketConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error) {
	c, ok := p.ruc.currentConn().(interface {
		WriteMsgUDP([]byte, []byte, *net.UDPAddr) (int, int, error)
	})
	if !ok {
		return 0, 0, errors.New("UDP socket does not expose WriteMsgUDP")
	}
	return c.WriteMsgUDP(b, oob, addr)
}
