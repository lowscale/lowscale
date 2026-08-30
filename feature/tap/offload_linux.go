// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package tap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"syscall"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
)

const (
	tapVirtioNetHeaderLen = 10
	maximumTAPFrameSize   = (1 << 16) - 1 + ethernetFrameSize
)

const (
	virtioNetHdrNeedsChecksum = 1
	virtioNetHdrGSONone       = 0
	virtioNetHdrGSOTCPv4      = 1
)

type tapVirtioNetHeader struct {
	flags      uint8
	gsoType    uint8
	hdrLen     uint16
	gsoSize    uint16
	csumStart  uint16
	csumOffset uint16
}

func decodeTapVirtioNetHeader(b []byte) (tapVirtioNetHeader, error) {
	if len(b) < tapVirtioNetHeaderLen {
		return tapVirtioNetHeader{}, io.ErrUnexpectedEOF
	}
	return tapVirtioNetHeader{
		flags:      b[0],
		gsoType:    b[1],
		hdrLen:     binary.NativeEndian.Uint16(b[2:4]),
		gsoSize:    binary.NativeEndian.Uint16(b[4:6]),
		csumStart:  binary.NativeEndian.Uint16(b[6:8]),
		csumOffset: binary.NativeEndian.Uint16(b[8:10]),
	}, nil
}

func (h tapVirtioNetHeader) encode(b []byte) error {
	if len(b) < tapVirtioNetHeaderLen {
		return io.ErrShortBuffer
	}
	b[0], b[1] = h.flags, h.gsoType
	binary.NativeEndian.PutUint16(b[2:4], h.hdrLen)
	binary.NativeEndian.PutUint16(b[4:6], h.gsoSize)
	binary.NativeEndian.PutUint16(b[6:8], h.csumStart)
	binary.NativeEndian.PutUint16(b[8:10], h.csumOffset)
	return nil
}

func ethernetNetworkOffset(frame []byte) (offset int, etherType uint16, ok bool) {
	if len(frame) < ethernetFrameSize {
		return 0, 0, false
	}
	offset = ethernetFrameSize
	etherType = binary.BigEndian.Uint16(frame[12:14])
	for etherType == 0x8100 || etherType == 0x88a8 || etherType == 0x9100 {
		if len(frame) < offset+4 {
			return 0, 0, false
		}
		etherType = binary.BigEndian.Uint16(frame[offset+2 : offset+4])
		offset += 4
	}
	return offset, etherType, true
}

func (t *tapDevice) readEthernetOffload(buffs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.file.Read(t.readBuffer)
	if err != nil {
		return 0, err
	}
	hdr, err := decodeTapVirtioNetHeader(t.readBuffer[:n])
	if err != nil {
		return 0, err
	}
	frame := t.readBuffer[tapVirtioNetHeaderLen:n]
	l3Offset, _, ok := ethernetNetworkOffset(frame)
	if !ok {
		return 0, errors.New("short Ethernet frame from TAP")
	}
	if hdr.gsoType == virtioNetHdrGSONone && hdr.flags&virtioNetHdrNeedsChecksum == 0 {
		if len(frame) > len(buffs[0][offset:]) {
			return 0, io.ErrShortBuffer
		}
		sizes[0] = copy(buffs[0][offset:], frame)
		return 1, nil
	}
	if int(hdr.csumStart) < l3Offset {
		return 0, errors.New("invalid TAP virtio header offsets")
	}
	var gsoType tun.GSOType
	switch hdr.gsoType {
	case virtioNetHdrGSONone:
		gsoType = tun.GSONone
	case virtioNetHdrGSOTCPv4:
		gsoType = tun.GSOTCPv4
	case unix.VIRTIO_NET_HDR_GSO_TCPV6:
		gsoType = tun.GSOTCPv6
	case unix.VIRTIO_NET_HDR_GSO_UDP_L4:
		gsoType = tun.GSOUDPL4
	default:
		return 0, errors.New("unsupported TAP virtio GSO type")
	}
	adjustedHeaderLen := uint16(0)
	if hdr.gsoType != virtioNetHdrGSONone {
		// As with wireguard-go's TUN path, do not trust hdr_len on a
		// forwarded packet. Linux can set it to the whole first segment.
		switch hdr.gsoType {
		case unix.VIRTIO_NET_HDR_GSO_UDP_L4:
			hdr.hdrLen = hdr.csumStart + 8
		default:
			tcpOffset := int(hdr.csumStart)
			if len(frame) <= tcpOffset+12 {
				return 0, errors.New("short TCP header in TAP GSO frame")
			}
			tcpLen := uint16(frame[tcpOffset+12]>>4) * 4
			if tcpLen < 20 || tcpLen > 60 {
				return 0, errors.New("invalid TCP header length in TAP GSO frame")
			}
			hdr.hdrLen = hdr.csumStart + tcpLen
		}
		if int(hdr.hdrLen) > len(frame) {
			return 0, errors.New("TAP GSO header exceeds frame")
		}
		adjustedHeaderLen = hdr.hdrLen - uint16(l3Offset)
	}
	options := tun.GSOOptions{
		GSOType:    gsoType,
		HdrLen:     adjustedHeaderLen,
		GSOSize:    hdr.gsoSize,
		CsumStart:  hdr.csumStart - uint16(l3Offset),
		CsumOffset: hdr.csumOffset,
		NeedsCsum:  hdr.flags&virtioNetHdrNeedsChecksum != 0,
	}
	count, err := tun.GSOSplit(frame[l3Offset:], options, buffs, sizes, offset+l3Offset)
	if err != nil {
		return count, err
	}
	for i := range count {
		copy(buffs[i][offset:offset+l3Offset], frame[:l3Offset])
		sizes[i] += l3Offset
	}
	return count, nil
}

func (t *tapDevice) writeEthernetUnlocked(frame []byte) (int, error) {
	if !t.vnetHdr {
		n, err := t.file.Write(frame)
		if err == nil && n != len(frame) {
			err = io.ErrShortWrite
		}
		return n, err
	}
	var hdr [tapVirtioNetHeaderLen]byte
	parts := [...][]byte{hdr[:], frame}
	if err := t.writeVector(parts[:]); err != nil {
		return 0, err
	}
	return len(frame), nil
}

func (t *tapDevice) writeVector(parts [][]byte) error {
	want := 0
	for _, part := range parts {
		want += len(part)
	}
	var written int
	var writeErr error
	err := t.rawConn.Write(func(fd uintptr) bool {
		for {
			written, writeErr = unix.Writev(int(fd), parts)
			if errors.Is(writeErr, syscall.EINTR) {
				continue
			}
			return !errors.Is(writeErr, syscall.EAGAIN)
		}
	})
	if writeErr == nil && written != want {
		writeErr = io.ErrShortWrite
	}
	return errors.Join(err, writeErr)
}

type tapTCP4Segment struct {
	frame              []byte
	l3Offset, ipLen    int
	tcpLen, payloadLen int
	seq                uint32
	psh                bool
}

func parseTAPTCP4Segment(frame []byte) (tapTCP4Segment, bool) {
	l3Offset, etherType, ok := ethernetNetworkOffset(frame)
	if !ok || etherType != 0x0800 || len(frame) < l3Offset+40 {
		return tapTCP4Segment{}, false
	}
	ip := frame[l3Offset:]
	if ip[0]>>4 != 4 {
		return tapTCP4Segment{}, false
	}
	ipLen := int(ip[0]&0x0f) * 4
	if ipLen < 20 || len(ip) < ipLen+20 || int(binary.BigEndian.Uint16(ip[2:4])) != len(ip) || ip[9] != unix.IPPROTO_TCP {
		return tapTCP4Segment{}, false
	}
	if binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 {
		return tapTCP4Segment{}, false
	}
	tcp := ip[ipLen:]
	tcpLen := int(tcp[12]>>4) * 4
	if tcpLen < 20 || len(tcp) < tcpLen {
		return tapTCP4Segment{}, false
	}
	flags := tcp[13]
	if flags != 0x10 && flags != 0x18 {
		return tapTCP4Segment{}, false
	}
	payloadLen := len(tcp) - tcpLen
	if payloadLen == 0 {
		return tapTCP4Segment{}, false
	}
	if ^tun.Checksum(ip[:ipLen], 0) != 0 {
		return tapTCP4Segment{}, false
	}
	pseudo := tun.PseudoHeaderChecksum(unix.IPPROTO_TCP, ip[12:16], ip[16:20], uint16(len(tcp)))
	if ^tun.Checksum(tcp, pseudo) != 0 {
		return tapTCP4Segment{}, false
	}
	return tapTCP4Segment{
		frame: frame, l3Offset: l3Offset, ipLen: ipLen, tcpLen: tcpLen,
		payloadLen: payloadLen, seq: binary.BigEndian.Uint32(tcp[4:8]), psh: flags&0x08 != 0,
	}, true
}

func tapTCP4SegmentsMatch(head, next tapTCP4Segment, payloadTotal int) bool {
	if head.l3Offset != next.l3Offset || head.ipLen != next.ipLen || head.tcpLen != next.tcpLen ||
		next.payloadLen > head.payloadLen || payloadTotal%head.payloadLen != 0 || head.psh {
		return false
	}
	if head.ipLen+head.tcpLen+payloadTotal+next.payloadLen > 1<<16-1 {
		return false
	}
	a, b := head.frame, next.frame
	if !bytes.Equal(a[:head.l3Offset], b[:next.l3Offset]) {
		return false
	}
	aIP, bIP := a[head.l3Offset:], b[next.l3Offset:]
	if aIP[1] != bIP[1] || aIP[6]&0xe0 != bIP[6]&0xe0 || aIP[8] != bIP[8] ||
		!bytes.Equal(aIP[12:20], bIP[12:20]) {
		return false
	}
	aTCP, bTCP := aIP[head.ipLen:], bIP[next.ipLen:]
	if !bytes.Equal(aTCP[:4], bTCP[:4]) || !bytes.Equal(aTCP[8:12], bTCP[8:12]) ||
		aTCP[12] != bTCP[12] || !bytes.Equal(aTCP[14:16], bTCP[14:16]) ||
		!bytes.Equal(aTCP[18:head.tcpLen], bTCP[18:next.tcpLen]) {
		return false
	}
	return next.seq == head.seq+uint32(payloadTotal)
}

// coalesceTAPTCP4 copies the largest ordered TCPv4 prefix of frames into a
// single virtio GSO frame. It returns nil unless at least two frames combine.
func (t *tapDevice) coalesceTAPTCP4(frames [][]byte) (bufp *[]byte, consumed int) {
	if !t.tcpGRO || len(frames) < 2 {
		return nil, 0
	}
	head, ok := parseTAPTCP4Segment(frames[0])
	if !ok {
		return nil, 0
	}
	var segments [conn.IdealBatchSize]tapTCP4Segment
	segments[0] = head
	payloadTotal := head.payloadLen
	last := head
	for consumed = 1; consumed < len(frames) && consumed < len(segments); consumed++ {
		next, ok := parseTAPTCP4Segment(frames[consumed])
		if !ok || !tapTCP4SegmentsMatch(head, next, payloadTotal) {
			break
		}
		segments[consumed] = next
		payloadTotal += next.payloadLen
		last = next
		if next.psh || next.payloadLen < head.payloadLen {
			consumed++
			break
		}
	}
	if consumed < 2 {
		return nil, 0
	}
	bufp = t.groBufferPool.Get().(*[]byte)
	buf := *bufp
	headLen := head.l3Offset + head.ipLen + head.tcpLen
	total := tapVirtioNetHeaderLen + headLen + payloadTotal
	if cap(buf) < total {
		buf = make([]byte, total)
	} else {
		buf = buf[:total]
	}
	frameAt := tapVirtioNetHeaderLen
	copy(buf[frameAt:frameAt+headLen], head.frame[:headLen])
	payloadAt := frameAt + headLen
	for _, seg := range segments[:consumed] {
		start := seg.l3Offset + seg.ipLen + seg.tcpLen
		payloadAt += copy(buf[payloadAt:], seg.frame[start:])
	}
	frame := buf[frameAt:]
	ip := frame[head.l3Offset:]
	tcp := ip[head.ipLen:]
	binary.BigEndian.PutUint16(ip[2:4], uint16(head.ipLen+head.tcpLen+payloadTotal))
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:12], ^tun.Checksum(ip[:head.ipLen], 0))
	tcp[13] = (tcp[13] &^ 0x08) | (last.frame[last.l3Offset+last.ipLen+13] & 0x08)
	pseudo := tun.PseudoHeaderChecksum(unix.IPPROTO_TCP, ip[12:16], ip[16:20], uint16(head.tcpLen+payloadTotal))
	binary.BigEndian.PutUint16(tcp[16:18], tun.Checksum(nil, pseudo))
	hdr := tapVirtioNetHeader{
		flags:      virtioNetHdrNeedsChecksum,
		gsoType:    virtioNetHdrGSOTCPv4,
		hdrLen:     uint16(head.l3Offset + head.ipLen + head.tcpLen),
		gsoSize:    uint16(head.payloadLen),
		csumStart:  uint16(head.l3Offset + head.ipLen),
		csumOffset: 16,
	}
	_ = hdr.encode(buf[:tapVirtioNetHeaderLen])
	*bufp = buf
	return bufp, consumed
}

func (t *tapDevice) writeEthernetBatchUnlocked(frames [][]byte) (int, error) {
	var errs error
	wrote := 0
	for len(frames) != 0 {
		if bufp, consumed := t.coalesceTAPTCP4(frames); consumed != 0 {
			buf := *bufp
			_, err := t.file.Write(buf)
			*bufp = buf[:0]
			t.groBufferPool.Put(bufp)
			if err != nil {
				errs = errors.Join(errs, err)
			} else {
				wrote += consumed
			}
			frames = frames[consumed:]
			continue
		}
		if _, err := t.writeEthernetUnlocked(frames[0]); err != nil {
			errs = errors.Join(errs, err)
		} else {
			wrote++
		}
		frames = frames[1:]
	}
	return wrote, errs
}
