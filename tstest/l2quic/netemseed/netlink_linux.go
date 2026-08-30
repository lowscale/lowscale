// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nlenc"
	"golang.org/x/sys/unix"
)

const (
	tcmsgLen = 20

	netlinkOperationTimeout = 3 * time.Second

	// tc(8) parses the major portions of handles as hexadecimal.
	wantedHandle = uint32(0x00200000) // 20:
	wantedParent = uint32(0x00010002) // 1:2

	tcaKind    = 1
	tcaOptions = 2
	tcaStats2  = 7

	tcaStatsBasic = 1
	tcaStatsQueue = 3
	tcaStatsPkt64 = 8

	tcaNetemPRNGSeed = 14
	tcNetemQoptLen   = 24

	nlaTypeMask = 0x3fff
)

type target struct {
	name    string
	ifIndex int
	seed    uint64
}

type tcmsg struct {
	family  uint8
	ifIndex int32
	handle  uint32
	parent  uint32
	info    uint32
}

func (m tcmsg) marshal() []byte {
	b := make([]byte, tcmsgLen)
	b[0] = m.family
	nlenc.PutUint32(b[4:8], uint32(m.ifIndex))
	nlenc.PutUint32(b[8:12], m.handle)
	nlenc.PutUint32(b[12:16], m.parent)
	nlenc.PutUint32(b[16:20], m.info)
	return b
}

func unmarshalTCMsg(b []byte) (tcmsg, error) {
	if len(b) < tcmsgLen {
		return tcmsg{}, fmt.Errorf("short tcmsg: got %d bytes, want at least %d", len(b), tcmsgLen)
	}
	return tcmsg{
		family:  b[0],
		ifIndex: int32(nlenc.Uint32(b[4:8])),
		handle:  nlenc.Uint32(b[8:12]),
		parent:  nlenc.Uint32(b[12:16]),
		info:    nlenc.Uint32(b[16:20]),
	}, nil
}

type qdiscStats struct {
	bytes      uint64
	packets    uint64
	qlen       uint32
	backlog    uint32
	drops      uint32
	requeues   uint32
	overlimits uint32
}

func (s qdiscStats) empty() bool {
	return s.qlen == 0 && s.backlog == 0
}

type optionAttr struct {
	typeID uint16
	data   []byte
}

type parsedOptions struct {
	prefix []byte
	attrs  []optionAttr
	seed   *uint64
}

func parseOptions(b []byte) (parsedOptions, error) {
	if len(b) < tcNetemQoptLen {
		return parsedOptions{}, fmt.Errorf("short netem options: got %d bytes, want at least %d", len(b), tcNetemQoptLen)
	}
	opts := parsedOptions{prefix: bytes.Clone(b[:tcNetemQoptLen])}
	for offset := tcNetemQoptLen; offset < len(b); {
		if len(b)-offset < 4 {
			return parsedOptions{}, fmt.Errorf("truncated netem attribute header at byte %d", offset)
		}
		length := int(nlenc.Uint16(b[offset : offset+2]))
		if length < 4 || length > len(b)-offset {
			return parsedOptions{}, fmt.Errorf("invalid netem attribute length %d at byte %d", length, offset)
		}
		typeID := nlenc.Uint16(b[offset+2 : offset+4])
		data := bytes.Clone(b[offset+4 : offset+length])
		if typeID&nlaTypeMask == tcaNetemPRNGSeed {
			if typeID != tcaNetemPRNGSeed {
				return parsedOptions{}, fmt.Errorf("PRNG seed attribute has unexpected flags %#x", typeID&^nlaTypeMask)
			}
			if opts.seed != nil {
				return parsedOptions{}, errors.New("duplicate PRNG seed attribute")
			}
			if len(data) != 8 {
				return parsedOptions{}, fmt.Errorf("PRNG seed payload is %d bytes, want 8", len(data))
			}
			seed := nlenc.Uint64(data)
			opts.seed = &seed
		}
		opts.attrs = append(opts.attrs, optionAttr{typeID: typeID, data: data})
		aligned := (length + 3) &^ 3
		if aligned > len(b)-offset {
			return parsedOptions{}, fmt.Errorf("truncated padding for netem attribute at byte %d", offset)
		}
		offset += aligned
	}
	return opts, nil
}

func mutateSeed(options []byte, seed uint64) ([]byte, parsedOptions, error) {
	parsed, err := parseOptions(options)
	if err != nil {
		return nil, parsedOptions{}, err
	}
	mutated := bytes.Clone(options)
	found := false
	for offset := tcNetemQoptLen; offset < len(mutated); {
		length := int(nlenc.Uint16(mutated[offset : offset+2]))
		typeID := nlenc.Uint16(mutated[offset+2 : offset+4])
		if typeID == tcaNetemPRNGSeed {
			nlenc.PutUint64(mutated[offset+4:offset+12], seed)
			found = true
			break
		}
		offset += (length + 3) &^ 3
	}
	if !found {
		attr, err := netlink.MarshalAttributes([]netlink.Attribute{{
			Type: tcaNetemPRNGSeed,
			Data: nlenc.Uint64Bytes(seed),
		}})
		if err != nil {
			return nil, parsedOptions{}, fmt.Errorf("marshal PRNG seed attribute: %w", err)
		}
		mutated = append(mutated, attr...)
	}
	return mutated, parsed, nil
}

func sameOptionsExceptSeed(a, b parsedOptions) bool {
	if !bytes.Equal(a.prefix, b.prefix) {
		return false
	}
	filter := func(attrs []optionAttr) []optionAttr {
		out := make([]optionAttr, 0, len(attrs))
		for _, attr := range attrs {
			if attr.typeID&nlaTypeMask != tcaNetemPRNGSeed {
				out = append(out, attr)
			}
		}
		return out
	}
	aa, bb := filter(a.attrs), filter(b.attrs)
	if len(aa) != len(bb) {
		return false
	}
	for i := range aa {
		if aa[i].typeID != bb[i].typeID || !bytes.Equal(aa[i].data, bb[i].data) {
			return false
		}
	}
	return true
}

func optionsHash(options parsedOptions) [sha256.Size]byte {
	buf := bytes.Clone(options.prefix)
	for _, attr := range options.attrs {
		if attr.typeID&nlaTypeMask == tcaNetemPRNGSeed {
			continue
		}
		header := make([]byte, 4)
		nlenc.PutUint16(header[0:2], attr.typeID)
		nlenc.PutUint16(header[2:4], uint16(len(attr.data)))
		buf = append(buf, header...)
		buf = append(buf, attr.data...)
	}
	return sha256.Sum256(buf)
}

type qdiscSnapshot struct {
	tc      tcmsg
	kind    string
	options []byte
	parsed  parsedOptions
	stats   qdiscStats
}

func parseStats2(b []byte) (qdiscStats, error) {
	attrs, err := netlink.UnmarshalAttributes(b)
	if err != nil {
		return qdiscStats{}, fmt.Errorf("decode TCA_STATS2: %w", err)
	}
	var (
		stats                qdiscStats
		haveBasic, haveQueue bool
		havePackets64        bool
		basicPackets         uint32
	)
	for _, attr := range attrs {
		switch attr.Type & nlaTypeMask {
		case tcaStatsBasic:
			if haveBasic {
				return qdiscStats{}, errors.New("duplicate TCA_STATS_BASIC")
			}
			haveBasic = true
			if len(attr.Data) != 12 && len(attr.Data) != 16 {
				return qdiscStats{}, fmt.Errorf("TCA_STATS_BASIC is %d bytes, want 12 or 16", len(attr.Data))
			}
			stats.bytes = nlenc.Uint64(attr.Data[0:8])
			basicPackets = nlenc.Uint32(attr.Data[8:12])
		case tcaStatsQueue:
			if haveQueue {
				return qdiscStats{}, errors.New("duplicate TCA_STATS_QUEUE")
			}
			haveQueue = true
			if len(attr.Data) != 20 {
				return qdiscStats{}, fmt.Errorf("TCA_STATS_QUEUE is %d bytes, want 20", len(attr.Data))
			}
			stats.qlen = nlenc.Uint32(attr.Data[0:4])
			stats.backlog = nlenc.Uint32(attr.Data[4:8])
			stats.drops = nlenc.Uint32(attr.Data[8:12])
			stats.requeues = nlenc.Uint32(attr.Data[12:16])
			stats.overlimits = nlenc.Uint32(attr.Data[16:20])
		case tcaStatsPkt64:
			if havePackets64 {
				return qdiscStats{}, errors.New("duplicate TCA_STATS_PKT64")
			}
			havePackets64 = true
			if len(attr.Data) != 8 {
				return qdiscStats{}, fmt.Errorf("TCA_STATS_PKT64 is %d bytes, want 8", len(attr.Data))
			}
			stats.packets = nlenc.Uint64(attr.Data)
		}
	}
	if !haveBasic || !haveQueue {
		return qdiscStats{}, fmt.Errorf("incomplete TCA_STATS2: basic=%t queue=%t", haveBasic, haveQueue)
	}
	if !havePackets64 {
		stats.packets = uint64(basicPackets)
	}
	return stats, nil
}

func parseQdiscMessage(msg netlink.Message, want target) (*qdiscSnapshot, bool, error) {
	if msg.Header.Type != unix.RTM_NEWQDISC {
		return nil, false, fmt.Errorf("unexpected qdisc dump message type %d", msg.Header.Type)
	}
	if msg.Header.Flags&netlink.DumpInterrupted != 0 {
		return nil, false, errors.New("qdisc dump was interrupted")
	}
	tc, err := unmarshalTCMsg(msg.Data)
	if err != nil {
		return nil, false, err
	}
	if int(tc.ifIndex) != want.ifIndex || tc.handle != wantedHandle || tc.parent != wantedParent {
		return nil, false, nil
	}
	attrs, err := netlink.UnmarshalAttributes(msg.Data[tcmsgLen:])
	if err != nil {
		return nil, true, fmt.Errorf("decode qdisc attributes: %w", err)
	}
	var (
		kind, options, stats2             []byte
		haveKind, haveOptions, haveStats2 bool
	)
	for _, attr := range attrs {
		switch attr.Type & nlaTypeMask {
		case tcaKind:
			if haveKind {
				return nil, true, errors.New("duplicate TCA_KIND")
			}
			haveKind, kind = true, attr.Data
		case tcaOptions:
			if haveOptions {
				return nil, true, errors.New("duplicate TCA_OPTIONS")
			}
			haveOptions, options = true, attr.Data
		case tcaStats2:
			if haveStats2 {
				return nil, true, errors.New("duplicate TCA_STATS2")
			}
			haveStats2, stats2 = true, attr.Data
		}
	}
	if !haveKind || !bytes.Equal(kind, []byte("netem\x00")) {
		return nil, true, fmt.Errorf("matched qdisc kind is %q, want netem", bytes.TrimSuffix(kind, []byte{0}))
	}
	if !haveOptions || !haveStats2 {
		return nil, true, fmt.Errorf("matched netem is missing attributes: options=%t stats2=%t", haveOptions, haveStats2)
	}
	parsed, err := parseOptions(options)
	if err != nil {
		return nil, true, err
	}
	stats, err := parseStats2(stats2)
	if err != nil {
		return nil, true, err
	}
	return &qdiscSnapshot{
		tc:      tc,
		kind:    "netem",
		options: bytes.Clone(options),
		parsed:  parsed,
		stats:   stats,
	}, true, nil
}

type routeConn interface {
	Execute(netlink.Message) ([]netlink.Message, error)
	SendMessages([]netlink.Message) ([]netlink.Message, error)
	Receive() ([]netlink.Message, error)
	SetDeadline(time.Time) error
}

func dumpQdiscs(conn routeConn, targets []target) ([]qdiscSnapshot, error) {
	if len(targets) == 0 {
		return nil, errors.New("no qdisc targets")
	}
	targetByIndex := make(map[int]int, len(targets))
	for i, target := range targets {
		if _, duplicate := targetByIndex[target.ifIndex]; duplicate {
			return nil, fmt.Errorf("duplicate target ifindex %d", target.ifIndex)
		}
		targetByIndex[target.ifIndex] = i
	}
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{{
		Type: tcaKind,
		Data: []byte("netem\x00"),
	}})
	if err != nil {
		return nil, fmt.Errorf("marshal qdisc get attributes: %w", err)
	}
	req := netlink.Message{
		Header: netlink.Header{
			Type:  unix.RTM_GETQDISC,
			Flags: netlink.Request | netlink.Dump,
		},
		Data: append(tcmsg{
			family: unix.AF_UNSPEC,
			handle: wantedHandle,
			parent: wantedParent,
		}.marshal(), attrs...),
	}
	msgs, err := executeWithDeadline(conn, req)
	if err != nil {
		return nil, fmt.Errorf("dump qdiscs: %w", err)
	}
	snapshots := make([]qdiscSnapshot, len(targets))
	found := make([]bool, len(targets))
	for _, msg := range msgs {
		if msg.Header.Type != unix.RTM_NEWQDISC {
			return nil, fmt.Errorf("unexpected qdisc dump message type %d", msg.Header.Type)
		}
		if msg.Header.Flags&netlink.DumpInterrupted != 0 {
			return nil, errors.New("qdisc dump was interrupted")
		}
		tc, err := unmarshalTCMsg(msg.Data)
		if err != nil {
			return nil, fmt.Errorf("parse qdisc dump identity: %w", err)
		}
		if tc.handle != wantedHandle || tc.parent != wantedParent {
			continue
		}
		i, targeted := targetByIndex[int(tc.ifIndex)]
		if !targeted {
			continue
		}
		q, matched, err := parseQdiscMessage(msg, targets[i])
		if err != nil {
			return nil, fmt.Errorf("parse qdisc dump for %s: %w", targets[i].name, err)
		}
		if !matched {
			return nil, fmt.Errorf("internal qdisc identity mismatch for %s", targets[i].name)
		}
		if found[i] {
			return nil, fmt.Errorf("found duplicate qdiscs for %s ifindex=%d handle=20: parent=1:2 kind=netem", targets[i].name, targets[i].ifIndex)
		}
		snapshots[i] = *q
		found[i] = true
	}
	for i, ok := range found {
		if !ok {
			return nil, fmt.Errorf("found 0 qdiscs for %s ifindex=%d handle=20: parent=1:2 kind=netem; want exactly 1", targets[i].name, targets[i].ifIndex)
		}
	}
	return snapshots, nil
}

func getQdisc(conn routeConn, want target) (qdiscSnapshot, error) {
	snapshots, err := dumpQdiscs(conn, []target{want})
	if err != nil {
		return qdiscSnapshot{}, err
	}
	return snapshots[0], nil
}

func executeWithDeadline(conn routeConn, req netlink.Message) (msgs []netlink.Message, retErr error) {
	if err := conn.SetDeadline(time.Now().Add(netlinkOperationTimeout)); err != nil {
		return nil, fmt.Errorf("set netlink operation deadline: %w", err)
	}
	defer func() {
		if err := conn.SetDeadline(time.Time{}); err != nil && retErr == nil {
			msgs = nil
			retErr = fmt.Errorf("clear netlink operation deadline: %w", err)
		}
	}()
	return conn.Execute(req)
}

func snapshotAll(conn routeConn, targets []target) ([]qdiscSnapshot, error) {
	for _, target := range targets {
		iface, err := net.InterfaceByIndex(target.ifIndex)
		if err != nil {
			return nil, fmt.Errorf("recheck interface %s ifindex=%d: %w", target.name, target.ifIndex, err)
		}
		if iface.Name != target.name {
			return nil, fmt.Errorf("ifindex %d changed identity from %q to %q", target.ifIndex, target.name, iface.Name)
		}
	}
	return dumpQdiscs(conn, targets)
}

func changeRequest(snapshot qdiscSnapshot, seed uint64) (netlink.Message, error) {
	options, _, err := mutateSeed(snapshot.options, seed)
	if err != nil {
		return netlink.Message{}, err
	}
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: tcaKind, Data: []byte("netem\x00")},
		{Type: tcaOptions, Data: options},
	})
	if err != nil {
		return netlink.Message{}, fmt.Errorf("marshal qdisc change attributes: %w", err)
	}
	return netlink.Message{
		Header: netlink.Header{
			Type:  unix.RTM_NEWQDISC,
			Flags: netlink.Request | netlink.Acknowledge,
		},
		Data: append(tcmsg{
			family:  unix.AF_UNSPEC,
			ifIndex: snapshot.tc.ifIndex,
			handle:  snapshot.tc.handle,
			parent:  snapshot.tc.parent,
		}.marshal(), attrs...),
	}, nil
}

func sendChanges(conn routeConn, requests []netlink.Message) (retErr error) {
	if err := conn.SetDeadline(time.Now().Add(netlinkOperationTimeout)); err != nil {
		return fmt.Errorf("set netlink operation deadline: %w", err)
	}
	defer func() {
		if err := conn.SetDeadline(time.Time{}); err != nil && retErr == nil {
			retErr = fmt.Errorf("clear netlink operation deadline: %w", err)
		}
	}()
	sent, err := conn.SendMessages(requests)
	if err != nil {
		return fmt.Errorf("send qdisc changes: %w", err)
	}
	if len(sent) != len(requests) {
		return fmt.Errorf("sent request count %d, want %d", len(sent), len(requests))
	}
	want := make(map[uint32]netlink.Message, len(sent))
	for _, req := range sent {
		if _, dup := want[req.Header.Sequence]; dup {
			return fmt.Errorf("duplicate request sequence %d", req.Header.Sequence)
		}
		want[req.Header.Sequence] = req
	}
	seen := make(map[uint32]bool, len(sent))
	for len(seen) < len(want) {
		msgs, err := conn.Receive()
		if err != nil {
			return fmt.Errorf("receive qdisc change ACK: %w", err)
		}
		if len(msgs) == 0 {
			return errors.New("received no qdisc change ACK")
		}
		for _, msg := range msgs {
			req, ok := want[msg.Header.Sequence]
			if !ok {
				return fmt.Errorf("ACK has unexpected sequence %d", msg.Header.Sequence)
			}
			if seen[msg.Header.Sequence] {
				return fmt.Errorf("duplicate ACK for sequence %d", msg.Header.Sequence)
			}
			if err := netlink.Validate(req, []netlink.Message{msg}); err != nil {
				return fmt.Errorf("validate qdisc change ACK: %w", err)
			}
			if msg.Header.Type != netlink.Error || len(msg.Data) < 4 || nlenc.Int32(msg.Data[:4]) != 0 {
				return fmt.Errorf("malformed success ACK for sequence %d", msg.Header.Sequence)
			}
			if msg.Header.Flags&netlink.AcknowledgeTLVs != 0 {
				return fmt.Errorf("unexpected extended ACK for sequence %d", msg.Header.Sequence)
			}
			seen[msg.Header.Sequence] = true
		}
	}
	return nil
}

type reseedResult struct {
	name         string
	ifIndex      int
	oldSeed      *uint64
	newSeed      uint64
	verifiedSeed uint64
	stats        qdiscStats
	optionsHash  [sha256.Size]byte
	attempt      int
}

type notQuietError struct {
	reason string
}

func (e *notQuietError) Error() string { return e.reason }

func checkQuiet(snapshots []qdiscSnapshot) error {
	for i, snapshot := range snapshots {
		if !snapshot.stats.empty() {
			return &notQuietError{fmt.Sprintf("target %d queue is not empty: qlen=%d backlog=%d", i, snapshot.stats.qlen, snapshot.stats.backlog)}
		}
	}
	return nil
}

func reseedOnce(conn routeConn, targets []target, originalSeeds []*uint64, originalCaptured []bool, attempt int) ([]reseedResult, error) {
	before, err := snapshotAll(conn, targets)
	if err != nil {
		return nil, err
	}
	for i := range targets {
		if !originalCaptured[i] {
			if before[i].parsed.seed != nil {
				seed := *before[i].parsed.seed
				originalSeeds[i] = &seed
			}
			originalCaptured[i] = true
		}
	}
	if err := checkQuiet(before); err != nil {
		return nil, err
	}
	requests := make([]netlink.Message, len(targets))
	for i := range targets {
		requests[i], err = changeRequest(before[i], targets[i].seed)
		if err != nil {
			return nil, fmt.Errorf("build qdisc change for %s: %w", targets[i].name, err)
		}
	}
	if err := sendChanges(conn, requests); err != nil {
		return nil, err
	}
	after, err := snapshotAll(conn, targets)
	if err != nil {
		return nil, err
	}
	results := make([]reseedResult, len(targets))
	for i := range targets {
		if after[i].tc.ifIndex != before[i].tc.ifIndex || after[i].tc.handle != before[i].tc.handle || after[i].tc.parent != before[i].tc.parent || after[i].kind != before[i].kind {
			return nil, fmt.Errorf("qdisc identity changed for %s", targets[i].name)
		}
		if after[i].parsed.seed == nil || *after[i].parsed.seed != targets[i].seed {
			return nil, fmt.Errorf("qdisc seed verification failed for %s", targets[i].name)
		}
		if !sameOptionsExceptSeed(before[i].parsed, after[i].parsed) {
			return nil, fmt.Errorf("qdisc options changed outside PRNG seed for %s", targets[i].name)
		}
		if after[i].stats.bytes < before[i].stats.bytes || after[i].stats.packets < before[i].stats.packets || after[i].stats.drops < before[i].stats.drops {
			return nil, fmt.Errorf("qdisc counters decreased for %s", targets[i].name)
		}
		if after[i].stats != before[i].stats {
			return nil, &notQuietError{fmt.Sprintf("qdisc counters changed during reseed for %s", targets[i].name)}
		}
		if !after[i].stats.empty() {
			return nil, &notQuietError{fmt.Sprintf("qdisc queue became nonempty during reseed for %s", targets[i].name)}
		}
		results[i] = reseedResult{
			name:         targets[i].name,
			ifIndex:      targets[i].ifIndex,
			oldSeed:      originalSeeds[i],
			newSeed:      targets[i].seed,
			verifiedSeed: *after[i].parsed.seed,
			stats:        after[i].stats,
			optionsHash:  optionsHash(after[i].parsed),
			attempt:      attempt,
		}
	}
	return results, nil
}

func reseedQuiet(conn routeConn, targets []target, attempts int) ([]reseedResult, error) {
	originalSeeds := make([]*uint64, len(targets))
	originalCaptured := make([]bool, len(targets))
	var lastQuiet error
	for attempt := 1; attempt <= attempts; attempt++ {
		results, err := reseedOnce(conn, targets, originalSeeds, originalCaptured, attempt)
		if err == nil {
			return results, nil
		}
		var quiet *notQuietError
		if !errors.As(err, &quiet) {
			return nil, err
		}
		lastQuiet = err
		if attempt != attempts {
			time.Sleep(100 * time.Millisecond)
		}
	}
	return nil, fmt.Errorf("no quiet reseed window in %d attempts: %w", attempts, lastQuiet)
}
