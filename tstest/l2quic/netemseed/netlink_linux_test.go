// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nlenc"
	"golang.org/x/sys/unix"
)

func TestMutateSeedPreservesOtherOptions(t *testing.T) {
	prefix := make([]byte, tcNetemQoptLen)
	for i := range prefix {
		prefix[i] = byte(i + 1)
	}
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: 1, Data: []byte{1, 2, 3, 4}},
		{Type: tcaNetemPRNGSeed, Data: nlenc.Uint64Bytes(0x1122334455667788)},
		{Type: 6, Data: []byte{5, 6, 7, 8}},
	})
	if err != nil {
		t.Fatal(err)
	}
	original := append(bytes.Clone(prefix), attrs...)
	mutated, before, err := mutateSeed(original, 0xfedcba9876543210)
	if err != nil {
		t.Fatal(err)
	}
	after, err := parseOptions(mutated)
	if err != nil {
		t.Fatal(err)
	}
	if after.seed == nil || *after.seed != 0xfedcba9876543210 {
		t.Fatalf("mutated seed = %v, want 0xfedcba9876543210", after.seed)
	}
	if !sameOptionsExceptSeed(before, after) {
		t.Fatal("non-seed options changed")
	}
	if !bytes.Equal(original, append(bytes.Clone(prefix), attrs...)) {
		t.Fatal("mutateSeed modified its input")
	}

	withoutSeedAttrs, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: 1, Data: []byte{9, 8, 7, 6}}})
	if err != nil {
		t.Fatal(err)
	}
	withoutSeed := append(bytes.Clone(prefix), withoutSeedAttrs...)
	added, old, err := mutateSeed(withoutSeed, 42)
	if err != nil {
		t.Fatal(err)
	}
	addedParsed, err := parseOptions(added)
	if err != nil {
		t.Fatal(err)
	}
	if old.seed != nil || addedParsed.seed == nil || *addedParsed.seed != 42 {
		t.Fatalf("seed add: old=%v new=%v", old.seed, addedParsed.seed)
	}
	if !sameOptionsExceptSeed(old, addedParsed) {
		t.Fatal("adding seed changed another option")
	}
}

func TestParseQdiscMessageExactMatch(t *testing.T) {
	want := target{name: "veth-test", ifIndex: 17}
	msg := testQdiscMessage(t, want, wantedHandle)
	got, matched, err := parseQdiscMessage(msg, want)
	if err != nil {
		t.Fatal(err)
	}
	if !matched {
		t.Fatal("exact qdisc did not match")
	}
	if got.parsed.seed == nil || *got.parsed.seed != 1234 {
		t.Fatalf("seed = %v, want 1234", got.parsed.seed)
	}
	if got.stats.bytes != 9876 || got.stats.packets != 1<<32+123 || got.stats.drops != 7 || !got.stats.empty() {
		t.Fatalf("stats = %+v", got.stats)
	}

	wrong := testQdiscMessage(t, want, wantedHandle+1)
	if _, matched, err := parseQdiscMessage(wrong, want); err != nil || matched {
		t.Fatalf("wrong handle: matched=%t err=%v", matched, err)
	}
}

func testQdiscMessage(t *testing.T, want target, handle uint32) netlink.Message {
	t.Helper()
	optionsPrefix := make([]byte, tcNetemQoptLen)
	optionAttrs, err := netlink.MarshalAttributes([]netlink.Attribute{{
		Type: tcaNetemPRNGSeed,
		Data: nlenc.Uint64Bytes(1234),
	}})
	if err != nil {
		t.Fatal(err)
	}
	basic := make([]byte, 12)
	nlenc.PutUint64(basic[0:8], 9876)
	nlenc.PutUint32(basic[8:12], 123)
	queue := make([]byte, 20)
	nlenc.PutUint32(queue[8:12], 7)
	stats2, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: tcaStatsBasic, Data: basic},
		{Type: tcaStatsQueue, Data: queue},
		{Type: tcaStatsPkt64, Data: nlenc.Uint64Bytes(1<<32 + 123)},
	})
	if err != nil {
		t.Fatal(err)
	}
	outer, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: tcaKind, Data: []byte("netem\x00")},
		{Type: tcaOptions, Data: append(optionsPrefix, optionAttrs...)},
		{Type: tcaStats2, Data: stats2},
	})
	if err != nil {
		t.Fatal(err)
	}
	return netlink.Message{
		Header: netlink.Header{Type: unix.RTM_NEWQDISC},
		Data: append(tcmsg{
			family: unix.AF_UNSPEC, ifIndex: int32(want.ifIndex),
			handle: handle, parent: wantedParent,
		}.marshal(), outer...),
	}
}

type fakeRouteConn struct {
	execute   func(netlink.Message) ([]netlink.Message, error)
	deadlines []time.Time
}

func (c *fakeRouteConn) Execute(m netlink.Message) ([]netlink.Message, error) {
	return c.execute(m)
}

func (*fakeRouteConn) SendMessages([]netlink.Message) ([]netlink.Message, error) {
	return nil, errors.New("unexpected SendMessages")
}

func (*fakeRouteConn) Receive() ([]netlink.Message, error) {
	return nil, errors.New("unexpected Receive")
}

func (c *fakeRouteConn) SetDeadline(deadline time.Time) error {
	c.deadlines = append(c.deadlines, deadline)
	return nil
}

func TestGetQdiscBoundedUniqueDump(t *testing.T) {
	wantA := target{name: "veth-a", ifIndex: 17}
	wantB := target{name: "veth-b", ifIndex: 18}
	exactA := testQdiscMessage(t, wantA, wantedHandle)
	exactB := testQdiscMessage(t, wantB, wantedHandle)
	unrelated := testQdiscMessage(t, target{name: "other", ifIndex: 19}, wantedHandle)
	c := &fakeRouteConn{}
	executeCalls := 0
	c.execute = func(req netlink.Message) ([]netlink.Message, error) {
		executeCalls++
		if req.Header.Type != unix.RTM_GETQDISC || req.Header.Flags != netlink.Request|netlink.Dump {
			t.Fatalf("request header = %+v", req.Header)
		}
		tc, err := unmarshalTCMsg(req.Data)
		if err != nil {
			t.Fatal(err)
		}
		if tc.ifIndex != 0 || tc.handle != wantedHandle || tc.parent != wantedParent {
			t.Fatalf("request tcmsg = %+v", tc)
		}
		attrs, err := netlink.UnmarshalAttributes(req.Data[tcmsgLen:])
		if err != nil {
			t.Fatal(err)
		}
		if len(attrs) != 1 || attrs[0].Type != tcaKind || !bytes.Equal(attrs[0].Data, []byte("netem\x00")) {
			t.Fatalf("request attributes = %+v", attrs)
		}
		return []netlink.Message{unrelated, exactB, exactA}, nil
	}
	got, err := dumpQdiscs(c, []target{wantA, wantB})
	if err != nil {
		t.Fatal(err)
	}
	if executeCalls != 1 {
		t.Fatalf("Execute calls = %d, want 1", executeCalls)
	}
	for i := range got {
		if got[i].parsed.seed == nil || *got[i].parsed.seed != 1234 {
			t.Fatalf("snapshot %d seed = %v, want 1234", i, got[i].parsed.seed)
		}
	}
	if len(c.deadlines) != 2 || c.deadlines[0].IsZero() || !c.deadlines[1].IsZero() {
		t.Fatalf("deadlines = %v, want bounded then cleared", c.deadlines)
	}

	c.execute = func(netlink.Message) ([]netlink.Message, error) {
		return []netlink.Message{exactA, exactA, exactB}, nil
	}
	if _, err := dumpQdiscs(c, []target{wantA, wantB}); err == nil || !strings.Contains(err.Error(), "found duplicate qdiscs") {
		t.Fatalf("duplicate result error = %v", err)
	}

	interrupted := exactA
	interrupted.Header.Flags |= netlink.DumpInterrupted
	c.execute = func(netlink.Message) ([]netlink.Message, error) {
		return []netlink.Message{interrupted}, nil
	}
	if _, err := dumpQdiscs(c, []target{wantA, wantB}); err == nil || !strings.Contains(err.Error(), "dump was interrupted") {
		t.Fatalf("interrupted dump error = %v", err)
	}
}
