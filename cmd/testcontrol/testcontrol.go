// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Program testcontrol runs a simple test control server.
package main

import (
	"flag"
	"log"
	"net/http"
	"testing"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

var (
	flagNFake   = flag.Int("nfake", 0, "number of fake nodes to add to network")
	flagListen  = flag.String("listen", "127.0.0.1:9911", "HTTP listen address")
	flagBaseURL = flag.String("base-url", "http://127.0.0.1:9911", "URL advertised to clients")
	flagAuthKey = flag.String("auth-key", "", "if non-empty, require this auth key")
	flagNoDERP  = flag.Bool("no-derp", false, "publish an empty DERP map (direct-only tests)")
	flagDERPIP  = flag.String("derp-ip", "127.0.0.1", "IP address on which to bind and advertise the test DERP server")
)

func main() {
	flag.Parse()

	var t fakeTB
	var derpMap *tailcfg.DERPMap
	if *flagNoDERP {
		derpMap = &tailcfg.DERPMap{}
	} else {
		derpMap = integration.RunDERPAndSTUN(t, logger.Discard, *flagDERPIP)
	}

	control := &testcontrol.Server{
		DERPMap:         derpMap,
		ExplicitBaseURL: *flagBaseURL,
		RequireAuthKey:  *flagAuthKey,
	}
	for range *flagNFake {
		control.AddFakeNode()
	}
	mux := http.NewServeMux()
	mux.Handle("/", control)
	log.Printf("listening on %s (base URL %s)", *flagListen, *flagBaseURL)
	err := http.ListenAndServe(*flagListen, mux)
	log.Fatal(err)
}

type fakeTB struct {
	*testing.T
}

func (t fakeTB) Cleanup(_ func()) {}
func (t fakeTB) Error(args ...any) {
	t.Fatal(args...)
}
func (t fakeTB) Errorf(format string, args ...any) {
	t.Fatalf(format, args...)
}
func (t fakeTB) Fail() {
	t.Fatal("failed")
}
func (t fakeTB) FailNow() {
	t.Fatal("failed")
}
func (t fakeTB) Failed() bool {
	return false
}
func (t fakeTB) Fatal(args ...any) {
	log.Fatal(args...)
}
func (t fakeTB) Fatalf(format string, args ...any) {
	log.Fatalf(format, args...)
}
func (t fakeTB) Helper() {}
func (t fakeTB) Log(args ...any) {
	log.Print(args...)
}
func (t fakeTB) Logf(format string, args ...any) {
	log.Printf(format, args...)
}
func (t fakeTB) Name() string {
	return "faketest"
}
func (t fakeTB) Setenv(key string, value string) {
	panic("not implemented")
}
func (t fakeTB) Skip(args ...any) {
	t.Fatal("skipped")
}
func (t fakeTB) SkipNow() {
	t.Fatal("skipnow")
}
func (t fakeTB) Skipf(format string, args ...any) {
	t.Logf(format, args...)
	t.Fatal("skipped")
}
func (t fakeTB) Skipped() bool {
	return false
}
func (t fakeTB) TempDir() string {
	panic("not implemented")
}
