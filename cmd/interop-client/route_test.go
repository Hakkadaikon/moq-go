package main

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/floatdrop/moq-go/pkg/moqt"
	"github.com/floatdrop/moq-go/pkg/moqt/message"
	"github.com/floatdrop/moq-go/pkg/moqt/session"
	"github.com/floatdrop/moq-go/pkg/relay/relaynet"
)

// arrival is what a server saw of one client session.
type arrival struct {
	webTransport bool
	options      map[message.SetupOption]string
}

// TestRouteByScheme: against one listener that serves both transports, a
// moqt:// URL arrives over raw QUIC with AUTHORITY and PATH, and an https://
// URL arrives over WebTransport with neither (draft-ietf-moq-transport-22
// 9.1.1, 9.1.2: they MUST NOT be used with WebTransport).
func TestRouteByScheme(t *testing.T) {
	cert, roots := relayIdentity(t)
	l, err := relaynet.Listen("127.0.0.1:0", "/moq",
		&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: relaynet.DualALPNs}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	arrivals := make(chan arrival, 1)
	go func() {
		for {
			conn, err := l.Accept(t.Context())
			if err != nil {
				return
			}
			sess, err := session.Server(t.Context(), conn)
			if err != nil {
				continue
			}
			wt, ok := conn.(interface{ IsWebTransport() bool })
			a := arrival{webTransport: ok && wt.IsWebTransport(), options: map[message.SetupOption]string{}}
			for _, o := range sess.PeerOptions() {
				a.options[message.SetupOption(o.Type)] = string(o.ByteVal)
			}
			arrivals <- a
		}
	}()

	hostPort := l.Addr().String()
	for _, tc := range []struct {
		url           string
		webTransport  bool
		authority     string
		path          string
		wantURIOption bool
	}{
		{"moqt://" + hostPort + "/moq?x=1", false, hostPort, "/moq?x=1", true},
		{"https://" + hostPort + "/moq?x=1", true, "", "", false},
	} {
		t.Run(tc.url[:5], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			sess, err := (&harness{relayURL: tc.url, roots: roots}).dialOnce(ctx)
			if err != nil {
				t.Fatalf("dialOnce: %v", err)
			}
			defer sess.Close(moqt.SessionNoError, "done")
			var got arrival
			select {
			case got = <-arrivals:
			case <-ctx.Done():
				t.Fatal("the server saw no session")
			}
			if got.webTransport != tc.webTransport {
				t.Errorf("arrived over WebTransport = %v, want %v", got.webTransport, tc.webTransport)
			}
			authority, hasAuthority := got.options[message.SetupOptionAuthority]
			path, hasPath := got.options[message.SetupOptionPath]
			if hasAuthority != tc.wantURIOption || hasPath != tc.wantURIOption {
				t.Errorf("AUTHORITY sent = %v, PATH sent = %v; want both %v", hasAuthority, hasPath, tc.wantURIOption)
			}
			if authority != tc.authority || path != tc.path {
				t.Errorf("AUTHORITY %q PATH %q, want %q and %q", authority, path, tc.authority, tc.path)
			}
		})
	}
}
