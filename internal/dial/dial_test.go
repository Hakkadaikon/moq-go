package dial

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/floatdrop/moq-go/pkg/moqt/message"
	"github.com/floatdrop/moq-go/pkg/moqt/session"
	"github.com/floatdrop/moq-go/pkg/moqt/session/sessiontest"
	"github.com/floatdrop/moq-go/pkg/moqt/wire"
)

// sentOptions returns the Setup Options a server receives from a client
// dialing addr with o, over an in-memory connection.
func sentOptions(t *testing.T, addr string, o Options) []wire.KVPair {
	t.Helper()
	_, opts, err := target(addr, o)
	if err != nil {
		t.Fatalf("target(%q): %v", addr, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	t.Cleanup(cancel)
	clientConn, serverConn := sessiontest.NewConnPair()
	var (
		wg                 sync.WaitGroup
		client, server     *session.Session
		clientErr, servErr error
	)
	wg.Go(func() { client, clientErr = session.Client(ctx, clientConn, opts...) })
	wg.Go(func() { server, servErr = session.Server(ctx, serverConn) })
	wg.Wait()
	if clientErr != nil || servErr != nil {
		t.Fatalf("handshake for %q: client %v, server %v", addr, clientErr, servErr)
	}
	t.Cleanup(func() {
		_ = client.Close(0, "")
		_ = server.Close(0, "")
	})
	return server.PeerOptions()
}

// values returns every value sent under one Setup Option type.
func values(opts []wire.KVPair, typ message.SetupOption) []string {
	var out []string
	for _, o := range opts {
		if o.Type == uint64(typ) {
			out = append(out, string(o.ByteVal))
		}
	}
	return out
}

// TestQUICOptionsEmptyPath: a moqt:// URI always carries PATH exactly once,
// with a zero-length value when the URI has neither path nor query
// (draft-ietf-moq-transport-22 9.1.2 sets PATH to the path-abempty, which
// may be empty), and AUTHORITY exactly once, as written. The fragment is in
// neither.
func TestQUICOptionsEmptyPath(t *testing.T) {
	for _, tc := range []struct {
		addr, authority, path string
	}{
		{"moqt://h:1", "h:1", ""},
		{"moqt://h:1/a?b=1", "h:1", "/a?b=1"},
		{"moqt://h:1/a#t:f", "h:1", "/a"},
		{"moqt://H", "H", ""},
	} {
		t.Run(tc.addr, func(t *testing.T) {
			opts := sentOptions(t, tc.addr, Options{Implementation: "test/0"})
			if got := values(opts, message.SetupOptionPath); len(got) != 1 || got[0] != tc.path {
				t.Errorf("PATH = %q, want exactly [%q]", got, tc.path)
			}
			if got := values(opts, message.SetupOptionAuthority); len(got) != 1 || got[0] != tc.authority {
				t.Errorf("AUTHORITY = %q, want exactly [%q]", got, tc.authority)
			}
		})
	}
}

// TestNoAuthorityOmitsOption: NoAuthority leaves AUTHORITY out of the SETUP
// and nothing else.
func TestNoAuthorityOmitsOption(t *testing.T) {
	opts := sentOptions(t, "moqt://h:1/a", Options{Implementation: "test/0", NoAuthority: true})
	if got := values(opts, message.SetupOptionAuthority); len(got) != 0 {
		t.Errorf("AUTHORITY = %q, want none", got)
	}
	if got := values(opts, message.SetupOptionPath); len(got) != 1 || got[0] != "/a" {
		t.Errorf("PATH = %q, want exactly [\"/a\"]", got)
	}
}

// TestTargetRefusals: what is refused before any dial, and what a bare
// host:port sends.
func TestTargetRefusals(t *testing.T) {
	if _, _, err := target("moqt://h:1", Options{InsecureSkipVerify: true}); err == nil {
		t.Error("InsecureSkipVerify was accepted")
	}
	for _, addr := range []string{"moqt://user@h:1", "https://h:1", "h:1/x y", ""} {
		if sess, err := QUIC(t.Context(), addr, Options{}); err == nil {
			_ = sess.Close(0, "")
			t.Errorf("QUIC(%q) dialed", addr)
		}
	}
	u, _, err := target("H:1", Options{})
	if err != nil || u.HostPort() != "H:1" {
		t.Fatalf("target(H:1) = %v, %v", u, err)
	}
	opts := sentOptions(t, "H:1", Options{Implementation: "test/0"})
	if a, p := values(opts, message.SetupOptionAuthority), values(opts, message.SetupOptionPath); len(a)+len(p) != 0 {
		t.Errorf("a bare host:port sent AUTHORITY %q PATH %q, want neither", a, p)
	}
}
