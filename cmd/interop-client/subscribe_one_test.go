package main

import (
	"bytes"
	"context"
	"regexp"
	"testing"
	"time"

	"github.com/floatdrop/moq-go/pkg/moqt"
	"github.com/floatdrop/moq-go/pkg/moqt/message"
	"github.com/floatdrop/moq-go/pkg/moqt/session"
	"github.com/floatdrop/moq-go/pkg/moqt/session/quicconn"
	"github.com/floatdrop/moq-go/pkg/moqt/wire"
	"github.com/floatdrop/moq-go/pkg/relay"
)

// publishHello announces namespace on pub and, to each SUBSCRIBE the relay
// routes to it, sends a 5-byte Object 0 in a new group every 20ms.
func publishHello(ctx context.Context, t *testing.T, pub *session.Session, namespace wire.TrackNamespace) {
	t.Helper()
	nsStream, err := pub.PublishNamespace(ctx, &message.PublishNamespace{Namespace: namespace})
	if err != nil {
		t.Fatalf("PUBLISH_NAMESPACE: %v", err)
	}
	t.Cleanup(func() { _ = nsStream.Close() })
	go func() {
		for {
			r, err := pub.AcceptRequest(ctx)
			if err != nil {
				return
			}
			publication, err := r.AcceptSubscribe(nil)
			if err != nil {
				continue
			}
			go func() {
				for group := uint64(0); ctx.Err() == nil; group++ {
					sg, err := publication.OpenSubgroup(message.SubgroupHeader{
						SubgroupIDMode: message.SubgroupIDImplicitZero,
						GroupID:        group,
					})
					if err != nil {
						return
					}
					_ = sg.WriteObjectAt(0, &message.SubgroupObject{Payload: []byte("hello")})
					_ = sg.Close()
					time.Sleep(20 * time.Millisecond)
				}
			}()
		}
	}()
}

// TestSubscribeOnePrintsFirstObject: subscribe-one subscribes the track of
// -ns and -track through this repository's relay, prints the first Object it
// receives and stops; with nobody publishing it fails.
func TestSubscribeOnePrintsFirstObject(t *testing.T) {
	_, roots := relayIdentity(t)
	h := &harness{relayURL: startRelay(t, relay.Config{}), roots: roots}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	var out bytes.Buffer
	if err := subscribeOne(ctx, h, &out, "moq-test/one/nobody", "t"); err == nil {
		t.Errorf("subscribe-one passed with no publisher, printing %q", out.String())
	}

	pub, err := h.connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Close(moqt.SessionNoError, "done")
	publishHello(ctx, t, pub, wire.Namespace("moq-test", "one", "x"))

	out.Reset()
	if err := subscribeOne(ctx, h, &out, "moq-test/one/x", "t"); err != nil {
		t.Fatalf("subscribe-one: %v", err)
	}
	if !regexp.MustCompile(`^object group=\d+ id=0 bytes=5\n$`).MatchString(out.String()) {
		t.Errorf("printed %q, want one line \"object group=<g> id=0 bytes=5\"", out.String())
	}
}

// scriptedPublisher is a server that answers each SUBSCRIBE with
// SUBSCRIBE_OK and then runs script. It returns its moqt:// URL.
func scriptedPublisher(
	t *testing.T, script func(session.Conn, *session.Session, *session.Publication),
) string {
	t.Helper()
	l := quicconn.NewListener(listenQUIC(t))
	go func() {
		for {
			conn, err := l.Accept(t.Context())
			if err != nil {
				return
			}
			go func() {
				sess, err := session.Server(t.Context(), conn)
				if err != nil {
					return
				}
				for {
					r, err := sess.AcceptRequest(t.Context())
					if err != nil {
						return
					}
					if publication, err := r.AcceptSubscribe(nil); err == nil {
						script(conn, sess, publication)
					}
				}
			}()
		}
	}()
	return "moqt://" + l.Addr().String()
}

// TestSubscribeOneSkipsWhatIsNotAnObject: a padding stream, a stream of
// another kind and a subgroup that ends without an Object are passed over;
// the line is for the first Object.
func TestSubscribeOneSkipsWhatIsNotAnObject(t *testing.T) {
	_, roots := relayIdentity(t)
	url := scriptedPublisher(t, func(conn session.Conn, sess *session.Session, p *session.Publication) {
		if padding, err := conn.OpenUniStream(); err == nil {
			_, _ = padding.Write(wire.AppendVarint(nil, message.PaddingStreamType))
			_ = padding.Close()
		}
		if fetch, err := sess.OpenFetchStream(message.FetchHeader{RequestID: 99}); err == nil {
			_ = fetch.Close()
		}
		for _, payload := range [][]byte{nil, []byte("abc")} {
			sg, err := p.OpenSubgroup(message.SubgroupHeader{
				SubgroupIDMode: message.SubgroupIDImplicitZero, GroupID: 2,
			})
			if err != nil {
				return
			}
			if payload != nil {
				_ = sg.WriteObjectAt(4, &message.SubgroupObject{Payload: payload})
			}
			_ = sg.Close()
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var out bytes.Buffer
	if err := subscribeOne(ctx, &harness{relayURL: url, roots: roots}, &out, "a/b", "t"); err != nil {
		t.Fatalf("subscribe-one: %v", err)
	}
	if got, want := out.String(), "object group=2 id=4 bytes=3\n"; got != want {
		t.Errorf("printed %q, want %q", got, want)
	}
}

// TestSubscribeOneFails: no Object before the deadline is an error, and so
// is a relay that cannot be reached.
func TestSubscribeOneFails(t *testing.T) {
	_, roots := relayIdentity(t)
	silent := scriptedPublisher(t, func(session.Conn, *session.Session, *session.Publication) {})
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	var out bytes.Buffer
	if err := subscribeOne(ctx, &harness{relayURL: silent, roots: roots}, &out, "a/b", "t"); err == nil {
		t.Errorf("subscribe-one passed without an Object, printing %q", out.String())
	}
	if err := subscribeOne(t.Context(), &harness{relayURL: silent, insecure: true}, &out, "a/b", "t"); err == nil {
		t.Error("subscribe-one passed without a connection")
	}
}
