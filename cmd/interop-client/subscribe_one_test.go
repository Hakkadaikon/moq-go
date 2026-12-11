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
