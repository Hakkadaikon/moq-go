package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/floatdrop/moq-go/pkg/moqt"
	"github.com/floatdrop/moq-go/pkg/moqt/message"
	"github.com/floatdrop/moq-go/pkg/moqt/session"
	"github.com/floatdrop/moq-go/pkg/moqt/wire"
)

// subscribeOne is the subscribe-one case: it subscribes the track name in
// namespace (a "/"-separated tuple), waits until ctx ends for one Object and
// writes "object group=<g> id=<o> bytes=<n>" to w. It is not part of the
// runner's case list: it needs -ns and -track and somebody else publishing.
//
// shortcut: Objects on subgroup streams only; read ReceiveDatagram as well
// when a relay under test delivers the track in datagrams.
func subscribeOne(ctx context.Context, h *harness, w io.Writer, namespace, name string) error {
	sess, err := h.connect(ctx)
	if err != nil {
		return err
	}
	defer sess.Close(moqt.SessionNoError, "done")
	// A stream read does not take ctx; closing the session ends it.
	defer context.AfterFunc(ctx, func() { _ = sess.Close(moqt.SessionNoError, "timeout") })()

	sub, err := sess.Subscribe(ctx, &message.Subscribe{
		Namespace:  wire.Namespace(strings.Split(namespace, "/")...),
		Name:       []byte(name),
		Parameters: message.Parameters{message.NextObjectFilter()},
	})
	if err != nil {
		return fmt.Errorf("SUBSCRIBE: %w", err)
	}
	defer sub.Close()

	for {
		ds, err := sess.AcceptDataStream(ctx)
		if errors.Is(err, session.ErrPaddingStream) {
			continue
		}
		if err != nil {
			return fmt.Errorf("no Object: %w", err)
		}
		sg, ok := ds.(*session.IncomingSubgroupStream)
		if !ok {
			continue
		}
		obj, err := sg.ReadDecoded()
		if err != nil {
			continue // a subgroup that ended without an Object
		}
		_, err = fmt.Fprintf(w, "object group=%d id=%d bytes=%d\n", obj.GroupID, obj.ObjectID, len(obj.Payload))
		return err
	}
}
