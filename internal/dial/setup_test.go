package dial

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/floatdrop/moq-go/pkg/moqt"
	"github.com/floatdrop/moq-go/pkg/moqt/message"
	"github.com/floatdrop/moq-go/pkg/moqt/session"
	"github.com/floatdrop/moq-go/pkg/moqt/session/sessiontest"
	"github.com/floatdrop/moq-go/pkg/moqt/wire"
)

// closeCode records the code a session closes its connection with.
type closeCode struct {
	session.Conn

	code chan uint64
}

func (c *closeCode) CloseWithError(code uint64, reason string) error {
	select {
	case c.code <- code:
	default:
	}
	return c.Conn.CloseWithError(code, reason)
}

// clientAgainstServerSetup opens a client session, with the options of a
// moqt:// dial, against a fake server whose SETUP carries opt. It returns
// the code the client closed the connection with.
func clientAgainstServerSetup(t *testing.T, opt wire.KVPair) moqt.SessionErrorCode {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	t.Cleanup(cancel)
	_, opts, err := target("moqt://hub.example/room", Options{Implementation: "test/0"})
	if err != nil {
		t.Fatal(err)
	}
	clientConn, serverConn := sessiontest.NewConnPair()
	rec := &closeCode{Conn: clientConn, code: make(chan uint64, 1)}

	var wg sync.WaitGroup
	wg.Go(func() {
		send, err := serverConn.OpenUniStream()
		if err != nil {
			t.Errorf("fake server: OpenUniStream: %v", err)
			return
		}
		if err := message.Marshal(send, &message.Setup{Options: []wire.KVPair{opt}}); err != nil {
			t.Errorf("fake server: SETUP: %v", err)
		}
		if recv, err := serverConn.AcceptUniStream(ctx); err == nil {
			_, _ = message.Parse(recv)
		}
	})
	sess, err := session.Client(ctx, rec, opts...)
	wg.Wait()
	if err == nil {
		_ = sess.Close(moqt.SessionNoError, "")
		t.Fatal("the client accepted the server's SETUP")
	}
	select {
	case code := <-rec.code:
		return moqt.SessionErrorCode(code)
	default:
		t.Fatalf("the client refused the SETUP (%v) but did not close the connection", err)
		return 0
	}
}

// TestServerSetupWithAuthorityCloses: AUTHORITY in a server's SETUP closes
// the session with INVALID_AUTHORITY (draft-ietf-moq-transport-22 9.1.1).
func TestServerSetupWithAuthorityCloses(t *testing.T) {
	got := clientAgainstServerSetup(t, message.AuthorityOption("hub.example"))
	if got != moqt.SessionInvalidAuthority {
		t.Errorf("closed with %#x, want INVALID_AUTHORITY (%#x)", uint64(got), uint64(moqt.SessionInvalidAuthority))
	}
}

// TestServerSetupWithPathCloses: PATH in a server's SETUP closes the session
// with INVALID_PATH (draft-ietf-moq-transport-22 9.1.2).
func TestServerSetupWithPathCloses(t *testing.T) {
	got := clientAgainstServerSetup(t, message.PathOption("/room"))
	if got != moqt.SessionInvalidPath {
		t.Errorf("closed with %#x, want INVALID_PATH (%#x)", uint64(got), uint64(moqt.SessionInvalidPath))
	}
}
