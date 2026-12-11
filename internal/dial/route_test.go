package dial

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"slices"
	"sync"
	"testing"

	"github.com/quic-go/quic-go"

	"github.com/floatdrop/moq-go/pkg/moqt/session"
	"github.com/floatdrop/moq-go/pkg/moqt/session/quicconn"
)

// hellos records the ClientHellos a test server receives.
type hellos struct {
	mu   sync.Mutex
	alpn [][]string
}

func (h *hellos) seen() [][]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.alpn)
}

// serveMOQT serves MOQT over raw QUIC on loopback with a certificate for
// 127.0.0.1 issued by ca, and returns its moqt:// URL.
func serveMOQT(t *testing.T, ca *authority) (string, *hellos) {
	t.Helper()
	tmpl := serverLeaf("localhost")
	tmpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	leaf := sign(t, tmpl, ca)
	seen := &hellos{}
	ql, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: leaf.key}},
		NextProtos:   []string{"moqt-22", "h3"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			seen.mu.Lock()
			defer seen.mu.Unlock()
			seen.alpn = append(seen.alpn, hello.SupportedProtos)
			return nil, nil
		},
	}, quicConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ql.Close() })
	go func() {
		for {
			conn, err := ql.Accept(t.Context())
			if err != nil {
				return
			}
			go func() { _, _ = session.Server(t.Context(), quicconn.New(conn)) }()
		}
	}()
	return "moqt://" + ql.Addr().String(), seen
}

// TestNoFallback: a failed handshake is reported after one attempt that
// offered the MOQT ALPN alone; there is no second try over HTTP/3 or at
// another address. The same server is reached when its CA is trusted.
func TestNoFallback(t *testing.T) {
	trusted, unknown := newCA(t, "trusted", nil), newCA(t, "unknown", nil)
	roots := x509.NewCertPool()
	roots.AddCert(trusted.cert)
	o := Options{Implementation: "test/0", RootCAs: roots}

	addr, seen := serveMOQT(t, unknown)
	if sess, err := QUIC(t.Context(), addr, o); err == nil {
		_ = sess.Close(0, "")
		t.Fatal("dialed a server whose CA is not trusted")
	}
	if got := seen.seen(); len(got) != 1 || !slices.Equal(got[0], []string{"moqt-22"}) {
		t.Errorf("ClientHellos offered %v, want exactly one with [moqt-22]", got)
	}

	addr, _ = serveMOQT(t, trusted)
	sess, err := QUIC(t.Context(), addr, o)
	if err != nil {
		t.Fatalf("dial of a server whose CA is trusted: %v", err)
	}
	_ = sess.Close(0, "")
}

// TestDefaultPort: a moqt URI without a port is dialed at 443, and the
// port is not written into AUTHORITY.
func TestDefaultPort(t *testing.T) {
	u, _, err := target("moqt://hub.example/room", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := u.HostPort(); got != "hub.example:443" {
		t.Errorf("dial address %q, want hub.example:443", got)
	}
	if u.Authority != "hub.example" {
		t.Errorf("Authority %q, want it as written", u.Authority)
	}
}

// TestQUICConfigEnablesDatagrams: MOQT requires the QUIC DATAGRAM extension
// on its connection (draft-ietf-moq-transport-22 6.2).
func TestQUICConfigEnablesDatagrams(t *testing.T) {
	if !quicConfig().EnableDatagrams {
		t.Error("the QUIC config of a moqt:// dial does not enable datagrams")
	}
}
