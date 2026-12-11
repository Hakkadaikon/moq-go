// Package dial provides the shared raw-QUIC MOQT client dial used by the
// demo and interop CLIs: one TLS/QUIC configuration, moqt:// URI support
// with the AUTHORITY / PATH Setup Options (§9.1.1, §9.1.2), and the MOQT handshake.
// Keeping it in one place stops the per-binary copies from drifting (the
// interop client's copy had lost the AUTHORITY/PATH options entirely).
package dial

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/floatdrop/moq-go/pkg/moqt/session"
	"github.com/floatdrop/moq-go/pkg/moqt/session/quicconn"
	"github.com/floatdrop/moq-go/pkg/moqt/uri"
)

// Options configures QUIC.
type Options struct {
	// Implementation is the SETUP IMPLEMENTATION value ("name/version").
	Implementation string
	// ALPN is the NextProtos list offered; defaults to ["moqt-22"] (§6.2: the
	// "moqt-NN" ALPN is the draft-version signal — SETUP has no version
	// field, §9.1).
	ALPN []string
	// InsecureSkipVerify disables TLS certificate verification (dev/demo
	// relays with self-signed certificates).
	InsecureSkipVerify bool
	// RootCAs are the only roots the server certificate may chain to; nil
	// means the system roots.
	RootCAs *x509.CertPool
	// SessionOptions are appended to the options QUIC derives itself.
	SessionOptions []session.Option
}

// QUIC dials addr — a bare host:port or a moqt:// URI (§6.1) — and
// completes the MOQT client handshake. For a URI, the authority and
// path/query are carried in the AUTHORITY / PATH Setup Options: §9.1.1
// says the client MUST set AUTHORITY to the URI's authority portion.
func QUIC(ctx context.Context, addr string, o Options) (*session.Session, error) {
	hostPort, opts, err := target(addr, o)
	if err != nil {
		return nil, err
	}

	alpn := o.ALPN
	if len(alpn) == 0 {
		alpn = []string{"moqt-22"}
	}
	tlsCfg := &tls.Config{
		//nolint:gosec // G402: opt-in for dev/demo/interop relays with self-signed certs.
		InsecureSkipVerify: o.InsecureSkipVerify,
		RootCAs:            o.RootCAs,
		NextProtos:         alpn,
	}
	quicCfg := &quic.Config{
		MaxIdleTimeout:                   30 * time.Second,
		KeepAlivePeriod:                  5 * time.Second,
		EnableDatagrams:                  true,
		EnableStreamResetPartialDelivery: true, // §11.3.2 RESET_STREAM_AT
	}
	// quicconn.Dial, not quic.DialAddr: it resolves a hostname to every address
	// in RFC 6724 order and tries each, where quic.DialAddr would silently take
	// the first IPv4 one and never fall back (see its doc comment). A CLI
	// pointed at a dual-stack relay by name has to reach the same address the
	// relay mesh does, or it diagnoses a connection nobody else is making.
	conn, err := quicconn.Dial(ctx, hostPort, tlsCfg, quicCfg)
	if err != nil {
		return nil, err
	}
	sess, err := session.Client(ctx, conn, opts...)
	if err != nil {
		return nil, fmt.Errorf("moqt handshake: %w", err)
	}
	return sess, nil
}

// target returns the host:port to dial for addr and the options of the
// client SETUP.
func target(addr string, o Options) (hostPort string, opts []session.Option, err error) {
	hostPort = addr
	opts = []session.Option{session.WithImplementation(o.Implementation)}
	if strings.Contains(addr, "://") {
		u, err := uri.Parse(addr)
		if err != nil {
			return "", nil, err
		}
		hostPort = u.HostPort()
		// PATH is sent even when empty: §9.1.2 sets it to the path-abempty,
		// and a server may refuse a raw-QUIC SETUP that has none.
		opts = append(opts, session.WithAuthority(u.Authority), session.WithPath(u.PathAndQuery()))
	}
	return hostPort, append(opts, o.SessionOptions...), nil
}
