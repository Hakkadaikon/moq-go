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
	"errors"
	"fmt"
	"net/netip"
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
	// InsecureSkipVerify is refused: a raw-QUIC dial always verifies the
	// server certificate (see newTLSConfig). Trust a private CA with RootCAs.
	InsecureSkipVerify bool
	// RootCAs are the only roots the server certificate may chain to; nil
	// means the system roots.
	RootCAs *x509.CertPool
	// NoAuthority leaves the AUTHORITY Setup Option out, against §9.1.1.
	// Test-only: it lets a server's handling of such a client be exercised.
	NoAuthority bool
	// SessionOptions are appended to the options QUIC derives itself.
	SessionOptions []session.Option
}

// QUIC dials addr — a bare host:port or a moqt:// URI (§6.1) — and
// completes the MOQT client handshake. For a URI, the authority and
// path/query are carried in the AUTHORITY / PATH Setup Options: §9.1.1
// says the client MUST set AUTHORITY to the URI's authority portion.
func QUIC(ctx context.Context, addr string, o Options) (*session.Session, error) {
	u, opts, err := target(addr, o)
	if err != nil {
		return nil, err
	}
	alpn := o.ALPN
	if len(alpn) == 0 {
		alpn = []string{"moqt-22"}
	}
	// quicconn.Dial, not quic.DialAddr: it resolves a hostname to every address
	// in RFC 6724 order and tries each, where quic.DialAddr would silently take
	// the first IPv4 one and never fall back (see its doc comment). A CLI
	// pointed at a dual-stack relay by name has to reach the same address the
	// relay mesh does, or it diagnoses a connection nobody else is making.
	conn, err := quicconn.Dial(ctx, u.HostPort(), newTLSConfig(u, o.RootCAs, alpn), quicConfig())
	if err != nil {
		return nil, err
	}
	sess, err := session.Client(ctx, conn, opts...)
	if err != nil {
		return nil, fmt.Errorf("moqt handshake: %w", err)
	}
	return sess, nil
}

func quicConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:                   30 * time.Second,
		KeepAlivePeriod:                  5 * time.Second,
		EnableDatagrams:                  true, // §6.2: MUST be supported and negotiated
		EnableStreamResetPartialDelivery: true, // §11.3.2 RESET_STREAM_AT
	}
}

// target returns the URI to dial for addr and the options of the client
// SETUP. A bare host:port is dialed as moqt://host:port, without the
// AUTHORITY and PATH options.
func target(addr string, o Options) (*uri.URI, []session.Option, error) {
	if o.InsecureSkipVerify {
		return nil, nil, errors.New("dial: certificate verification cannot be switched off on raw QUIC; set RootCAs")
	}
	opts := []session.Option{session.WithImplementation(o.Implementation)}
	raw := addr
	if !strings.Contains(addr, "://") {
		raw = uri.Scheme + "://" + addr
	}
	u, err := uri.Parse(raw)
	if err != nil {
		return nil, nil, err
	}
	if raw == addr {
		// PATH is sent even when empty: §9.1.2 sets it to the path-abempty,
		// and a server may refuse a raw-QUIC SETUP that has none.
		opts = append(opts, session.WithPath(u.PathAndQuery()))
		if !o.NoAuthority {
			opts = append(opts, session.WithAuthority(u.Authority))
		}
	}
	return u, append(opts, o.SessionOptions...), nil
}

// newTLSConfig is the only place that builds a tls.Config for a moqt://
// dial: ALPN, SNI (the URI host for a name, empty for an IP literal),
// InsecureSkipVerify true and VerifyConnection = verifyPeer(roots, u).
// ClientSessionCache stays nil (no resumption, so every handshake carries a
// certificate). It has no "insecure" parameter.
//
// The stock verifier is off because it can neither be narrowed to "no
// wildcard" nor widened to "URI name only" (draft-jennings-moq-uri-01
// section 5); verifyPeer does the chain check it would have done.
func newTLSConfig(u *uri.URI, roots *x509.CertPool, alpn []string) *tls.Config {
	sni := u.CanonicalHost()
	if _, err := netip.ParseAddr(sni); err == nil {
		sni = ""
	}
	return &tls.Config{
		NextProtos: alpn,
		ServerName: sni,
		//nolint:gosec // G402: VerifyConnection below verifies chain and name.
		InsecureSkipVerify: true,
		VerifyConnection:   verifyPeer(roots, u),
	}
}

// verifyPeer returns the tls.Config.VerifyConnection for u: it verifies the
// peer's chain against roots (intermediates from the handshake, current
// time, no DNS name, KeyUsages = [ExtKeyUsageServerAuth] set explicitly),
// then VerifyIdentity on the leaf. It always verifies from
// cs.PeerCertificates and never branches on cs.DidResume; an empty
// PeerCertificates is an error, not an index.
func verifyPeer(roots *x509.CertPool, u *uri.URI) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("dial: the server sent no certificate")
		}
		leaf := cs.PeerCertificates[0]
		intermediates := x509.NewCertPool()
		for _, c := range cs.PeerCertificates[1:] {
			intermediates.AddCert(c)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			return err
		}
		return uri.VerifyIdentity(u, leaf)
	}
}
