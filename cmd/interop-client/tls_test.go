package main

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/floatdrop/moq-go/pkg/relay"
	"github.com/floatdrop/moq-go/pkg/relay/relaynet"
)

// selfSigned returns a fresh self-signed server certificate: its own issuer,
// so trusting it is trusting "the CA that signed it".
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	cert, err := relaynet.SelfSignedCert()
	if err != nil {
		t.Fatalf("SelfSignedCert: %v", err)
	}
	return cert
}

// caFile writes cert's leaf as a PEM file, the form -tls-ca reads.
func caFile(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestTLSCARootsOnly: the certificates of the -tls-ca file are the only
// roots. A relay whose certificate chains to one of them is reached with
// verification on; a relay with a certificate from another issuer is not.
func TestTLSCARootsOnly(t *testing.T) {
	trusted, other := selfSigned(t), selfSigned(t)
	roots, err := loadRoots(caFile(t, trusted))
	if err != nil {
		t.Fatalf("loadRoots: %v", err)
	}
	setupOnly := func(cert tls.Certificate) error {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		return testSetupOnly(ctx, &harness{relayURL: startRelayWithCert(t, relay.Config{}, cert), roots: roots})
	}
	if err := setupOnly(trusted); err != nil {
		t.Errorf("relay with a certificate from the -tls-ca file: %v", err)
	}
	if err := setupOnly(other); err == nil || !strings.Contains(err.Error(), "unknown authority") {
		t.Errorf("relay with a certificate from another issuer: err = %v, want unknown authority", err)
	}

	if _, err := loadRoots(filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Error("loadRoots of a missing file succeeded")
	}
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRoots(empty); err == nil {
		t.Error("loadRoots of a file without certificates succeeded")
	}
}

// TestDisableVerifyRejectedOnMoqt: -tls-disable-verify (TLS_DISABLE_VERIFY)
// with a moqt:// relay is refused at once, before any packet is sent. On
// https:// (WebTransport) the flag keeps its meaning.
func TestDisableVerifyRejectedOnMoqt(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	h := &harness{relayURL: "moqt://" + pc.LocalAddr().String(), insecure: true}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	start := time.Now()
	sess, err := h.connect(ctx)
	if err == nil {
		_ = sess.Close(0, "")
		t.Fatal("connect succeeded with verification switched off")
	}
	if !errors.Is(err, errInsecureMoqt) {
		t.Errorf("connect: %v, want errInsecureMoqt", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("connect took %v: it retried instead of refusing at once", d)
	}
	_ = pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, _, err := pc.ReadFrom(make([]byte, 1500)); err == nil {
		t.Errorf("the client sent a %d-byte packet before refusing", n)
	}

	if cfg := h.webTransport().TLSClientConfig; !cfg.InsecureSkipVerify {
		t.Error("-tls-disable-verify no longer reaches the https:// dial")
	}
}
