package dial

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/floatdrop/moq-go/pkg/moqt/uri"
)

// authority is a test CA: a root, or an intermediate under another.
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// sign creates a certificate from tmpl under parent (self-signed when nil).
func sign(t *testing.T, tmpl *x509.Certificate, parent *authority) *authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Now().Add(-time.Hour)
		tmpl.NotAfter = time.Now().Add(time.Hour)
	}
	issuer, issuerKey := tmpl, key
	if parent != nil {
		issuer, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &authority{cert: cert, key: key}
}

// newCA creates a CA under parent (a root when nil).
func newCA(t *testing.T, name string, parent *authority) *authority {
	t.Helper()
	return sign(t, &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, parent)
}

// serverLeaf is the template of a server certificate for dNSName name.
func serverLeaf(name string) *x509.Certificate {
	return &x509.Certificate{
		Subject:     pkix.Name{CommonName: "leaf"},
		DNSNames:    []string{name},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
}

func mustParse(t *testing.T, raw string) *uri.URI {
	t.Helper()
	u, err := uri.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// TestVerifyPeerChain: verifyPeer checks the chain against the given roots
// and then the name, from the certificates of the handshake alone.
func TestVerifyPeerChain(t *testing.T) {
	root, unknown := newCA(t, "root", nil), newCA(t, "unknown", nil)
	inter := newCA(t, "intermediate", root)
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	verify := verifyPeer(roots, mustParse(t, "moqt://hub.example:4433/room"))

	expired := serverLeaf("hub.example")
	expired.NotBefore, expired.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	clientOnly := serverLeaf("hub.example")
	clientOnly.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	good := sign(t, serverLeaf("hub.example"), root).cert
	bad := sign(t, serverLeaf("hub.example"), unknown).cert
	viaInter := sign(t, serverLeaf("hub.example"), inter).cert

	for _, tc := range []struct {
		name  string
		state tls.ConnectionState
		ok    bool
	}{
		{"leaf of the given CA, matching name", tls.ConnectionState{PeerCertificates: []*x509.Certificate{good}}, true},
		{"leaf of an unknown CA, matching name", tls.ConnectionState{PeerCertificates: []*x509.Certificate{bad}}, false},
		{"expired leaf", tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{sign(t, expired, root).cert},
		}, false},
		{"intermediate sent in the handshake", tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{viaInter, inter.cert},
		}, true},
		{"intermediate missing", tls.ConnectionState{PeerCertificates: []*x509.Certificate{viaInter}}, false},
		{"valid chain, another name", tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{sign(t, serverLeaf("other.example"), root).cert},
		}, false},
		{"client-auth leaf", tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{sign(t, clientOnly, root).cert},
		}, false},
		{"no certificate", tls.ConnectionState{}, false},
		{"resumed, good chain", tls.ConnectionState{
			DidResume: true, PeerCertificates: []*x509.Certificate{good},
		}, true},
		{"resumed, bad chain", tls.ConnectionState{
			DidResume: true, PeerCertificates: []*x509.Certificate{bad},
		}, false},
		{"resumed, no certificate", tls.ConnectionState{DidResume: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verify(tc.state); (err == nil) != tc.ok {
				t.Errorf("verifyPeer = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

// touched are the packages whose non-test sources the scan below reads.
var touched = []string{
	"internal/dial", "cmd/interop-client", "pkg/moqt/uri", "pkg/moqt/session/quicconn",
}

// funcsUsing returns "package.function" for every function of the touched
// packages' non-test sources whose body holds a node that match accepts, once
// per such node.
func funcsUsing(t *testing.T, match func(ast.Node) bool) []string {
	t.Helper()
	var out []string
	for _, pkg := range touched {
		files, err := filepath.Glob(filepath.Join("..", "..", pkg, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no sources for %s: %v", pkg, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, decl := range f.Decls {
				name := "(package level)"
				if fn, ok := decl.(*ast.FuncDecl); ok {
					name = fn.Name.Name
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					if n != nil && match(n) {
						out = append(out, pkg+"."+name)
					}
					return true
				})
			}
		}
	}
	slices.Sort(out)
	return out
}

// setsField reports whether n gives a value to a field called name: a keyed
// composite-literal element or an assignment through a selector.
func setsField(n ast.Node, name string) bool {
	switch n := n.(type) {
	case *ast.KeyValueExpr:
		id, ok := n.Key.(*ast.Ident)
		return ok && id.Name == name
	case *ast.AssignStmt:
		for _, lhs := range n.Lhs {
			if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == name {
				return true
			}
		}
	}
	return false
}

// selects reports whether n is a selector expression x.name.
func selects(n ast.Node, name string) bool {
	sel, ok := n.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == name
}

// TestTLSConfigSkipImpliesVerifier: newTLSConfig switches the stock verifier
// off only together with its own, and nothing else on the moqt:// path
// switches it off. The one other assignment is the -tls-disable-verify
// branch of the https:// (WebTransport) dial, in webTransport, reached only
// through dialWebTransport from dialOnce's "https" case.
func TestTLSConfigSkipImpliesVerifier(t *testing.T) {
	for _, raw := range []string{"moqt://hub.example", "moqt://127.0.0.1", "moqt://[::1]"} {
		cfg := newTLSConfig(mustParse(t, raw), nil, []string{"moqt-22"})
		if !cfg.InsecureSkipVerify || cfg.VerifyConnection == nil {
			t.Errorf("%s: InsecureSkipVerify=%v, VerifyConnection set=%v; want both",
				raw, cfg.InsecureSkipVerify, cfg.VerifyConnection != nil)
		}
		if cfg.ClientSessionCache != nil {
			t.Errorf("%s: ClientSessionCache is set; a resumed handshake carries no certificate", raw)
		}
	}

	got := funcsUsing(t, func(n ast.Node) bool { return setsField(n, "InsecureSkipVerify") })
	want := []string{"cmd/interop-client.webTransport", "internal/dial.newTLSConfig"}
	if !slices.Equal(got, want) {
		t.Errorf("InsecureSkipVerify is assigned in %v, want exactly %v", got, want)
	}
	for callee, caller := range map[string]string{
		"webTransport":     "cmd/interop-client.dialWebTransport",
		"dialWebTransport": "cmd/interop-client.dialOnce",
	} {
		got := funcsUsing(t, func(n ast.Node) bool { return selects(n, callee) })
		if !slices.Equal(got, []string{caller}) {
			t.Errorf("%s is used in %v, want only %s", callee, got, caller)
		}
	}
}

// TestSNI: the server name is the canonical host of a name, and absent for
// an IP literal (RFC 6066 section 3 allows only DNS names).
func TestSNI(t *testing.T) {
	for raw, want := range map[string]string{
		"moqt://Hub.Example:4433": "hub.example",
		"moqt://hub.example./x":   "hub.example",
		"moqt://127.0.0.1":        "",
		"moqt://[::1]":            "",
	} {
		if got := newTLSConfig(mustParse(t, raw), nil, nil).ServerName; got != want {
			t.Errorf("%s: ServerName = %q, want %q", raw, got, want)
		}
	}
}
