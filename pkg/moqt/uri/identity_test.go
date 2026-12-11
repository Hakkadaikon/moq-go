package uri

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"net/url"
	"strings"
	"testing"
)

// canonicalVectors is transcribed by hand from the array VECS in
// examples/moqt_chat/frontend/src/lib/__tests__/moqtUri.test.ts:5 of the
// wired SDK at commit e3fd23b32a7b7d533d2d3bba187b83cf6134dc0a (the same
// rows as its tests/app/moquri_test.c). want == "" means the URI is refused.
//
// One row differs from the source on purpose: "moqt://h#f" is "moqt://h:443"
// there, but Parse requires the "type:value" fragment grammar of
// draft-ietf-moq-transport-22 6.1.1 and refuses it. "moqt://h#t:f" is added
// to keep the fragment-only case.
var canonicalVectors = []struct{ in, want string }{
	{"moqt://Example.COM/app", "moqt://example.com:443/app"},
	{"MOQT://example.com", "moqt://example.com:443"},
	{"moqt://example.com./x", "moqt://example.com:443/x"},
	{"moqt://example.com../x", ""},
	{"moqt://example.com:0443/a", "moqt://example.com:443/a"},
	{"moqt://example.com:/a", "moqt://example.com:443/a"},
	{"moqt://example.com:4433/a?b=1#frag:x", "moqt://example.com:4433/a?b=1"},
	{"moqt://ex%41mple.com/%7euser/%2f", "moqt://example.com:443/~user/%2F"},
	{"moqt://example.com/a/../b/./c", "moqt://example.com:443/a/../b/./c"},
	{"moqt://example.com/.well-known/moqt", "moqt://example.com:443/.well-known/moqt"},
	{"moqt://192.0.2.1:4433", "moqt://192.0.2.1:4433"},
	{"moqt://[2001:DB8::1]:8443/", "moqt://[2001:db8::1]:8443/"},
	{"moqt://[fe80::1%25eth0]/", ""},
	{"moqt://[v1.x]/", ""},
	{"moqt://user@example.com/", ""},
	{"moqt:///path", ""},
	{"moqt://.:443/", ""},
	{"moqt://ex%C3%A4mple.com/", ""},
	{"moqt://ex\xC3\xA4mple.com/", ""},
	{"moqt://example.com:65536/", ""},
	{"moqt://example.com/%zz", ""},
	{"https://example.com/", ""},
	{"moqt://a%3ab.com", "moqt://a%3Ab.com:443"},
	{"moqt://a%00b.com/", ""},
	{"moqt://a%20b.com/", ""},
	{"moqt://exa mple.com/", ""},
	{"moqt://h/a b", ""},
	{"moqt://h:65535", "moqt://h:65535"},
	{"moqt://h:0", "moqt://h:0"},
	{"moqt://h:000", "moqt://h:0"},
	{"moqt://h?x", "moqt://h:443?x"},
	{"moqt://h#f", ""},
	{"moqt://h#t:f", "moqt://h:443"},
	{"moqt://h%2E", "moqt://h:443"},
	{"moqt://h%2E%2E", ""},
	{"moqt://h/A%41?B=C", "moqt://h:443/AA?B=C"},
}

// TestCanonicalVectors: Canonical is the draft-jennings-moq-uri-01 section 4
// form, and canonicalizing it again changes nothing.
func TestCanonicalVectors(t *testing.T) {
	for _, v := range canonicalVectors {
		u, err := Parse(v.in)
		if v.want == "" {
			if err == nil {
				t.Errorf("Parse(%q) = %q, want it refused", v.in, u.Canonical())
			}
			continue
		}
		if err != nil {
			t.Errorf("Parse(%q): %v", v.in, err)
			continue
		}
		got := u.Canonical()
		if got != v.want {
			t.Errorf("Canonical(%q) = %q, want %q", v.in, got, v.want)
		}
		if again, err := Parse(got); err != nil || again.Canonical() != got {
			t.Errorf("Canonical(%q) is not idempotent: %v", got, err)
		}
	}
}

// TestVerifyIdentity: the name check of draft-jennings-moq-uri-01 section 5.
func TestVerifyIdentity(t *testing.T) {
	uriName := func(s string) []*url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return []*url.URL{u}
	}
	for _, tc := range []struct {
		name string
		cert x509.Certificate
		uri  string
		ok   bool
	}{
		{"dNSName, case and trailing dot", x509.Certificate{DNSNames: []string{"hub.example"}}, "moqt://HUB.example./x", true},
		{"dNSName written with case and dot", x509.Certificate{DNSNames: []string{"Hub.Example."}}, "moqt://hub.example", true},
		{"another dNSName", x509.Certificate{DNSNames: []string{"other.example"}}, "moqt://hub.example", false},
		{"common name only", x509.Certificate{Subject: pkix.Name{CommonName: "hub.example"}}, "moqt://hub.example", false},
		{"wildcard dNSName", x509.Certificate{DNSNames: []string{"*.example"}}, "moqt://a.example", false},
		{"iPAddress v4", x509.Certificate{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}, "moqt://127.0.0.1:4433", true},
		{"another iPAddress", x509.Certificate{IPAddresses: []net.IP{net.ParseIP("127.0.0.2")}}, "moqt://127.0.0.1:4433", false},
		{"dNSName that spells the IP", x509.Certificate{DNSNames: []string{"127.0.0.1"}}, "moqt://127.0.0.1:4433", false},
		{"iPAddress v6", x509.Certificate{IPAddresses: []net.IP{net.ParseIP("::1")}}, "moqt://[::1]", true},
		{
			"URI name, query and fragment ignored",
			x509.Certificate{URIs: uriName("moqt://hub.example:443/room")},
			"moqt://hub.example/room?x=1#f:v", true,
		},
		{"URI name, other path", x509.Certificate{URIs: uriName("moqt://hub.example:443/room")}, "moqt://hub.example/other", false},
		{"URI name, other port", x509.Certificate{URIs: uriName("moqt://hub.example:4433/room")}, "moqt://hub.example/room", false},
		{"URI name, other scheme", x509.Certificate{URIs: uriName("https://hub.example:443/room")}, "moqt://hub.example/room", false},
		{"no names", x509.Certificate{}, "moqt://hub.example", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := Parse(tc.uri)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyIdentity(u, &tc.cert); (err == nil) != tc.ok {
				t.Errorf("VerifyIdentity(%q) = %v, want ok=%v", tc.uri, err, tc.ok)
			}
		})
	}
}

// TestParseRefusals: what Parse refuses, so that it is refused before any
// dial. A host is ASCII only: an internationalized name is not converted to
// its A-labels, it has to be written as them.
func TestParseRefusals(t *testing.T) {
	long := strings.Repeat("a", 255)
	for _, tc := range []struct {
		name, raw string
		ok        bool
	}{
		{"non-ASCII byte in the host", "moqt://b\xC3\xBCcher.example/", false},
		{"host escape of a non-ASCII byte", "moqt://b%C3%BCcher.example/", false},
		{"host escape of a control", "moqt://a%00b.example/", false},
		{"host escape of a space", "moqt://a%20b.example/", false},
		{"host escape of DEL", "moqt://a%7Fb.example/", false},
		{"host escape of a printable byte", "moqt://a%21b.example/", true},
		{"A-label host", "moqt://xn--bcher-kva.example/", true},
		{"userinfo", "moqt://user@hub.example/", false},
		{"userinfo with a password", "moqt://user:pw@hub.example/", false},
		{"empty host", "moqt://:4433/", false},
		{"empty host, no port", "moqt:///room", false},
		{"host of one dot", "moqt://./", false},
		{"another scheme", "https://hub.example/", false},
		{"no scheme", "hub.example:4433", false},
		{"opaque form", "moqt:hub.example", false},
		{"port above 65535", "moqt://hub.example:65536", false},
		{"port 65535", "moqt://hub.example:65535", true},
		{"zone identifier", "moqt://[fe80::1%25eth0]/", false},
		{"IPvFuture literal", "moqt://[v1.x]/", false},
		{"fragment with a space", "moqt://hub.example/#t:a b", false},
		{"fragment with a bad escape", "moqt://hub.example/#t:%zz", false},
		{"fragment with an escape", "moqt://hub.example/#t:a%20b", true},
		{"host of 255 bytes", "moqt://" + long, true},
		{"host of 255 bytes and a trailing dot", "moqt://" + long + ".", true},
		{"host of 256 bytes", "moqt://" + long + "a", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if u, err := Parse(tc.raw); (err == nil) != tc.ok {
				t.Errorf("Parse(%q) = %+v, %v; want ok=%v", tc.raw, u, err, tc.ok)
			}
		})
	}
}
