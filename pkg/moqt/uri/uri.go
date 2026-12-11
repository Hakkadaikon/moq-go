// Package uri parses and validates "moqt" URIs and their fragment identifiers
// as defined by draft-ietf-moq-transport-22 §6.1 and §6.1.1.
//
//	moqt-URI = "moqt" "://" authority path-abempty [ "?" query ]
//
// A parsed [URI] exposes everything the connection-setup paths need:
// [URI.HostPort] for dialing (applying the §6.1.2 default port of 443),
// [URI.Authority] and [URI.PathAndQuery] for the AUTHORITY / PATH Setup
// Options carried on a native-QUIC connection (§6.2.2 / §9.1), and
// [URI.HTTPSURL] for the https URL a WebTransport client connects to
// (§6.2.1). Fragments are parsed and validated but, per §6.1.1, are processed
// locally by the client and never transmitted to the server.
//
// The package depends only on the standard library so it can be used from any
// layer of the stack without pulling in the session machinery.
package uri

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Scheme is the URI scheme defined for MOQT servers (§6.1).
const Scheme = "moqt"

// DefaultPort is used when the authority omits an explicit port (§6.1.2:
// "If the port is omitted in the URI, a default port of 443 is used").
const DefaultPort = "443"

// URI is a parsed, validated "moqt" URI (§6.1).
type URI struct {
	// Authority is the host[:port] exactly as supplied (no default port
	// filled in). The host subcomponent is guaranteed non-empty.
	Authority string

	// Host is the host subcomponent of the authority, without any port.
	Host string

	// Port is the explicit port from the authority, or [DefaultPort] when the
	// authority omitted one.
	Port string

	// Path is the path-abempty component: either empty or beginning with "/".
	Path string

	// RawQuery is the query component without its leading "?", empty when the
	// URI carried no query.
	RawQuery string

	// Fragment is the parsed fragment identifier, or nil when the URI carried
	// none. Per §6.1.1 the fragment is processed locally and never sent to
	// the server.
	Fragment *Fragment
}

// Fragment is a parsed moqt URI fragment identifier (§6.1.1):
//
//	moqt://example.com/app#<type>:<value>
type Fragment struct {
	// Type is the registered fragment type identifier: a non-empty string of
	// ASCII lowercase letters, digits, and hyphens (a-z, 0-9, -).
	Type string

	// Value is the type-specific value following the first colon. Its
	// semantics are defined by the specification that registers Type.
	Value string
}

// Parse parses and validates a "moqt" URI per §6.1 / §6.1.1 and RFC 3986.
// It returns an error when the scheme is not "moqt", the URI is not
// hierarchical, any component leaves the RFC 3986 grammar, the authority
// has userinfo or a host with no canonical form (see checkHost), the port
// is above 65535, or a present fragment does not match the "type:value"
// grammar.
//
// It splits the URI itself rather than through net/url, which refuses a
// percent-escape of an ASCII byte in a host and accepts userinfo, raw
// non-ASCII bytes and zone identifiers.
func Parse(raw string) (*URI, error) {
	scheme, rest, ok := strings.Cut(raw, ":")
	if !ok || !strings.EqualFold(scheme, Scheme) {
		return nil, fmt.Errorf("uri: %q: scheme is not %q", raw, Scheme)
	}
	// An opaque form like "moqt:foo" is rejected.
	rest, ok = strings.CutPrefix(rest, "//")
	if !ok {
		return nil, fmt.Errorf("uri: %q is not hierarchical (expected %s://)", raw, Scheme)
	}
	rest, frag, hasFragment := strings.Cut(rest, "#")
	rest, query, _ := strings.Cut(rest, "?")
	authority, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}

	// Userinfo has no place in a relay's identity, and "moqt://a@b" reads
	// as a relay "a" to a person while it dials "b".
	if strings.Contains(authority, "@") {
		return nil, fmt.Errorf("uri: %q has userinfo", raw)
	}
	// §6.1: "The authority portion MUST NOT contain an empty host portion."
	if err := CheckAuthority(authority); err != nil {
		return nil, err
	}
	if err := CheckPathAndQuery(path + "?" + query); err != nil {
		return nil, err
	}
	rawHost, port, _ := splitHostPort(authority)
	host, err := checkHost(rawHost)
	if err != nil {
		return nil, fmt.Errorf("uri: %q: %w", raw, err)
	}
	if port == "" {
		port = DefaultPort
	} else if n, err := strconv.Atoi(port); err != nil || n > 65535 {
		return nil, fmt.Errorf("uri: %q: port above 65535", raw)
	}

	out := &URI{
		Authority: authority,
		Host:      host,
		Port:      port,
		// The RAW path-abempty component: decoding it would turn "/a%3Fb"
		// into "/a?b", making the PATH Setup Option (§6.2.2, §9.1.2)
		// ambiguous and String()/HTTPSURL() emit invalid URIs.
		Path:     path,
		RawQuery: query,
	}

	// A '#' in the raw URI introduces a fragment component (§6.1.1). When
	// present it MUST match the "type:value" grammar, so a present-but-empty
	// or colon-less fragment is an error rather than silently ignored.
	if hasFragment {
		decoded, err := url.PathUnescape(frag)
		if err != nil || !validChars(frag, ":@/?", true) {
			return nil, fmt.Errorf("uri: %q: invalid fragment", raw)
		}
		frag, err := parseFragment(decoded)
		if err != nil {
			return nil, err
		}
		out.Fragment = frag
	}

	return out, nil
}

// maxHost is the longest host name, in bytes (RFC 1034 3.1, RFC 3986 3.2.2).
const maxHost = 255

// checkHost returns the host of a syntactically valid authority with its
// percent-escapes decoded and the brackets of an IP literal removed. It
// refuses a host that has no canonical form to compare a certificate with:
// an IP literal that is not an IPv6 address, a reg-name with an escape
// outside printable ASCII (an internationalized name is not converted, it
// has to be written as A-labels), and a reg-name that is empty, longer than
// maxHost or still ends in "." once one trailing "." is set aside.
func checkHost(raw string) (string, error) {
	if strings.HasPrefix(raw, "[") {
		host := raw[1 : len(raw)-1]
		if _, err := netip.ParseAddr(host); err != nil {
			return "", errors.New("IP literal is not an IPv6 address")
		}
		return host, nil
	}
	host, err := url.PathUnescape(raw)
	if err != nil {
		return "", err
	}
	for i := range len(host) {
		if host[i] < 0x21 || host[i] > 0x7E {
			return "", errors.New("host byte outside printable ASCII")
		}
	}
	name := strings.TrimSuffix(host, ".")
	if name == "" || len(name) > maxHost || strings.HasSuffix(name, ".") {
		return "", errors.New("host is empty, too long or ends in \"..\"")
	}
	return host, nil
}

// parseFragment validates the "type:value" grammar of §6.1.1 against the
// (percent-decoded) fragment text.
func parseFragment(frag string) (*Fragment, error) {
	typ, val, ok := strings.Cut(frag, ":")
	if !ok {
		return nil, fmt.Errorf("uri: fragment %q missing \"type:value\" colon (§6.1.1)", frag)
	}
	if !validFragmentType(typ) {
		return nil, fmt.Errorf(
			"uri: fragment type %q must be a non-empty run of ASCII [a-z0-9-] (§6.1.1)", typ)
	}
	return &Fragment{Type: typ, Value: val}, nil
}

// validFragmentType reports whether s is a non-empty run of ASCII lowercase
// letters, digits, and hyphens (§6.1.1).
func validFragmentType(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '-':
		default:
			return false
		}
	}
	return true
}

// HostPort returns the "host:port" string for dialing, applying the §6.1.2
// default port of 443 when the URI omitted one.
func (u *URI) HostPort() string {
	return net.JoinHostPort(u.Host, u.Port)
}

// PathAndQuery returns the path-abempty with the query appended, the value to
// carry in the PATH Setup Option (§6.2.2 / §9.1.2). It is empty when the
// URI has neither a path nor a query.
func (u *URI) PathAndQuery() string {
	if u.RawQuery == "" {
		return u.Path
	}
	return u.Path + "?" + u.RawQuery
}

// HTTPSURL converts the moqt URI to the https URL a WebTransport client
// connects to (§6.2.1): the scheme is replaced with https and the authority,
// path, and query are preserved. The fragment is omitted because it is
// processed locally and never sent to the server (§6.1.1).
func (u *URI) HTTPSURL() string {
	var b strings.Builder
	b.WriteString("https://")
	b.WriteString(u.Authority)
	b.WriteString(u.Path)
	if u.RawQuery != "" {
		b.WriteByte('?')
		b.WriteString(u.RawQuery)
	}
	return b.String()
}

// String reconstructs the moqt URI, including any fragment. The authority is
// emitted exactly as parsed, so a URI that omitted its port round-trips
// without a default port appearing.
func (u *URI) String() string {
	var b strings.Builder
	b.WriteString(Scheme)
	b.WriteString("://")
	b.WriteString(u.Authority)
	b.WriteString(u.Path)
	if u.RawQuery != "" {
		b.WriteByte('?')
		b.WriteString(u.RawQuery)
	}
	if u.Fragment != nil {
		b.WriteByte('#')
		b.WriteString(u.Fragment.Type)
		b.WriteByte(':')
		b.WriteString(u.Fragment.Value)
	}
	return b.String()
}
