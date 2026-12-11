package uri

import (
	"crypto/x509"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Canonical returns the draft-jennings-moq-uri-01 section 4 form: scheme and
// host lowercased, unreserved percent-escapes decoded, port always written
// (443 when absent or empty), one trailing "." of a reg-name dropped, "." and
// ".." segments kept, fragment dropped.
func (u *URI) Canonical() string {
	s := u.canonicalNoQuery()
	if u.RawQuery != "" {
		s += "?" + normalizeEscapes(u.RawQuery, false)
	}
	return s
}

// canonicalNoQuery is Canonical without the query.
func (u *URI) canonicalNoQuery() string {
	host := u.CanonicalHost()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := strings.TrimLeft(u.Port, "0")
	if port == "" {
		port = "0"
	}
	return Scheme + "://" + host + ":" + port + normalizeEscapes(u.Path, false)
}

// CanonicalHost returns the host of the section 4 form: a reg-name
// lowercased, with its unreserved percent-escapes decoded and one trailing
// "." dropped, or an IP literal lowercased and without its brackets.
func (u *URI) CanonicalHost() string {
	host := u.Authority
	if strings.HasPrefix(host, "[") {
		return strings.ToLower(host[1:strings.IndexByte(host, ']')])
	}
	host, _, _ = strings.Cut(host, ":")
	return strings.TrimSuffix(normalizeEscapes(host, true), ".")
}

// normalizeEscapes applies RFC 3986 6.2.2.1 and 6.2.2.2: an escape of an
// unreserved character is decoded, any other gets uppercase hex digits.
// lower also lowercases everything outside the kept escapes (a host).
func normalizeEscapes(s string, lower bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil && !isUnreserved(byte(v)) {
				b.WriteString(strings.ToUpper(s[i : i+3]))
				i += 2
				continue
			} else if err == nil {
				c = byte(v)
				i += 2
			}
		}
		if lower && 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// VerifyIdentity reports nil when one subjectAltName of cert matches u
// (draft-jennings-moq-uri-01 section 5): a dNSName equal to the canonical
// host (no wildcard: "*" is an ordinary byte), an iPAddress equal to an
// IP-literal host, or a URI name whose canonical form equals u's without
// query and fragment. The subject Common Name is never read. It does not look
// at the chain.
func VerifyIdentity(u *URI, cert *x509.Certificate) error {
	host := u.CanonicalHost()
	if ip, err := netip.ParseAddr(host); err == nil {
		for _, san := range cert.IPAddresses {
			if a, ok := netip.AddrFromSlice(san); ok && a.Unmap() == ip.Unmap() {
				return nil
			}
		}
	} else {
		for _, san := range cert.DNSNames {
			if strings.TrimSuffix(strings.ToLower(san), ".") == host {
				return nil
			}
		}
	}
	for _, san := range cert.URIs {
		if name, err := Parse(san.String()); err == nil && name.canonicalNoQuery() == u.canonicalNoQuery() {
			return nil
		}
	}
	return fmt.Errorf("uri: no subjectAltName of the certificate matches %s", u.canonicalNoQuery())
}
