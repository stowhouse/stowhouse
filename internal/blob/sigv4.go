package blob

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// This file is a minimal AWS Signature Version 4 signer for S3 requests with
// the Authorization header, written against the published specification
// (https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html)
// instead of pulling in the AWS SDK (ADR 0006). It covers exactly what the S3
// backend sends: single-chunk payloads whose SHA-256 is known before the
// request is sent, and URLs that carry the signature in their query, for a
// GET (sigv4-query-string-auth.html). It does not implement chunked
// (aws-chunked) uploads or SigV4a.

const (
	sigV4Algorithm = "AWS4-HMAC-SHA256"
	sigV4Service   = "s3"
	amzDateFormat  = "20060102T150405Z"

	headerAmzDate          = "X-Amz-Date"
	headerAmzContentSHA256 = "X-Amz-Content-Sha256"
	headerAmzSecurityToken = "X-Amz-Security-Token" //nolint:gosec // A header name, not a credential.
)

// emptySHA256 is the hex SHA-256 of an empty payload.
const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// Credentials are the static AWS-style credentials used to sign requests.
type Credentials struct {
	// AccessKeyID identifies the key. Required.
	AccessKeyID string
	// SecretAccessKey signs requests. Required.
	SecretAccessKey string
	// SessionToken is set for temporary credentials and sent as
	// X-Amz-Security-Token; empty means none.
	SessionToken string
}

// String hides the secret parts so Credentials can never leak through a log
// line or a %v.
func (c Credentials) String() string {
	return "Credentials{AccessKeyID: " + c.AccessKeyID + ", SecretAccessKey: <redacted>}"
}

// GoString implements fmt.GoStringer for %#v with the same redaction.
func (c Credentials) GoString() string { return c.String() }

// SignV4 signs req for service in region with creds, as sigV4Signer.sign
// does. It is for the few requests other packages send to AWS services
// (internal/cloudauth).
func SignV4(req *http.Request, payloadHash, region, service string, creds Credentials, now time.Time) {
	(&sigV4Signer{region: region, service: service, creds: creds}).sign(req, payloadHash, now)
}

type sigV4Signer struct {
	region string
	// service is the signing name, "" for S3.
	service string
	creds   Credentials
}

// sign adds X-Amz-Date, X-Amz-Content-Sha256 (for S3), X-Amz-Security-Token (for
// session credentials) and Authorization to req. payloadHash is the lowercase
// hex SHA-256 of the body that will be sent.
//
// Every header already in req.Header is signed, plus Host, except
// User-Agent (proxies rewrite it) and Authorization itself. req.URL.Path is
// canonicalised with S3's single URI encoding, so the caller must send
// exactly that encoding on the wire (see uriEncode).
func (s *sigV4Signer) sign(req *http.Request, payloadHash string, now time.Time) {
	now = now.UTC()
	amzDate := now.Format(amzDateFormat)
	req.Header.Set(headerAmzDate, amzDate)
	service := s.service
	if service == "" {
		service = sigV4Service
	}
	if service == sigV4Service {
		// Only S3 wants the payload's hash in a header of its own.
		req.Header.Set(headerAmzContentSHA256, payloadHash)
	}
	if s.creds.SessionToken != "" {
		req.Header.Set(headerAmzSecurityToken, s.creds.SessionToken)
	}
	req.Header.Del("Authorization")

	canonical, signedHeaders := canonicalRequest(req, payloadHash)
	req.Header.Set("Authorization", sigV4Algorithm+" Credential="+s.creds.AccessKeyID+"/"+s.scope(service, now)+
		",SignedHeaders="+signedHeaders+",Signature="+s.signature(canonical, service, now))
}

// scope is the credential scope of a signature made at now, which is in UTC.
func (s *sigV4Signer) scope(service string, now time.Time) string {
	return now.Format("20060102") + "/" + s.region + "/" + service + "/aws4_request"
}

func (s *sigV4Signer) signature(canonical, service string, now time.Time) string {
	sum := sha256.Sum256([]byte(canonical))
	stringToSign := sigV4Algorithm + "\n" + now.Format(amzDateFormat) + "\n" + s.scope(service, now) + "\n" + hex.EncodeToString(sum[:])

	key := hmacSHA256([]byte("AWS4"+s.creds.SecretAccessKey), now.Format("20060102"))
	key = hmacSHA256(key, s.region)
	key = hmacSHA256(key, service)
	key = hmacSHA256(key, "aws4_request")
	return hex.EncodeToString(hmacSHA256(key, stringToSign))
}

// presign makes u, whose path is encoded as uriEncode does it, a URL that
// anyone may GET from S3 for lifetime from now on. It replaces u's query
// with overrides, the response headers S3 is told to answer with, and the
// signature. Only the host is signed of the headers: a client sends what it
// likes, Range above all.
func (s *sigV4Signer) presign(u *url.URL, overrides url.Values, now time.Time, lifetime time.Duration) {
	now = now.UTC()
	q := url.Values{
		"X-Amz-Algorithm":     {sigV4Algorithm},
		"X-Amz-Credential":    {s.creds.AccessKeyID + "/" + s.scope(sigV4Service, now)},
		headerAmzDate:         {now.Format(amzDateFormat)},
		"X-Amz-Expires":       {strconv.FormatInt(int64(lifetime/time.Second), 10)},
		"X-Amz-SignedHeaders": {"host"},
	}
	if s.creds.SessionToken != "" {
		q.Set(headerAmzSecurityToken, s.creds.SessionToken)
	}
	maps.Copy(q, overrides)
	u.RawQuery = canonicalQuery(q.Encode())
	canonical, _ := canonicalRequest(&http.Request{Method: http.MethodGet, URL: u}, "UNSIGNED-PAYLOAD")
	u.RawQuery += "&X-Amz-Signature=" + s.signature(canonical, sigV4Service, now)
}

// canonicalRequest returns the SigV4 canonical request for req and the
// semicolon-separated list of signed header names.
func canonicalRequest(req *http.Request, payloadHash string) (canonical, signedHeaders string) {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	headers := map[string]string{"host": strings.TrimSpace(host)}
	for name, values := range req.Header {
		lower := strings.ToLower(name)
		if lower == "authorization" || lower == "user-agent" {
			continue
		}
		trimmed := make([]string, len(values))
		for i, v := range values {
			trimmed[i] = strings.Join(strings.Fields(v), " ")
		}
		headers[lower] = strings.Join(trimmed, ",")
	}
	names := make([]string, 0, len(headers))
	for n := range headers {
		names = append(names, n)
	}
	slices.Sort(names)

	var b strings.Builder
	b.WriteString(req.Method)
	b.WriteByte('\n')
	p := uriEncode(req.URL.Path, false)
	if p == "" {
		p = "/"
	}
	b.WriteString(p)
	b.WriteByte('\n')
	b.WriteString(canonicalQuery(req.URL.RawQuery))
	b.WriteByte('\n')
	for _, n := range names {
		b.WriteString(n)
		b.WriteByte(':')
		b.WriteString(headers[n])
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	signedHeaders = strings.Join(names, ";")
	b.WriteString(signedHeaders)
	b.WriteByte('\n')
	b.WriteString(payloadHash)
	return b.String(), signedHeaders
}

// canonicalQuery sorts the query parameters by name, then value, and encodes
// both with uriEncode. A parameter without '=' ("?uploads") is "uploads=".
func canonicalQuery(raw string) string {
	if raw == "" {
		return ""
	}
	type kv struct{ k, v string }
	var params []kv
	for part := range strings.SplitSeq(raw, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		// Undecodable escapes are signed as sent; S3 will reject the request.
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		if dv, err := url.QueryUnescape(v); err == nil {
			v = dv
		}
		params = append(params, kv{uriEncode(k, true), uriEncode(v, true)})
	}
	slices.SortFunc(params, func(a, b kv) int {
		if c := strings.Compare(a.k, b.k); c != 0 {
			return c
		}
		return strings.Compare(a.v, b.v)
	})
	var b strings.Builder
	for i, p := range params {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String()
}

// uriEncode percent-encodes every byte of s except the unreserved characters
// A-Z a-z 0-9 - . _ ~ and, when encodeSlash is false, '/'. This is the
// encoding SigV4 specifies; it differs from net/url's, which leaves
// characters such as '$' and ':' alone in paths.
func uriEncode(s string, encodeSlash bool) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '.', c == '_', c == '~', c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0xf])
		}
	}
	return b.String()
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}
