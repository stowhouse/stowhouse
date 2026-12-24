package blob

// This file gets temporary S3 credentials from the places AWS hands them to
// a workload, without the AWS SDK (ADR 0010):
//
//   - IRSA web identity: the projected service account token is exchanged
//     at STS with AssumeRoleWithWebIdentity.
//   - EKS Pod Identity: the node's Pod Identity agent answers with
//     credentials for the pod's token.
//   - EC2 instance metadata, IMDSv2 only.
//
// Each source is one small HTTP exchange. credentialCache holds the answer
// and replaces it before it expires. Nothing here formats a credential, a
// token or a response body into an error or a log line.

import (
	"cmp"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/credcache"
	"github.com/stowhouse/stowhouse/internal/netguard"
)

const (
	// imdsTokenTTL is the lifetime asked for an IMDSv2 session token. One
	// token is used for the two reads that follow and then dropped.
	imdsTokenTTL = "60"
	// DefaultIMDSEndpoint is the IPv4 instance metadata endpoint.
	DefaultIMDSEndpoint = "http://169.254.169.254"

	stsAPIVersion = "2011-06-15"

	// imdsCodeUnauthorized is the failure Code instance metadata documents
	// for a role whose trust policy does not let EC2 assume it.
	imdsCodeUnauthorized = "AssumeRoleUnauthorizedAccess"
)

// defaultSTSEndpoint is the regional STS endpoint. The global one
// (sts.amazonaws.com) is never used: it is one region's, whatever region
// the bucket is in.
func defaultSTSEndpoint(region string) string {
	if strings.HasPrefix(region, "cn-") {
		return "https://sts." + region + ".amazonaws.com.cn"
	}
	return "https://sts." + region + ".amazonaws.com"
}

// CredentialsProvider supplies the credentials each request is signed
// with. Retrieve is called once per request and must be fast when nothing
// has changed.
type CredentialsProvider interface {
	Retrieve(ctx context.Context) (Credentials, error)
}

// CredentialsError is a failure to obtain credentials. It is not retried
// as an S3 request would be: the provider paces its own attempts.
type CredentialsError struct {
	// Service is what the credentials are for, "s3" when empty.
	Service string
	// Source names where the credentials come from, for example
	// "web-identity".
	Source string
	Err    error
}

func (e *CredentialsError) Error() string {
	return cmp.Or(e.Service, "s3") + " credentials (" + e.Source + "): " + e.Err.Error()
}
func (e *CredentialsError) Unwrap() error { return e.Err }

// staticCredentials is the provider for keys read once at start.
type staticCredentials Credentials

func (c staticCredentials) Retrieve(context.Context) (Credentials, error) {
	return Credentials(c), nil
}

// credentialSource fetches temporary credentials. A zero expiry means the
// source stated none.
type credentialSource interface {
	name() string
	fetch(ctx context.Context) (Credentials, time.Time, error)
}

// credentialCache is a CredentialsProvider over a credentialSource: a
// credcache.Cache of its answers.
type credentialCache struct {
	source credentialSource
	*credcache.Cache[Credentials]
}

func newCredentialCache(src credentialSource, now func() time.Time, onError func(error)) *credentialCache {
	return newCredentialCacheFor("", src, now, onError)
}

// newCredentialCacheFor is newCredentialCache with the service its errors
// name.
func newCredentialCacheFor(service string, src credentialSource, now func() time.Time, onError func(error)) *credentialCache {
	return &credentialCache{source: src, Cache: credcache.New(credcache.Options[Credentials]{
		Fetch: src.fetch, Now: now, OnError: onError,
		Wrap: func(err error) error { return &CredentialsError{Service: service, Source: src.name(), Err: err} },
	})}
}

// Retrieve implements CredentialsProvider.
func (c *credentialCache) Retrieve(ctx context.Context) (Credentials, error) { return c.Get(ctx) }

// retrieveWithExpiry returns p's credentials and when they expire, zero when
// that is not known.
func retrieveWithExpiry(ctx context.Context, p CredentialsProvider) (Credentials, time.Time, error) {
	if c, ok := p.(*credentialCache); ok {
		return c.GetWithExpiry(ctx)
	}
	creds, err := p.Retrieve(ctx)
	return creds, time.Time{}, err
}

// invalidate drops the credentials held, after S3 said they had expired
// (ExpiredToken), so the next request fetches new ones. accessKeyID is the
// key the refused request was signed with: credentials fetched since, for
// another request, are kept.
func (c *credentialCache) invalidate(accessKeyID string) {
	c.Drop(func(held Credentials, _ time.Duration) bool { return held.AccessKeyID == accessKeyID })
}

// closeIdle releases the source's idle connections.
func (c *credentialCache) closeIdle() {
	if s, ok := c.source.(interface{ httpClient() *http.Client }); ok {
		s.httpClient().CloseIdleConnections()
	}
}

func (s *webIdentitySource) httpClient() *http.Client { return s.client }
func (s *podIdentitySource) httpClient() *http.Client { return s.client }
func (s *imdsSource) httpClient() *http.Client        { return s.client }

// checkFetched rejects an answer without a key pair. The error names what
// is missing and never what is there.
func checkFetched(c Credentials) error {
	if c.AccessKeyID == "" || c.SecretAccessKey == "" {
		return errors.New("the response holds no access key ID or no secret access key")
	}
	return nil
}

// webIdentitySource exchanges a web identity token (the projected service
// account token of IRSA) for role credentials at STS. The call is not
// signed: the token is the proof.
type webIdentitySource struct {
	client      *http.Client
	endpoint    string
	roleARN     string
	sessionName string
	tokenFile   string
}

// newWebIdentitySource checks the STS endpoint and builds the source. The
// endpoint is operator configuration like the S3 endpoint, so it may be a
// VPC endpoint on a private address, and the proxy settings of the
// environment apply. It must be https, because the request carries the
// service account token; plain http is accepted only for a loopback
// address.
//
// A nil client means one of its own.
func newWebIdentitySource(client *http.Client, endpoint, roleARN, sessionName, tokenFile string) (*webIdentitySource, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("web-identity: sts endpoint must be a URL with only a scheme and host")
	}
	if u.Scheme != "https" {
		ip, perr := netip.ParseAddr(u.Hostname())
		if u.Scheme != "http" || perr != nil || !ip.IsLoopback() {
			return nil, errors.New("web-identity: sts endpoint must be https")
		}
	}
	if client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.ResponseHeaderTimeout = credcache.FetchTimeout
		client = credcache.HTTPClient(tr)
	}
	return &webIdentitySource{
		client:      client,
		endpoint:    u.Scheme + "://" + u.Host + "/",
		roleARN:     roleARN,
		sessionName: sessionName,
		tokenFile:   tokenFile,
	}, nil
}

func (s *webIdentitySource) name() string { return "web-identity" }

func (s *webIdentitySource) fetch(ctx context.Context) (Credentials, time.Time, error) {
	token, err := credcache.ReadTokenFile(s.tokenFile)
	if err != nil {
		return Credentials{}, time.Time{}, err
	}
	// The token goes in the body, never the URL, which transport errors
	// and proxies' logs carry.
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {stsAPIVersion},
		"RoleArn":          {s.roleARN},
		"RoleSessionName":  {s.sessionName},
		"WebIdentityToken": {token},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Credentials{}, time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/xml")
	status, body, err := credcache.Do(s.client, req)
	if err != nil {
		return Credentials{}, time.Time{}, fmt.Errorf("sts AssumeRoleWithWebIdentity: %w", err)
	}
	if status != http.StatusOK {
		var e struct {
			Code    string `xml:"Error>Code"`
			Message string `xml:"Error>Message"`
		}
		if xml.Unmarshal(body, &e) != nil || e.Code == "" {
			return Credentials{}, time.Time{}, fmt.Errorf("sts AssumeRoleWithWebIdentity: status %d", status)
		}
		// Both fields are whatever the endpoint sent: the token is cut
		// out of each should it be echoed, and each is bounded.
		return Credentials{}, time.Time{}, fmt.Errorf("sts AssumeRoleWithWebIdentity: status %d %s: %s",
			status, redactMessage(e.Code, token, 128), redactMessage(e.Message, token, 300))
	}
	var out struct {
		C struct {
			AccessKeyID     string `xml:"AccessKeyId"`
			SecretAccessKey string `xml:"SecretAccessKey"`
			SessionToken    string `xml:"SessionToken"`
			Expiration      string `xml:"Expiration"`
		} `xml:"AssumeRoleWithWebIdentityResult>Credentials"`
	}
	if err := xml.Unmarshal(body, &out); err != nil {
		return Credentials{}, time.Time{}, errors.New("sts AssumeRoleWithWebIdentity: the response is not the expected XML")
	}
	creds := Credentials{AccessKeyID: out.C.AccessKeyID, SecretAccessKey: out.C.SecretAccessKey, SessionToken: out.C.SessionToken}
	if err := checkFetched(creds); err != nil {
		return Credentials{}, time.Time{}, fmt.Errorf("sts AssumeRoleWithWebIdentity: %w", err)
	}
	expires, err := parseExpiration(out.C.Expiration)
	if err != nil {
		return Credentials{}, time.Time{}, fmt.Errorf("sts AssumeRoleWithWebIdentity: %w", err)
	}
	return creds, expires, nil
}

// redactMessage prepares a field of a service's error document for an
// error: without the token should the service have echoed it (as sent or
// form-encoded), without control characters, on one line and bounded.
func redactMessage(msg, secret string, maxLen int) string {
	if secret != "" {
		msg = strings.ReplaceAll(msg, secret, "<redacted>")
		msg = strings.ReplaceAll(msg, url.QueryEscape(secret), "<redacted>")
	}
	return sanitizeText(strings.Join(strings.Fields(msg), " "), maxLen)
}

// parseExpiration reads the RFC 3339 expiry the three sources use. Empty
// means none stated.
func parseExpiration(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, errors.New("the response's Expiration is not an RFC 3339 time")
	}
	return t, nil
}

// credentialDocument is the JSON both the Pod Identity agent and instance
// metadata answer with.
type credentialDocument struct {
	Code            string `json:"Code"`
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	Token           string `json:"Token"`
	Expiration      string `json:"Expiration"`
}

func parseCredentialDocument(body []byte) (Credentials, time.Time, error) {
	var d credentialDocument
	if err := json.Unmarshal(body, &d); err != nil {
		// The decoder's error can quote the input, which may be a secret.
		return Credentials{}, time.Time{}, errors.New("the response is not the expected JSON")
	}
	// Instance metadata sets Code; "Success" is the only good value.
	if d.Code != "" && d.Code != "Success" {
		// Code comes from a document that holds credentials, and nothing
		// here could tell a credential put there from a code, so only
		// the code instance metadata documents is repeated.
		if d.Code == imdsCodeUnauthorized {
			return Credentials{}, time.Time{}, errors.New("the response's Code is " + imdsCodeUnauthorized +
				": the instance profile's role cannot be assumed by EC2")
		}
		return Credentials{}, time.Time{}, errors.New("the response's Code is not Success")
	}
	creds := Credentials{AccessKeyID: d.AccessKeyID, SecretAccessKey: d.SecretAccessKey, SessionToken: d.Token}
	if err := checkFetched(creds); err != nil {
		return Credentials{}, time.Time{}, err
	}
	expires, err := parseExpiration(d.Expiration)
	return creds, expires, err
}

// podIdentitySource asks the EKS Pod Identity agent on the node, sending
// the pod's projected token as the Authorization header.
type podIdentitySource struct {
	client    *http.Client
	url       string
	tokenFile string
}

func (s *podIdentitySource) name() string { return "pod-identity" }

func (s *podIdentitySource) fetch(ctx context.Context) (Credentials, time.Time, error) {
	token, err := credcache.ReadTokenFile(s.tokenFile)
	if err != nil {
		return Credentials{}, time.Time{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, http.NoBody)
	if err != nil {
		return Credentials{}, time.Time{}, err
	}
	req.Header.Set("Authorization", token)
	req.Header.Set("Accept", "application/json")
	status, body, err := credcache.Do(s.client, req)
	if err != nil {
		return Credentials{}, time.Time{}, fmt.Errorf("pod identity agent: %w", err)
	}
	if status != http.StatusOK {
		return Credentials{}, time.Time{}, fmt.Errorf("pod identity agent: status %d", status)
	}
	creds, expires, err := parseCredentialDocument(body)
	if err != nil {
		return Credentials{}, time.Time{}, fmt.Errorf("pod identity agent: %w", err)
	}
	return creds, expires, nil
}

// imdsSource reads the instance role's credentials from EC2 instance
// metadata with IMDSv2: a session token from a PUT, then the role name,
// then its credentials. There is no fallback to IMDSv1.
type imdsSource struct {
	client   *http.Client
	endpoint string // Scheme and host, no trailing slash.
}

func (s *imdsSource) name() string { return "instance-metadata" }

func (s *imdsSource) get(ctx context.Context, method, path, header, value string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, s.endpoint+path, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set(header, value)
	status, body, err := credcache.Do(s.client, req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("status %d", status)
	}
	return body, nil
}

func (s *imdsSource) fetch(ctx context.Context) (Credentials, time.Time, error) {
	const rolePath = "/latest/meta-data/iam/security-credentials/"
	tok, err := s.get(ctx, http.MethodPut, "/latest/api/token", "X-aws-ec2-metadata-token-ttl-seconds", imdsTokenTTL)
	if err != nil {
		return Credentials{}, time.Time{}, fmt.Errorf("instance metadata session token: %w", err)
	}
	token := strings.TrimSpace(string(tok))
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return Credentials{}, time.Time{}, errors.New("instance metadata session token: the response is not a token")
	}
	const tokenHeader = "X-aws-ec2-metadata-token" //nolint:gosec // A header name.
	b, err := s.get(ctx, http.MethodGet, rolePath, tokenHeader, token)
	if err != nil {
		return Credentials{}, time.Time{}, fmt.Errorf("instance metadata role name (is an instance profile attached?): %w", err)
	}
	role, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	role = strings.TrimSpace(role)
	if role == "" || len(role) > 128 || strings.ContainsAny(role, "/?#%\\ \t\r") {
		return Credentials{}, time.Time{}, errors.New("instance metadata role name: the response is not a role name")
	}
	b, err = s.get(ctx, http.MethodGet, rolePath+url.PathEscape(role), tokenHeader, token)
	if err != nil {
		// The role name came from the response: it is not repeated.
		return Credentials{}, time.Time{}, fmt.Errorf("instance metadata role credentials: %w", err)
	}
	creds, expires, err := parseCredentialDocument(b)
	if err != nil {
		return Credentials{}, time.Time{}, fmt.Errorf("instance metadata role credentials: %w", err)
	}
	return creds, expires, nil
}

// metadataURL parses the URL of a credential endpoint on the instance or
// node: http, an IP literal that netguard.MetadataAllowed accepts, no user
// info, query or fragment. withPath says whether a path is allowed. A name
// is refused because what it resolves to could change; the dialer checks
// the address again all the same.
func metadataURL(raw string, withPath bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("not a URL")
	}
	if u.Scheme != "http" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("must be an http URL with a host and no user info, query or fragment")
	}
	if !withPath && u.Path != "" && u.Path != "/" {
		return nil, errors.New("must not have a path")
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return nil, errors.New("the host must be an IP address, not a name")
	}
	if !netguard.MetadataAllowed(ip) {
		return nil, fmt.Errorf("%s is not a link-local, fd00:ec2::/32 or loopback address", ip)
	}
	return u, nil
}
