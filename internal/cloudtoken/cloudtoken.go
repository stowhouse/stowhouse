// Package cloudtoken gets the OAuth 2 access tokens of a workload's cloud
// identity: Microsoft Entra tokens of an Azure workload or managed
// identity, and Google tokens of an attached service account or of a
// service account key. Each is one small HTTP exchange, written without
// the providers' SDKs (ADR 0010). The registry credentials of cloud
// upstreams (internal/cloudauth, ADR 0079) and the Azure and Google Cloud
// blob stores (internal/blob, ADR 0082) share it.
//
// A Source fetches; internal/credcache holds what it returns until shortly
// before it expires. Metadata services are dialed only at the addresses
// netguard.MetadataAllowed accepts.
//
// Nothing here formats a credential, a token or what an endpoint answered
// into an error: at most a status and an error code of a known shape.
package cloudtoken

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/credcache"
	"github.com/stowhouse/stowhouse/internal/netguard"
)

// MinRefusedAge is how old a credential must be for its refusal by the
// service to have it replaced: a new one that is refused at once is not
// worth asking for again with every request.
const MinRefusedAge = time.Minute

// maxToken bounds a token. A registry refresh token of ACR, a JWT, is the
// longest at a few KiB.
const maxToken = 16 << 10

// defaultMetadataEndpoint is the instance metadata address all clouds use.
const defaultMetadataEndpoint = "http://169.254.169.254"

// Source fetches a new access token and its expiry.
type Source interface {
	Fetch(ctx context.Context) (token string, expires time.Time, err error)
}

// PublicClient returns a client for the clouds' public token endpoints. It
// follows no redirect and honours the proxy settings of the environment.
func PublicClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = credcache.FetchTimeout
	return credcache.HTTPClient(tr)
}

// Valid reports whether s may be a token: printable ASCII without spaces,
// so it can go in a header, and of a sane length.
func Valid(s string) bool {
	if s == "" || len(s) > maxToken {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// metadata asks a metadata service, at endpoint or the default one, for
// pathAndQuery with one header.
type metadata struct {
	client   *http.Client
	endpoint string
}

func newMetadata(endpoint string) metadata {
	if endpoint == "" {
		endpoint = defaultMetadataEndpoint
	}
	return metadata{client: credcache.HTTPClient(netguard.MetadataTransport()), endpoint: strings.TrimSuffix(endpoint, "/")}
}

func (m metadata) get(ctx context.Context, pathAndQuery, header, value string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.endpoint+pathAndQuery, http.NoBody)
	if err != nil {
		return 0, nil, errors.New("the metadata endpoint is not a URL")
	}
	req.Header.Set(header, value)
	req.Header.Set("Accept", "application/json")
	return credcache.Do(m.client, req)
}

// Post sends body to target, a cloud's public endpoint. prepare, when set,
// may change the request before it is sent.
func Post(ctx context.Context, client *http.Client, target, contentType, body string, prepare func(*http.Request)) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		return 0, nil, errors.New("the endpoint is not a URL")
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	if prepare != nil {
		prepare(req)
	}
	return credcache.Do(client, req)
}

// accessToken is an OAuth 2 token response of a metadata service or a
// token endpoint. expires_in is a number or, from Azure's metadata
// service, a string.
type accessToken struct {
	AccessToken string      `json:"access_token"`
	ExpiresIn   json.Number `json:"expires_in"`
}

func parseAccessToken(body []byte, now time.Time) (string, time.Time, error) {
	var t accessToken
	if json.Unmarshal(body, &t) != nil {
		// The decoder's error can quote the input, which may be a token.
		return "", time.Time{}, errors.New("the response is not the expected JSON")
	}
	if !Valid(t.AccessToken) {
		return "", time.Time{}, errors.New("the response holds no access token")
	}
	secs, err := strconv.ParseInt(t.ExpiresIn.String(), 10, 64)
	if err != nil || secs <= 0 || secs > 30*24*3600 {
		return "", time.Time{}, errors.New("the response states no valid lifetime")
	}
	return t.AccessToken, now.Add(time.Duration(secs) * time.Second), nil
}

// codeRE is the shape of an error code that is safe to repeat: short, and
// of letters, digits and few separators. The endpoints' messages are not
// repeated, for they may echo what was sent.
var codeRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.]{1,63}$`)

// StatusError describes an endpoint's refusal by its status and, when it
// has the shape of one, its error code.
func StatusError(what string, status int, code string) error {
	if codeRE.MatchString(code) {
		return fmt.Errorf("%s: status %d %s", what, status, code)
	}
	return fmt.Errorf("%s: status %d", what, status)
}

// clockOr returns now, or time.Now when it is nil.
func clockOr(now func() time.Time) func() time.Time {
	if now == nil {
		return time.Now
	}
	return now
}
