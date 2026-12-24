package blob

// This file makes URLs with which a client reads one blob from the object
// store itself, without credentials and for a few minutes (ADR 0126). Who
// has such a URL may read the blob, so none is ever logged or put in an
// error.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// minSignedLifetime is the least life worth a URL. Temporary credentials
	// that expire sooner sign none.
	minSignedLifetime = time.Minute
	// signedClockSkew dates a signature back, for a store whose clock is
	// behind: it refuses a signature from the future.
	signedClockSkew = time.Minute

	// The headers the store answers a signed URL with, whatever the object
	// has: nothing that a browser would show, or a shared cache keep.
	signedContentType  = "application/octet-stream"
	signedDisposition  = "attachment"
	signedCacheControl = "no-store"
)

// URLSigner is implemented by stores that can hand a client a URL to read a
// blob with (all but FS).
type URLSigner interface {
	// SignURL returns a URL that answers GET, with or without a Range, with
	// the blob d of size bytes. It does not ask whether the store has d,
	// except for a Dual. A nil URL without an error means that the blob is
	// to be served by stowhouse: no URLs are configured, the blob is
	// smaller than what is worth one, or the credentials expire too soon.
	SignURL(ctx context.Context, d Digest, size int64) (*url.URL, error)
}

// SignedURLOptions configure SignURL.
type SignedURLOptions struct {
	// Endpoint is the absolute URL, without a path, that clients reach the
	// store at. The signature covers its host. Required.
	Endpoint string
	// Lifetime is how long a URL can be used to start a download; at least
	// a minute. Credentials that expire sooner shorten it.
	Lifetime time.Duration
	// MinSize is the size of the smallest blob that gets a URL.
	MinSize int64
}

// urlSigning is SignedURLOptions in use.
type urlSigning struct {
	endpoint *url.URL
	lifetime time.Duration
	minSize  int64
	now      func() time.Time
}

// newURLSigning returns nil for nil options.
func newURLSigning(o *SignedURLOptions, now func() time.Time) (*urlSigning, error) {
	if o == nil {
		return nil, nil //nolint:nilnil // Nil is "signs nothing".
	}
	u, err := url.Parse(o.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("blob: the endpoint of signed URLs must be an http or https URL with only a scheme and host")
	}
	if o.Lifetime < minSignedLifetime {
		return nil, fmt.Errorf("blob: signed URLs must live for at least %s", minSignedLifetime)
	}
	u.Path, u.RawPath = "", ""
	// As clients write the Host header, which is signed.
	u.Host = strings.TrimSuffix(strings.ToLower(u.Host), map[string]string{"https": ":443", "http": ":80"}[u.Scheme])
	if now == nil {
		now = time.Now
	}
	return &urlSigning{endpoint: u, lifetime: o.Lifetime, minSize: o.MinSize, now: now}, nil
}

// wants reports whether a blob of size bytes gets a URL.
func (s *urlSigning) wants(size int64) bool { return s != nil && size >= s.minSize }

// life returns how long a URL signed at now with a credential that expires
// at expires, zero for never, may live; ok is false when that is too short.
func (s *urlSigning) life(now, expires time.Time) (life time.Duration, ok bool) {
	life = s.lifetime
	if !expires.IsZero() {
		life = min(life, expires.Sub(now).Truncate(time.Second))
	}
	return life, life >= minSignedLifetime
}

// SignURL implements URLSigner with a presigned GetObject.
func (s *S3) SignURL(ctx context.Context, d Digest, size int64) (*url.URL, error) {
	if d.IsZero() {
		return nil, ErrInvalidDigest
	}
	if !s.signed.wants(size) {
		return nil, nil //nolint:nilnil // Documented: serve it.
	}
	creds, expires, err := retrieveWithExpiry(ctx, s.creds)
	if err != nil {
		return nil, err
	}
	now := s.now()
	life, ok := s.signed.life(now, expires)
	if !ok {
		return nil, nil //nolint:nilnil // Documented: serve it.
	}
	u := s.objectURLAt(s.signed.endpoint, s.key(d), "")
	signer := sigV4Signer{region: s.region, creds: creds}
	signer.presign(u, url.Values{
		"response-content-type":        {signedContentType},
		"response-content-disposition": {signedDisposition},
		"response-cache-control":       {signedCacheControl},
	}, now.Add(-signedClockSkew), life+signedClockSkew)
	return u, nil
}

// delegationKey is a key Azure derives from the store's identity for a few
// hours, to sign URLs with where there is no account key. Its fields but
// value go into each signature.
type delegationKey struct {
	value                                     []byte
	oid, tid, start, expiry, service, version string
}

const (
	// delegationKeyLife is how long a key is asked for. It is replaced
	// credcache.RefreshWindow before it expires, and shortens the URLs
	// signed in the hour before.
	delegationKeyLife = 6 * time.Hour
	sasTimeFormat     = "2006-01-02T15:04:05Z"
)

// fetchDelegationKey asks for a user delegation key.
func (a *azureAPI) fetchDelegationKey(ctx context.Context) (delegationKey, time.Time, error) {
	type keyInfo struct {
		XMLName xml.Name `xml:"KeyInfo"`
		Start   string   `xml:"Start"`
		Expiry  string   `xml:"Expiry"`
	}
	now := a.now().UTC()
	body, err := xml.Marshal(keyInfo{Start: now.Add(-signedClockSkew).Format(sasTimeFormat), Expiry: now.Add(delegationKeyLife).Format(sasTimeFormat)})
	if err != nil {
		return delegationKey{}, time.Time{}, err
	}
	r := cloudRequest{op: "Get User Delegation Key", method: http.MethodPost, path: a.servicePath, ok: []int{http.StatusOK},
		query:  url.Values{"restype": {"service"}, "comp": {"userdelegationkey"}},
		header: http.Header{"Content-Type": {"application/xml"}},
		body:   func() io.Reader { return strings.NewReader(string(body)) }, size: int64(len(body))}
	resp, err := a.store.call(ctx, r)
	if err != nil {
		if isCloudStatus(err, http.StatusForbidden) {
			err = fmt.Errorf("%w (the identity needs the role Storage Blob Delegator on the storage account)", err)
		}
		return delegationKey{}, time.Time{}, err
	}
	var doc struct {
		OID     string `xml:"SignedOid"`
		TID     string `xml:"SignedTid"`
		Start   string `xml:"SignedStart"`
		Expiry  string `xml:"SignedExpiry"`
		Service string `xml:"SignedService"`
		Version string `xml:"SignedVersion"`
		Value   string `xml:"Value"`
	}
	// The answer holds a key, so no error repeats any of it.
	bad := errors.New("the answer is not a user delegation key")
	if xml.Unmarshal(trimBOM(resp.body), &doc) != nil {
		return delegationKey{}, time.Time{}, bad
	}
	value, err := base64.StdEncoding.DecodeString(doc.Value)
	expires, terr := time.Parse(time.RFC3339, doc.Expiry)
	if err != nil || terr != nil || len(value) == 0 || doc.OID == "" || doc.TID == "" {
		return delegationKey{}, time.Time{}, bad
	}
	return delegationKey{value: value, oid: doc.OID, tid: doc.TID, start: doc.Start, expiry: doc.Expiry, service: doc.Service, version: doc.Version}, expires, nil
}

// SignURL implements URLSigner with a shared access signature for one blob:
// a service SAS with the account key, else a user delegation SAS.
func (s *Azure) SignURL(ctx context.Context, d Digest, size int64) (*url.URL, error) {
	if d.IsZero() {
		return nil, ErrInvalidDigest
	}
	if !s.signed.wants(size) {
		return nil, nil //nolint:nilnil // Documented: serve it.
	}
	a := s.azure
	var (
		key     *delegationKey
		expires time.Time
	)
	if s.delegation != nil {
		k, exp, err := s.delegation.GetWithExpiry(ctx)
		if err != nil {
			return nil, err
		}
		key, expires = &k, exp
	}
	now := a.now().UTC()
	life, ok := s.signed.life(now, expires)
	if !ok {
		return nil, nil //nolint:nilnil // Documented: serve it.
	}
	name := blobKey(s.prefix, d)
	u := *s.signed.endpoint
	u.Path = a.base + "/" + name
	u.RawPath = uriEncode(u.Path, false)
	// Without st, the SAS is valid at once whatever the clocks say.
	u.RawQuery = a.sas(name, now.Add(life), u.Scheme, key).Encode()
	return &u, nil
}

// sas returns the query of a SAS to read the blob name until expiry. A nil
// key signs with the account key. The strings to sign are those of the
// service versions from 2020-12-06 to 2025-01-05, which azureVersion is one
// of; later ones add fields to that of a delegation key.
func (a *azureAPI) sas(name string, expiry time.Time, scheme string, key *delegationKey) url.Values {
	proto := "https"
	if scheme == "http" {
		proto = "https,http" // http alone cannot be asked for.
	}
	q := url.Values{
		"sv": {azureVersion}, "sr": {"b"}, "sp": {"r"}, "se": {expiry.UTC().Format(sasTimeFormat)}, "spr": {proto},
		"rscc": {signedCacheControl}, "rscd": {signedDisposition}, "rsct": {signedContentType},
	}
	resource := "/blob/" + a.account + a.base[strings.LastIndexByte(a.base, '/'):] + "/" + name
	fields := []string{"sp", "st", "se", resource, "si", "sip", "spr", "sv", "sr", "snapshot", "ses", "rscc", "rscd", "rsce", "rscl", "rsct"}
	mac := a.key
	if key != nil {
		mac = key.value
		q["skoid"], q["sktid"], q["skt"], q["ske"], q["sks"], q["skv"] = []string{key.oid}, []string{key.tid}, []string{key.start}, []string{key.expiry}, []string{key.service}, []string{key.version}
		fields = []string{"sp", "st", "se", resource, "skoid", "sktid", "skt", "ske", "sks", "skv", "saoid", "suoid", "scid",
			"sip", "spr", "sv", "sr", "snapshot", "ses", "rscc", "rscd", "rsce", "rscl", "rsct"}
	}
	for i, f := range fields {
		if f != resource {
			fields[i] = q.Get(f) // Empty for what is not set.
		}
	}
	h := hmac.New(sha256.New, mac)
	_, _ = io.WriteString(h, strings.Join(fields, "\n"))
	q.Set("sig", base64.StdEncoding.EncodeToString(h.Sum(nil)))
	return q
}

// SignURL implements URLSigner with a V4 signature of the XML API.
func (s *GCS) SignURL(_ context.Context, d Digest, size int64) (*url.URL, error) {
	if d.IsZero() {
		return nil, ErrInvalidDigest
	}
	if !s.signed.wants(size) {
		return nil, nil //nolint:nilnil // Documented: serve it.
	}
	email, sign, err := s.urls.Signer()
	if err != nil {
		return nil, fmt.Errorf("gcs signed URL: %w", err)
	}
	u := *s.signed.endpoint
	u.Path = "/" + s.bucket + "/" + blobKey(s.prefix, d)
	u.RawPath = uriEncode(u.Path, false)
	if err := signGoogleV4(&u, url.Values{
		"response-content-type":        {signedContentType},
		"response-content-disposition": {signedDisposition},
	}, email, sign, s.signed.now().Add(-signedClockSkew), s.signed.lifetime+signedClockSkew); err != nil {
		return nil, fmt.Errorf("gcs signed URL: %w", err)
	}
	return &u, nil
}

// signGoogleV4 is sigV4Signer.presign for Google Cloud Storage: the same
// canonical request with other names, signed with an RSA key.
func signGoogleV4(u *url.URL, query url.Values, email string, sign func([]byte) ([]byte, error), now time.Time, lifetime time.Duration) error {
	const algorithm = "GOOG4-RSA-SHA256"
	now = now.UTC()
	date := now.Format(amzDateFormat)
	scope := now.Format("20060102") + "/auto/storage/goog4_request"
	q := url.Values{
		"X-Goog-Algorithm":     {algorithm},
		"X-Goog-Credential":    {email + "/" + scope},
		"X-Goog-Date":          {date},
		"X-Goog-Expires":       {strconv.FormatInt(int64(lifetime/time.Second), 10)},
		"X-Goog-SignedHeaders": {"host"},
	}
	maps.Copy(q, query)
	u.RawQuery = canonicalQuery(q.Encode())
	canonical, _ := canonicalRequest(&http.Request{Method: http.MethodGet, URL: u}, "UNSIGNED-PAYLOAD")
	sum := sha256.Sum256([]byte(canonical))
	sig, err := sign([]byte(algorithm + "\n" + date + "\n" + scope + "\n" + hex.EncodeToString(sum[:])))
	if err != nil {
		return err
	}
	u.RawQuery += "&X-Goog-Signature=" + hex.EncodeToString(sig)
	return nil
}
