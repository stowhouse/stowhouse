package fakecloud

import (
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// What the services do with a URL that carries its signature in the query.
// A refused one is remembered: see Refused.

// refuseSigned remembers why a signed URL was refused.
func (o *objects) refuseSigned(r *http.Request, why string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refused = append(o.refused, r.Method+" "+r.URL.Path+": "+why)
	return why
}

// Refused returns the requests with a signed URL that were refused, each
// with the reason.
func (o *objects) Refused() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.refused)
}

// signedV4 is the check AWS and Google Cloud Storage share. prefix is
// "X-Amz-" or "X-Goog-". It returns the string that was signed, the
// credential and the signature, or what is wrong.
func signedV4(r *http.Request, prefix, algorithm string, maxLife time.Duration, now time.Time) (toSign, credential string, signature []byte, problem string) {
	var signed []string
	var sig string
	for _, p := range strings.Split(r.URL.RawQuery, "&") {
		name, value, _ := strings.Cut(p, "=")
		if name == prefix+"Signature" {
			sig = value
			continue
		}
		signed = append(signed, name+"="+value)
	}
	sort.Strings(signed)
	signature, err := hex.DecodeString(sig)
	if err != nil || len(signature) == 0 {
		return "", "", nil, "AuthorizationQueryParametersError"
	}
	q := r.URL.Query()
	date, derr := time.Parse("20060102T150405Z", q.Get(prefix+"Date"))
	seconds, eerr := strconv.Atoi(q.Get(prefix + "Expires"))
	life := time.Duration(seconds) * time.Second
	credential, scope, _ := strings.Cut(q.Get(prefix+"Credential"), "/")
	switch {
	case q.Get(prefix+"Algorithm") != algorithm || derr != nil || eerr != nil || seconds < 1 || life > maxLife,
		q.Get(prefix+"SignedHeaders") != "host",
		!strings.HasPrefix(scope, q.Get(prefix + "Date")[:8]+"/"):
		return "", "", nil, "AuthorizationQueryParametersError"
	case r.Header.Get("Authorization") != "":
		// Only one authentication mechanism is allowed.
		return "", "", nil, "InvalidArgument"
	case now.Before(date):
		return "", "", nil, "AccessDenied: not valid yet"
	case !now.Before(date.Add(life)):
		return "", "", nil, "AccessDenied: expired"
	}
	canonical := strings.Join([]string{r.Method, r.URL.EscapedPath(), strings.Join(signed, "&"), "host:" + r.Host, "", "host", "UNSIGNED-PAYLOAD"}, "\n")
	sum := sha256.Sum256([]byte(canonical))
	return strings.Join([]string{algorithm, q.Get(prefix + "Date"), scope, hex.EncodeToString(sum[:])}, "\n"), credential, signature, ""
}

// checkSigned returns the error code of a presigned request S3 would refuse,
// or "".
func (s *S3) checkSigned(r *http.Request) string {
	toSign, id, sig, problem := signedV4(r, "X-Amz-", "AWS4-HMAC-SHA256", 7*24*time.Hour, s.Now())
	if problem != "" {
		return s.refuseSigned(r, problem)
	}
	if id != s.AccessKeyID {
		return s.refuseSigned(r, "InvalidAccessKeyId")
	}
	if r.URL.Query().Get("X-Amz-Security-Token") != s.SessionToken {
		return s.refuseSigned(r, "InvalidToken")
	}
	scope := strings.Split(strings.Split(toSign, "\n")[2], "/")
	if len(scope) != 4 || scope[1] != s.Region || scope[2] != "s3" || scope[3] != "aws4_request" {
		return s.refuseSigned(r, "AuthorizationQueryParametersError")
	}
	key := []byte("AWS4" + s.SecretAccessKey)
	for _, part := range append(scope, toSign) {
		m := hmac.New(sha256.New, key)
		_, _ = m.Write([]byte(part))
		key = m.Sum(nil)
	}
	if !hmac.Equal(key, sig) {
		return s.refuseSigned(r, "SignatureDoesNotMatch")
	}
	return ""
}

// override sets the response headers that params, by the query parameter
// that asks for them, name in q.
func override(w http.ResponseWriter, q url.Values, params map[string]string) {
	for param, header := range params {
		if v := q.Get(param); v != "" {
			w.Header().Set(header, v)
		}
	}
}

// s3Overrides are the query parameters that set response headers, which
// only a signed request may have.
var s3Overrides = map[string]string{
	"response-content-type": "Content-Type", "response-content-disposition": "Content-Disposition",
	"response-cache-control": "Cache-Control",
}

// delegationKey is the key behind every user delegation signature.
func (a *Azure) delegationKey(start, expiry string) string {
	m := hmac.New(sha256.New, a.Key)
	_, _ = m.Write([]byte("delegation " + start + " " + expiry))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

const (
	fakeObjectID = "11111111-1111-1111-1111-111111111111"
	fakeTenantID = "22222222-2222-2222-2222-222222222222"
	sasTime      = "2006-01-02T15:04:05Z"
)

// userDelegationKey answers Get User Delegation Key.
func (a *Azure) userDelegationKey(w http.ResponseWriter, r *http.Request, start, expiry string) {
	from, err1 := time.Parse(sasTime, start)
	to, err2 := time.Parse(sasTime, expiry)
	switch {
	case !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "):
		AzureError(w, http.StatusForbidden, "AuthenticationFailed")
	case a.NoDelegation:
		AzureError(w, http.StatusForbidden, "AuthorizationPermissionMismatch")
	case err1 != nil || err2 != nil || !from.Before(to) || to.Sub(a.Now()) > 7*24*time.Hour:
		AzureError(w, http.StatusBadRequest, "InvalidXmlNodeValue")
	default:
		w.Header().Set("Content-Type", "application/xml")
		_, _ = fmt.Fprintf(w, "\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"utf-8\"?><UserDelegationKey><SignedOid>%s</SignedOid><SignedTid>%s</SignedTid><SignedStart>%s</SignedStart><SignedExpiry>%s</SignedExpiry><SignedService>b</SignedService><SignedVersion>%s</SignedVersion><Value>%s</Value></UserDelegationKey>", //nolint:gosec // A test server.
			fakeObjectID, fakeTenantID, from.Format(sasTime), to.Format(sasTime), r.Header.Get("X-Ms-Version"), a.delegationKey(start, expiry))
	}
}

// checkSAS returns the error code of a request with a shared access
// signature Azure would refuse, or "".
func (a *Azure) checkSAS(r *http.Request, key string) string {
	q := r.URL.Query()
	expiry, err := time.Parse(sasTime, q.Get("se"))
	mac := a.Key
	who := []string{q.Get("si")}
	if q.Has("skoid") {
		from, err1 := time.Parse(sasTime, q.Get("skt"))
		to, err2 := time.Parse(sasTime, q.Get("ske"))
		if err1 != nil || err2 != nil || a.Now().Before(from) || expiry.After(to) || q.Get("skoid") != fakeObjectID || q.Get("sktid") != fakeTenantID {
			return a.refuseSigned(r, "AuthenticationFailed: delegation key")
		}
		mac, _ = base64.StdEncoding.DecodeString(a.delegationKey(q.Get("skt"), q.Get("ske")))
		who = []string{q.Get("skoid"), q.Get("sktid"), q.Get("skt"), q.Get("ske"), q.Get("sks"), q.Get("skv"), q.Get("saoid"), q.Get("suoid"), q.Get("scid")}
	}
	proto := "http"
	if r.TLS != nil {
		proto = "https"
	}
	switch {
	case err != nil || !a.Now().Before(expiry):
		return a.refuseSigned(r, "AuthenticationFailed: expired")
	case q.Get("sr") != "b" || q.Get("sp") != "r" || (r.Method != http.MethodGet && r.Method != http.MethodHead):
		return a.refuseSigned(r, "AuthorizationPermissionMismatch")
	case !slices.Contains(strings.Split(q.Get("spr"), ","), proto):
		return a.refuseSigned(r, "AuthorizationProtocolMismatch")
	}
	fields := append([]string{q.Get("sp"), q.Get("st"), q.Get("se"), "/blob/" + a.Account + "/" + a.Container + "/" + key}, who...)
	fields = append(fields, q.Get("sip"), q.Get("spr"), q.Get("sv"), q.Get("sr"), q.Get("snapshot"), q.Get("ses"),
		q.Get("rscc"), q.Get("rscd"), q.Get("rsce"), q.Get("rscl"), q.Get("rsct"))
	m := hmac.New(sha256.New, mac)
	_, _ = m.Write([]byte(strings.Join(fields, "\n")))
	if base64.StdEncoding.EncodeToString(m.Sum(nil)) != q.Get("sig") {
		return a.refuseSigned(r, "AuthenticationFailed: signature")
	}
	return ""
}

var sasOverrides = map[string]string{"rsct": "Content-Type", "rscd": "Content-Disposition", "rscc": "Cache-Control"}

// signedGet answers a GET of the XML API with a signed URL.
func (g *GCS) signedGet(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, code string) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "<?xml version='1.0' encoding='UTF-8'?><Error><Code>%s</Code></Error>", code) //nolint:gosec // A test server's own codes.
	}
	toSign, email, sig, problem := signedV4(r, "X-Goog-", "GOOG4-RSA-SHA256", 7*24*time.Hour, g.Now())
	if problem == "" {
		sum := sha256.Sum256([]byte(toSign))
		if g.SignKey == nil || email != g.SignEmail || rsa.VerifyPKCS1v15(g.SignKey, crypto.SHA256, sum[:], sig) != nil ||
			!strings.HasSuffix(strings.Split(toSign, "\n")[2], "/auto/storage/goog4_request") {
			problem = "SignatureDoesNotMatch"
		}
	}
	key, ok := strings.CutPrefix(r.URL.Path, "/"+g.Bucket+"/")
	switch {
	case problem != "":
		fail(http.StatusForbidden, g.refuseSigned(r, problem))
		return
	case !ok:
		fail(http.StatusNotFound, "NoSuchBucket")
		return
	}
	if g.intercepted(w, r, key) {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.objects.objects[key]; !ok {
		fail(http.StatusNotFound, "NoSuchKey")
		return
	}
	override(w, r.URL.Query(), s3Overrides)
	g.media(w, r, key)
}
