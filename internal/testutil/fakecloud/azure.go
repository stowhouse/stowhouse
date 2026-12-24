package fakecloud

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // What the service checks.
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Azure is a storage account with one container.
type Azure struct {
	objects
	// Account and Container are their names, Key the account's key.
	Account, Container string
	Key                []byte
	// Tokens are the Entra tokens accepted besides signatures. Nil accepts
	// none.
	Tokens *Tokens
	// PathStyle expects the account's name first in the path.
	PathStyle bool
	// Now is the clock requests are dated against.
	Now func() time.Time
	// NoDelegation has the identity lack the right to a user delegation key.
	NoDelegation bool

	// uncommitted are the blocks of each blob not yet in a block list.
	uncommitted map[string]map[string][]byte
}

// NewAzure returns an empty container.
func NewAzure(tb TB) *Azure {
	return &Azure{objects: newObjects(tb), Account: "stowblobs", Container: "stow-blobs",
		Key: []byte("fake azure account key, 32 bytes"), Now: time.Now, uncommitted: map[string]map[string][]byte{}}
}

// KeyText returns the account key as Azure shows it.
func (a *Azure) KeyText() string { return base64.StdEncoding.EncodeToString(a.Key) }

// Uncommitted returns how many blocks of key are in no block list.
func (a *Azure) Uncommitted(key string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.uncommitted[key])
}

// DropUncommitted forgets all uncommitted blocks.
func (a *Azure) DropUncommitted() {
	a.mu.Lock()
	defer a.mu.Unlock()
	clear(a.uncommitted)
}

// AzureError answers with an error as the Blob service does.
func AzureError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.Header().Set("X-Ms-Error-Code", code)
	w.Header().Set("X-Ms-Request-Id", "REQ1")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"utf-8\"?><Error><Code>%s</Code><Message>The %s message.\nRequestId:REQ1\nTime:now</Message></Error>", code, code)
}

func (a *Azure) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	base, service := "/"+a.Container, "/"
	if a.PathStyle {
		base, service = "/"+a.Account+base, "/"+a.Account
	}
	if r.Method == http.MethodPost && r.URL.Path == service && r.URL.RawQuery == "comp=userdelegationkey&restype=service" {
		var info struct {
			XMLName xml.Name `xml:"KeyInfo"`
			Start   string
			Expiry  string
		}
		code := a.checkAuthorization(r)
		if err := xml.NewDecoder(r.Body).Decode(&info); err != nil && code == "" {
			code = "InvalidXmlDocument"
		}
		if code != "" {
			AzureError(w, http.StatusForbidden, code)
			return
		}
		a.mu.Lock()
		a.requests = append(a.requests, "POST ?"+r.URL.RawQuery)
		a.mu.Unlock()
		a.userDelegationKey(w, r, info.Start, info.Expiry)
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, base)
	if !ok || (rest != "" && rest[0] != '/') {
		AzureError(w, http.StatusNotFound, "ContainerNotFound")
		return
	}
	key := strings.TrimPrefix(rest, "/")
	signed := r.URL.Query().Has("sig")
	if r.Header.Get("X-Ms-Version") == "" && !signed {
		a.tb.Errorf("fake azure: %s %s has no x-ms-version", r.Method, r.URL.Path)
	}
	check := func() string { return a.checkAuthorization(r) }
	if signed {
		check = func() string { return a.checkSAS(r, key) }
	}
	if code := check(); code != "" {
		status := http.StatusForbidden
		if code == "InvalidAuthenticationInfo" {
			status = http.StatusUnauthorized
		}
		AzureError(w, status, code)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		AzureError(w, http.StatusBadRequest, "RequestBodyIncomplete")
		return
	}
	// An intercept may hand the request back to the fake.
	r.Body = io.NopCloser(bytes.NewReader(body))
	if a.intercepted(w, r, key) {
		return
	}
	if r.Method == http.MethodPut {
		sum := md5.Sum(body) //nolint:gosec // What the service checks.
		switch r.Header.Get("Content-MD5") {
		case base64.StdEncoding.EncodeToString(sum[:]):
		case "":
			a.tb.Errorf("fake azure: PUT %s?%s has no Content-MD5", key, r.URL.RawQuery)
		default:
			AzureError(w, http.StatusBadRequest, "Md5Mismatch")
			return
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	q := r.URL.Query()
	switch op := r.Method + " " + q.Get("comp"); op {
	case "GET list":
		a.list(w, q)
	case "PUT ":
		if r.Header.Get("X-Ms-Blob-Type") != "BlockBlob" {
			AzureError(w, http.StatusBadRequest, "InvalidHeaderValue")
			return
		}
		a.objects.objects[key] = &object{data: body, modTime: a.modTime}
		delete(a.uncommitted, key)
		w.WriteHeader(http.StatusCreated)
	case "PUT block":
		id := q.Get("blockid")
		if raw, err := base64.StdEncoding.DecodeString(id); err != nil || len(raw) == 0 || len(raw) > 64 {
			AzureError(w, http.StatusBadRequest, "InvalidQueryParameterValue")
			return
		}
		if a.uncommitted[key] == nil {
			a.uncommitted[key] = map[string][]byte{}
		}
		for other := range a.uncommitted[key] {
			if len(other) != len(id) {
				AzureError(w, http.StatusBadRequest, "InvalidBlobOrBlock")
				return
			}
		}
		a.uncommitted[key][id] = body
		w.WriteHeader(http.StatusCreated)
	case "PUT blocklist":
		a.commit(w, key, body)
	case "GET ", "HEAD ":
		a.read(w, r, key)
	case "DELETE ":
		if _, ok := a.objects.objects[key]; !ok {
			AzureError(w, http.StatusNotFound, "BlobNotFound")
			return
		}
		delete(a.objects.objects, key)
		w.WriteHeader(http.StatusAccepted)
	default:
		AzureError(w, http.StatusBadRequest, "UnsupportedQueryParameter")
	}
}

func (a *Azure) commit(w http.ResponseWriter, key string, body []byte) {
	var list struct {
		XMLName xml.Name `xml:"BlockList"`
		IDs     []string `xml:"Latest"`
	}
	if err := xml.Unmarshal(body, &list); err != nil {
		AzureError(w, http.StatusBadRequest, "InvalidXmlDocument")
		return
	}
	obj := &object{modTime: a.modTime, blocks: map[string][]byte{}}
	for _, id := range list.IDs {
		b, ok := a.uncommitted[key][id]
		if old := a.objects.objects[key]; !ok && old != nil {
			b, ok = old.blocks[id]
		}
		if !ok {
			AzureError(w, http.StatusBadRequest, "InvalidBlockList")
			return
		}
		obj.blocks[id] = b
		obj.data = append(obj.data, b...)
	}
	a.objects.objects[key] = obj
	delete(a.uncommitted, key)
	w.WriteHeader(http.StatusCreated)
}

func (a *Azure) read(w http.ResponseWriter, r *http.Request, key string) {
	obj, ok := a.objects.objects[key]
	if n, ghost := a.ghosts[key]; !ok && ghost && r.Method == http.MethodHead {
		w.Header().Set("Content-Length", strconv.Itoa(n))
		return
	}
	if !ok {
		AzureError(w, http.StatusNotFound, "BlobNotFound")
		return
	}
	first, last, status := span(r.Header.Get("Range"), len(obj.data))
	if status == http.StatusRequestedRangeNotSatisfiable {
		AzureError(w, status, "InvalidRange")
		return
	}
	override(w, r.URL.Query(), sasOverrides)
	w.Header().Set("Last-Modified", obj.modTime.UTC().Format(http.TimeFormat))
	w.Header().Set("Content-Length", strconv.Itoa(last-first+1))
	if status == http.StatusPartialContent {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", first, last, len(obj.data)))
	}
	w.WriteHeader(status)
	if r.Method == http.MethodGet {
		_, _ = w.Write(obj.data[first : last+1])
	}
}

// markerOf makes a marker that is visibly opaque.
func markerOf(key string) string {
	return "2!" + strconv.Itoa(len(key)) + "!" + base64.StdEncoding.EncodeToString([]byte(key))
}

func (a *Azure) list(w http.ResponseWriter, q url.Values) {
	if q.Get("restype") != "container" {
		AzureError(w, http.StatusBadRequest, "InvalidQueryParameterValue")
		return
	}
	limit, start := 5000, ""
	if v := q.Get("maxresults"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			AzureError(w, http.StatusBadRequest, "OutOfRangeQueryParameterValue")
			return
		}
		limit = min(n, limit)
	}
	if m := q.Get("marker"); m != "" {
		b, err := base64.StdEncoding.DecodeString(m[strings.LastIndexByte(m, '!')+1:])
		if err != nil || markerOf(string(b)) != m {
			AzureError(w, http.StatusBadRequest, "OutOfRangeInput")
			return
		}
		start = string(b)
	}
	keys, next := a.page(q.Get("prefix"), start, limit)
	w.Header().Set("Content-Type", "application/xml")
	_, _ = fmt.Fprintf(w, "\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"utf-8\"?><EnumerationResults ContainerName=\"%s\"><Blobs>", a.Container)
	for _, k := range keys {
		o := a.objects.objects[k]
		_, _ = io.WriteString(w, "<Blob><Name>")
		_ = xml.EscapeText(w, []byte(k))
		_, _ = fmt.Fprintf(w, "</Name><Properties><Last-Modified>%s</Last-Modified><Content-Length>%d</Content-Length><BlobType>BlockBlob</BlobType></Properties></Blob>",
			o.modTime.UTC().Format(http.TimeFormat), len(o.data))
	}
	_, _ = io.WriteString(w, "</Blobs><NextMarker>")
	if next != "" {
		_, _ = io.WriteString(w, markerOf(next))
	}
	_, _ = io.WriteString(w, "</NextMarker></EnumerationResults>")
}

// checkAuthorization returns the error code for a request the service would
// refuse, or "".
func (a *Azure) checkAuthorization(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		if a.Tokens == nil || !a.Tokens.valid(auth) {
			return "InvalidAuthenticationInfo"
		}
		return ""
	}
	date, err := http.ParseTime(r.Header.Get("X-Ms-Date"))
	if err != nil || a.Now().Sub(date).Abs() > 15*time.Minute {
		return "AuthenticationFailed"
	}
	length := r.Header.Get("Content-Length")
	if length == "0" {
		length = ""
	}
	if length == "" && r.ContentLength > 0 {
		length = strconv.FormatInt(r.ContentLength, 10)
	}
	toSign := []string{r.Method}
	for _, name := range []string{"Content-Encoding", "Content-Language", "", "Content-MD5", "Content-Type", "Date",
		"If-Modified-Since", "If-Match", "If-None-Match", "If-Unmodified-Since", "Range"} {
		if name == "" {
			toSign = append(toSign, length)
			continue
		}
		toSign = append(toSign, r.Header.Get(name))
	}
	var own []string
	for name, vals := range r.Header {
		if l := strings.ToLower(name); strings.HasPrefix(l, "x-ms-") {
			own = append(own, l+":"+strings.Join(vals, ","))
		}
	}
	sort.Strings(own)
	toSign = append(toSign, own...)
	resource := "/" + a.Account + r.URL.EscapedPath()
	var params []string
	for name, vals := range r.URL.Query() {
		sort.Strings(vals)
		params = append(params, "\n"+strings.ToLower(name)+":"+strings.Join(vals, ","))
	}
	sort.Strings(params)
	mac := hmac.New(sha256.New, a.Key)
	_, _ = io.WriteString(mac, strings.Join(append(toSign, resource+strings.Join(params, "")), "\n"))
	want := "SharedKey " + a.Account + ":" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if auth != want {
		return "AuthenticationFailed"
	}
	return ""
}
