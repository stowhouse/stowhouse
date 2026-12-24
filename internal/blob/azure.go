package blob

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // The integrity check Azure offers for an upload in transit; not used for security.
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/cloudtoken"
	"github.com/stowhouse/stowhouse/internal/credcache"
)

const (
	// azureVersion is the version of the Blob service REST API the requests
	// ask for. Every operation used here is older; a much newer one would
	// lock out clouds that get versions late.
	azureVersion = "2023-11-03"
	// azureMaxBlocks is Azure's limit on the blocks of a blob.
	azureMaxBlocks = 50000
	// azureCursors is how many listings List can go on with at once, and
	// azureCursorAge for how long.
	azureCursors   = 8
	azureCursorAge = 15 * time.Minute
)

// AzureOptions configure an Azure store.
type AzureOptions struct {
	CloudOptions
	// Endpoint is the absolute http or https URL of the blob service,
	// without a path. Required.
	Endpoint string
	// Account and Container are their names. Required.
	Account, Container string
	// PathStyle puts the account's name before the container's in the path,
	// as emulators need.
	PathStyle bool
	// AccountKey is the account's key in base64, for Shared Key
	// authorization. Exactly one of it and Tokens is set.
	AccountKey string
	// Tokens supplies Microsoft Entra access tokens for Azure Storage,
	// from what TokenName names in errors.
	Tokens    cloudtoken.Source
	TokenName string
}

// Azure is a Store on an Azure Blob Storage container, accessed with a
// small client on net/http (ADR 0082). Blobs are block blobs with the names
// of the S3 store's keys.
//
// A blob of at most PartSize goes up with one Put Blob, a larger one in
// blocks of PartSize and a Put Block List, which makes it visible at once.
// Every request carries the MD5 of its body, which Azure checks before it
// takes it, and the bytes the MD5s were computed from are checked against
// the digest before the blob becomes visible.
//
// Two uploads of one blob share its uncommitted blocks, so a block's ID
// follows from its place alone: what one upload writes or commits serves
// the other. An abandoned upload cannot be aborted; Azure drops its blocks
// after a week, and they are never part of a blob before that.
type Azure struct {
	*cloudStore
	azure *azureAPI
	// delegation keeps the user delegation key that signs URLs. Nil with an
	// account key, and when no URL is signed.
	delegation *credcache.Cache[delegationKey]

	mu      sync.Mutex
	cursors []azureCursor
}

var (
	_ Store         = (*Azure)(nil)
	_ Lister        = (*Azure)(nil)
	_ MarkerStore   = (*Azure)(nil)
	_ PinnerSetter  = (*Azure)(nil)
	_ RetryObserver = (*Azure)(nil)
	_ RangeGetter   = (*Azure)(nil)
	_ URLSigner     = (*Azure)(nil)
)

// NewAzure returns an Azure store. It sends no request; a wrong container
// or credentials show up on first use.
func NewAzure(o AzureOptions) (*Azure, error) {
	if o.Account == "" || o.Container == "" {
		return nil, errors.New("blob: azure account and container are required")
	}
	if (o.AccountKey == "") == (o.Tokens == nil) {
		return nil, errors.New("blob: azure needs an account key or a source of tokens")
	}
	a := &azureAPI{account: o.Account, base: "/" + o.Container, servicePath: "/", partSize: o.partSize(1), now: o.now}
	if o.PathStyle {
		a.base, a.servicePath = "/"+o.Account+a.base, "/"+o.Account
	}
	if a.now == nil {
		a.now = time.Now
	}
	if o.AccountKey != "" {
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(o.AccountKey))
		if err != nil || len(key) == 0 {
			return nil, errors.New("blob: azure account key is not base64")
		}
		a.key = key
	}
	s, err := newCloudStore("azure", o.Endpoint, o.CloudOptions, o.TokenName, o.Tokens)
	if err != nil {
		return nil, err
	}
	s.api, a.store = a, s
	az := &Azure{cloudStore: s, azure: a}
	if s.signed != nil && a.key == nil {
		az.delegation = credcache.New(credcache.Options[delegationKey]{
			Fetch: a.fetchDelegationKey, Now: a.now,
			Wrap: func(err error) error { return fmt.Errorf("azure user delegation key: %w", err) },
			OnError: func(err error) {
				slog.Warn("blob store: a new key to sign URLs with was not given; the current one stays in use until it expires", "store", "azure", "error", err.Error())
			},
		})
	}
	return az, nil
}

// azureAPI is the cloudAPI of Azure Blob Storage.
type azureAPI struct {
	store   *cloudStore
	account string
	// base is the container's path, servicePath that of the service.
	base, servicePath string
	key               []byte // Nil with tokens.
	partSize          int64
	now               func() time.Time
}

func (a *azureAPI) object(op, method, key string, ok ...int) cloudRequest {
	return cloudRequest{op: op, method: method, key: key, path: a.base + "/" + key, ok: ok}
}

func (a *azureAPI) get(key string) cloudRequest {
	return a.object("Get Blob", http.MethodGet, key, http.StatusOK)
}

func (a *azureAPI) remove(key string) cloudRequest {
	return a.object("Delete Blob", http.MethodDelete, key, http.StatusAccepted, http.StatusOK, http.StatusNoContent)
}

func (a *azureAPI) stat(ctx context.Context, key string) (Info, error) {
	resp, err := a.store.call(ctx, a.object("Get Blob Properties", http.MethodHead, key, http.StatusOK))
	if err != nil {
		return Info{}, err
	}
	if resp.contentLength < 0 {
		return Info{}, errors.New("azure Get Blob Properties: response has no Content-Length")
	}
	// An absent or unparseable Last-Modified leaves ModTime zero.
	mod, _ := http.ParseTime(resp.header.Get("Last-Modified"))
	return Info{Size: resp.contentLength, ModTime: mod}, nil
}

// hidden implements cloudAPI: Azure answers 404 for a missing blob to
// anyone who may read blobs.
func (a *azureAPI) hidden(error) bool { return false }

func (a *azureAPI) transient(code string) bool {
	return code == "ServerBusy" || code == "OperationTimedOut" || code == "InternalError"
}

func (a *azureAPI) failure(e *CloudError, h http.Header, body []byte) {
	var doc s3ErrorDoc // The same document as S3's.
	if xml.Unmarshal(trimBOM(body), &doc) == nil {
		e.Code = doc.Code
		// What follows the first line repeats the request ID and time.
		e.Message, _, _ = strings.Cut(doc.Message, "\n")
	}
	if c := h.Get("X-Ms-Error-Code"); c != "" {
		e.Code = c
	}
	e.RequestID = h.Get("X-Ms-Request-Id")
	e.noStore = e.Code == "ContainerNotFound"
}

// trimBOM drops the byte order mark Azure starts XML with.
func trimBOM(b []byte) []byte { return bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")) }

func (a *azureAPI) prepare(req *http.Request) {
	req.Header.Set("X-Ms-Version", azureVersion)
	req.Header.Set("X-Ms-Date", a.now().UTC().Format(http.TimeFormat))
	if a.key != nil {
		req.Header.Set("Authorization", "SharedKey "+a.account+":"+azureSignature(req, a.account, a.key))
	}
}

// azureSignature is the Shared Key signature of req, as Azure documents it
// for the Blob service since version 2015-02-21.
func azureSignature(req *http.Request, account string, key []byte) string {
	length := ""
	if req.ContentLength > 0 {
		length = strconv.FormatInt(req.ContentLength, 10)
	}
	h := req.Header
	var b strings.Builder
	for _, line := range []string{
		req.Method, h.Get("Content-Encoding"), h.Get("Content-Language"), length, h.Get("Content-MD5"), h.Get("Content-Type"),
		"", // Date: X-Ms-Date is sent instead.
		h.Get("If-Modified-Since"), h.Get("If-Match"), h.Get("If-None-Match"), h.Get("If-Unmodified-Since"), h.Get("Range"),
	} {
		b.WriteString(line + "\n")
	}
	var names []string
	for k := range h {
		if k = strings.ToLower(k); strings.HasPrefix(k, "x-ms-") {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	for _, k := range names {
		b.WriteString(k + ":" + strings.TrimSpace(h.Get(k)) + "\n")
	}
	b.WriteString("/" + account + req.URL.EscapedPath())
	query := req.URL.Query()
	params := make([]string, 0, len(query))
	for k := range query {
		params = append(params, k)
	}
	slices.Sort(params)
	for _, k := range params {
		vals := slices.Sorted(slices.Values(query[k]))
		b.WriteString("\n" + strings.ToLower(k) + ":" + strings.Join(vals, ","))
	}
	mac := hmac.New(sha256.New, key)
	_, _ = io.WriteString(mac, b.String())
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

var errSpoolChanged = errors.New("the spooled content changed while it was uploaded")

// upload implements cloudAPI.
func (a *azureAPI) upload(ctx context.Context, key string, src source) error {
	if src.size > a.partSize {
		return a.uploadBlocks(ctx, key, src)
	}
	sum := sha256.New()
	md, err := sectionMD5(ctx, src, 0, src.size, sum)
	if err != nil {
		return err
	}
	if Digest(sum.Sum(nil)) != src.digest {
		return errSpoolChanged
	}
	r := a.object("Put Blob", http.MethodPut, key, http.StatusCreated)
	r.header = http.Header{"X-Ms-Blob-Type": {"BlockBlob"}, "Content-Type": {"application/octet-stream"}, "Content-Md5": {md}}
	r.body, r.size = src.section(0, src.size), src.size
	_, err = a.store.call(ctx, r)
	return err
}

// sectionMD5 returns the MD5 of n bytes of src at off in base64, and adds
// the bytes to sum.
func sectionMD5(ctx context.Context, src source, off, n int64, sum io.Writer) (string, error) {
	h := md5.New() //nolint:gosec // See the import.
	if _, err := io.Copy(io.MultiWriter(h, sum), ctxReader{ctx: ctx, r: src.section(off, n)()}); err != nil {
		return "", fmt.Errorf("hash: %w", err)
	}
	return base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

// azureBlockList is the body of Put Block List. Latest takes the
// uncommitted block of an ID, or else the committed one.
type azureBlockList struct {
	XMLName xml.Name `xml:"BlockList"`
	Latest  []string `xml:"Latest"`
}

// azureBlockSize is the size of the blocks of a blob of size bytes: partSize,
// or more if there would be too many blocks.
func azureBlockSize(partSize, size int64) int64 {
	return max(partSize, (size+azureMaxBlocks-1)/azureMaxBlocks)
}

// azureBlockID names block n of an upload in blocks of partSize. The IDs
// of a blob must have one length.
func azureBlockID(partSize int64, n int) string {
	return base64.StdEncoding.EncodeToString(fmt.Appendf(nil, "%016x-%06d", partSize, n))
}

// uploadBlocks uploads src in blocks and commits them.
//
// Another upload of the same blob that commits first makes Azure drop the
// blocks not in its list. With the same part size there are none, and
// Latest finds the committed blocks, which is also why a commit whose
// answer was lost can be sent again. Otherwise the commit fails with
// InvalidBlockList, and the blocks are uploaded again: the blob the other
// upload left is not trusted, since garbage collection may be about to
// delete it.
func (a *azureAPI) uploadBlocks(ctx context.Context, key string, src source) error {
	for restarts := 0; ; restarts++ {
		err := a.tryBlocks(ctx, key, src)
		var e *CloudError
		if err == nil || restarts == maxUploadRestarts || !errors.As(err, &e) || e.Code != "InvalidBlockList" {
			return err
		}
	}
}

func (a *azureAPI) tryBlocks(ctx context.Context, key string, src source) error {
	partSize := azureBlockSize(a.partSize, src.size)
	sum := sha256.New()
	var list azureBlockList
	for n, off := 0, int64(0); off < src.size; n, off = n+1, off+partSize {
		length := min(partSize, src.size-off)
		md, err := sectionMD5(ctx, src, off, length, sum)
		if err != nil {
			return err
		}
		id := azureBlockID(partSize, n)
		r := a.object("Put Block", http.MethodPut, key, http.StatusCreated)
		r.query = url.Values{"comp": {"block"}, "blockid": {id}}
		r.header = http.Header{"Content-Md5": {md}}
		r.body, r.size = src.section(off, length), length
		if _, err := a.store.call(ctx, r); err != nil {
			return err
		}
		list.Latest = append(list.Latest, id)
	}
	if Digest(sum.Sum(nil)) != src.digest {
		return errSpoolChanged
	}
	body, err := xml.Marshal(list)
	if err != nil {
		return err
	}
	md := md5.Sum(body) //nolint:gosec // See the import.
	r := a.object("Put Block List", http.MethodPut, key, http.StatusCreated)
	r.query = url.Values{"comp": {"blocklist"}}
	r.header = http.Header{"X-Ms-Blob-Content-Type": {"application/octet-stream"}, "Content-Type": {"application/xml"},
		"Content-Md5": {base64.StdEncoding.EncodeToString(md[:])}}
	r.body, r.size, r.slow = func() io.Reader { return bytes.NewReader(body) }, int64(len(body)), true
	_, err = a.store.call(ctx, r)
	return err
}

// azureCursor is where a listing goes on after the blob after.
type azureCursor struct {
	after Digest
	next  listNext
	at    time.Time
}

// List implements Lister with List Blobs under Prefix + "sha256/".
//
// Azure's listing starts at the beginning or at a marker it gave out, not
// after a name. So List remembers the marker that follows the last blob it
// returned, for the next call to go on with; a call it has no marker for
// reads the listing from the start and skips what is not after after. The
// result is the same.
func (s *Azure) List(ctx context.Context, after Digest, limit int) ([]Info, error) {
	if err := checkLimit(limit); err != nil {
		return nil, err
	}
	first := ""
	if !after.IsZero() {
		next, ok := s.takeCursor(after)
		if ok && next.ended {
			return []Info{}, nil
		}
		first = next.token
	}
	out, next, err := listPages("azure List Blobs", after, limit, first, func(token string, n int) (listPage, error) {
		return s.azure.list(ctx, s.prefix, token, n)
	})
	if err != nil {
		return nil, err
	}
	if len(out) > 0 && next != (listNext{}) {
		s.putCursor(out[len(out)-1].Digest, next)
	}
	return out, nil
}

// takeCursor removes and returns the cursor after d.
func (s *Azure) takeCursor(d Digest) (listNext, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	oldest := s.azure.now().Add(-azureCursorAge)
	s.cursors = slices.DeleteFunc(s.cursors, func(c azureCursor) bool { return c.at.Before(oldest) })
	i := slices.IndexFunc(s.cursors, func(c azureCursor) bool { return c.after == d })
	if i < 0 {
		return listNext{}, false
	}
	next := s.cursors[i].next
	s.cursors = slices.Delete(s.cursors, i, i+1)
	return next, true
}

func (s *Azure) putCursor(d Digest, next listNext) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cursors) == azureCursors {
		s.cursors = slices.Delete(s.cursors, 0, 1)
	}
	s.cursors = append(s.cursors, azureCursor{after: d, next: next, at: s.azure.now()})
}

func (a *azureAPI) list(ctx context.Context, prefix, marker string, n int) (listPage, error) {
	r := cloudRequest{op: "List Blobs", method: http.MethodGet, path: a.base, ok: []int{http.StatusOK}, limit: maxCloudList,
		query: url.Values{"restype": {"container"}, "comp": {"list"}, "prefix": {prefix + Algorithm + "/"}, "maxresults": {strconv.Itoa(n)}}}
	if marker != "" {
		r.query.Set("marker", marker)
	}
	resp, err := a.store.call(ctx, r)
	if err != nil {
		return listPage{}, err
	}
	return parseAzureList(prefix, resp.body)
}

// azureListResult is the body of a List Blobs response.
type azureListResult struct {
	XMLName    xml.Name `xml:"EnumerationResults"`
	NextMarker string   `xml:"NextMarker"`
	Blobs      []struct {
		Name         string `xml:"Name"`
		Size         int64  `xml:"Properties>Content-Length"`
		LastModified string `xml:"Properties>Last-Modified"`
	} `xml:"Blobs>Blob"`
}

// parseAzureList parses a List Blobs response for a store whose names start
// with prefix, as parseListObjects does S3's.
func parseAzureList(prefix string, body []byte) (listPage, error) {
	var doc azureListResult
	if err := xml.Unmarshal(trimBOM(body), &doc); err != nil {
		return listPage{}, fmt.Errorf("parse azure List Blobs response: %w", err)
	}
	page := listPage{truncated: doc.NextMarker != "", token: doc.NextMarker}
	for _, b := range doc.Blobs {
		d, ok := parseBlobKey(prefix, b.Name)
		if !ok || b.Size < 0 {
			continue
		}
		// An absent or unparseable time leaves ModTime zero.
		mod, _ := http.ParseTime(b.LastModified)
		page.entries = append(page.entries, listEntry{key: b.Name, info: Info{Digest: d, Size: b.Size, ModTime: mod}})
	}
	return page, nil
}
