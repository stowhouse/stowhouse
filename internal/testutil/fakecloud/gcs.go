package fakecloud

import (
	"bytes"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// GCS is one Cloud Storage bucket behind the JSON API.
type GCS struct {
	objects
	// Bucket is its name.
	Bucket string
	// Tokens are the access tokens accepted.
	Tokens *Tokens
	// NoList has the caller lack storage.objects.list: a missing object
	// is then answered with 403.
	NoList bool
	// SignEmail and SignKey are the service account whose signed URLs are
	// accepted. Nil accepts none.
	SignEmail string
	SignKey   *rsa.PublicKey
	// Now is the clock signed URLs expire by.
	Now func() time.Time

	sessions map[string]*session
	nextID   int
	canceled int
	// keep, when not zero, is how many bytes of a chunk that is not the
	// last are kept.
	keep int
}

type session struct {
	meta gcsObject
	size int
	data []byte
	done bool
}

type gcsObject struct {
	Name   string `json:"name"`
	CRC32C string `json:"crc32c"`
}

// NewGCS returns an empty bucket.
func NewGCS(tb TB) *GCS {
	return &GCS{objects: newObjects(tb), Bucket: "stow_blobs.example.com", Tokens: &Tokens{}, sessions: map[string]*session{}, Now: time.Now}
}

// Sessions returns how many resumable uploads are open, and how many were
// canceled.
func (g *GCS) Sessions() (open, canceled int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, s := range g.sessions {
		if !s.done {
			open++
		}
	}
	return open, g.canceled
}

// DropSessions forgets all resumable uploads.
func (g *GCS) DropSessions() {
	g.mu.Lock()
	defer g.mu.Unlock()
	clear(g.sessions)
}

// KeepOfChunk has the bucket keep only n bytes of a chunk, as the service
// may; n is a multiple of 256 KiB. Zero keeps all.
func (g *GCS) KeepOfChunk(n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.keep = n
}

// GCSError answers with an error as the JSON API does.
func GCSError(w http.ResponseWriter, status int, reason, message string) {
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.Header().Set("X-Guploader-Uploadid", "REQ1")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
		"code": status, "message": message, "errors": []map[string]string{{"reason": reason, "message": message}}}})
}

func (g *GCS) notFound(w http.ResponseWriter, r *http.Request, key string) {
	if g.NoList {
		GCSError(w, http.StatusForbidden, "forbidden", "no storage.objects.list access")
		return
	}
	msg := "No such object: " + g.Bucket + "/" + key
	if r.URL.Query().Get("alt") == "media" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, msg) //nolint:gosec // Plain text from a test server.
		return
	}
	GCSError(w, http.StatusNotFound, "notFound", msg)
}

func (g *GCS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Has("X-Goog-Signature") {
		g.signedGet(w, r)
		return
	}
	if !g.Tokens.valid(r.Header.Get("Authorization")) {
		GCSError(w, http.StatusUnauthorized, "authError", "Invalid Credentials")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		GCSError(w, http.StatusBadRequest, "badRequest", "incomplete body")
		return
	}
	// An intercept may hand the request back to the fake.
	r.Body = io.NopCloser(bytes.NewReader(body))

	path := r.URL.EscapedPath()
	upload := strings.HasPrefix(path, "/upload/")
	rest, ok := strings.CutPrefix(strings.TrimPrefix(path, "/upload"), "/storage/v1/b/")
	bucket, rest, found := strings.Cut(rest, "/o")
	if !ok || !found {
		GCSError(w, http.StatusNotFound, "notFound", "Not Found")
		return
	}
	if bucket != g.Bucket {
		GCSError(w, http.StatusNotFound, "notFound", "The specified bucket does not exist.")
		return
	}
	escaped := strings.TrimPrefix(rest, "/")
	if strings.Contains(escaped, "/") {
		g.tb.Errorf("fake gcs: the object's name is not encoded in %s", path)
	}
	key, err := url.PathUnescape(escaped)
	if err != nil {
		GCSError(w, http.StatusBadRequest, "invalid", "bad name")
		return
	}
	if g.intercepted(w, r, key) {
		return
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	q := r.URL.Query()
	switch {
	case upload && r.Method == http.MethodPost && q.Get("uploadType") == "multipart":
		g.multipart(w, r, body)
	case upload && r.Method == http.MethodPost && q.Get("uploadType") == "resumable":
		var meta gcsObject
		size, serr := strconv.Atoi(r.Header.Get("X-Upload-Content-Length"))
		if err := json.Unmarshal(body, &meta); err != nil || meta.Name == "" || serr != nil {
			GCSError(w, http.StatusBadRequest, "invalid", "bad metadata")
			return
		}
		g.nextID++
		id := "SESSION-do-not-print-" + strconv.Itoa(g.nextID)
		g.sessions[id] = &session{meta: meta, size: size}
		// The service names its public host whatever host was asked.
		w.Header().Set("Location", "https://storage.googleapis.com"+path+"?uploadType=resumable&upload_id="+id)
	case upload && q.Get("upload_id") != "":
		g.session(w, r, q.Get("upload_id"), body)
	case r.Method == http.MethodGet && key == "":
		g.list(w, q)
	case r.Method == http.MethodGet && q.Get("alt") == "media":
		g.media(w, r, key)
	case r.Method == http.MethodGet:
		obj, ok := g.objects.objects[key]
		if n, ghost := g.ghosts[key]; !ok && ghost {
			obj, ok = &object{data: make([]byte, n)}, true
		}
		if !ok {
			g.notFound(w, r, key)
			return
		}
		_ = json.NewEncoder(w).Encode(item(key, obj))
	case r.Method == http.MethodDelete:
		if _, ok := g.objects.objects[key]; !ok {
			g.notFound(w, r, key)
			return
		}
		delete(g.objects.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		GCSError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "")
	}
}

func item(key string, o *object) map[string]string {
	return map[string]string{"name": key, "size": strconv.Itoa(len(o.data)), "updated": o.modTime.UTC().Format("2006-01-02T15:04:05.000Z")}
}

// store creates the object meta describes, if data has its checksum.
func (g *GCS) store(w http.ResponseWriter, meta gcsObject, data []byte) bool {
	sum := binary.BigEndian.AppendUint32(nil, crc32.Checksum(data, crc32.MakeTable(crc32.Castagnoli)))
	switch meta.CRC32C {
	case base64.StdEncoding.EncodeToString(sum):
	case "":
		g.tb.Errorf("fake gcs: the upload of %s states no crc32c", meta.Name)
	default:
		GCSError(w, http.StatusBadRequest, "invalid", "Provided CRC32C does not match calculated CRC32C.")
		return false
	}
	g.objects.objects[meta.Name] = &object{data: data, modTime: g.modTime}
	_ = json.NewEncoder(w).Encode(map[string]string{"name": meta.Name})
	return true
}

func (g *GCS) multipart(w http.ResponseWriter, r *http.Request, body []byte) {
	bad := func(err error) { GCSError(w, http.StatusBadRequest, "badContent", err.Error()) }
	typ, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "multipart/related" {
		bad(fmt.Errorf("content type %q: %w", typ, err))
		return
	}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	first, err := mr.NextPart()
	if err != nil {
		bad(err)
		return
	}
	var meta gcsObject
	if err := json.NewDecoder(first).Decode(&meta); err != nil {
		bad(err)
		return
	}
	second, err := mr.NextPart()
	if err != nil {
		bad(err)
		return
	}
	data, err := io.ReadAll(second)
	if err != nil {
		bad(err)
		return
	}
	if _, err := mr.NextPart(); err != io.EOF { //nolint:errorlint // Documented to be returned as is.
		bad(fmt.Errorf("more than two parts: %w", err))
		return
	}
	g.store(w, meta, data)
}

func (g *GCS) session(w http.ResponseWriter, r *http.Request, id string, body []byte) {
	s, ok := g.sessions[id]
	if !ok {
		GCSError(w, http.StatusNotFound, "notFound", "No such upload "+id)
		return
	}
	if r.Method == http.MethodDelete {
		delete(g.sessions, id)
		g.canceled++
		w.WriteHeader(499)
		return
	}
	if s.done {
		_ = json.NewEncoder(w).Encode(map[string]string{"name": s.meta.Name})
		return
	}
	cr := r.Header.Get("Content-Range")
	if cr != fmt.Sprintf("bytes */%d", s.size) {
		var first, last, size int
		if _, err := fmt.Sscanf(cr, "bytes %d-%d/%d", &first, &last, &size); err != nil || size != s.size || last-first+1 != len(body) || first != len(s.data) {
			GCSError(w, http.StatusBadRequest, "invalid", "bad Content-Range "+cr)
			return
		}
		final := last == size-1
		if !final && len(body)%(256<<10) != 0 {
			GCSError(w, http.StatusBadRequest, "invalid", "the chunk's size is not a multiple of 256 KiB")
			return
		}
		if !final && g.keep > 0 {
			body = body[:min(g.keep, len(body))]
		}
		s.data = append(s.data, body...)
		if final {
			if g.store(w, s.meta, s.data) {
				s.done = true
			}
			return
		}
	}
	if len(s.data) > 0 {
		w.Header().Set("Range", fmt.Sprintf("bytes=0-%d", len(s.data)-1))
	}
	w.WriteHeader(http.StatusPermanentRedirect)
}

func (g *GCS) media(w http.ResponseWriter, r *http.Request, key string) {
	obj, ok := g.objects.objects[key]
	if !ok {
		g.notFound(w, r, key)
		return
	}
	first, last, status := span(r.Header.Get("Range"), len(obj.data))
	if status == http.StatusRequestedRangeNotSatisfiable {
		GCSError(w, status, "requestedRangeNotSatisfiable", "Request range not satisfiable")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(last-first+1))
	w.Header().Set("Last-Modified", obj.modTime.UTC().Format(http.TimeFormat))
	if status == http.StatusPartialContent {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", first, last, len(obj.data)))
	}
	w.WriteHeader(status)
	_, _ = w.Write(obj.data[first : last+1])
}

func (g *GCS) list(w http.ResponseWriter, q url.Values) {
	if g.NoList {
		GCSError(w, http.StatusForbidden, "forbidden", "no storage.objects.list access")
		return
	}
	limit, start := 1000, q.Get("startOffset")
	if n, err := strconv.Atoi(q.Get("maxResults")); err == nil && n > 0 {
		limit = min(n, limit)
	}
	if t := q.Get("pageToken"); t != "" {
		b, err := base64.URLEncoding.DecodeString(t)
		if err != nil {
			GCSError(w, http.StatusBadRequest, "invalid", "bad pageToken")
			return
		}
		start = string(b)
	}
	keys, next := g.page(q.Get("prefix"), start, limit)
	out := map[string]any{"kind": "storage#objects"}
	var items []map[string]string
	for _, k := range keys {
		items = append(items, item(k, g.objects.objects[k]))
	}
	if items != nil {
		out["items"] = items
	}
	if next != "" {
		out["nextPageToken"] = base64.URLEncoding.EncodeToString([]byte(next))
	}
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	_ = json.NewEncoder(w).Encode(out)
}
