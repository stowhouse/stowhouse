package blob

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestS3PutWithoutListBucket checks a 403 from the existence check (S3's
// answer for a missing key without s3:ListBucket) does not fail Put: the
// object is uploaded.
func TestS3PutWithoutListBucket(t *testing.T) {
	s, f := newTestS3(t, true, nil)
	f.intercept = func(w http.ResponseWriter, r *http.Request, _ string) bool {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusForbidden)
			return true
		}
		return false
	}
	info, err := s.Put(context.Background(), strings.NewReader("no list bucket"), Digest{})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if got, ok := f.object(s.key(info.Digest)); !ok || string(got) != "no list bucket" {
		t.Fatalf("object not uploaded; requests %q", f.log())
	}
}

// TestS3GetChunkedSize checks Get reports the real size when the response
// carries no Content-Length (chunked transfer encoding).
func TestS3GetChunkedSize(t *testing.T) {
	s, f := newTestS3(t, true, nil)
	content := []byte("chunked object content")
	info, err := s.Put(context.Background(), bytes.NewReader(content), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	f.intercept = func(w http.ResponseWriter, r *http.Request, _ string) bool {
		if r.Method != http.MethodGet {
			return false
		}
		_, _ = w.Write(content[:5])
		w.(http.Flusher).Flush() // Forces chunked encoding: no Content-Length.
		_, _ = w.Write(content[5:])
		return true
	}
	rc, got, err := s.Get(context.Background(), info.Digest)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if got.Size != int64(len(content)) {
		t.Errorf("Size = %d, want %d", got.Size, len(content))
	}
	if b, err := io.ReadAll(rc); err != nil || !bytes.Equal(b, content) {
		t.Errorf("read %q, %v", b, err)
	}
}

// TestS3GetNoTransparentGzip checks an object served with
// Content-Encoding: gzip is read back as stored, not decompressed by the
// transport.
func TestS3GetNoTransparentGzip(t *testing.T) {
	s, f := newTestS3(t, true, nil)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte("a tarball is gzip data"))
	_ = zw.Close()
	stored := gz.Bytes()
	info, err := s.Put(context.Background(), bytes.NewReader(stored), Digest{})
	if err != nil {
		t.Fatal(err)
	}
	var acceptEncoding string
	f.intercept = func(w http.ResponseWriter, r *http.Request, _ string) bool {
		if r.Method != http.MethodGet {
			return false
		}
		acceptEncoding = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", fmt.Sprint(len(stored)))
		_, _ = w.Write(stored)
		return true
	}
	rc, got, err := s.Get(context.Background(), info.Digest)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(b, stored) || got.Size != int64(len(stored)) {
		t.Errorf("read %d bytes (size %d), err %v; want the %d stored bytes", len(b), got.Size, err, len(stored))
	}
	if acceptEncoding != "identity" {
		t.Errorf("Accept-Encoding = %q, want identity", acceptEncoding)
	}
}

// TestS3MultipartUnparseableInitiate checks a CreateMultipartUpload answer
// whose upload id is malformed still gets that upload aborted, and one with
// no id at all is reported as an orphan with the request id.
func TestS3MultipartUnparseableInitiate(t *testing.T) {
	content := make([]byte, 2*s3MinPartSize+1)

	t.Run("malformed id aborted", func(t *testing.T) {
		s, f := newTestS3(t, true, func(o *S3Options) { o.MultipartThreshold, o.PartSize = 1, 1 })
		const id = "bad id "
		f.intercept = func(w http.ResponseWriter, r *http.Request, key string) bool {
			if r.Method != http.MethodPost || !r.URL.Query().Has("uploads") {
				return false
			}
			f.mu.Lock()
			f.uploads[id] = map[int][]byte{}
			f.mu.Unlock()
			_, _ = fmt.Fprintf(w, `<InitiateMultipartUploadResult><Key>%s</Key><UploadId>%s</UploadId></InitiateMultipartUploadResult>`, xmlText(key), id)
			return true
		}
		if _, err := s.Put(context.Background(), bytes.NewReader(content), Digest{}); err == nil {
			t.Fatal("Put succeeded")
		}
		if f.openUploads() != 0 {
			t.Errorf("upload with malformed id not aborted; requests %q", f.log())
		}
	})

	t.Run("missing id reported as orphan", func(t *testing.T) {
		s, f := newTestS3(t, true, func(o *S3Options) { o.MultipartThreshold, o.PartSize = 1, 1 })
		f.intercept = func(w http.ResponseWriter, r *http.Request, _ string) bool {
			if r.Method != http.MethodPost || !r.URL.Query().Has("uploads") {
				return false
			}
			w.Header().Set("X-Amz-Request-Id", "REQ-ORPHAN-1")
			_, _ = io.WriteString(w, `<InitiateMultipartUploadResult></InitiateMultipartUploadResult>`)
			return true
		}
		_, err := s.Put(context.Background(), bytes.NewReader(content), Digest{})
		if err == nil || !strings.Contains(err.Error(), "orphaned multipart upload") || !strings.Contains(err.Error(), "REQ-ORPHAN-1") {
			t.Fatalf("Put error = %v, want an orphan report with the request id", err)
		}
	})
}

// TestS3SweepsStaleSpool checks NewS3 removes its own spool files older
// than a day from TempDir and nothing else.
func TestS3SweepsStaleSpool(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-48 * time.Hour)
	files := map[string]time.Time{
		spoolPrefix + "old.tmp":    old,
		spoolPrefix + "recent.tmp": time.Now(),
		"other-program-old.tmp":    old,
	}
	for name, mtime := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	newTestS3(t, true, func(o *S3Options) { o.TempDir = dir })
	for name, wantKept := range map[string]bool{
		spoolPrefix + "old.tmp": false, spoolPrefix + "recent.tmp": true, "other-program-old.tmp": true,
	} {
		_, err := os.Stat(filepath.Join(dir, name))
		if kept := err == nil; kept != wantKept {
			t.Errorf("%s kept = %v, want %v (%v)", name, kept, wantKept, err)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stat %s: %v", name, err)
		}
	}
}
