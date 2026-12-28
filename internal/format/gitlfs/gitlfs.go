// Package gitlfs serves the Git LFS API (ADR 0148): a hosted repository
// that stores the large files of Git repositories kept elsewhere.
//
// A gitlfs repository holds projects. A project is a path below the
// repository's mount, "acme/app", and the LFS endpoint of a Git repository
// is its URL (lfs.url in .lfsconfig):
//
//	<base>/repository/<name>/acme/app
//
// "<project>.git/info/lfs", the endpoint git-lfs derives from a remote, is
// the same project. Below the endpoint are the batch API with the basic
// transfer adapter, and the file locking API:
//
//	POST <project>/objects/batch          which objects to send or fetch, and where
//	PUT  <project>/objects/<oid>          an object's content, checked against its OID
//	GET  <project>/objects/<oid>          an object's content
//	POST <project>/objects/<oid>/verify   whether the object is stored, with this size
//	GET  <project>/locks                  the project's locks
//	POST <project>/locks                  lock a path
//	POST <project>/locks/verify           the locks, as the caller's and the others'
//	POST <project>/locks/<id>/unlock      unlock
//
// An object is a hosted file at "<project>/objects/<oid>" of the package
// <project>, version <oid>: quotas, retention, the trash, replication and
// the admin API see it as they see any hosted file. Its OID is the SHA-256
// of its content, which is also the key of the blob store, so an object in
// two projects is stored once; but a project serves only the objects
// uploaded to it, whatever the blob store holds.
//
// A token reads, writes and deletes by project: its path patterns match
// the project. The batch request is a POST that a token with only the read
// scope may make to download.
package gitlfs

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/requestid"
)

// MediaType is the media type of the API's requests and responses.
const MediaType = "application/vnd.git-lfs+json"

// Bounds of a request.
const (
	// MaxBatchObjects is the most objects one batch request names.
	MaxBatchObjects = 1000
	maxBodyBytes    = 4 << 20
	maxProjectLen   = 200
	maxProjectDepth = 8
)

// Format is the gitlfs repository format.
type Format struct{}

var _ format.HostedFormat = Format{}

// Name implements format.Format.
func (Format) Name() string { return config.FormatGitLFS }

// NewHandler implements format.Format. There is no gitlfs proxy.
func (Format) NewHandler(repo config.Repository, _ format.Deps) (http.Handler, error) {
	return nil, fmt.Errorf("gitlfs: repository %s: a gitlfs repository is hosted", repo.Name)
}

// NewHostedHandler implements format.HostedFormat.
func (Format) NewHostedHandler(repo config.Repository, deps format.Deps) (http.Handler, error) {
	return New(repo, deps)
}

// Operations a request names.
const (
	opBatch = iota + 1
	opObject
	opVerify
	opLocks
	opLocksVerify
	opUnlock
)

// ref is a parsed request path.
type ref struct {
	project string
	op      int
	oid     string // opObject, opVerify
	lock    string // opUnlock
}

// parseRef parses rest, the escaped path below the mount.
func parseRef(rest string) (ref, bool) {
	segs := strings.Split(strings.Trim(rest, "/"), "/")
	for i, s := range segs {
		u, err := url.PathUnescape(s)
		if err != nil || u == "" || strings.ContainsAny(u, "/\\") {
			return ref{}, false
		}
		segs[i] = u
	}
	at := -1
	for i, s := range segs {
		if s == "objects" || s == "locks" {
			at = i
			break
		}
	}
	if at < 1 {
		return ref{}, false
	}
	project, ok := Project(strings.Join(segs[:at], "/"))
	if !ok {
		return ref{}, false
	}
	rf := ref{project: project}
	switch tail := segs[at+1:]; {
	case segs[at] == "objects" && len(tail) == 1 && tail[0] == "batch":
		rf.op = opBatch
	case segs[at] == "objects" && len(tail) == 1:
		rf.op, rf.oid = opObject, tail[0]
	case segs[at] == "objects" && len(tail) == 2 && tail[1] == "verify":
		rf.op, rf.oid = opVerify, tail[0]
	case segs[at] == "locks" && len(tail) == 0:
		rf.op = opLocks
	case segs[at] == "locks" && len(tail) == 1 && tail[0] == "verify":
		rf.op = opLocksVerify
	case segs[at] == "locks" && len(tail) == 2 && tail[1] == "unlock":
		rf.op, rf.lock = opUnlock, tail[0]
	default:
		return ref{}, false
	}
	if rf.oid != "" && !ValidOID(rf.oid) {
		return ref{}, false
	}
	return rf, true
}

// Project returns the project an endpoint path names: path without a
// trailing "/info/lfs" and ".git". ok is false for a path that names none:
// one to maxProjectDepth segments of letters, digits, '.', '_' and '-',
// none of them "objects", "locks", "info" or ".", and none with "..".
func Project(path string) (string, bool) {
	path = strings.TrimSuffix(path, "/info/lfs")
	path = strings.TrimSuffix(path, ".git")
	if path == "" || len(path) > maxProjectLen {
		return "", false
	}
	segs := strings.Split(path, "/")
	if len(segs) > maxProjectDepth {
		return "", false
	}
	for _, s := range segs {
		if s == "" || s == "." || strings.Contains(s, "..") || s == "objects" || s == "locks" || s == "info" {
			return "", false
		}
		for i := range len(s) {
			switch c := s[i]; {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
			default:
				return "", false
			}
		}
	}
	return path, true
}

// ValidOID reports whether oid is a SHA-256 as git-lfs writes it: 64
// lower-case hex digits.
func ValidOID(oid string) bool {
	if len(oid) != 64 {
		return false
	}
	for i := range len(oid) {
		if c := oid[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// StoredPath is the path of the hosted file that is object oid of project.
func StoredPath(project, oid string) string { return project + "/objects/" + oid }

// HostedFilePath reports whether path is where a gitlfs repository keeps
// the object version of the project name: what a bundle import checks,
// since the handler serves and authorizes an object as its path says.
func HostedFilePath(name, version, path string) bool {
	project, ok := Project(name)
	return ok && project == name && ValidOID(version) && path == StoredPath(name, version)
}

// IsBatch reports whether r, by its escaped path below the mount, is a
// batch request: a POST that only reads when its operation is download.
// The handler authorizes it by the operation in its body, so the server
// guards it as a read.
func IsBatch(r *http.Request, rest string) bool {
	rf, ok := parseRef(rest)
	return ok && rf.op == opBatch && r.Method == http.MethodPost
}

// writeError answers status with msg in the API's error document.
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"message": msg, "request_id": w.Header().Get(requestid.Header)})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		status, b = http.StatusInternalServerError, []byte(`{"message":"internal error"}`)
	}
	hdr := w.Header()
	hdr.Set("Content-Type", MediaType)
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// readJSON decodes the request's body, of at most maxBodyBytes, into v. An
// empty body leaves v as it is.
func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err := dec.Decode(v); err != nil {
		var tooLarge *http.MaxBytesError
		switch {
		case errors.As(err, &tooLarge):
			return fmt.Errorf("the request is larger than %d bytes", maxBodyBytes)
		case errors.Is(err, io.EOF):
			return nil
		}
		return errors.New("the request is not the JSON the Git LFS API defines")
	}
	return nil
}
