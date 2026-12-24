package oci

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// FuzzUploadSession drives upload sessions with a sequence of chunks (in
// order or not, with or without Content-Range), status reads, final PUTs
// and cancels, against a model of the bytes the session should hold: the
// handler never answers a 5xx, its Range always matches the model, and a
// final PUT of the model's digest stores exactly the model's bytes. A
// final PUT with a wrong digest leaves the session to the client, which
// cancels it. Each input leaves no session open: the env is shared and
// allows the principal one open session, so a leak fails the next input.
func FuzzUploadSession(f *testing.F) {
	f.Add([]byte{0, 5, 1, 0, 3, 2, 2, 0, 3, 4})
	f.Add([]byte{0, 0, 1, 7, 0, 2, 2, 3, 3, 4})
	f.Add([]byte{3, 1, 4, 0, 1, 200, 3, 3})
	// One env serves every input a worker runs, each with its own session,
	// since building one costs more than the input.
	e := newEnv(f, false)
	setVar(f, &maxOpenUploads, 1)
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 64 {
			return
		}
		e.t = t
		var model []byte
		open := func() string {
			return e.path(repoImages, e.push(http.MethodPost, repoImages, "app/blobs/uploads/", tokWriter, ""))
		}
		cancel := func(loc string) {
			if rec := e.do(http.MethodDelete, repoImages, loc, tokWriter); rec.Code != http.StatusNoContent {
				t.Fatalf("cancel: %d %s", rec.Code, rec.Body.String())
			}
		}
		loc := open()
		defer func() { cancel(loc) }()
		for i := 0; i+1 < len(ops); i += 2 {
			op, arg := ops[i]%5, ops[i+1]
			chunk := strings.Repeat(string(rune('a'+arg%26)), int(arg%40))
			switch op {
			case 0, 1: // a chunk; op 1 sends a Content-Range starting arg%8 past the end
				var hdr []string
				start := len(model)
				if op == 1 {
					start += int(arg % 8)
					hdr = []string{"Content-Range", strconv.Itoa(start) + "-" + strconv.Itoa(start+len(chunk)-1)}
				}
				rec := e.push(http.MethodPatch, repoImages, loc, tokWriter, chunk, hdr...)
				switch {
				case op == 1 && len(chunk) == 0:
					if rec.Code != http.StatusBadRequest {
						t.Fatalf("empty range: %d %s", rec.Code, rec.Body.String())
					}
					continue
				case start != len(model):
					if rec.Code != http.StatusRequestedRangeNotSatisfiable {
						t.Fatalf("chunk at %d of %d: %d %s", start, len(model), rec.Code, rec.Body.String())
					}
				case rec.Code != http.StatusAccepted:
					t.Fatalf("chunk: %d %s", rec.Code, rec.Body.String())
				default:
					model = append(model, chunk...)
				}
				if rec.Header().Get("Range") != rangeHeader(int64(len(model))) {
					t.Fatalf("Range %q, model holds %d", rec.Header().Get("Range"), len(model))
				}
			case 2: // status
				rec := e.get(repoImages, loc, tokWriter)
				if rec.Code != http.StatusNoContent || rec.Header().Get("Range") != rangeHeader(int64(len(model))) {
					t.Fatalf("status: %d %v, model holds %d", rec.Code, rec.Header(), len(model))
				}
			case 3: // a final PUT carrying chunk, with the right digest when arg is even
				full := append(append([]byte{}, model...), chunk...)
				d := blob.Sum(full)
				if arg%2 == 1 {
					d = blob.Sum(append(full, 'x'))
				}
				rec := e.push(http.MethodPut, repoImages, loc+"?digest="+d.String(), tokWriter, chunk)
				switch {
				case arg%2 == 1 && rec.Code != http.StatusBadRequest:
					t.Fatalf("final PUT with a wrong digest: %d %s", rec.Code, rec.Body.String())
				case arg%2 == 1:
					cancel(loc)
				case arg%2 == 0 && rec.Code != http.StatusCreated:
					t.Fatalf("final PUT: %d %s", rec.Code, rec.Body.String())
				case arg%2 == 0:
					if got := e.get(repoImages, "app/blobs/"+d.String(), tokReader).Body.String(); got != string(full) {
						t.Fatalf("stored %q, want %q", got, full)
					}
				}
				model, loc = nil, open()
			case 4: // cancel and start over
				cancel(loc)
				model, loc = nil, open()
			}
		}
	})
}
