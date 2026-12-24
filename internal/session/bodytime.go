package session

import (
	"io"
	"net/http"
	"time"
)

// bodyTime is how long a client may take to send the body of a request
// whose caller is authenticated before the body is read.
const bodyTime = 15 * time.Second

// LimitBodyTime bounds how long reading r's body may take from now on. The
// server has no general limit, since an upload may be long; but a caller
// authenticated from the headers must not hold a small form or JSON request
// open past a change of their rights and complete it with the old ones.
// Check does it for a request that is not safe; a handler that
// authenticates otherwise calls it first. A late read fails.
func LimitBodyTime(w http.ResponseWriter, r *http.Request) { limitBodyTime(w, r, bodyTime) }

func limitBodyTime(w http.ResponseWriter, r *http.Request, d time.Duration) {
	if r.Body == nil || r.Body == http.NoBody {
		return
	}
	c := http.NewResponseController(w)
	if c.SetReadDeadline(time.Now().Add(d)) != nil {
		return // Not a server's connection: a test's recorder.
	}
	r.Body = &timedBody{ReadCloser: r.Body, done: func() { _ = c.SetReadDeadline(time.Time{}) }}
}

// timedBody lifts the deadline when the body ends. Were it to pass later,
// while the handler works, the server would take the client for gone and
// cancel the request.
type timedBody struct {
	io.ReadCloser
	done func()
}

func (b *timedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF { //nolint:errorlint // io.Reader's contract is the bare value.
		b.done()
	}
	return n, err
}
