package session

import (
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/http"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
)

// A form that uploads files is multipart/form-data, and its body can be as
// large as the largest package. The usual CSRF check parses the whole form
// first; UploadMiddleware instead reads the first part only, which must be
// the token, and hands the rest to the handler unread (ADR 0084).

// Variables so that tests can shrink them.
var (
	// uploadHead is how long the form's fields may take to come.
	uploadHead = bodyTime
	// uploadIdle is how long an upload may send nothing before it is given
	// up. The whole of it has no limit, as a client's publish has none.
	uploadIdle = time.Minute
)

// maxCSRFToken bounds the CSRF part.
const maxCSRFToken = 1 << 10

// ErrUploadFields is the error of reading an upload form whose fields before
// the first file are too large.
var ErrUploadFields = fmt.Errorf("session: the form's fields are larger than %d bytes", maxFormBody)

// Upload is the body of an accepted upload form, after its CSRF token. Its
// fields come first, and until Files is called the time and the size of
// what is read are bounded as those of any other form are.
type Upload struct {
	form *multipart.Reader
	body *uploadBody
}

// NextPart returns the form's next part, as multipart.Reader.NextRawPart
// does.
func (u *Upload) NextPart() (*multipart.Part, error) { return u.form.NextRawPart() }

// Files says that the first file has come: from here on the body may be
// long and take long, as long as it keeps coming.
func (u *Upload) Files() { u.body.files, u.body.until = true, time.Time{} }

// Until bounds what is still read of the body to t: for reading on after a
// refusal, and for what the server itself reads of it before it answers.
func (u *Upload) Until(t time.Time) {
	u.body.until = t
	_ = u.body.c.SetReadDeadline(t)
}

// uploadBody is an upload's request body with a deadline for each read.
type uploadBody struct {
	io.ReadCloser
	c     *http.ResponseController
	until time.Time // no read goes on past it; zero for no such limit
	files bool
	left  int64 // bytes the fields may still take
	idle  time.Duration
}

func (b *uploadBody) Read(p []byte) (int, error) {
	if !b.files {
		if b.left <= 0 {
			return 0, ErrUploadFields
		}
		p = p[:min(int64(len(p)), b.left)]
	}
	at := time.Now().Add(b.idle)
	if !b.until.IsZero() && b.until.Before(at) {
		at = b.until
	}
	// It fails for a test's recorder, which has none.
	_ = b.c.SetReadDeadline(at)
	n, err := b.ReadCloser.Read(p)
	b.left -= int64(n)
	// A deadline that passes later, while the handler works, would make the
	// server take the client for gone, so it is lifted. It stays while
	// there is a limit for all of the body, or after a failure: the server
	// may read on before it answers.
	if err == io.EOF || err == nil && b.until.IsZero() { //nolint:errorlint // io.Reader's contract is the bare value.
		_ = b.c.SetReadDeadline(time.Time{})
	}
	return n, err
}

type uploadKey struct{}

// UploadFrom returns the upload form UploadMiddleware accepted.
func UploadFrom(ctx context.Context) (*Upload, bool) {
	u, ok := ctx.Value(uploadKey{}).(*Upload)
	return u, ok
}

// UploadMiddleware is Middleware for the POST of a form that uploads files.
// It identifies the caller and, for a session, checks the origin and then
// the CSRF token, which must be the form's first field, before anything
// else of the body is read. next takes the rest with UploadFrom and must
// authorize the caller before it reads a file. A token caller sends no CSRF
// token and gets no Upload.
func (m *Manager) UploadMiddleware(next http.Handler, deny func(w http.ResponseWriter, r *http.Request, status int, err error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		// For the whole of a body that is refused before it is looked at.
		until := time.Now().Add(uploadHead)
		_ = http.NewResponseController(w).SetReadDeadline(until)
		id, err := m.Identify(r)
		ctx := r.Context()
		if err == nil && id.Via == ViaSession {
			var u *Upload
			if u, err = m.uploadForm(w, r, id.CSRFToken, until); err == nil {
				ctx = context.WithValue(ctx, uploadKey{}, u)
			} else {
				m.log.LogAttrs(ctx, slog.LevelWarn, "session: CSRF check failed",
					slog.String("principal", id.Principal), slog.String("method", r.Method), slog.String("path", r.URL.Path))
			}
		}
		if err != nil {
			m.denied(w, r, err, deny)
			return
		}
		next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(WithIdentity(ctx, id), id.Principal)))
		// The server reads on for a while before it answers.
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(uploadHead))
	})
}

// uploadForm checks r's origin and that its body is a multipart form that
// starts with the CSRF token want. Its fields must come before until.
func (m *Manager) uploadForm(w http.ResponseWriter, r *http.Request, want string, until time.Time) (*Upload, error) {
	if !m.sameOrigin(r) {
		return nil, fmt.Errorf("%w: origin is not %s", ErrCSRF, m.origin)
	}
	typ, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "multipart/form-data" || params["boundary"] == "" {
		return nil, fmt.Errorf("%w: not a multipart form", ErrCSRF)
	}
	body := &uploadBody{ReadCloser: r.Body, c: http.NewResponseController(w), until: until, left: maxFormBody, idle: uploadIdle}
	u := &Upload{form: multipart.NewReader(body, params["boundary"]), body: body}
	p, err := u.NextPart()
	if err != nil {
		return nil, fmt.Errorf("%w: unreadable form: %w", ErrCSRF, err)
	}
	if p.FormName() != CSRFField || p.FileName() != "" {
		return nil, fmt.Errorf("%w: the token is not the form's first field", ErrCSRF)
	}
	got, err := io.ReadAll(io.LimitReader(p, maxCSRFToken))
	if err != nil {
		return nil, fmt.Errorf("%w: unreadable form: %w", ErrCSRF, err)
	}
	if want == "" || subtle.ConstantTimeCompare(got, []byte(want)) != 1 {
		return nil, fmt.Errorf("%w: token missing or wrong", ErrCSRF)
	}
	return u, nil
}
