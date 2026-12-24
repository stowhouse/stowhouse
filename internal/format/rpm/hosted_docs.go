package rpm

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// What a hosted repository's operators upload next to the packages
// (ADR 0050): the advisories and the package groups, which no package
// header carries. createrepo takes them the same way (modifyrepo, -g).

// Where the uploaded documents are put, read back and deleted.
const (
	UpdateinfoFile = config.RPMUpdateinfoFile
	CompsFile      = config.RPMCompsFile
	ModulesFile    = config.RPMModulesFile
)

// uploadedDocVersion is the hosted version an uploaded document is
// stored as: one package (named by the document's path, which no rpm
// name can be) with this one version and one file, so that quotas,
// bundles and replication carry it like a package, and retention, which
// always keeps a package's newest version, leaves it alone.
const uploadedDocVersion = config.RPMMetadataVersion

// maxUploadedDocBytes bounds an uploaded document, which a metadata
// build holds in memory. A variable so that tests can shrink it.
var maxUploadedDocBytes int64 = 64 << 20

// maxUploadedDocDepth bounds how deep an uploaded document nests its
// elements. encoding/xml keeps an entry for every open element, so
// without a bound a document of a few bytes per level, within the size
// limit, costs gigabytes to check. Advisories and groups nest under ten
// levels.
const maxUploadedDocDepth = 128

// uploadedDoc describes one document a hosted repository accepts.
type uploadedDoc struct {
	// path is where it is uploaded and stored.
	path string
	// root is the XML document element it must have; empty for a YAML
	// document (modules.yaml), which checkModules checks instead.
	root string
	// base names its generated files, repodata/<sha256>-<base>.<ext>[.gz].
	base string
	// ext is the file extension of the uncompressed document, xml or
	// yaml, and mime the type it is served as.
	ext, mime string
	// typ is the repomd.xml data type of its gzip-compressed copy, and
	// plainType, when set, of an uncompressed one listed as well.
	typ, plainType string
}

// uploadedDocs are the documents a hosted repository accepts. comps is
// listed as createrepo lists it: "group" uncompressed and "group_gz".
var uploadedDocs = []uploadedDoc{
	{path: UpdateinfoFile, root: "updates", base: "updateinfo", ext: "xml", mime: "application/xml", typ: "updateinfo"},
	{path: CompsFile, root: "comps", base: "comps", ext: "xml", mime: "application/xml", typ: "group_gz", plainType: "group"},
	{path: ModulesFile, base: "modules", ext: "yaml", mime: "application/yaml", typ: "modules"},
}

// check reports whether b is an acceptable document of d's kind.
func (d uploadedDoc) check(b []byte) error {
	if d.root == "" {
		return checkModules(b)
	}
	return checkXMLRoot(b, d.root)
}

// uploadedDocOf returns the document uploaded at path.
func uploadedDocOf(path string) (uploadedDoc, bool) {
	for _, d := range uploadedDocs {
		if d.path == path {
			return d, true
		}
	}
	return uploadedDoc{}, false
}

// extraDoc is an uploaded document of one metadata build.
type extraDoc struct {
	doc uploadedDoc
	raw []byte
}

// checkXMLRoot reports whether b is well-formed XML (UTF-8, no undefined
// entities) whose document element is root and whose elements nest at
// most maxUploadedDocDepth deep. What encoding/xml lets through and XML
// does not is refused here: a byte sequence that is not UTF-8 or a
// character XML does not allow, anywhere (encoding/xml checks neither in
// a comment, a processing instruction or a declaration); an XML
// declaration that is not first; anything but XML white space, comments
// and processing instructions outside the document element; an attribute
// named twice; and a declaration that is not the one DOCTYPE before the
// document element. A DOCTYPE with an internal subset is refused too:
// nothing here could check its declarations, and no advisory or group
// file needs one. A leading byte order mark is allowed.
func checkXMLRoot(b []byte, root string) error {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	if err := checkXMLChars(b); err != nil {
		return err
	}
	dec := xml.NewDecoder(bytes.NewReader(b))
	depth, roots, doctypes := 0, 0, 0
	for first := true; ; first = false {
		start := dec.InputOffset()
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("not well-formed XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
				if roots > 1 || t.Name.Local != root {
					return fmt.Errorf("the document element is <%s>, want <%s>", t.Name.Local, root)
				}
			}
			if len(t.Attr) > 1 {
				seen := make(map[xml.Name]struct{}, len(t.Attr))
				for _, a := range t.Attr {
					if _, dup := seen[a.Name]; dup {
						return fmt.Errorf("not well-formed XML: <%s> has the attribute %s twice", t.Name.Local, a.Name.Local)
					}
					seen[a.Name] = struct{}{}
				}
			}
			if depth++; depth > maxUploadedDocDepth {
				// Returned before the decoder opens another element.
				return fmt.Errorf("elements are nested more than %d deep", maxUploadedDocDepth)
			}
		case xml.ProcInst:
			if !first && strings.EqualFold(t.Target, "xml") {
				return errors.New("not well-formed XML: an XML declaration that does not start the document")
			}
		case xml.Directive:
			// The one declaration a document has is its DOCTYPE, before
			// the document element.
			if roots > 0 {
				return errors.New("not well-formed XML: a <!DOCTYPE or other declaration after the document element starts")
			}
			rest, ok := bytes.CutPrefix(t, []byte("DOCTYPE"))
			if !ok || len(rest) == 0 || !isXMLSpace(rest[0]) || len(bytes.Trim(rest, xmlSpace)) == 0 {
				return errors.New("not well-formed XML: a declaration before the document element that is not a <!DOCTYPE with a name")
			}
			if doctypes++; doctypes > 1 {
				return errors.New("not well-formed XML: more than one <!DOCTYPE")
			}
			if bytes.IndexByte(rest, '[') >= 0 {
				return errors.New("a <!DOCTYPE with an internal subset is not accepted")
			}
		case xml.CharData:
			// As written, not as decoded: a character reference or a
			// CDATA section is not white space outside the element.
			if raw := b[start:dec.InputOffset()]; depth == 0 && len(bytes.Trim(raw, xmlSpace)) > 0 {
				return errors.New("not well-formed XML: text outside the document element")
			}
		case xml.EndElement:
			depth--
		}
	}
	if roots != 1 || depth != 0 {
		return fmt.Errorf("the document has no complete <%s> element", root)
	}
	return nil
}

// xmlSpace is XML's white space (production S): no other character may
// stand outside the document element.
const xmlSpace = " \t\r\n"

func isXMLSpace(c byte) bool { return strings.IndexByte(xmlSpace, c) >= 0 }

// checkXMLChars reports whether b is UTF-8 holding only characters XML
// 1.0 allows (production Char).
func checkXMLChars(b []byte) error {
	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			return fmt.Errorf("not well-formed XML: invalid UTF-8 at byte %d", i)
		case r == '\t' || r == '\n' || r == '\r' || r >= 0x20 && r <= 0xD7FF || r >= 0xE000 && r <= 0xFFFD || r >= 0x10000:
		default:
			return fmt.Errorf("not well-formed XML: the character U+%04X at byte %d is not allowed", r, i)
		}
		i += n
	}
	return nil
}

// ErrDocument is what CheckStoredDocument's refusals wrap: a stored file
// that may not stand as a repository's uploaded document.
var ErrDocument = errors.New("rpm: not an acceptable metadata document")

// readStoredDoc reads the blob d of the document at path, at most
// maxUploadedDocBytes: a longer one is an error wrapping ErrDocument.
func readStoredDoc(ctx context.Context, blobs blob.Store, path string, d blob.Digest) ([]byte, error) {
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return nil, fmt.Errorf("rpm: reading %s (%s): %w", path, d, err)
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, maxUploadedDocBytes+1))
	if err != nil {
		return nil, fmt.Errorf("rpm: reading %s (%s): %w", path, d, err)
	}
	if int64(len(b)) > maxUploadedDocBytes {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", ErrDocument, path, maxUploadedDocBytes)
	}
	return b, nil
}

// CheckStoredDocument reports whether f, a file some other repository or
// deployment stored at the path of an uploaded document (UpdateinfoFile,
// CompsFile), may be written into a hosted rpm repository: what a PUT of
// it is held to (uploadDoc), at most maxUploadedDocBytes of well-formed
// XML with the document element of its path. A bundle import, a
// replication and a promotion ask it before they write the document,
// since none of them passes through the upload: a document over the
// limit could not be read by a metadata build, and one that is not XML
// would be signed and served to every client. A refusal wraps
// ErrDocument; any other error is a failure to read the blob.
func CheckStoredDocument(ctx context.Context, blobs blob.Store, f meta.HostedFile) error {
	d, ok := uploadedDocOf(f.Path)
	if !ok {
		return fmt.Errorf("%w: %s is not the path of one", ErrDocument, f.Path)
	}
	if f.Size > maxUploadedDocBytes {
		// Refused by its recorded size, before any of it is read.
		return fmt.Errorf("%w: %s is larger than %d bytes", ErrDocument, f.Path, maxUploadedDocBytes)
	}
	b, err := readStoredDoc(ctx, blobs, f.Path, f.Digest)
	if err != nil {
		return err
	}
	if err := d.check(b); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrDocument, f.Path, err)
	}
	return nil
}

// uploadDoc answers a PUT of d: an uncompressed XML or YAML document, stored
// whole and replaced by the next upload whatever the deployment policy
// (a repository's advisories and groups change as it grows), except in a
// read_only repository. It needs write access to d.path, which a token
// scoped to package names does not have. Publish-stage policy rules
// judge packages and are not asked. The body is read into memory, at
// most maxUploadedDocBytes and hosted.max_upload_bytes, whichever is
// less, and checked before the blob store sees it,
// so a refused document leaves nothing behind. The file is dated no
// earlier than the one it replaces (meta.HostedPublish.KeepNewerFileTimes),
// so that PUTs committing out of order do not take the revision back.
func (h *HostedHandler) uploadDoc(w http.ResponseWriter, r *http.Request, d uploadedDoc) {
	ctx := r.Context()
	c := coords(d.path, "")
	fail := func(err error) { h.hosted.FailUpload(w, r, c, err) }
	if err := h.hosted.Authorize(r, auth.ActionWrite, d.path); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckSize(r); err != nil {
		fail(err)
		return
	}
	tooLarge := &hosted.Error{Status: http.StatusRequestEntityTooLarge, Result: hosted.ResultTooLarge,
		Msg: fmt.Sprintf("%s is larger than %d bytes", d.path, maxUploadedDocBytes)}
	if r.ContentLength > maxUploadedDocBytes {
		fail(tooLarge)
		return
	}
	// A body without a declared length is cut off once it passes the
	// smaller of the two limits: no more of it is held in memory.
	limited := &limitedBody{r: r.Body, left: maxUploadedDocBytes, err: tooLarge}
	if limit := h.hosted.MaxUploadBytes(); limit < limited.left {
		limited.left, limited.err = limit, h.hosted.TooLarge()
	}
	b, err := io.ReadAll(limited)
	switch {
	case limited.over:
		fail(limited.err)
		return
	case err != nil:
		fail(fmt.Errorf("rpm: reading the upload of %s: %w", d.path, err))
		return
	}
	if err := d.check(b); err != nil {
		fail(hosted.Invalid("%s: %v (upload it uncompressed)", d.path, err))
		return
	}
	stored, err := h.hosted.Upload(ctx, bytes.NewReader(b), hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	c.Version = uploadedDocVersion
	replaced, err := h.hosted.Publish(ctx, r, c, meta.HostedPublish{
		Name:     d.path,
		Version:  &meta.HostedVersion{Version: uploadedDocVersion},
		Files:    []meta.HostedFile{stored.File(d.path, d.mime)},
		Redeploy: true, KeepNewerFileTimes: true,
	})
	if err != nil {
		fail(err)
		return
	}
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+d.path)
	}
	body, _ := json.Marshal(map[string]string{"path": d.path, "sha256": stored.Digest.Hex()})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

// limitedBody reads r and fails with err, for good, once more than left
// bytes arrive.
type limitedBody struct {
	r    io.Reader
	left int64
	err  error
	over bool
}

func (l *limitedBody) Read(p []byte) (int, error) {
	if l.over {
		return 0, l.err
	}
	if int64(len(p)) > l.left+1 {
		p = p[:l.left+1]
	}
	n, err := l.r.Read(p)
	if l.left -= int64(n); l.left < 0 {
		l.over = true
		return 0, l.err
	}
	return n, err
}

// storedDocs returns the uploaded documents the repository holds, in
// uploadedDocs order.
func (h *HostedHandler) storedDocs(ctx context.Context) ([]meta.HostedFile, error) {
	var out []meta.HostedFile
	for _, d := range uploadedDocs {
		f, err := h.deps.Hosted.GetHostedFile(ctx, h.repo, d.path)
		switch {
		case errors.Is(err, meta.ErrNotFound):
		case err != nil:
			return nil, fmt.Errorf("rpm: looking up %s: %w", d.path, err)
		default:
			out = append(out, f)
		}
	}
	return out, nil
}
