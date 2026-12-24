package pypi

import (
	"bufio"
	"encoding/json/jsontext"
	"html"
	"io"
	"slices"
	"strconv"

	"github.com/stowhouse/stowhouse/internal/policy"
)

// apiVersion is the simple API version stowhouse serves: 1.4 carries PEP 700
// (versions, size, upload-time), PEP 714 (core-metadata), PEP 740
// (provenance) and PEP 792 (project-status). A file's provenance URL points
// at stowhouse's Integrity API, never at the upstream index's.
const apiVersion = "1.4"

// view is everything the second pass needs to write the client's version of
// a project page.
type view struct {
	// media is the negotiated representation: mediaJSON, mediaHTMLv1 or
	// mediaHTML.
	media string
	// project is the normalised project name.
	project string
	// sum is the first pass's summary of the same document.
	sum *summary
	// refused holds the refused versions, by versionKey.
	refused map[string]bool
	// refusedFiles holds the files of allowed versions refused on their
	// own (per-file min-age), by file name.
	refusedFiles map[string]bool
	// fileURL returns the stowhouse URL of a file of a version (as the file
	// name spells it), and provenanceURL that of its provenance object.
	fileURL, provenanceURL func(ver, file string) string
}

// keep reports whether a version (by versionKey) is listed: it has at least
// one attributable file and policy allowed it.
func (v *view) keep(key string) bool {
	_, ok := v.sum.releases[key]
	return ok && !v.refused[key]
}

// listedVersions is the "versions" list to write: upstream's, without the
// versions that have no attributable file or were refused; or, when
// upstream has none (an api-version 1.0 index), the kept versions in
// first-seen order.
func (v *view) listedVersions() []string {
	var out []string
	if v.sum.versions != nil {
		for _, ver := range v.sum.versions {
			if v.keep(versionKey(ver)) {
				out = append(out, ver)
			}
		}
		return out
	}
	for _, key := range v.sum.order {
		if v.keep(key) {
			out = append(out, key)
		}
	}
	return out
}

// It is always the requested, normalised project name, never the upstream
// document's "name": serveProject has checked the two agree once
// normalised, and echoing upstream's spelling would let it put text of its
// choosing in the page.
func (v *view) name() string { return v.project }

// render writes v's view of the project page read from r to w, streaming:
// the only values held whole are one file object at a time. r must hold a
// document scan accepted for v.project.
//
// Changes made: files of refused versions, files refused on their own, and
// files with no readable version, are dropped; every kept file's URL, and
// its provenance URL when the source lists one (PEP 740), points at stowhouse; members
// stowhouse does not understand are dropped rather than copied, since they
// could carry URLs to the upstream index. In HTML the hash goes in the URL
// fragment (PEP 503) and the other facts in data- attributes (PEP 503, 592,
// 658, 714).
func render(r io.Reader, w io.Writer, v *view) error {
	var out fileWriter
	if v.media == mediaJSON {
		out = newJSONWriter(w)
	} else {
		out = newHTMLWriter(w)
	}
	if err := out.begin(v); err != nil {
		return err
	}
	dec := newDecoder(r)
	err := members(dec, func(name string) error {
		if name != "files" {
			return dec.SkipValue()
		}
		return elements(dec, func() error {
			raw, err := dec.ReadValue()
			if err != nil {
				return err
			}
			f, err := decodeFile(raw)
			if err != nil {
				return err
			}
			ver, ok := fileVersion(v.project, f.filename)
			if !ok || v.refused[versionKey(ver)] || v.refusedFiles[f.filename] {
				return nil
			}
			prov := ""
			if f.attested == policy.AttestationPresent {
				prov = v.provenanceURL(ver, f.filename)
			}
			return out.file(&f, v.fileURL(ver, f.filename), prov)
		})
	})
	if err != nil {
		return err
	}
	if err := end(dec); err != nil {
		return err
	}
	return out.finish()
}

// fileWriter writes one representation of a project page.
type fileWriter interface {
	begin(v *view) error
	// file writes f with its URL and, when it has one, its provenance
	// URL ("" for none).
	file(f *fileEntry, url, provenance string) error
	finish() error
}

// jsonWriter writes PEP 691 JSON.
type jsonWriter struct{ enc *jsontext.Encoder }

func newJSONWriter(w io.Writer) *jsonWriter { return &jsonWriter{enc: jsontext.NewEncoder(w)} }

func (j *jsonWriter) begin(v *view) error {
	e := &tokens{enc: j.enc}
	e.write(jsontext.BeginObject, jsontext.String("meta"), jsontext.BeginObject,
		jsontext.String("api-version"), jsontext.String(apiVersion))
	if v.sum.lastSerial != nil {
		e.write(jsontext.String("_last-serial"), jsontext.Int(*v.sum.lastSerial))
	}
	e.write(jsontext.EndObject, jsontext.String("name"), jsontext.String(v.name()))
	if st := v.sum.status; st != nil {
		e.write(jsontext.String("project-status"), jsontext.BeginObject,
			jsontext.String("status"), jsontext.String(st.Status))
		if st.Reason != "" {
			e.write(jsontext.String("reason"), jsontext.String(st.Reason))
		}
		e.write(jsontext.EndObject)
	}
	e.write(jsontext.String("versions"), jsontext.BeginArray)
	for _, ver := range v.listedVersions() {
		e.write(jsontext.String(ver))
	}
	e.write(jsontext.EndArray, jsontext.String("files"), jsontext.BeginArray)
	return e.err
}

func (j *jsonWriter) file(f *fileEntry, url, provenance string) error {
	e := &tokens{enc: j.enc}
	e.write(jsontext.BeginObject,
		jsontext.String("filename"), jsontext.String(f.filename),
		jsontext.String("url"), jsontext.String(url),
		jsontext.String("hashes"))
	e.hashes(f.hashes)
	if f.requiresPython != nil {
		e.write(jsontext.String("requires-python"), jsontext.String(*f.requiresPython))
	}
	e.write(jsontext.String("yanked"))
	switch {
	case f.yanked && f.yankedReason != "":
		e.write(jsontext.String(f.yankedReason))
	default:
		e.write(jsontext.Bool(f.yanked))
	}
	// PEP 714's name, and the older one PyPI still writes for clients that
	// predate it.
	for _, name := range []string{"core-metadata", "data-dist-info-metadata"} {
		e.write(jsontext.String(name))
		if f.metadata && len(f.metadataHashes) > 0 {
			e.hashes(f.metadataHashes)
		} else {
			e.write(jsontext.Bool(f.metadata))
		}
	}
	if f.gpgSig != nil {
		e.write(jsontext.String("gpg-sig"), jsontext.Bool(*f.gpgSig))
	}
	if f.size != nil {
		e.write(jsontext.String("size"), jsontext.Int(*f.size))
	}
	if f.uploadTime != "" {
		e.write(jsontext.String("upload-time"), jsontext.String(f.uploadTime))
	}
	// PEP 740: a URL, or null for a file the source says has none; a file
	// the source says nothing about has no member.
	switch {
	case provenance != "":
		e.write(jsontext.String("provenance"), jsontext.String(provenance))
	case f.attested == policy.AttestationNone:
		e.write(jsontext.String("provenance"), jsontext.Null)
	}
	e.write(jsontext.EndObject)
	return e.err
}

func (j *jsonWriter) finish() error {
	e := &tokens{enc: j.enc}
	e.write(jsontext.EndArray, jsontext.EndObject)
	return e.err
}

// tokens writes JSON tokens, remembering the first error.
type tokens struct {
	enc *jsontext.Encoder
	err error
}

func (t *tokens) write(toks ...jsontext.Token) {
	for _, tok := range toks {
		if t.err != nil {
			return
		}
		t.err = t.enc.WriteToken(tok)
	}
}

// hashes writes a hashes object with its members in sorted order.
func (t *tokens) hashes(h map[string]string) {
	t.write(jsontext.BeginObject)
	for _, k := range sortedKeys(h) {
		t.write(jsontext.String(k), jsontext.String(h[k]))
	}
	t.write(jsontext.EndObject)
}

func sortedKeys(h map[string]string) []string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// fragmentHashes are the hashlib-guaranteed algorithms PEP 503 allows in a
// URL fragment, strongest first; md5 and sha1 are left out as too weak to
// be worth checking.
var fragmentHashes = [...]string{"sha256", "sha512", "sha384", "sha224"}

// preferredHash returns the algorithm and digest to put in a URL fragment or
// a data-core-metadata attribute, or "" when h has none usable.
func preferredHash(h map[string]string) (string, string) {
	for _, alg := range fragmentHashes {
		if d, ok := h[alg]; ok {
			return alg, d
		}
	}
	return "", ""
}

// htmlWriter writes a PEP 503 page. Every value from upstream is escaped
// with html.EscapeString, which escapes all five of <, >, &, ' and ", so it
// is safe both as text and inside a double-quoted attribute.
type htmlWriter struct {
	w   *bufio.Writer
	err error
}

func newHTMLWriter(w io.Writer) *htmlWriter { return &htmlWriter{w: bufio.NewWriter(w)} }

func (h *htmlWriter) put(parts ...string) {
	for _, p := range parts {
		if h.err != nil {
			return
		}
		_, h.err = h.w.WriteString(p)
	}
}

func (h *htmlWriter) begin(v *view) error {
	name := html.EscapeString(v.name())
	h.put("<!DOCTYPE html>\n<html>\n  <head>\n",
		`    <meta name="pypi:repository-version" content="`, apiVersion, "\">\n")
	if st := v.sum.status; st != nil {
		h.put(`    <meta name="pypi:project-status" content="`, html.EscapeString(st.Status), "\">\n")
		if st.Reason != "" {
			h.put(`    <meta name="pypi:project-status-reason" content="`, html.EscapeString(st.Reason), "\">\n")
		}
	}
	h.put("    <title>Links for ", name, "</title>\n  </head>\n  <body>\n    <h1>Links for ", name, "</h1>\n")
	return h.err
}

func (h *htmlWriter) file(f *fileEntry, url, provenance string) error {
	href := url
	if alg, d := preferredHash(f.hashes); alg != "" {
		href += "#" + alg + "=" + d
	}
	h.put(`    <a href="`, html.EscapeString(href), `"`)
	if f.requiresPython != nil {
		h.put(` data-requires-python="`, html.EscapeString(*f.requiresPython), `"`)
	}
	if f.yanked {
		h.put(` data-yanked="`, html.EscapeString(f.yankedReason), `"`)
	}
	if f.metadata {
		val := "true"
		if alg, d := preferredHash(f.metadataHashes); alg != "" {
			val = alg + "=" + d
		}
		h.put(` data-core-metadata="`, val, `" data-dist-info-metadata="`, val, `"`)
	}
	if f.gpgSig != nil {
		h.put(` data-gpg-sig="`, strconv.FormatBool(*f.gpgSig), `"`)
	}
	if provenance != "" {
		h.put(` data-provenance="`, html.EscapeString(provenance), `"`)
	}
	h.put(">", html.EscapeString(f.filename), "</a><br />\n")
	return h.err
}

func (h *htmlWriter) finish() error {
	h.put("  </body>\n</html>\n")
	if h.err != nil {
		return h.err
	}
	return h.w.Flush()
}
