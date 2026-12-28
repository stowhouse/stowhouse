package pypi

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/version"
)

// PyPI's JSON API (ADR 0104): GET /pypi/<project>/json describes a project's
// newest version and lists the files of all of them, and GET
// /pypi/<project>/<version>/json describes one version. Beside /simple/, as
// on pypi.org, because clients that can be configured derive one from the
// other (Dependabot) or take the address of either (Renovate).
//
// The document is put together, not passed through. Its versions and files
// are those of the simple API's page, after the same evaluation, so the two
// cannot differ: not in what policy refuses, nor in what an upstream's two
// documents, cached at different times, say. "info" and "vulnerabilities"
// describe one version, the one asked for or the newest that is served, and
// come from a document about that version alone: the upstream's
// /pypi/<project>/<version>/json, the core metadata of a file where the
// upstream has no JSON API (jsonproxy.go), or a hosted release's metadata.
//
// A member of the document stowhouse does not know is not copied. What is
// not known about a version is null, and "vulnerabilities" is absent rather
// than empty where nobody was asked: an empty list says there are none.

// mediaJSONAPI is the Content-Type of the JSON API, whatever the client
// accepts: it has one representation.
const mediaJSONAPI = "application/json"

// jsonInfo is "info": the core metadata of one version. Members without a
// value are null, as PyPI writes them.
type jsonInfo struct {
	Author                 *string           `json:"author"`
	AuthorEmail            *string           `json:"author_email"`
	BugtrackURL            *string           `json:"bugtrack_url"`
	Classifiers            []string          `json:"classifiers"`
	Description            *string           `json:"description"`
	DescriptionContentType *string           `json:"description_content_type"`
	DocsURL                *string           `json:"docs_url"`
	DownloadURL            *string           `json:"download_url"`
	Downloads              jsonDownloads     `json:"downloads"`
	Dynamic                []string          `json:"dynamic"`
	HomePage               *string           `json:"home_page"`
	Keywords               *string           `json:"keywords"`
	License                *string           `json:"license"`
	LicenseExpression      *string           `json:"license_expression"`
	LicenseFiles           []string          `json:"license_files"`
	Maintainer             *string           `json:"maintainer"`
	MaintainerEmail        *string           `json:"maintainer_email"`
	Name                   string            `json:"name"`
	PackageURL             *string           `json:"package_url"`
	Platform               *string           `json:"platform"`
	ProjectURL             *string           `json:"project_url"`
	ProjectURLs            map[string]string `json:"project_urls"`
	ProvidesExtra          []string          `json:"provides_extra"`
	ReleaseURL             *string           `json:"release_url"`
	RequiresDist           []string          `json:"requires_dist"`
	RequiresPython         *string           `json:"requires_python"`
	Summary                *string           `json:"summary"`
	Version                string            `json:"version"`
	Yanked                 bool              `json:"yanked"`
	YankedReason           *string           `json:"yanked_reason"`
}

// jsonDownloads are the download counts PyPI stopped giving: always -1.
type jsonDownloads struct {
	LastDay   int `json:"last_day"`
	LastMonth int `json:"last_month"`
	LastWeek  int `json:"last_week"`
}

// jsonVulnerability is one entry of "vulnerabilities".
type jsonVulnerability struct {
	Aliases   []string `json:"aliases"`
	Details   *string  `json:"details"`
	FixedIn   []string `json:"fixed_in"`
	ID        string   `json:"id"`
	Link      *string  `json:"link"`
	Source    *string  `json:"source"`
	Summary   *string  `json:"summary"`
	Withdrawn *string  `json:"withdrawn"`
}

// jsonOwnership is "ownership": who may publish the project upstream.
type jsonOwnership struct {
	Organization *string    `json:"organization"`
	Roles        []jsonRole `json:"roles"`
}

type jsonRole struct {
	Role string `json:"role"`
	User string `json:"user"`
}

// jsonFile is one file of "urls" and "releases".
type jsonFile struct {
	CommentText    string            `json:"comment_text"`
	CoreMetadata   any               `json:"core-metadata"`
	Digests        map[string]string `json:"digests"`
	Downloads      int               `json:"downloads"`
	Filename       string            `json:"filename"`
	HasSig         bool              `json:"has_sig"`
	MD5Digest      *string           `json:"md5_digest"`
	PackageType    string            `json:"packagetype"`
	PythonVersion  string            `json:"python_version"`
	RequiresPython *string           `json:"requires_python"`
	Size           *int64            `json:"size"`
	UploadTime     *string           `json:"upload_time"`
	UploadTimeISO  *string           `json:"upload_time_iso_8601"`
	URL            string            `json:"url"`
	Yanked         bool              `json:"yanked"`
	YankedReason   *string           `json:"yanked_reason"`
}

// described is what a source knows of one version beyond its files.
type described struct {
	info jsonInfo
	// vulnerabilities is nil when the source does not say.
	vulnerabilities []jsonVulnerability
	ownership       *jsonOwnership
}

// jsonDocument is everything a document of the JSON API is written from.
type jsonDocument struct {
	project string
	described
	// key is the version described, keys the versions of "releases" in
	// ascending order, nil in the document of one version; names spells
	// the versions as the simple API lists them, by versionKey.
	key   string
	keys  []string
	names map[string]string
	// files are the files served, by versionKey, in the page's order.
	files      map[string][]fileEntry
	lastSerial *int64
	fileURL    func(ver, file string) string
}

// spelled is the version key as the simple API lists it.
func (d *jsonDocument) spelled(key string) string { return cmp.Or(d.names[key], key) }

// finish completes "info" with what the files say, which outranks the
// source: the version, whether it is yanked, and the Python it needs where
// the source does not know.
func (d *jsonDocument) finish() {
	d.info.Version = d.spelled(d.key)
	d.info.Downloads = jsonDownloads{-1, -1, -1}
	files := d.files[d.key]
	d.info.Yanked, d.info.YankedReason = yanked(files), nil
	for i := range files {
		if d.info.Yanked && d.info.YankedReason == nil && files[i].yankedReason != "" {
			d.info.YankedReason = &files[i].yankedReason
		}
		if d.info.RequiresPython == nil {
			d.info.RequiresPython = files[i].requiresPython
		}
	}
	if d.info.Classifiers == nil {
		d.info.Classifiers = []string{}
	}
}

// yanked reports whether every one of files is.
func yanked(files []fileEntry) bool {
	return !slices.ContainsFunc(files, func(f fileEntry) bool { return !f.yanked })
}

// write writes the document to w. It is written the same every time.
func (d *jsonDocument) write(w io.Writer) error {
	enc := jsontext.NewEncoder(w)
	e := &tokens{enc: enc}
	member := func(name string, v any) {
		e.write(jsontext.String(name))
		e.value(v)
	}
	files := func(key string) {
		e.write(jsontext.BeginArray)
		for i := range d.files[key] {
			e.value(d.file(&d.files[key][i]))
		}
		e.write(jsontext.EndArray)
	}
	e.write(jsontext.BeginObject)
	member("info", d.info)
	if d.lastSerial != nil {
		member("last_serial", *d.lastSerial)
	}
	if d.ownership != nil {
		member("ownership", d.ownership)
	}
	if d.keys != nil {
		e.write(jsontext.String("releases"), jsontext.BeginObject)
		for _, key := range d.keys {
			e.write(jsontext.String(d.spelled(key)))
			files(key)
		}
		e.write(jsontext.EndObject)
	}
	e.write(jsontext.String("urls"))
	files(d.key)
	if d.vulnerabilities != nil {
		member("vulnerabilities", d.vulnerabilities)
	}
	e.write(jsontext.EndObject)
	return e.err
}

// value writes v as JSON.
func (t *tokens) value(v any) {
	if t.err != nil {
		return
	}
	var b []byte
	if b, t.err = json.Marshal(v); t.err == nil {
		t.err = t.enc.WriteValue(b)
	}
}

// file is f as the JSON API has it. The simple API does not give PyPI's MD5
// and BLAKE2 digests, so they are not here; what it does not carry either,
// the kind of file and its Python, is in the file's name.
func (d *jsonDocument) file(f *fileEntry) jsonFile {
	ver, _ := fileVersion(d.project, f.filename)
	out := jsonFile{
		CoreMetadata: f.metadata, Digests: f.hashes, Downloads: -1, Filename: f.filename,
		HasSig: f.gpgSig != nil && *f.gpgSig, RequiresPython: f.requiresPython, Size: f.size,
		URL: d.fileURL(ver, f.filename), Yanked: f.yanked,
	}
	if f.metadata && len(f.metadataHashes) > 0 {
		out.CoreMetadata = f.metadataHashes
	}
	if md5, ok := f.hashes["md5"]; ok {
		out.MD5Digest = &md5
	}
	if f.yankedReason != "" {
		out.YankedReason = &f.yankedReason
	}
	if !f.uploaded.IsZero() {
		at := f.uploaded.UTC()
		sec, iso := at.Format("2006-01-02T15:04:05"), at.Format(uploadTimeLayout)
		out.UploadTime, out.UploadTimeISO = &sec, &iso
	}
	out.PackageType, out.PythonVersion = fileKind(f.filename)
	return out
}

// fileKind is PyPI's packagetype and python_version of a distribution file
// fileVersion can read.
func fileKind(filename string) (packagetype, python string) {
	lower := strings.ToLower(filename)
	parts := strings.Split(filename, "-")
	switch {
	case strings.HasSuffix(lower, ".whl"):
		return "bdist_wheel", parts[len(parts)-3]
	case strings.HasSuffix(lower, ".egg"):
		if len(parts) > 2 {
			python = strings.TrimPrefix(strings.TrimSuffix(parts[2], filename[len(filename)-len(".egg"):]), "py")
		}
		return "bdist_egg", python
	}
	return "sdist", "source"
}

// collectFiles returns the files of the PEP 691 page in r, which scan has
// accepted, whose version (by versionKey) and name keep reports, by
// versionKey in the page's order.
func collectFiles(r io.Reader, project string, keep func(key, file string) bool) (map[string][]fileEntry, error) {
	out := map[string][]fileEntry{}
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
			if ver, ok := fileVersion(project, f.filename); ok && keep(versionKey(ver), f.filename) {
				out[versionKey(ver)] = append(out[versionKey(ver)], f)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return out, end(dec)
}

// sortedVersions returns keys in ascending PEP 440 order, those that are no
// PEP 440 version first.
func sortedVersions(keys []string) []string {
	type parsed struct {
		key string
		ver version.PEP440
		ok  bool
	}
	vs := make([]parsed, len(keys))
	for i, k := range keys {
		v, err := version.ParsePEP440(k)
		vs[i] = parsed{k, v, err == nil}
	}
	slices.SortFunc(vs, func(a, b parsed) int {
		switch {
		case a.ok && b.ok:
			return cmp.Or(a.ver.Compare(b.ver), strings.Compare(a.key, b.key))
		case a.ok:
			return 1
		case b.ok:
			return -1
		}
		return strings.Compare(a.key, b.key)
	})
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.key
	}
	return out
}

// newest returns the version of keys, sorted ascending, that a project's
// document describes, by PyPI's order: one that is not yanked before one
// that is, a final release before a pre- or development release, then the
// highest.
func newest(keys []string, files map[string][]fileEntry) string {
	rank := func(key string) int {
		n := 0
		if !yanked(files[key]) {
			n += 2
		}
		if v, err := version.ParsePEP440(key); err == nil && v.PreL == "" && v.DevN == "" {
			n++
		}
		return n
	}
	best, bestRank := "", -1
	for _, key := range keys {
		if n := rank(key); n >= bestRank {
			best, bestRank = key, n
		}
	}
	return best
}

// spellings maps every version of s to its first spelling in the page's
// "versions".
func (s *summary) spellings() map[string]string {
	out := make(map[string]string, len(s.versions))
	for _, v := range s.versions {
		if key := versionKey(v); out[key] == "" {
			out[key] = v
		}
	}
	return out
}

// find returns the version of s that ver, spelled in any way, names, or "":
// the same version or, as PyPI has it, an equal one (2.10.0 for 2.10).
func (s *summary) find(ver string) string {
	key := versionKey(ver)
	if _, ok := s.releases[key]; ok {
		return key
	}
	if want, ok := canonicalVersion(ver); ok {
		for _, key := range s.order {
			if got, ok := canonicalVersion(key); ok && got == want {
				return key
			}
		}
	}
	return ""
}

// withoutFixes returns vs without the fixed versions gone reports: a fix
// that policy refuses cannot be installed from here, and the document names
// no version the repository does not serve.
func withoutFixes(vs []jsonVulnerability, gone func(ver string) bool) []jsonVulnerability {
	for i := range vs {
		vs[i].FixedIn = slices.DeleteFunc(slices.Clone(vs[i].FixedIn), gone)
	}
	return vs
}

// writeJSONAPI answers a JSON API request rt from sum, the scan of the
// project's PEP 691 page, as writePage answers a simple API request from it,
// and shares its evaluation: what policy refuses is not in the document, and
// a version refused, or a project whose every version is, is a 403. open
// returns the page again; describe tells of the version chosen what the page
// does not say, given its files; failed answers an error of either.
func (h *Handler) writeJSONAPI(w http.ResponseWriter, r *http.Request, rt route, sum *summary, open func() (io.ReadCloser, error),
	describe func(ctx context.Context, key string, files []fileEntry) (described, error), failed func(error)) {
	ctx := r.Context()
	if len(sum.order) == 0 {
		format.WriteTextError(w, http.StatusNotFound, "not found: "+rt.project+" has no files")
		return
	}
	judge, asked := sum.order, meta.AskedListing
	d := &jsonDocument{project: rt.project, names: sum.spellings(), lastSerial: sum.lastSerial}
	if rt.version != "" {
		if d.key = sum.find(rt.version); d.key == "" {
			format.WriteTextError(w, http.StatusNotFound, "not found: "+rt.project+"=="+rt.version)
			return
		}
		judge, asked = []string{d.key}, meta.AskedVersion
	}
	evaluationFailed := func(err error) {
		if ctx.Err() == nil {
			h.log.ErrorContext(ctx, "pypi: policy evaluation failed", "repo", h.repo, "project", rt.project, "err", err)
			format.WriteTextError(w, http.StatusInternalServerError, "internal error")
		}
	}
	refused, refusedFiles, wouldRefuse, err := h.evaluate(ctx, r, rt.project, sum, judge, asked)
	if err != nil {
		evaluationFailed(err)
		return
	}
	if len(refused) == len(judge) {
		msg := allRefusedMessage(rt.project, sum.order, refused)
		if rt.version != "" {
			msg = fmt.Sprintf("%s==%s is refused by stowhouse policy rule %s", rt.project, d.key, refused[d.key])
		}
		format.WriteTextError(w, http.StatusForbidden, msg)
		return
	}
	body, err := open()
	if err != nil {
		failed(err)
		return
	}
	d.files, err = collectFiles(body, rt.project, func(key, file string) bool {
		_, out := refused[key]
		return !out && !refusedFiles[file] && (rt.version == "" || key == d.key)
	})
	_ = body.Close()
	if err != nil {
		failed(err)
		return
	}
	if rt.version == "" {
		d.keys = make([]string, 0, len(d.files))
		for key := range d.files {
			d.keys = append(d.keys, key)
		}
		d.keys = sortedVersions(d.keys)
		d.key = newest(d.keys, d.files)
	}
	if d.described, err = describe(ctx, d.key, d.files[d.key]); err != nil {
		failed(err)
		return
	}
	if rt.version != "" {
		// The other versions have not been judged. Only the fixes among
		// them matter, and nobody asked for those: they are not audited.
		var fixes []string
		for _, v := range d.vulnerabilities {
			for _, fix := range v.FixedIn {
				if key := sum.find(fix); key != "" && key != d.key && !slices.Contains(fixes, key) {
					fixes = append(fixes, key)
				}
			}
		}
		if refused, _, _, err = h.evaluate(ctx, r, rt.project, sum, fixes, ""); err != nil {
			evaluationFailed(err)
			return
		}
	}
	d.vulnerabilities = withoutFixes(d.vulnerabilities, func(ver string) bool {
		_, out := refused[sum.find(ver)]
		return out
	})
	d.finish()

	base := format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo)
	d.fileURL = func(ver, file string) string { return base + filePath(rt.project, ver, file) }
	hdr := w.Header()
	format.SetMetadataCaching(hdr, h.deps.BaseURL, h.deps.TrustedProxies)
	format.SetDryRunCount(hdr, len(wouldRefuse))
	if err := d.serve(w, r, len(wouldRefuse)); err != nil {
		h.log.ErrorContext(ctx, "pypi: JSON API document failed", "repo", h.repo, "project", rt.project, "err", err)
		panic(http.ErrAbortHandler)
	}
}

// serve answers r with d. The document is written twice, first to nothing
// but a hash, which gives the ETag and the length without holding a
// document of megabytes. flags are what the headers say beyond the body
// (dry-run findings), which the ETag covers too.
func (d *jsonDocument) serve(w http.ResponseWriter, r *http.Request, flags int) error {
	sum := hashWriter{h: sha256.New()}
	if err := d.write(&sum); err != nil {
		return err
	}
	if flags > 0 {
		fmt.Fprintf(sum.h, "\x00dry-run %d", flags)
	}
	hdr := w.Header()
	etag := `"` + hex.EncodeToString(sum.h.Sum(nil)[:16]) + `"`
	hdr.Set("ETag", etag)
	hdr.Set("Content-Type", mediaJSONAPI)
	hdr.Set("X-Content-Type-Options", "nosniff")
	if format.ETagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	hdr.Set("Content-Length", strconv.FormatInt(sum.n, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return nil
	}
	return d.write(w)
}

// hashWriter hashes and counts what is written to it.
type hashWriter struct {
	h hash.Hash
	n int64
}

func (w *hashWriter) Write(p []byte) (int, error) {
	w.n += int64(len(p))
	return w.h.Write(p)
}

// infoFields is where infoFrom reads the core metadata from: the values of
// a field under the name an upload form gives it.
type infoFields map[string][]string

// infoFrom is "info" from core metadata: an upload's, or that inside a
// file. Its name must be project's; otherwise project is used.
func infoFrom(project string, f infoFields) jsonInfo {
	one := func(name string) *string {
		if v := f[name]; len(v) > 0 && v[0] != "" {
			return &v[0]
		}
		return nil
	}
	info := jsonInfo{
		Author: one("author"), AuthorEmail: one("author_email"), Classifiers: f["classifiers"],
		Description: one("description"), DescriptionContentType: one("description_content_type"),
		DownloadURL: one("download_url"), Dynamic: f["dynamic"], HomePage: one("home_page"), Keywords: one("keywords"),
		License: one("license"), LicenseExpression: one("license_expression"),
		LicenseFiles: slices.Concat(f["license_file"], f["license_files"]),
		Maintainer:   one("maintainer"), MaintainerEmail: one("maintainer_email"), Name: project,
		ProvidesExtra: f["provides_extra"], RequiresDist: f["requires_dist"], RequiresPython: one("requires_python"),
		Summary: one("summary"),
	}
	if name := one("name"); name != nil && normalize(*name) == project {
		info.Name = *name
	}
	if p := f["platform"]; len(p) > 0 {
		s := strings.Join(p, ",")
		info.Platform = &s
	}
	for _, v := range f["project_urls"] {
		// "<label>, <url>"
		if label, u, ok := strings.Cut(v, ","); ok {
			if info.ProjectURLs == nil {
				info.ProjectURLs = map[string]string{}
			}
			info.ProjectURLs[strings.TrimSpace(label)] = strings.TrimSpace(u)
		}
	}
	return info
}

// errNotJSONAPI is wrapped by the errors for a document that is not the JSON
// API's answer about the version asked for.
var errNotJSONAPI = errors.New("pypi: not a JSON API document of the version")

// errVulnerabilities is wrapped by the errors for a "vulnerabilities" that
// cannot be read. It must not be passed over: without it the version would
// look as if it had none.
var errVulnerabilities = errors.New("pypi: malformed vulnerabilities")

// decodeDescribed reads b, a JSON API document that must be about version
// key of project. A member of "info" of another type than PyPI's is taken as
// not given: some indexes write null as "" or a list as a string.
func decodeDescribed(b []byte, project, key string) (described, error) {
	var doc struct {
		Info            map[string]json.RawMessage `json:"info"`
		Vulnerabilities json.RawMessage            `json:"vulnerabilities"`
		Ownership       json.RawMessage            `json:"ownership"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return described{}, fmt.Errorf("%w: %w", errNotJSONAPI, err)
	}
	str := func(name string) *string { return memberOf[*string](doc.Info, name) }
	list := func(name string) []string { return memberOf[[]string](doc.Info, name) }
	name, ver := str("name"), str("version")
	switch {
	case name == nil || ver == nil:
		return described{}, fmt.Errorf("%w: no info.name or info.version", errNotJSONAPI)
	case normalize(*name) != project || !sameVersion(*ver, key):
		return described{}, fmt.Errorf("%w: it describes %q %q", errNotJSONAPI, *name, *ver)
	}
	d := described{info: jsonInfo{
		Author: str("author"), AuthorEmail: str("author_email"), Classifiers: list("classifiers"),
		Description: str("description"), DescriptionContentType: str("description_content_type"),
		BugtrackURL: str("bugtrack_url"), DocsURL: str("docs_url"), DownloadURL: str("download_url"),
		Dynamic: list("dynamic"), HomePage: str("home_page"), Keywords: str("keywords"), License: str("license"),
		LicenseExpression: str("license_expression"), LicenseFiles: list("license_files"),
		Maintainer: str("maintainer"), MaintainerEmail: str("maintainer_email"), Name: *name,
		PackageURL: str("package_url"), Platform: str("platform"), ProjectURL: str("project_url"),
		ProjectURLs:   memberOf[map[string]string](doc.Info, "project_urls"),
		ProvidesExtra: list("provides_extra"), ReleaseURL: str("release_url"), RequiresDist: list("requires_dist"),
		RequiresPython: str("requires_python"), Summary: str("summary"),
	}}
	if !isAbsent(doc.Vulnerabilities) {
		vs := []jsonVulnerability{}
		if err := json.Unmarshal(doc.Vulnerabilities, &vs); err != nil {
			return described{}, fmt.Errorf("%w: %w", errVulnerabilities, err)
		}
		for i := range vs {
			if vs[i].Aliases == nil {
				vs[i].Aliases = []string{}
			}
			if vs[i].FixedIn == nil {
				vs[i].FixedIn = []string{}
			}
		}
		d.vulnerabilities = vs
	}
	var own jsonOwnership
	if !isAbsent(doc.Ownership) && json.Unmarshal(doc.Ownership, &own) == nil {
		if own.Roles == nil {
			own.Roles = []jsonRole{}
		}
		d.ownership = &own
	}
	return d, nil
}

// memberOf returns the member name of m as a T, or its zero value when it is
// absent or of another type.
func memberOf[T any](m map[string]json.RawMessage, name string) T {
	var v, zero T
	if raw, ok := m[name]; !ok || json.Unmarshal(raw, &v) != nil {
		return zero
	}
	return v
}

// sameVersion reports whether a and b are the same version, or equal ones.
func sameVersion(a, b string) bool {
	if versionKey(a) == versionKey(b) {
		return true
	}
	ca, aok := canonicalVersion(a)
	cb, bok := canonicalVersion(b)
	return aok && bok && ca == cb
}
