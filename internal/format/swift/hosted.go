package swift

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

const (
	// maxMetadataBytes bounds the metadata part of a publish, and
	// maxSignatureBytes each of its signatures.
	maxMetadataBytes  = 1 << 20
	maxSignatureBytes = 64 << 10
	// maxRepositoryURLs bounds the source repositories a release names.
	maxRepositoryURLs = 32
	// maxLookupNames bounds the packages a lookup by URL reads.
	maxLookupNames = 5000
	namesPage      = 1000
)

// HostedHandler serves the packages of one hosted registry. It is safe for
// concurrent use. Beside what every registry answers:
//
//   - PUT <scope>/<name>/<version> is `swift package-registry publish`: a
//     multipart form with the parts source-archive and, optionally,
//     metadata, source-archive-signature and metadata-signature. It is
//     answered when the release is published, with 201.
//   - PUT <scope>/<name>/<version>.zip stores a source archive without the
//     client.
//   - DELETE of that path removes the release.
//
// The manifests of a release are read from its archive when it is published
// and kept with it. A signature is kept and handed to those who download
// the release; it is not verified here.
type HostedHandler struct {
	repo   string
	mount  string
	deps   format.Deps
	hosted *hosted.Repo
	log    *slog.Logger

	// lookup is what GET identifiers answers from, for the repository as it
	// was at revision.
	mu       sync.Mutex
	revision time.Time
	lookup   map[string][]string
}

// NewHosted returns the handler for repo, a hosted Swift registry that
// passed config validation, to be mounted at format.MountPath(repo.Name).
func NewHosted(repo config.Repository, deps format.Deps) (*HostedHandler, error) {
	if repo.Format != config.FormatSwift {
		return nil, formatError(repo)
	}
	hr, err := hosted.New(repo, deps, writeError)
	if err != nil {
		return nil, err
	}
	h := &HostedHandler{repo: repo.Name, mount: format.MountPath(repo.Name), deps: deps, hosted: hr, log: deps.Logger}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	return h, nil
}

func (h *HostedHandler) url(r *http.Request) string {
	return strings.TrimSuffix(format.RepoURL(r, h.deps.BaseURL, h.deps.TrustedProxies, h.repo), "/")
}

const uploadMessage = "a release is published with `swift package-registry publish`, a PUT of <scope>/<name>/<version>, " +
	"or its source archive is stored at <scope>/<name>/<version>.zip"

// ServeHTTP routes requests below the mount path.
func (h *HostedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := relPath(r, h.mount)
	f := parsePath(p)
	if !ok || f.kind == kindNone {
		writeError(w, http.StatusNotFound, notFoundMessage)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost:
		if f.kind != kindLogin {
			writeError(w, http.StatusMethodNotAllowed, uploadMessage)
			return
		}
		serveLogin(w, r, h.deps.Auth != nil)
		return
	case http.MethodPut:
		switch {
		case f.kind == kindVersion && p == f.versionPath():
			h.publishForm(w, r, f)
		case f.kind == kindArchive && p == f.archivePath():
			h.put(w, r, f)
		case f.kind == kindVersion || f.kind == kindArchive:
			writeError(w, http.StatusBadRequest, "this release is published at "+f.versionPath()+": the scope and the name in lowercase, and nothing after the version")
		default:
			writeError(w, http.StatusMethodNotAllowed, uploadMessage)
		}
		return
	case http.MethodDelete:
		if f.kind != kindArchive {
			writeError(w, http.StatusMethodNotAllowed, "a release is deleted at <scope>/<name>/<version>.zip")
			return
		}
		h.delete(w, r, f)
		return
	default:
		w.Header().Set("Allow", "GET, HEAD, POST, PUT, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if status, msg := negotiate(r, f.kind.ext()); status != 0 {
		writeError(w, status, msg)
		return
	}
	var err error
	switch f.kind {
	case kindListing:
		err = h.serveListing(w, r, f)
	case kindVersion:
		err = h.serveVersion(w, r, f)
	case kindManifest:
		err = h.serveManifest(w, r, f)
	case kindArchive:
		err = h.serveArchive(w, r, f)
	case kindIdentifiers:
		err = h.serveIdentifiers(w, r)
	default:
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "log in with a POST")
		return
	}
	if err != nil {
		h.hosted.Fail(w, r, f.coords(), err)
	}
}

// ext is the kind of document a request of kind k is answered with.
func (k kind) ext() string {
	switch k {
	case kindManifest:
		return "swift"
	case kindArchive:
		return "zip"
	}
	return "json"
}

// serveLogin answers POST login: 200 for credentials the server took, 401
// without any, and 501 on a server that asks for none. Wrong credentials
// never get this far.
func serveLogin(w http.ResponseWriter, r *http.Request, authenticates bool) {
	w.Header().Set(hdrVersion, "1")
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case !authenticates:
		writeError(w, http.StatusNotImplemented, "this server has no authentication: there is nothing to log in to")
	case auth.IdentityFrom(r.Context()).IsAnonymous():
		w.Header().Set("WWW-Authenticate", `Basic realm="stowhouse"`)
		writeError(w, http.StatusUnauthorized, "log in with a stowhouse token: as the token of `swift package-registry login --token`, or as the password of any user name")
	default:
		w.WriteHeader(http.StatusOK)
	}
}

// storedRelease is what is kept with a release beside its archive.
type storedRelease struct {
	// Metadata is the metadata its publish sent, a JSON object, or nil.
	Metadata json.RawMessage `json:"metadata,omitempty"`
	// Manifests are the manifests in its archive.
	Manifests manifests `json:"manifests"`
	// Signature is the signature of the archive, in base64, and
	// MetadataSignature that of the metadata. Neither is verified here.
	Signature         string `json:"signature,omitempty"`
	SignatureFormat   string `json:"signatureFormat,omitempty"`
	MetadataSignature string `json:"metadataSignature,omitempty"`
}

// metadataDoc is what this package reads of a release's metadata.
type metadataDoc struct {
	Description    string   `json:"description"`
	RepositoryURLs []string `json:"repositoryURLs"`
}

// read returns what is read of the metadata.
func (s storedRelease) read() metadataDoc {
	var d metadataDoc
	_ = json.Unmarshal(s.Metadata, &d)
	d.RepositoryURLs = slices.DeleteFunc(d.RepositoryURLs, func(u string) bool { return u == "" || len(u) > maxURLLen })
	if len(d.RepositoryURLs) > maxRepositoryURLs {
		d.RepositoryURLs = d.RepositoryURLs[:maxRepositoryURLs]
	}
	return d
}

func readRelease(v meta.HostedVersion) storedRelease {
	var s storedRelease
	_ = json.Unmarshal(v.Metadata, &s)
	return s
}

// beginUpload is what an upload checks before its body is read.
func (h *HostedHandler) beginUpload(r *http.Request, f ref) error {
	if err := h.hosted.Authorize(r, auth.ActionWrite, f.id()); err != nil {
		return err
	}
	if err := h.hosted.CheckWrite(); err != nil {
		return err
	}
	if !h.hosted.Redeploy() {
		if err := h.hosted.CheckQuota(r.Context(), cmp.Or(max(r.ContentLength, 0), meta.UnknownSize)); err != nil {
			return err
		}
		if err := h.hosted.CheckAbsent(r.Context(), f.archivePath()); err != nil {
			return err
		}
	}
	return h.hosted.CheckSize(r)
}

// readPart reads a small part of the form.
func readPart(part io.Reader, name string, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(part, limit+1))
	if err != nil {
		return nil, hosted.Invalid("the part %s cannot be read: %v", name, err)
	}
	if int64(len(b)) > limit {
		return nil, hosted.Invalid("the part %s is larger than %d bytes", name, limit)
	}
	return b, nil
}

// publishForm answers `swift package-registry publish`.
func (h *HostedHandler) publishForm(w http.ResponseWriter, r *http.Request, f ref) {
	fail := func(err error) { h.hosted.FailUpload(w, r, f.coords(), err) }
	if status, msg := negotiate(r, "json"); status != 0 {
		writeError(w, status, msg)
		return
	}
	if err := h.beginUpload(r, f); err != nil {
		fail(err)
		return
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" {
		fail(hosted.Invalid("the publish is not a multipart form; %s", uploadMessage))
		return
	}
	mr, err := r.MultipartReader()
	if err != nil {
		fail(hosted.Invalid("the publish is not a multipart form: %v", err))
		return
	}
	var (
		archive  *hosted.Stored
		rel      storedRelease
		seen     = map[string]bool{}
		metadata []byte
	)
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			fail(hosted.Invalid("the form cannot be read: %v", err))
			return
		}
		name := part.FormName()
		if seen[name] && name != "" {
			fail(hosted.Invalid("the form has the part %.100s twice", name))
			return
		}
		seen[name] = true
		switch name {
		case resourceName:
			s, err := h.hosted.Upload(r.Context(), part, hosted.Expect{})
			if err != nil {
				fail(err)
				return
			}
			archive = &s
		case "metadata":
			if metadata, err = readPart(part, name, maxMetadataBytes); err != nil {
				fail(err)
				return
			}
		case "source-archive-signature", "metadata-signature":
			b, err := readPart(part, name, maxSignatureBytes)
			if err != nil {
				fail(err)
				return
			}
			if name == "metadata-signature" {
				rel.MetadataSignature = base64.StdEncoding.EncodeToString(b)
			} else {
				rel.Signature = base64.StdEncoding.EncodeToString(b)
			}
		}
	}
	if archive == nil {
		fail(hosted.Invalid("the form has no part named %s", resourceName))
		return
	}
	if rel.Signature != "" || rel.MetadataSignature != "" {
		if rel.SignatureFormat = r.Header.Get(hdrSignatureFormat); rel.SignatureFormat != SignatureFormat {
			fail(hosted.Invalid("a signed release names its signature format in %s, and %s is the one there is", hdrSignatureFormat, SignatureFormat))
			return
		}
	}
	if len(bytes.TrimSpace(metadata)) > 0 {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(metadata, &obj); err != nil || obj == nil {
			fail(hosted.Invalid("the part metadata is not a JSON object"))
			return
		}
		rel.Metadata, _ = json.Marshal(obj)
	}
	if _, err := h.publish(r, f, *archive, rel); err != nil {
		fail(err)
		return
	}
	w.Header().Set(hdrVersion, "1")
	w.Header().Set("Location", h.url(r)+"/"+f.versionPath())
	w.WriteHeader(http.StatusCreated)
}

// put answers a PUT of a source archive.
func (h *HostedHandler) put(w http.ResponseWriter, r *http.Request, f ref) {
	fail := func(err error) { h.hosted.FailUpload(w, r, f.coords(), err) }
	if err := h.beginUpload(r, f); err != nil {
		fail(err)
		return
	}
	stored, err := h.hosted.Upload(r.Context(), r.Body, hosted.Expect{})
	if err != nil {
		fail(err)
		return
	}
	replaced, err := h.publish(r, f, stored, storedRelease{})
	if err != nil {
		fail(err)
		return
	}
	status := http.StatusOK
	if !replaced {
		status = http.StatusCreated
		w.Header().Set("Location", h.mount+f.archivePath())
	}
	b, _ := json.Marshal(map[string]string{"path": f.archivePath(), "name": f.id(), "version": f.version, "sha256": stored.Digest.Hex()})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(hdrVersion, "1")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// publish publishes the stored archive as f, with what rel has of it.
func (h *HostedHandler) publish(r *http.Request, f ref, stored hosted.Stored, rel storedRelease) (replaced bool, err error) {
	ctx, co := r.Context(), f.coords()
	rel.Manifests, err = readStored(ctx, h.deps.Blobs, stored.Digest)
	if errors.Is(err, errArchive) {
		return false, hosted.Invalid("%v", err)
	}
	if err != nil {
		return false, err
	}
	// 1.0.0 and 1.0.0+1 are one version to the client's resolver.
	sums, err := h.deps.Hosted.ListHostedVersionSummaries(ctx, h.repo, f.id())
	if err != nil {
		return false, err
	}
	for _, s := range sums {
		if s.Version != f.version && SameVersion(s.Version, f.version) {
			return false, &hosted.Error{Status: http.StatusConflict, Result: hosted.ResultConflict,
				Msg: f.id() + " is stored as version " + s.Version + ", which differs from " + f.version + " only in what follows the '+'"}
		}
	}
	md, err := json.Marshal(rel)
	if err != nil {
		return false, err
	}
	check, err := h.hosted.CheckPublish(ctx, policy.VersionInfo{Coordinates: co, ArtifactDigest: stored.Digest.String(), ArtifactName: f.archiveName()})
	if err != nil {
		return false, err
	}
	replaced, err = h.hosted.Publish(ctx, r, co, meta.HostedPublish{
		Name:    f.id(),
		Version: &meta.HostedVersion{Version: f.version, Metadata: md},
		Files:   []meta.HostedFile{stored.File(f.archivePath(), ZipContentType)},
		Claim:   true,
	}, check)
	if err != nil {
		return false, err
	}
	h.hosted.Index(ctx, rel.describe(f.id(), f.version))
	return replaced, nil
}

// describe is what search indexes of the release.
func (s storedRelease) describe(id, vers string) format.Description {
	return format.Description{Name: id, Version: vers, Description: s.read().Description}
}

// delete removes a release.
func (h *HostedHandler) delete(w http.ResponseWriter, r *http.Request, f ref) {
	ctx, co := r.Context(), f.coords()
	fail := func(err error) { h.hosted.Fail(w, r, co, err) }
	if err := h.hosted.Authorize(r, auth.ActionDelete, f.id()); err != nil {
		fail(err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		fail(err)
		return
	}
	files, err := h.deps.Hosted.DeleteHostedVersion(ctx, h.repo, f.id(), f.version)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found: "+f.id()+" "+f.version)
		return
	case err != nil:
		fail(err)
		return
	}
	h.hosted.Deleted(ctx, r, co, files)
	w.Header().Set(hdrVersion, "1")
	w.WriteHeader(http.StatusNoContent)
}

func hostedInfo(id string, v meta.HostedVersion) policy.VersionInfo {
	return policy.VersionInfo{Coordinates: coords(id, v.Version), Published: v.CreatedAt}
}

// allowed returns the releases of a package that policy allows, and why the
// first of the others is refused.
func (h *HostedHandler) allowed(w http.ResponseWriter, r *http.Request, f ref) (all []meta.HostedVersion, first *policy.Result, err error) {
	if all, err = h.deps.Hosted.ListHostedVersions(r.Context(), h.repo, f.id()); err != nil || len(all) == 0 {
		return nil, nil, err
	}
	infos := make([]policy.VersionInfo, len(all))
	for i, v := range all {
		infos[i] = hostedInfo(f.id(), v)
	}
	refused, would, err := h.hosted.JudgeMany(r, infos)
	if err != nil {
		return nil, nil, err
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), would)
	}
	kept := all[:0]
	for _, v := range all {
		if res, no := refused[v.Version]; no {
			if first == nil {
				first = &res
			}
			continue
		}
		kept = append(kept, v)
	}
	return kept, first, nil
}

func versionsOf(vs []meta.HostedVersion) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.Version
	}
	return out
}

// serveListing answers the releases of a package that policy allows.
func (h *HostedHandler) serveListing(w http.ResponseWriter, r *http.Request, f ref) error {
	if err := h.hosted.Authorize(r, auth.ActionRead, f.id()); err != nil {
		return err
	}
	all, first, err := h.allowed(w, r, f)
	if err != nil {
		return err
	}
	switch {
	case len(all) > 0:
	case first != nil:
		writeError(w, http.StatusForbidden, "no release of "+f.id()+" is allowed here; "+refusedMessage(first.Coordinates, *first))
		return nil
	default:
		h.hosted.PackageNotFound(w, r, f.coords(), f.id())
		return nil
	}
	base := h.url(r)
	d := releasesDoc{Releases: make(map[string]releaseDoc, len(all))}
	for _, v := range all {
		d.Releases[v.Version] = releaseDoc{URL: base + "/" + versionPath(f.scope, f.name, v.Version)}
	}
	vs := versionsOf(all)
	latest := latestOf(vs)
	i := slices.IndexFunc(all, func(v meta.HostedVersion) bool { return v.Version == latest })
	setLinks(w.Header(), base, f, vs, readRelease(all[i]).read().RepositoryURLs)
	writeDocument(w, r, d)
	return nil
}

// stored returns the release f names and its archive.
func (h *HostedHandler) stored(r *http.Request, f ref) (v meta.HostedVersion, file meta.HostedFile, err error) {
	if err = h.hosted.Authorize(r, auth.ActionRead, f.id()); err != nil {
		return v, file, err
	}
	if v, err = h.deps.Hosted.GetHostedVersion(r.Context(), h.repo, f.id(), f.version); err == nil {
		file, err = h.deps.Hosted.GetHostedFile(r.Context(), h.repo, f.archivePath())
	}
	return v, file, err
}

func (h *HostedHandler) notFound(w http.ResponseWriter, r *http.Request, f ref) {
	// With the claim of a name that has no releases left, for a group.
	if sums, err := h.deps.Hosted.ListHostedVersionSummaries(r.Context(), h.repo, f.id()); err == nil && len(sums) == 0 {
		h.hosted.PackageNotFound(w, r, f.coords(), f.id())
		return
	}
	writeError(w, http.StatusNotFound, "not found: "+f.id()+" "+f.version)
}

// judged returns the release f names if policy allows the document of it.
// ok is false when the request was answered.
func (h *HostedHandler) judged(w http.ResponseWriter, r *http.Request, f ref) (v meta.HostedVersion, file meta.HostedFile, ok bool, err error) {
	v, file, err = h.stored(r, f)
	if errors.Is(err, meta.ErrNotFound) {
		h.notFound(w, r, f)
		return v, file, false, nil
	}
	if err != nil {
		return v, file, false, err
	}
	refused, would, err := h.hosted.JudgeDocument(r, hostedInfo(f.id(), v))
	if err != nil {
		return v, file, false, err
	}
	if res, no := refused[v.Version]; no {
		writeError(w, http.StatusForbidden, refusedMessage(f.coords(), res))
		return v, file, false, nil
	}
	if h.deps.Policy.DryRun() {
		format.SetDryRunCount(w.Header(), would)
	}
	return v, file, true, nil
}

// signing is the signature of a release as the API states it, nil for
// none.
func (s storedRelease) signing() *signingDoc {
	if s.Signature == "" || s.SignatureFormat != SignatureFormat {
		return nil
	}
	return &signingDoc{Signature: s.Signature, Format: s.SignatureFormat}
}

// serveVersion answers one release.
func (h *HostedHandler) serveVersion(w http.ResponseWriter, r *http.Request, f ref) error {
	v, file, ok, err := h.judged(w, r, f)
	if err != nil || !ok {
		return err
	}
	rel := readRelease(v)
	md := rel.Metadata
	if len(md) == 0 {
		md = json.RawMessage(`{}`)
	}
	sums, err := h.deps.Hosted.ListHostedVersionSummaries(r.Context(), h.repo, f.id())
	if err != nil {
		return err
	}
	vs := make([]string, len(sums))
	for i, s := range sums {
		vs[i] = s.Version
	}
	setLinks(w.Header(), h.url(r), f, vs, rel.read().RepositoryURLs)
	writeDocument(w, r, versionDoc{
		ID: f.id(), Version: v.Version, Metadata: md, PublishedAt: v.CreatedAt.UTC().Format(time.RFC3339),
		Resources: []resourceDoc{{Name: resourceName, Type: ZipContentType, Checksum: file.Digest.Hex(), Signing: rel.signing()}},
	})
	return nil
}

// serveManifest answers a manifest of a release.
func (h *HostedHandler) serveManifest(w http.ResponseWriter, r *http.Request, f ref) error {
	v, _, ok, err := h.judged(w, r, f)
	if err != nil || !ok {
		return err
	}
	writeManifest(w, r, h.url(r), f, readRelease(v).Manifests)
	return nil
}

// writeManifest answers a request for a manifest of f out of all it has:
// the one for the version of Swift the request names, a redirect to
// Package.swift where there is none for it, and the others in Link.
func writeManifest(w http.ResponseWriter, r *http.Request, base string, f ref, all manifests) {
	at := base + "/" + f.manifestPath()
	swift := r.URL.Query().Get("swift-version")
	body, ok := all[swift]
	hdr := w.Header()
	switch {
	case !ok && swift == "":
		writeError(w, http.StatusNotFound, "not found: "+f.id()+" "+f.version+" has no "+manifestName)
		return
	case !ok:
		hdr.Set(hdrVersion, "1")
		hdr.Set("Location", at)
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	var links []string
	for _, other := range all.others(swift) {
		if other == "" {
			continue // The specification lists those for a version of Swift.
		}
		params := []string{"filename", filename(other)}
		if tools := toolsVersion(all[other]); tools != "" {
			params = append(params, "swift-tools-version", tools)
		}
		links = append(links, link(at+"?swift-version="+other, "alternate", params...))
	}
	if len(links) > 0 {
		hdr.Set("Link", strings.Join(links, ", "))
	}
	hdr.Set("Content-Disposition", `attachment; filename="`+filename(swift)+`"`)
	writeBody(w, r, swiftContentType, []byte(body))
}

// archiveHeaders sets what the answer to a request for a source archive has
// beside its content.
func archiveHeaders(hdr http.Header, f ref, sum blob.Digest, signing *signingDoc) {
	format.Sandbox(hdr)
	hdr.Set(hdrVersion, "1")
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Digest", "sha-256="+base64.StdEncoding.EncodeToString(sum[:]))
	hdr.Set("Content-Disposition", `attachment; filename="`+f.archiveName()+`"`)
	if signing != nil {
		hdr.Set(hdrSignatureFormat, signing.Format)
		hdr.Set(hdrSignature, signing.Signature)
	}
}

// serveArchive answers a stored source archive.
func (h *HostedHandler) serveArchive(w http.ResponseWriter, r *http.Request, f ref) error {
	co := f.coords()
	v, file, err := h.stored(r, f)
	if errors.Is(err, meta.ErrNotFound) {
		h.notFound(w, r, f)
		return nil
	}
	if err != nil {
		return err
	}
	info := hostedInfo(f.id(), v)
	info.ArtifactDigest, info.ArtifactName = file.Digest.String(), f.archiveName()
	res, ok := h.hosted.Judge(w, r, info, func(res policy.Result) string { return refusedMessage(co, res) })
	if !ok {
		return nil
	}
	archiveHeaders(w.Header(), f, file.Digest, readRelease(v).signing())
	h.hosted.ServeJudged(w, r, file, co, res)
	return nil
}

// serveIdentifiers answers which packages name the source repository at
// ?url= in the metadata of a release. Only those the caller may read are
// named.
func (h *HostedHandler) serveIdentifiers(w http.ResponseWriter, r *http.Request) error {
	u := r.URL.Query().Get("url")
	if u == "" || len(u) > maxURLLen {
		writeError(w, http.StatusBadRequest, "name the source repository: identifiers?url=<its URL>")
		return nil
	}
	byURL, err := h.identifiers(r.Context())
	if err != nil {
		return err
	}
	d := identifiersDoc{Identifiers: []string{}}
	for _, id := range byURL[normalURL(u)] {
		if h.hosted.Authorize(r, auth.ActionRead, id) == nil {
			d.Identifiers = append(d.Identifiers, id)
		}
	}
	if len(d.Identifiers) == 0 {
		writeError(w, http.StatusNotFound, "not found: no package here names that source repository")
		return nil
	}
	writeDocument(w, r, d)
	return nil
}

// identifiers returns the packages of the repository by the source
// repositories their releases name, read again when the repository has
// changed.
func (h *HostedHandler) identifiers(ctx context.Context) (map[string][]string, error) {
	rev, err := h.deps.Hosted.HostedRevision(ctx, h.repo)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.lookup != nil && rev.Equal(h.revision) {
		return h.lookup, nil
	}
	out := map[string][]string{}
	filter := meta.HostedNameFilter{Repo: h.repo, Limit: namesPage}
	for read := 0; ; {
		names, err := h.deps.Hosted.ListHostedNames(ctx, filter)
		if err != nil {
			return nil, err
		}
		for _, id := range names {
			vs, err := h.deps.Hosted.ListHostedVersions(ctx, h.repo, id)
			if err != nil {
				return nil, err
			}
			for _, v := range vs {
				for _, u := range readRelease(v).read().RepositoryURLs {
					if n := normalURL(u); n != "" && !slices.Contains(out[n], id) {
						out[n] = append(out[n], id)
					}
				}
			}
		}
		if read += len(names); len(names) < namesPage {
			break
		}
		if read >= maxLookupNames {
			h.log.WarnContext(ctx, "swift: lookups by URL read only the first packages of the repository", "repo", h.repo, "read", read)
			break
		}
		filter.After = names[len(names)-1]
	}
	h.revision, h.lookup = rev, out
	return out, nil
}
