package npm

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // npm metadata carries dist.shasum (SHA-1); SHA-256 stays the content address.
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/hosted"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/version"
)

// maxMetadataBytes is what a PUT body may carry besides the base64
// tarball: the manifest, readme and, for deprecate and unpublish, the whole
// packument npm fetched. A variable so tests can shrink it.
var maxMetadataBytes int64 = 32 << 20

// maxTagBody bounds the body of a dist-tag PUT, a JSON string.
const maxTagBody = 1024

// maxBody is the largest PUT body: the base64 of the largest tarball plus
// the metadata allowance.
func (h *HostedHandler) maxBody() int64 {
	return int64(base64.StdEncoding.EncodedLen(int(min(h.hosted.MaxUploadBytes(), 1<<50)))) + maxMetadataBytes
}

// tooLarge is the 413 of a PUT body over maxBody.
func (h *HostedHandler) tooLarge() *hosted.Error {
	return &hosted.Error{Status: http.StatusRequestEntityTooLarge, Result: hosted.ResultTooLarge,
		Msg: fmt.Sprintf("publish body is larger than this repository allows for a %d-byte tarball (hosted.max_upload_bytes)", h.hosted.MaxUploadBytes())}
}

// put answers PUT /<pkg>: a publish when the body has attachments,
// otherwise a deprecation or unpublish. Before reading the body it
// refuses a principal that may neither write nor delete the package and a
// read_only repository; those refusals count as uploads, as a PUT of a
// packument is usually one. An attachment streams into the blob store as
// the body is read (tarballSink), when the principal may write the
// package; the publish is checked once the body is read.
func (h *HostedHandler) put(w http.ResponseWriter, r *http.Request, name, rev string) {
	c := coords(name, "")
	writeErr := h.hosted.Authorize(r, auth.ActionWrite, name)
	if writeErr != nil && h.hosted.Authorize(r, auth.ActionDelete, name) != nil {
		h.hosted.FailUpload(w, r, c, writeErr)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.FailUpload(w, r, c, err)
		return
	}
	limit := h.maxBody()
	if r.ContentLength > limit {
		h.hosted.FailUpload(w, r, c, h.tooLarge())
		return
	}
	sink := &tarballSink{ctx: r.Context(), hosted: h.hosted, name: name, write: writeErr == nil}
	body, err := parsePutBody(http.MaxBytesReader(w, r.Body, limit), sink)
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &mbe):
		h.hosted.FailUpload(w, r, c, h.tooLarge())
		return
	case errors.Is(err, errBadBody):
		h.hosted.FailUpload(w, r, c, hosted.Invalid("%s", err.Error()))
		return
	case err != nil:
		h.hosted.FailUpload(w, r, c, err)
		return
	case body.name != "" && body.name != name:
		h.hosted.FailUpload(w, r, c, hosted.Invalid("body names package %q, not %q", body.name, name))
		return
	}
	if len(body.attachments) > 0 {
		h.publish(w, r, name, body, sink, writeErr)
		return
	}
	h.modify(w, r, name, rev, body)
}

// provenanceSuffix ends the name of the attachment that carries a
// version's provenance bundle ("<pkg>-<version>.sigstore"), which npm
// publish --provenance and --provenance-file send beside the tarball.
const provenanceSuffix = ".sigstore"

// isProvenance reports whether attachment name is a provenance bundle.
func isProvenance(name string) bool { return strings.HasSuffix(name, provenanceSuffix) }

// tarballSink is the dataSink of a PUT body: it streams the one tarball
// attachment's base64 data, decoded, into the blob store through
// hosted.Repo.Upload (which enforces hosted.max_upload_bytes as it reads)
// while the body is parsed, and keeps the provenance attachment's bundle
// JSON (at most sigstore.MaxBundleBytes) in memory. For a principal that
// may not write (one that may only delete, whose publish is refused) the
// data is read and dropped. A second tarball or bundle is refused.
type tarballSink struct {
	ctx    context.Context
	hosted *hosted.Repo
	// name is the package the PUT names, whose scope is its namespace.
	name  string
	write bool
	n     int
	pw    *io.PipeWriter
	done  chan struct{}
	// stored and err are Upload's result, set once done is closed.
	stored hosted.Stored
	err    error
	// bundle is the provenance attachment's data, nil without one;
	// inBundle is set while it is being read.
	bundle   *bundleBuffer
	inBundle bool
}

// bundleBuffer holds a provenance bundle, refusing more than
// sigstore.MaxBundleBytes.
type bundleBuffer struct{ bytes.Buffer }

// maxBundleBytes is sigstore.MaxBundleBytes, a variable for tests.
var maxBundleBytes = sigstore.MaxBundleBytes

func (b *bundleBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxBundleBytes {
		return 0, hosted.Invalid("the provenance bundle is larger than %d bytes", maxBundleBytes)
	}
	return b.Buffer.Write(p)
}

func (s *tarballSink) begin(name string) (io.Writer, error) {
	if isProvenance(name) {
		if s.bundle != nil {
			return nil, hosted.Invalid("a publish carries at most one provenance bundle")
		}
		s.bundle, s.inBundle = &bundleBuffer{}, true
		return s.bundle, nil
	}
	s.n++
	switch {
	case s.n > 1:
		return nil, hosted.Invalid("a publish carries exactly one version and one tarball, not more attachments")
	case !s.write:
		return io.Discard, nil
	}
	// A publish (the attachment says this PUT is one) to a repository at
	// its quota is refused before the tarball is stored, unless it may
	// redeploy, which can free bytes: then its transaction decides.
	if !s.hosted.Redeploy() {
		if err := s.hosted.CheckQuotaIn(s.ctx, meta.HostedNamespace(s.name), meta.UnknownSize); err != nil {
			return nil, err
		}
	}
	pr, pw := io.Pipe()
	s.pw, s.done = pw, make(chan struct{})
	go func() {
		defer close(s.done)
		s.stored, s.err = s.hosted.Upload(s.ctx, &base64Reader{r: base64.NewDecoder(base64.StdEncoding, pr)}, hosted.Expect{})
		// Unblock the parser if Upload stopped before the end.
		_ = pr.CloseWithError(errUploadStopped)
	}()
	return sinkWriter{s}, nil
}

// errUploadStopped is what a write to a tarball upload that stopped
// returns until its own error is known.
var errUploadStopped = errors.New("npm: tarball upload stopped")

// wait closes the pipe with err (nil: the data ended) and returns
// Upload's error.
func (s *tarballSink) wait(err error) error {
	if s.pw == nil {
		return nil
	}
	_ = s.pw.CloseWithError(err)
	<-s.done
	s.pw = nil
	return s.err
}

func (s *tarballSink) end() error {
	if s.inBundle {
		s.inBundle = false
		return nil
	}
	return s.wait(nil)
}

func (s *tarballSink) abort(err error) {
	if s.inBundle {
		s.inBundle = false
		return
	}
	_ = s.wait(err)
}

// sinkWriter writes to the upload's pipe and reports, when the upload
// stopped, the upload's error rather than the pipe's.
type sinkWriter struct{ s *tarballSink }

func (w sinkWriter) Write(p []byte) (int, error) {
	n, err := w.s.pw.Write(p)
	if err != nil {
		if uerr := w.s.wait(err); uerr != nil {
			return n, uerr
		}
	}
	return n, err
}

// publish stores the one version and tarball of body, whose tarball sink
// streamed into the blob store; writeErr is the refusal of a principal
// that may not write the package (its tarball was not stored).
func (h *HostedHandler) publish(w http.ResponseWriter, r *http.Request, name string, body *putBody, sink *tarballSink, writeErr error) {
	ctx := r.Context()
	c := coords(name, "")
	fail := func(err error) { h.hosted.FailUpload(w, r, c, err) }
	if writeErr != nil {
		fail(writeErr)
		return
	}
	var tarballs []attachment
	var bundleAtt *attachment
	for _, a := range body.attachments {
		if isProvenance(a.name) {
			bundleAtt = &a
			continue
		}
		tarballs = append(tarballs, a)
	}
	if len(body.versions) != 1 || len(tarballs) != 1 {
		fail(hosted.Invalid("a publish carries exactly one version and one tarball, not %d and %d", len(body.versions), len(tarballs)))
		return
	}
	ver := body.order[0]
	c = coords(name, ver)
	raw := body.versions[ver]
	m, want, err := checkManifest(name, ver, raw)
	if err != nil {
		fail(err)
		return
	}
	if bundleAtt != nil && bundleAtt.name != name+"-"+ver+provenanceSuffix {
		fail(hosted.Invalid("_attachments[%q] is not the provenance bundle of %s@%s (%s-%s%s)", bundleAtt.name, name, ver, name, ver, provenanceSuffix))
		return
	}
	tags, err := publishTags(body.distTags, ver)
	if err != nil {
		fail(err)
		return
	}
	att := tarballs[0]
	if !h.hosted.Redeploy() {
		_, err := h.store.GetHostedVersion(ctx, h.p.repo, name, ver)
		switch {
		case err == nil:
			fail(republish(name, ver, &meta.ExistsError{Repo: h.p.repo, Name: name, Version: ver}))
			return
		case !errors.Is(err, meta.ErrNotFound):
			fail(err)
			return
		}
	}
	stored := sink.stored
	switch err := stored.Check(want); {
	case err != nil:
		fail(err)
		return
	case att.length >= 0 && att.length != stored.Size:
		fail(hosted.Invalid("_attachments[%q] declares %d bytes and decodes to %d", att.name, att.length, stored.Size))
		return
	}
	var bundle *provenance.Checked
	if bundleAtt != nil {
		if bundle, err = h.checkBundle(sink.bundle.Bytes(), stored); err != nil {
			fail(err)
			return
		}
	}
	metadata, err := storedManifest(raw, stored, name, ver, bundle)
	if err != nil {
		fail(err)
		return
	}
	if _, ok := tags["latest"]; !ok {
		existing, err := h.store.GetHostedDistTags(ctx, h.p.repo, name)
		if err != nil {
			fail(err)
			return
		}
		if _, has := existing["latest"]; !has {
			// The first publish is "latest" whatever its tag, as on the
			// npm registry, so the package installs without one.
			tags["latest"] = ver
		}
	}
	checkCtx := ctx
	if bundle != nil {
		// The rules see the publish's own bundle without it being
		// stored, so a refused publish leaves nothing (ADR 0034).
		checkCtx = provenance.WithPending(ctx, c, bundle, provenance.SourcePublish)
	}
	// npm attestations are over the tarball's SHA-512, so the rules judge
	// that digest (ADR 0034).
	check, err := h.hosted.CheckPublish(checkCtx, policy.VersionInfo{Coordinates: c, ArtifactDigest: "sha512:" + hex.EncodeToString(stored.SHA512), SHA256: stored.Digest.String(), Licences: manifestLicences(raw)})
	if err != nil {
		fail(err)
		return
	}
	if bundle != nil {
		if err := h.saveBundle(ctx, c, bundle); err != nil {
			fail(bundleStoreError(err))
			return
		}
	}
	replaced, err := h.hosted.Publish(ctx, r, c, meta.HostedPublish{
		Name:     name,
		Version:  &meta.HostedVersion{Version: ver, Metadata: metadata, Deprecated: m.deprecated},
		Files:    []meta.HostedFile{stored.File(tarballPath(name, ver), tarballContentType)},
		DistTags: tags,
		Claim:    true,
	}, check)
	var exists *meta.ExistsError
	switch {
	case errors.As(err, &exists):
		fail(republish(name, ver, exists))
		return
	case err != nil:
		fail(err)
		return
	}
	if tags["latest"] == ver {
		// Search shows a package as its latest version describes it; a
		// publish under another tag (a pre-release, a backport) leaves
		// that. The first publish of a package is always "latest".
		h.hosted.Index(ctx, describeManifest(name, ver, raw))
	}
	status := http.StatusCreated
	if replaced {
		status = http.StatusOK
	}
	writeJSONBody(w, status, okBody(name))
}

// checkBundle checks a published provenance bundle: it must be a genuine
// keyless sigstore signature over the stored tarball's SHA-512 under the
// trusted root (provenance.Recorder.Check). A malformed bundle is a 400,
// one that is not such a signature a 422, and so is any bundle when the
// server stores no attestations.
func (h *HostedHandler) checkBundle(data []byte, stored hosted.Stored) (*provenance.Checked, error) {
	if h.p.deps.Provenance == nil {
		return nil, &hosted.Error{Status: http.StatusUnprocessableEntity, Result: hosted.ResultInvalid,
			Msg: "this server does not store provenance attestations; publish without --provenance"}
	}
	chk, err := h.p.deps.Provenance.Check(data, "sha512:"+hex.EncodeToString(stored.SHA512))
	switch {
	case errors.Is(err, sigstore.ErrInvalidBundle):
		return nil, hosted.Invalid("the provenance bundle is malformed: %s", err.Error())
	case err != nil:
		return nil, &hosted.Error{Status: http.StatusUnprocessableEntity, Result: hosted.ResultInvalid, Err: err,
			Msg: "the provenance bundle is not a sigstore signature over the tarball under this server's trusted root: " + err.Error()}
	}
	chk.Artifact = stored.Digest
	return chk, nil
}

// bundleSaveTimeout bounds the store of a publish's provenance bundle,
// which outlives the request (saveBundle).
const bundleSaveTimeout = 30 * time.Second

// saveBundle stores a publish's verified provenance bundle before the
// version is stored, so a published version never lacks the bundle it
// was judged with. It does not stop when the client goes away: a client
// that disconnects between the two stores leaves the bundle, never a
// version without it. A bundle whose version is then not stored is
// harmless: it is bound to the bytes it signs, which were not published,
// and counts only against those bytes' cap (ADR 0034).
func (h *HostedHandler) saveBundle(ctx context.Context, c coord.Coordinates, bundle *provenance.Checked) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), bundleSaveTimeout)
	defer cancel()
	_, err := h.p.deps.Provenance.Save(ctx, c, bundle, provenance.SourcePublish)
	return err
}

// bundleStoreError is the refusal of a provenance bundle the store would
// not take: 422 for a version that holds as many attestations as it may,
// anything else (garbage collection deleting its blob: 503) as it is.
func bundleStoreError(err error) error {
	if errors.Is(err, meta.ErrInvalid) {
		return &hosted.Error{Status: http.StatusUnprocessableEntity, Result: hosted.ResultInvalid, Err: err, Msg: err.Error()}
	}
	return err
}

// republish is the refusal of a version that exists, in the words and
// status (403) of the npm registry, which npm prints.
func republish(name, ver string, exists *meta.ExistsError) *hosted.Error {
	return &hosted.Error{Status: http.StatusForbidden, Result: hosted.ResultConflict, Err: exists,
		Msg: fmt.Sprintf("You cannot publish over the previously published versions: %s (%s@%s exists and this repository does not allow redeploying)", ver, name, ver)}
}

// checkManifest checks a published manifest: its name and version are the
// package's and the key's, the version is SemVer, and dist.shasum and
// dist.integrity, when present, are usable digests, which it returns for
// Upload to verify.
func checkManifest(name, ver string, raw jsontext.Value) (manifest, hosted.Expect, error) {
	var want hosted.Expect
	m, err := readManifest(raw)
	switch {
	case err != nil:
		return m, want, hosted.Invalid("%s", err.Error())
	case m.name != name:
		return m, want, hosted.Invalid("versions[%q].name is %q, not %q", ver, m.name, name)
	case m.version != ver:
		return m, want, hosted.Invalid("versions[%q].version is %q", ver, m.version)
	case !isVersion(ver) || coords(name, ver).Validate() != nil:
		return m, want, hosted.Invalid("version %q is not a SemVer version", ver)
	}
	if m.shasum != "" {
		sum, err := hex.DecodeString(m.shasum)
		if err != nil || len(sum) != sha1.Size {
			return m, want, hosted.Invalid("dist.shasum %q is not a hex SHA-1", m.shasum)
		}
		want.SHA1 = sum
	}
	if m.integrity != "" {
		in := parseIntegrity(m.integrity, "")
		switch {
		case in == nil:
			return m, want, hosted.Invalid("dist.integrity %q has no sha512 or sha1 digest", m.integrity)
		case in.Algorithm == "sha512":
			want.SHA512 = in.Sum
		case want.SHA1 == nil:
			want.SHA1 = in.Sum
		}
	}
	return m, want, nil
}

// maxVersionLength bounds a published version, part of the store's
// primary keys: node-semver's MAX_LENGTH, which npm enforces too.
const maxVersionLength = 256

// isVersion reports whether s is a SemVer version in its canonical form,
// the form npm publishes, of at most maxVersionLength bytes.
func isVersion(s string) bool {
	if len(s) > maxVersionLength {
		return false
	}
	v, err := version.ParseSemVer(s)
	return err == nil && v.String() == s
}

// isVersionTag reports whether tag reads as a version, which the npm
// registry refuses as a dist-tag ("npm install pkg@1.0.0" must mean the
// version).
func isVersionTag(tag string) bool {
	_, err := version.ParseSemVer(tag)
	return err == nil
}

// publishTags returns the dist-tags a publish sets: those of the body,
// each of which must name the published version, or "latest" when it has
// none.
func publishTags(body map[string]string, ver string) (map[string]string, error) {
	tags := map[string]string{}
	for tag, v := range body {
		switch {
		case v != ver:
			return nil, hosted.Invalid("dist-tags[%q] is %q, not the version published (%s)", tag, v, ver)
		case !validTag(tag) || isVersionTag(tag):
			return nil, hosted.Invalid("dist-tag %q is not a valid tag name", tag)
		}
		tags[tag] = v
	}
	if len(tags) == 0 {
		tags["latest"] = ver
	}
	return tags, nil
}

// storedManifest is the manifest as stored: as published, without
// "deprecated" (stored apart) and with dist.shasum and dist.integrity set
// from the stored tarball, so clients always get both. dist.tarball is
// dropped; the packument rewrite writes this repository's URL.
// dist.attestations is never taken from the client: it is set
// (distAttestations) only when the publish carried bundle, a checked
// provenance attestation.
func storedManifest(raw jsontext.Value, s hosted.Stored, name, ver string, bundle *provenance.Checked) ([]byte, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, hosted.Invalid("manifest: %s", err.Error())
	}
	delete(m, "deprecated")
	dist := map[string]json.RawMessage{}
	if d, ok := m["dist"]; ok {
		// Not an object: replaced.
		_ = json.Unmarshal(d, &dist)
	}
	delete(dist, "tarball")
	delete(dist, "attestations")
	if bundle != nil && bundle.Signed.PredicateType != "" {
		dist["attestations"], _ = json.Marshal(distAttestations(name, ver, bundle.Signed.PredicateType))
	}
	dist["shasum"], _ = json.Marshal(hex.EncodeToString(s.SHA1))
	dist["integrity"], _ = json.Marshal("sha512-" + base64.StdEncoding.EncodeToString(s.SHA512))
	m["dist"], _ = json.Marshal(dist)
	return json.Marshal(m)
}

// change is one dist-tag change of a deprecate or unpublish PUT: set
// tag to version, or remove it (version "").
type change struct {
	tag, version string
	// consequent marks a change to a tag whose version the same request
	// removes, which the delete scope covers.
	consequent bool
}

// modify applies a PUT without attachments: versions left out are
// unpublished (delete), changed "deprecated" messages and dist-tags are
// applied (write). rev, when set, must be the current _rev.
func (h *HostedHandler) modify(w http.ResponseWriter, r *http.Request, name, rev string, body *putBody) {
	ctx := r.Context()
	c := coords(name, "")
	fail := func(err error) { h.hosted.Fail(w, r, c, err) }
	v, err := h.evaluate(ctx, r, name)
	switch {
	case err != nil:
		fail(err)
		return
	case v == nil:
		format.WriteJSONError(w, http.StatusNotFound, "not found: "+name)
		return
	case rev != "" && rev != v.rev:
		format.WriteJSONError(w, http.StatusConflict, fmt.Sprintf("revision %s of %s is not the current one (%s); fetch the packument again", rev, name, v.rev))
		return
	}

	// Versions left out are removed, except those policy refuses: they
	// were never in the packument the client changed. A body without
	// "versions" changes none.
	removed := map[string]bool{}
	for _, hv := range v.versions {
		if _, kept := body.versions[hv.Version]; body.versions != nil && !kept && v.refused[hv.Version] == "" {
			removed[hv.Version] = true
		}
	}
	type deprecation struct{ version, message string }
	var deprecations []deprecation
	for _, ver := range body.order {
		hv, ok := v.version(ver)
		if !ok {
			fail(hosted.Invalid("version %s of %s is not published here; publish it with its tarball", ver, name))
			return
		}
		m, err := readManifest(body.versions[ver])
		if err != nil {
			fail(hosted.Invalid("%s", err.Error()))
			return
		}
		if strings.ContainsRune(m.deprecated, 0) {
			fail(hosted.Invalid("versions[%q].deprecated contains NUL", ver))
			return
		}
		if m.deprecated != hv.Deprecated {
			deprecations = append(deprecations, deprecation{ver, m.deprecated})
		}
	}
	var changes []change
	if body.distTags != nil {
		changes, err = tagChanges(v.effectiveTags(), v.tags, body.distTags, removed, func(ver string) bool {
			_, ok := v.version(ver)
			return ok
		})
		if err != nil {
			fail(err)
			return
		}
	}

	needWrite := len(deprecations) > 0 || slices.ContainsFunc(changes, func(ch change) bool { return !ch.consequent })
	if len(removed) > 0 {
		if err := h.hosted.Authorize(r, auth.ActionDelete, name); err != nil {
			fail(err)
			return
		}
	}
	if needWrite {
		if err := h.hosted.Authorize(r, auth.ActionWrite, name); err != nil {
			fail(err)
			return
		}
	}

	for _, ver := range slices.Sorted(maps.Keys(removed)) {
		files, err := h.store.DeleteHostedVersion(ctx, h.p.repo, name, ver)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			// A concurrent unpublish won.
			continue
		case err != nil:
			fail(err)
			return
		}
		h.hosted.Deleted(ctx, r, coords(name, ver), files)
	}
	for _, d := range deprecations {
		err := h.store.SetHostedDeprecated(ctx, h.p.repo, name, d.version, d.message)
		if err != nil {
			fail(err)
			return
		}
		reason := "deprecated " + name + "@" + d.version + ": " + d.message
		if d.message == "" {
			reason = "undeprecated " + name + "@" + d.version
		}
		h.activity(ctx, r, meta.ActionHostedDeprecate, coords(name, d.version), reason)
	}
	if err := h.applyTags(r, name, changes); err != nil {
		fail(err)
		return
	}
	writeJSONBody(w, http.StatusOK, okBody(name))
}

// tagChanges compares the dist-tags of a PUT (want) with the effective
// ones (have; stored are those in the store) and returns the changes,
// removed being the versions the same request unpublishes. A tag in want
// must name a version that exists and is not removed.
func tagChanges(have, stored, want map[string]string, removed map[string]bool, exists func(string) bool) ([]change, error) {
	var out []change
	for _, tag := range slices.Sorted(maps.Keys(want)) {
		ver := want[tag]
		if have[tag] == ver {
			continue
		}
		switch {
		case !validTag(tag) || isVersionTag(tag):
			return nil, hosted.Invalid("dist-tag %q is not a valid tag name", tag)
		case !exists(ver) || removed[ver]:
			return nil, hosted.Invalid("dist-tags[%q] names version %q, which is not published here", tag, ver)
		}
		out = append(out, change{tag: tag, version: ver, consequent: removed[have[tag]]})
	}
	for _, tag := range slices.Sorted(maps.Keys(stored)) {
		if _, kept := want[tag]; kept || removed[stored[tag]] {
			// Removing a version removes its tags.
			continue
		}
		out = append(out, change{tag: tag})
	}
	return out, nil
}

// applyTags applies dist-tag changes, auditing each.
func (h *HostedHandler) applyTags(r *http.Request, name string, changes []change) error {
	ctx := r.Context()
	for _, ch := range changes {
		if ch.version == "" {
			err := h.store.DeleteHostedDistTag(ctx, h.p.repo, name, ch.tag)
			if errors.Is(err, meta.ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			h.activity(ctx, r, meta.ActionHostedDistTag, coords(name, ""), "removed dist-tag "+ch.tag+" of "+name)
			continue
		}
		if err := h.store.SetHostedDistTag(ctx, h.p.repo, name, ch.tag, ch.version); err != nil {
			return err
		}
		h.activity(ctx, r, meta.ActionHostedDistTag, coords(name, ch.version), "dist-tag "+ch.tag+" -> "+name+"@"+ch.version)
	}
	return nil
}

// checkRev answers 409 and returns false when rev is set and is not the
// package's current revision.
func (h *HostedHandler) checkRev(w http.ResponseWriter, r *http.Request, name, rev string) bool {
	if rev == "" {
		return true
	}
	c := coords(name, "")
	p, err := h.load(r.Context(), name)
	if err != nil {
		h.hosted.Fail(w, r, c, err)
		return false
	}
	if len(p.versions) == 0 {
		return true
	}
	_, cur, err := p.document()
	switch {
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return false
	case cur != rev:
		format.WriteJSONError(w, http.StatusConflict, fmt.Sprintf("revision %s of %s is not the current one (%s); fetch the packument again", rev, name, cur))
		return false
	}
	return true
}

// deletePackage answers DELETE /<pkg>[/-rev/<rev>]: every version, file
// and dist-tag of the package goes.
func (h *HostedHandler) deletePackage(w http.ResponseWriter, r *http.Request, name, rev string) {
	ctx := r.Context()
	c := coords(name, "")
	if err := h.hosted.Authorize(r, auth.ActionDelete, name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if !h.checkRev(w, r, name, rev) {
		return
	}
	files, err := h.store.DeleteHostedPackage(ctx, h.p.repo, name)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteJSONError(w, http.StatusNotFound, "not found: "+name)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	h.hosted.Deleted(ctx, r, c, files)
	writeJSONBody(w, http.StatusOK, okBody(name))
}

// deleteTarball answers DELETE /<pkg>/-/<file>[/-rev/<rev>], the last
// step of npm unpublish <pkg>@<version>: the version of the tarball goes
// (with the tarball). After the PUT that unpublished the version it is
// already gone: 404, which npm takes as done. The revision is not
// checked: npm sends the one it fetched after its PUT.
func (h *HostedHandler) deleteTarball(w http.ResponseWriter, r *http.Request, name, file string) {
	ctx := r.Context()
	ver, _ := versionFromFile(name, file)
	c := coords(name, ver)
	if c.Validate() != nil {
		c = coords(name, "")
	}
	if err := h.hosted.Authorize(r, auth.ActionDelete, name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, c, err)
		return
	}
	f, err := h.store.GetHostedFile(ctx, h.p.repo, name+"/-/"+file)
	var files []meta.HostedFile
	if err == nil {
		if f.Version != "" {
			files, err = h.store.DeleteHostedVersion(ctx, h.p.repo, name, f.Version)
		} else {
			f, err = h.store.DeleteHostedFile(ctx, h.p.repo, f.Path)
			files = []meta.HostedFile{f}
		}
	}
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteJSONError(w, http.StatusNotFound, "not found: "+name+"/-/"+file)
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	h.hosted.Deleted(ctx, r, c, files)
	writeJSONBody(w, http.StatusOK, okBody(name))
}

// tagRequest authorizes a dist-tag change (write) in a repository that
// accepts writes, answering the request when it is refused.
func (h *HostedHandler) tagRequest(w http.ResponseWriter, r *http.Request, c coord.Coordinates, tag string) bool {
	if err := h.hosted.Authorize(r, auth.ActionWrite, c.Name); err != nil {
		h.hosted.Fail(w, r, c, err)
		return false
	}
	if err := h.hosted.CheckWrite(); err != nil {
		h.hosted.Fail(w, r, c, err)
		return false
	}
	if isVersionTag(tag) {
		h.hosted.Fail(w, r, c, hosted.Invalid("dist-tag %q is a version; tags must not read as versions", tag))
		return false
	}
	return true
}

// putDistTag answers npm dist-tag add: PUT
// /-/package/<pkg>/dist-tags/<tag> with the version as a JSON string.
func (h *HostedHandler) putDistTag(w http.ResponseWriter, r *http.Request, name, tag string) {
	ctx := r.Context()
	c := coords(name, "")
	if !h.tagRequest(w, r, c, tag) {
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxTagBody))
	if err != nil {
		h.hosted.Fail(w, r, c, hosted.Invalid("dist-tag body: %s", err.Error()))
		return
	}
	var ver string
	if err := json.Unmarshal(b, &ver); err != nil || ver == "" {
		h.hosted.Fail(w, r, c, hosted.Invalid("dist-tag body must be the version as a JSON string"))
		return
	}
	c.Version = ver
	err = h.store.SetHostedDistTag(ctx, h.p.repo, name, tag, ver)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteJSONError(w, http.StatusNotFound, fmt.Sprintf("version %s of %s is not published here", ver, name))
		return
	case errors.Is(err, meta.ErrInvalid):
		h.hosted.Fail(w, r, c, hosted.Invalid("%s", err.Error()))
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	h.activity(ctx, r, meta.ActionHostedDistTag, c, "dist-tag "+tag+" -> "+name+"@"+ver)
	writeJSONBody(w, http.StatusCreated, okBody(name))
}

// deleteDistTag answers npm dist-tag rm. Removing "latest" is allowed:
// the packument then shows the highest version as latest.
func (h *HostedHandler) deleteDistTag(w http.ResponseWriter, r *http.Request, name, tag string) {
	ctx := r.Context()
	c := coords(name, "")
	if !h.tagRequest(w, r, c, tag) {
		return
	}
	err := h.store.DeleteHostedDistTag(ctx, h.p.repo, name, tag)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		format.WriteJSONError(w, http.StatusNotFound, fmt.Sprintf("%s has no dist-tag %s", name, tag))
		return
	case err != nil:
		h.hosted.Fail(w, r, c, err)
		return
	}
	h.activity(ctx, r, meta.ActionHostedDistTag, c, "removed dist-tag "+tag+" of "+name)
	writeJSONBody(w, http.StatusOK, okBody(name))
}
