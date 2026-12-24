package provenance_test

import (
	"context"
	"crypto/sha1" //nolint:gosec // The hosted store records SHA-1 because npm and PyPI metadata carry it.
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// hostedFile is a stored file with all its digests.
func hostedFile(path string, content []byte) meta.HostedFile {
	s1 := sha1.Sum(content) //nolint:gosec // See the import.
	s512 := sha512.Sum512(content)
	return meta.HostedFile{Path: path, Digest: blob.Digest(sha256.Sum256(content)), Size: int64(len(content)), SHA1: s1[:], SHA512: s512[:]}
}

// publish stores version 1.0.0 of name in repo with files.
func (w *world) publish(t testing.TB, repo, name string, files ...meta.HostedFile) {
	t.Helper()
	for i := range files {
		files[i].Pin = testutil.PinBlob(t, w.store, files[i].Digest)
	}
	// Version 1.0.0, keyed as the hosted handlers key it: a PyPI release
	// by its release key ("1").
	ver := "1.0.0"
	if strings.Contains(repo, "pypi") {
		ver = "1"
	}
	if _, err := w.store.PutHosted(t.Context(), meta.HostedPublish{
		Repo: repo, Name: name, Version: &meta.HostedVersion{Version: ver, Metadata: []byte("{}")},
		Files: files, Actor: "ci", Time: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDigestHelpers(t *testing.T) {
	f := hostedFile("x", tarball)
	if got := provenance.ArtifactDigest(config.FormatNPM, f); got != npmDigest(tarball) {
		t.Errorf("npm = %s", got)
	}
	if got := provenance.ArtifactDigest(config.FormatPyPI, f); got != pypiDigest(tarball) {
		t.Errorf("pypi = %s", got)
	}
	f.SHA512 = nil
	if got := provenance.ArtifactDigest(config.FormatNPM, f); got != "" {
		t.Errorf("npm without SHA-512 = %s", got)
	}
	if !provenance.Uploads("npm") || !provenance.Uploads("pypi") || provenance.Uploads("generic") || provenance.Uploads("oci") {
		t.Error("Uploads")
	}
	if got := provenance.PackageName("pypi", "Acme_Lib.Extra"); got != "acme-lib-extra" {
		t.Errorf("PackageName(pypi) = %s", got)
	}
	if got := provenance.PackageName("npm", "@Acme/Lib"); got != "@Acme/Lib" {
		t.Errorf("PackageName(npm) = %s", got)
	}
}

func TestUpload(t *testing.T) {
	ctx := t.Context()
	w := newWorld(t)
	w.publish(t, "staging-npm", "@acme/lib", hostedFile("@acme/lib/-/lib-1.0.0.tgz", tarball))
	sdist := []byte("the sdist bytes")
	w.publish(t, "staging-pypi", "acme-lib", hostedFile("acme-lib/1.0.0/acme_lib-1.0.0-py3-none-any.whl", wheel),
		hostedFile("acme-lib/1.0.0/acme_lib-1.0.0.tar.gz", sdist))
	u := &provenance.Uploader{Store: w.store, Blobs: w.blobs, Roots: w.roots(), Now: func() time.Time { return time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC) }}

	bundle := attest(t, release, npmSubject(tarball))
	res, err := u.Upload(ctx, provenance.Upload{Repo: "staging-npm", Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.0", Bundle: bundle})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Created || res.Coordinates != npmLib || len(res.Attestations) != 1 {
		t.Fatalf("result = %+v", res)
	}
	a := res.Attestations[0]
	if a.ArtifactDigest != npmDigest(tarball) || a.PredicateType != provenance.PredicateSLSAProvenanceV1 || a.Source != provenance.SourceUpload ||
		a.Verified || a.BundleSize != int64(len(bundle)) || a.BundleDigest != blob.Digest(sha256.Sum256(bundle)) {
		t.Errorf("attestation = %+v", a)
	}
	if ok, _ := w.blobs.Exists(ctx, a.BundleDigest); !ok {
		t.Error("bundle not in the blob store")
	}
	// The same bundle again is no new attestation.
	res, err = u.Upload(ctx, provenance.Upload{Repo: "staging-npm", Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.0", Bundle: bundle})
	if err != nil || res.Created || len(res.Attestations) != 1 || res.Attestations[0].ID != a.ID {
		t.Errorf("again: %+v, %v", res, err)
	}

	// One PyPI bundle naming both files of a release, under a name as a
	// client spells it.
	two := attest(t, release, fakesigstore.SHA256Subject("w", wheel), fakesigstore.SHA256Subject("s", sdist))
	res, err = u.Upload(ctx, provenance.Upload{Repo: "staging-pypi", Ecosystem: "pypi", Name: "Acme_Lib", Version: "1.0.0", Bundle: two})
	if err != nil {
		t.Fatal(err)
	}
	// Filed under the release key, as the hosted release is.
	if res.Coordinates != provenance.ReleaseCoordinates(pypiLib) || len(res.Attestations) != 2 || !res.Created {
		t.Errorf("pypi result = %+v", res)
	}
	got := map[string]bool{}
	for _, a := range res.Attestations {
		got[a.ArtifactDigest] = true
	}
	if !got[pypiDigest(wheel)] || !got[pypiDigest(sdist)] {
		t.Errorf("pypi digests = %v", got)
	}

	// A message signature over one file has no predicate type.
	fs, _ := testSigstore(t)
	sig, err := fs.SignBlob(release, wheel, fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	res, err = u.Upload(ctx, provenance.Upload{Repo: "staging-pypi", Ecosystem: "pypi", Name: "acme-lib", Version: "1.0.0", Bundle: sig})
	if err != nil || len(res.Attestations) != 1 || res.Attestations[0].PredicateType != "" {
		t.Errorf("signature: %+v, %v", res, err)
	}

	// What was uploaded is what the rule judges.
	e := engine(t, w.facts, 0, releaseRule(t, ""))
	wantVerdict(t, evaluate(t, e, npmLib, npmDigest(tarball)), "allow", "verified")
}

func TestUploadRefused(t *testing.T) {
	ctx := t.Context()
	w := newWorld(t)
	w.publish(t, "npm-internal", "@acme/lib", hostedFile("@acme/lib/-/lib-1.0.0.tgz", tarball))
	noSHA512 := hostedFile("@acme/old/-/old-1.0.0.tgz", tarball)
	noSHA512.SHA512 = nil
	w.publish(t, "npm-internal", "@acme/old", noSHA512)
	u := &provenance.Uploader{Store: w.store, Blobs: w.blobs, Roots: w.roots()}
	good := attest(t, release, npmSubject(tarball))
	other, err := fakesigstore.New()
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := other.Attest(release, fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, nil, npmSubject(tarball)), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	key, err := fakesigstore.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	keyed, err := key.Attest(fakesigstore.Statement(provenance.PredicateSLSAProvenanceV1, nil, npmSubject(tarball)), fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		up   provenance.Upload
		want error
		msg  string
	}{
		"generic":         {provenance.Upload{Repo: "files", Ecosystem: "generic", Name: "a", Version: "1", Bundle: good}, provenance.ErrUnsupported, "not format generic"},
		"bad name":        {provenance.Upload{Repo: "npm-internal", Ecosystem: "npm", Name: "a b", Version: "1", Bundle: good}, coord.ErrInvalid, ""},
		"no version":      {provenance.Upload{Repo: "npm-internal", Ecosystem: "npm", Name: "@acme/lib", Bundle: good}, coord.ErrInvalid, "has no version"},
		"not a bundle":    {provenance.Upload{Repo: "npm-internal", Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.0", Bundle: []byte("{}")}, sigstore.ErrInvalidBundle, ""},
		"unknown version": {provenance.Upload{Repo: "npm-internal", Ecosystem: "npm", Name: "@acme/lib", Version: "9.9.9", Bundle: good}, meta.ErrNotFound, "npm:@acme/lib@9.9.9 in npm-internal"},
		"other repo":      {provenance.Upload{Repo: "npm-other", Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.0", Bundle: good}, meta.ErrNotFound, ""},
		"other bytes": {provenance.Upload{Repo: "npm-internal", Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.0", Bundle: attest(t, release, npmSubject([]byte("x")))},
			provenance.ErrNotCovered, "none of the 1 files of npm:@acme/lib@1.0.0 has a sha512 digest the bundle names (npm attestations are over the file's SHA-512)"},
		"sha256 only for npm": {provenance.Upload{Repo: "npm-internal", Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.0", Bundle: attest(t, release, fakesigstore.SHA256Subject("t", tarball))},
			provenance.ErrNotCovered, ""},
		"no SHA-512 stored": {provenance.Upload{Repo: "npm-internal", Ecosystem: "npm", Name: "@acme/old", Version: "1.0.0", Bundle: good}, provenance.ErrNotCovered, ""},
		"another sigstore":  {provenance.Upload{Repo: "npm-internal", Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.0", Bundle: foreign}, sigstore.ErrUnverified, "not a sigstore signature over sha512:"},
		"tampered":          {provenance.Upload{Repo: "npm-internal", Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.0", Bundle: tamper(t, good, npmSubject(tarball))}, sigstore.ErrUnverified, ""},
		"key-signed":        {provenance.Upload{Repo: "npm-internal", Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.0", Bundle: keyed}, sigstore.ErrUnverified, "key-signed"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := u.Upload(ctx, tc.up)
			if !errors.Is(err, tc.want) || !strings.Contains(fmt.Sprint(err), tc.msg) {
				t.Errorf("err = %v, want %v with %q", err, tc.want, tc.msg)
			}
		})
	}
}

// A version holds at most meta.MaxAttestationsPerArtifact attestations.
func TestUploadTooMany(t *testing.T) {
	w := newWorld(t)
	w.publish(t, "npm-internal", "@acme/lib", hostedFile("@acme/lib/-/lib-1.0.0.tgz", tarball))
	for i := range meta.MaxAttestationsPerArtifact {
		w.put(t, npmLib, npmDigest(tarball), fmt.Appendf(nil, `{"n":%d}`, i))
	}
	u := &provenance.Uploader{Store: w.store, Blobs: w.blobs, Roots: w.roots()}
	_, err := u.Upload(t.Context(), provenance.Upload{Repo: "npm-internal", Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.0", Bundle: attest(t, release, npmSubject(tarball))})
	if !errors.Is(err, meta.ErrInvalid) {
		t.Errorf("err = %v, want ErrInvalid", err)
	}
}

// A version with more files than one listing page is searched to the end.
func TestUploadPages(t *testing.T) {
	w := newWorld(t)
	files := make([]meta.HostedFile, meta.DefaultArtifactLimit+1)
	for i := range files {
		files[i] = hostedFile(fmt.Sprintf("acme-lib/1.0.0/f%05d.whl", i), fmt.Appendf(nil, "file %d", i))
	}
	w.publish(t, "pypi-internal", "acme-lib", files...)
	u := &provenance.Uploader{Store: w.store, Blobs: w.blobs, Roots: w.roots()}
	last := fmt.Appendf(nil, "file %d", meta.DefaultArtifactLimit)
	res, err := u.Upload(t.Context(), provenance.Upload{Repo: "pypi-internal", Ecosystem: "pypi", Name: "acme-lib", Version: "1.0.0",
		Bundle: attest(t, release, fakesigstore.SHA256Subject("last", last))})
	if err != nil || len(res.Attestations) != 1 || res.Attestations[0].ArtifactDigest != pypiDigest(last) {
		t.Errorf("result %+v, %v", res, err)
	}
}

// Store and blob failures are returned as they are.
func TestUploadFailures(t *testing.T) {
	w := newWorld(t)
	w.publish(t, "npm-internal", "@acme/lib", hostedFile("@acme/lib/-/lib-1.0.0.tgz", tarball))
	up := provenance.Upload{Repo: "npm-internal", Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.0", Bundle: attest(t, release, npmSubject(tarball))}
	for name, tc := range map[string]struct {
		store provenance.UploadStore
		blobs blob.Store
		want  string
	}{
		"list files":        {failingUpload{UploadStore: w.store, fail: "files"}, w.blobs, "files of npm:@acme/lib@1.0.0"},
		"list attestations": {failingUpload{UploadStore: w.store, fail: "list"}, w.blobs, "attestations of npm:@acme/lib@1.0.0"},
		"put attestation":   {failingUpload{UploadStore: w.store, fail: "put"}, w.blobs, "put failed"},
		"blob":              {w.store, failingPut{w.blobs}, "store bundle"},
	} {
		t.Run(name, func(t *testing.T) {
			u := &provenance.Uploader{Store: tc.store, Blobs: tc.blobs, Roots: w.roots()}
			if _, err := u.Upload(t.Context(), up); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

type failingUpload struct {
	provenance.UploadStore
	fail string
}

func (f failingUpload) ListHostedFiles(ctx context.Context, ff meta.HostedFileFilter) ([]meta.HostedFile, error) {
	if f.fail == "files" {
		return nil, errors.New("files failed")
	}
	return f.UploadStore.ListHostedFiles(ctx, ff)
}

func (f failingUpload) ListAttestations(ctx context.Context, c coord.Coordinates) ([]meta.Attestation, error) {
	if f.fail == "list" {
		return nil, errors.New("list failed")
	}
	return f.UploadStore.ListAttestations(ctx, c)
}

func (f failingUpload) PutAttestation(ctx context.Context, a meta.Attestation) (meta.Attestation, error) {
	if f.fail == "put" {
		return meta.Attestation{}, errors.New("put failed")
	}
	return f.UploadStore.PutAttestation(ctx, a)
}

type failingPut struct{ blob.Store }

func (failingPut) Put(context.Context, io.Reader, blob.Digest) (blob.Info, error) {
	return blob.Info{}, errors.New("disk full")
}

// An upload whose bundle GC is deleting (A decided on the digest, and the
// upload holds no live pin of it: the Put's pin was lost) is refused by
// the blob guard with meta.ErrBlobUnpinned, which the server answers with
// 503 and Retry-After, and stores nothing. Once the delete is done, the
// retry's Put takes a forcing pin and the upload succeeds.
func TestUploadDuringGCDelete(t *testing.T) {
	ctx := t.Context()
	w := newWorld(t)
	w.publish(t, "staging-npm", "@acme/lib", hostedFile("@acme/lib/-/lib-1.0.0.tgz", tarball))
	bundle := attest(t, release, npmSubject(tarball))
	d := blob.Digest(sha256.Sum256(bundle))
	if n, err := w.store.MarkBlobs(ctx, []meta.GCMark{{Digest: d, Size: int64(len(bundle)), MTime: time.Now().Add(-time.Hour)}}); err != nil || n != 1 {
		t.Fatalf("mark = %d, %v", n, err)
	}
	run, err := w.store.StartGCRun(ctx, meta.GCRun{Mode: meta.GCModeDelete, Trigger: "test", Principal: "t"})
	if err != nil {
		t.Fatal(err)
	}
	e, err := w.store.ExplainBlob(ctx, d)
	if err != nil || e.Candidate == nil {
		t.Fatalf("explain = %+v, %v", e, err)
	}
	dec, err := w.store.DecideBlobDelete(ctx, *e.Candidate, run, 0, time.Hour)
	if err != nil || !dec.Proceed {
		t.Fatalf("A = %+v, %v", dec, err)
	}
	unpinned, err := blob.NewFS(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	up := provenance.Upload{Repo: "staging-npm", Ecosystem: "npm", Name: "@acme/lib", Version: "1.0.0", Bundle: bundle}
	u := &provenance.Uploader{Store: w.store, Blobs: unpinned, Roots: w.roots()}
	if _, err := u.Upload(ctx, up); !errors.Is(err, meta.ErrBlobUnpinned) {
		t.Fatalf("upload during the delete: %v, want meta.ErrBlobUnpinned", err)
	}
	if got, err := w.store.ListAttestations(ctx, npmLib); err != nil || len(got) != 0 {
		t.Fatalf("attestations after the refusal = %+v, %v", got, err)
	}
	if err := w.store.FinishBlobDelete(ctx, run, d, dec.Deadline); err != nil {
		t.Fatal(err)
	}
	u = &provenance.Uploader{Store: w.store, Blobs: w.blobs, Roots: w.roots()}
	if res, err := u.Upload(ctx, up); err != nil || !res.Created {
		t.Fatalf("retry after the delete = %+v, %v", res, err)
	}
}

// fakeSBOMs records the statements given to it, as "<coordinates>
// <artifact> <predicate type> <actor>".
type fakeSBOMs struct{ got []string }

func (f *fakeSBOMs) AttachStatement(_ context.Context, c coord.Coordinates, artifact blob.Digest, st *sigstore.Statement, actor string) {
	f.got = append(f.got, strings.Join([]string{c.String(), artifact.String(), st.PredicateType, actor}, " "))
}

// Every stored attestation with a statement is offered to the SBOM index
// for the sha256 of the file it covers, whatever digest it signs; a bare
// signature, and one whose file's sha256 is unknown, is not (#362).
func TestStatementsReachSBOMs(t *testing.T) {
	ctx := t.Context()
	w := newWorld(t)
	sdist := []byte("the sdist bytes")
	w.publish(t, "npm-internal", "@acme/lib", hostedFile("@acme/lib/-/lib-1.0.0.tgz", tarball))
	w.publish(t, "pypi-internal", "acme-lib", hostedFile("acme-lib/1.0.0/acme_lib-1.0.0-py3-none-any.whl", wheel),
		hostedFile("acme-lib/1.0.0/acme_lib-1.0.0.tar.gz", sdist))
	fs, _ := testSigstore(t)
	sig, err := fs.SignBlob(release, wheel, fakesigstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	npmBundle, pypiBundle := attest(t, release, npmSubject(tarball)), attest(t, release, fakesigstore.SHA256Subject("w", wheel), fakesigstore.SHA256Subject("s", sdist))
	got := &fakeSBOMs{}
	u := &provenance.Uploader{Store: w.store, Blobs: w.blobs, Roots: w.roots(), SBOMs: got}
	rec := w.recorder()
	rec.SBOMs = got
	save := func(c coord.Coordinates, bundle []byte, digest, source string, artifact blob.Digest) error {
		chk, err := rec.Check(bundle, digest)
		if err != nil {
			return err
		}
		chk.Artifact = artifact
		_, err = rec.Save(ctx, c, chk, source)
		return err
	}
	upload := func(repo, ecosystem, name string, bundle []byte) error {
		_, err := u.Upload(ctx, provenance.Upload{Repo: repo, Ecosystem: ecosystem, Name: name, Version: "1.0.0", Bundle: bundle})
		return err
	}
	const slsa = " " + provenance.PredicateSLSAProvenanceV1 + " "
	pypi := provenance.ReleaseCoordinates(pypiLib).String()
	for name, tt := range map[string]struct {
		do   func() error
		want []string
	}{
		"npm upload": {func() error { return upload("npm-internal", "npm", "@acme/lib", npmBundle) }, []string{npmLib.String() + " " + pypiDigest(tarball) + slsa + "anonymous"}},
		"pypi upload of two files": {func() error { return upload("pypi-internal", "pypi", "acme-lib", pypiBundle) },
			[]string{pypi + " " + pypiDigest(wheel) + slsa + "anonymous", pypi + " " + pypiDigest(sdist) + slsa + "anonymous"}},
		"bare signature upload": {func() error { return upload("pypi-internal", "pypi", "acme-lib", sig) }, nil},
		"npm publish": {func() error {
			return save(npmLib, npmBundle, npmDigest(tarball), provenance.SourcePublish, blob.Sum(tarball))
		}, []string{npmLib.String() + " " + pypiDigest(tarball) + slsa + "anonymous"}},
		"npm upstream, sha256 unknown": {func() error {
			return save(npmLib, npmBundle, npmDigest(tarball), provenance.SourceUpstream, blob.Digest{})
		}, nil},
		"pypi upstream": {func() error {
			return save(pypiLib, pypiBundle, pypiDigest(wheel), provenance.SourceUpstream, blob.Digest{})
		}, []string{pypiLib.String() + " " + pypiDigest(wheel) + slsa + "upstream"}},
		"bare signature": {func() error {
			return save(pypiLib, sig, pypiDigest(wheel), provenance.SourcePyPIUpload, blob.Digest{})
		}, nil},
	} {
		got.got = nil
		if err := tt.do(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !slices.Equal(got.got, tt.want) {
			t.Errorf("%s: offered %q, want %q", name, got.got, tt.want)
		}
	}
}
