// Package builds keeps the records that name hosted artifacts by their
// digests: builds and releases (ADR 0127; see Releases).
//
// It records which hosted artifacts one CI run published, and
// answers what a build produced, which build a version came from and what
// changed between two builds; it promotes a build's versions in one call
// (ADR 0112).
//
// A record is written once and never changed. It pins every artifact by the
// digests stored at that moment and outlives what it names: a read says what
// has changed or is gone since.
//
// Who may publish every artifact of a build may record it, under a name
// that is new or whose first artifact they may publish: a build name belongs
// to a package, not to a token, which may be replaced. Who may read an
// artifact sees it in its builds. Of the others a reader learns how many
// there are, and a build of which they may read nothing is not found.
package builds

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format/nuget"
	"github.com/stowhouse/stowhouse/internal/format/oci"
	"github.com/stowhouse/stowhouse/internal/latest"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/promote"
	"github.com/stowhouse/stowhouse/internal/provenance"
)

// Bounds on what a request sends and is answered.
const (
	MaxDocumentBytes  = 2 << 20
	MaxNameBytes      = 128
	MaxNumberBytes    = 64
	maxURLBytes       = 2048
	maxRevisionBytes  = 256
	maxArtifactBytes  = 1024 // Of a package name, version or path each.
	DefaultListLimit  = 20
	MaxListLimit      = 50
	maxListPages      = 10
	maxClaimAttempts  = 3
	maxPromotionBytes = 64 << 10
)

// Errors of the Service, besides those of package promote from Promote.
var (
	// ErrInvalid is wrapped by the error for a request that cannot be
	// carried out as made.
	ErrInvalid = errors.New("builds: invalid request")
	// ErrNotFound is wrapped by the error for a build, repository or
	// artifact that is not there, or that the caller may not know of.
	ErrNotFound = errors.New("builds: not found")
	// ErrForbidden is wrapped by the error for a caller without the right.
	ErrForbidden = errors.New("builds: forbidden")
	// ErrConflict is wrapped by the error for a build recorded already with
	// other contents, and an artifact with other bytes than named.
	ErrConflict = errors.New("builds: conflict")
)

func fail(kind error, format string, args ...any) error {
	return fmt.Errorf("%w: %s", kind, fmt.Sprintf(format, args...))
}

// Store is what the Service reads and writes.
type Store interface {
	meta.Builds
	latest.FileLister
	GetOCITag(ctx context.Context, repo, name, tag string) (blob.Digest, error)
}

// Options configure a Service.
type Options struct {
	Store Store
	// Repository returns the configuration of the repository served under
	// a name, or false.
	Repository func(name string) (config.Repository, bool)
	Promote    *promote.Service
	Audit      *audit.Recorder
	// Logger receives audit write failures. Nil discards.
	Logger *slog.Logger
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

// Service records and reads builds. It is safe for concurrent use.
type Service struct{ o Options }

// New returns a Service.
func New(o Options) *Service {
	if o.Store == nil || o.Repository == nil || o.Promote == nil || o.Audit == nil {
		panic("builds: New needs a store, repositories, promotion and an audit recorder")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Service{o: o}
}

// Caller is who asks, as for a promotion.
type Caller = promote.Caller

func may(c Caller, repo string, action auth.Action, name string) bool {
	return c.Authorize == nil || c.Authorize(repo, action, name) == nil
}

// Document is what a CI job sends to record a build.
type Document struct {
	StartedAt *time.Time `json:"started_at"`
	// FinishedAt is when the run ended.
	FinishedAt *time.Time         `json:"finished_at"`
	URL        string             `json:"url"`
	Revision   string             `json:"revision"`
	Artifacts  []RecordedArtifact `json:"artifacts"`
	// VCS is where the source is; Revision is its commit.
	VCS *DocumentVCS `json:"vcs"`
	// Agent is the CI system that ran the build.
	Agent *DocumentAgent `json:"agent"`
	// Environment are the variables the job chose to record, by name. One
	// whose name or value looks like a secret's is stored redacted.
	Environment map[string]string `json:"environment"`
	Issues      []DocumentIssue   `json:"issues"`
	// Dependencies are what the build used, as the job says: they are not
	// checked against what is stored.
	Dependencies []DocumentDependency `json:"dependencies"`
}

// RecordedArtifact is an artifact of a build's document, with the module
// of the build that made it, if the job says.
type RecordedArtifact struct {
	DocumentArtifact
	Module string `json:"module"`
}

// DocumentVCS names the source of a build.
type DocumentVCS struct {
	URL    string `json:"url"`
	Branch string `json:"branch"`
}

// DocumentAgent names a CI system.
type DocumentAgent struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// DocumentIssue is a ticket a build resolves, or a page about it.
type DocumentIssue struct {
	Key     string `json:"key"`
	URL     string `json:"url"`
	Summary string `json:"summary"`
}

// DocumentDependency is one thing a build used.
type DocumentDependency struct {
	Module     string `json:"module"`
	Repository string `json:"repository"`
	Package    string `json:"package"`
	Version    string `json:"version"`
	SHA256     string `json:"sha256"`
	Scope      string `json:"scope"`
}

// details returns what d says of the build beyond its artifacts.
func (d Document) details() (meta.BuildDetails, error) {
	var out meta.BuildDetails
	if d.FinishedAt != nil {
		out.FinishedAt = d.FinishedAt.UTC().Truncate(time.Microsecond)
	}
	if d.VCS != nil {
		// A URL of the source may carry a token: none is stored.
		if u, err := url.Parse(d.VCS.URL); d.VCS.URL != "" && (err != nil || u.User != nil) {
			return out, fail(ErrInvalid, "vcs.url must be a URL without a user name or password")
		}
		out.VCSURL, out.Branch = d.VCS.URL, d.VCS.Branch
	}
	if d.Agent != nil {
		out.AgentName, out.AgentVersion = d.Agent.Name, d.Agent.Version
	}
	if len(d.Environment) > meta.MaxBuildEnvironment {
		return out, fail(ErrInvalid, "at most %d environment variables are taken", meta.MaxBuildEnvironment)
	}
	for k, v := range d.Environment {
		if out.Environment == nil {
			out.Environment = map[string]string{}
		}
		if meta.SecretEnvironment(k, v) {
			v = meta.RedactedEnvironmentValue
		}
		out.Environment[k] = v
	}
	for i, issue := range d.Issues {
		if err := checkURL(issue.URL); err != nil {
			return out, inItem("issues", i, err)
		}
		out.Issues = append(out.Issues, meta.BuildIssue{Key: issue.Key, URL: issue.URL, Summary: issue.Summary})
	}
	if len(d.Dependencies) > meta.MaxBuildDependencies {
		return out, fail(ErrInvalid, "at most %d dependencies are taken", meta.MaxBuildDependencies)
	}
	for i, dep := range d.Dependencies {
		md := meta.BuildDependency{Module: dep.Module, Repo: dep.Repository, Name: dep.Package, Version: dep.Version, Scope: dep.Scope}
		if dep.SHA256 != "" {
			digest, err := blob.ParseHex(dep.SHA256)
			if err != nil {
				return out, inItem("dependencies", i, fail(ErrInvalid, "sha256 must have 64 lowercase hex digits"))
			}
			md.Digest = digest
		}
		out.Dependencies = append(out.Dependencies, md)
	}
	return out, nil
}

// DocumentArtifact names a stored artifact: a package's version (of an image
// its tag or digest), or the path of a generic repository's file, with the
// SHA-256 it must have, if given.
type DocumentArtifact struct {
	Repository string `json:"repository"`
	Package    string `json:"package"`
	Version    string `json:"version"`
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
}

// decode reads one JSON object with only the fields of v, and nothing after
// it.
func decode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fail(ErrInvalid, "the body: %v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fail(ErrInvalid, "the body has data after the object")
	}
	return nil
}

var (
	nameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)
	numberRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
)

func checkID(name, number string) error {
	if len(name) > MaxNameBytes || !nameRE.MatchString(name) {
		return fail(ErrInvalid, `the build name must have 1 to %d letters, digits, ".", "_" and "-", in parts divided by "/" that begin with a letter or digit`, MaxNameBytes)
	}
	if len(number) > MaxNumberBytes || !numberRE.MatchString(number) {
		return fail(ErrInvalid, `the build number must have 1 to %d letters, digits, ".", "_", "+" and "-", and begin with a letter or digit`, MaxNumberBytes)
	}
	return nil
}

// printable reports whether s is at most limit bytes of text without control
// or invisible characters.
func printable(s string, limit int) bool {
	return len(s) <= limit && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// checkURL takes an http or https URL, which pages link to. One with a
// password would show it to every reader.
func checkURL(s string) error {
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || !printable(s, maxURLBytes) || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fail(ErrInvalid, "url must be an http or https URL of at most %d bytes, without a user name or password", maxURLBytes)
	}
	return nil
}

// Record stores the build name number as d describes it. created is false
// for one that was recorded already with the same contents, which is
// returned as it is.
func (s *Service) Record(ctx context.Context, c Caller, name, number string, d Document) (v View, created bool, err error) {
	if err := checkID(name, number); err != nil {
		return View{}, false, err
	}
	if err := checkURL(d.URL); err != nil {
		return View{}, false, err
	}
	if !printable(d.Revision, maxRevisionBytes) {
		return View{}, false, fail(ErrInvalid, "revision must have at most %d bytes of printable text", maxRevisionBytes)
	}
	if n := len(d.Artifacts); n == 0 || n > meta.MaxBuildArtifacts {
		return View{}, false, fail(ErrInvalid, "the build has %d artifacts, and 1 to %d are taken", n, meta.MaxBuildArtifacts)
	}
	b := meta.Build{Name: name, Number: number, URL: d.URL, Revision: d.Revision, CreatedAt: s.o.Now(), CreatedBy: c.Principal}
	if d.StartedAt != nil {
		b.StartedAt = d.StartedAt.UTC().Truncate(time.Microsecond)
	}
	if b.BuildDetails, err = d.details(); err != nil {
		return View{}, false, err
	}
	named := make([]DocumentArtifact, len(d.Artifacts))
	for i, a := range d.Artifacts {
		named[i] = a.DocumentArtifact
	}
	if b.Artifacts, err = s.artifacts(ctx, c, "artifacts", named); err != nil {
		return View{}, false, err
	}
	for i := range b.Artifacts {
		b.Artifacts[i].Module = d.Artifacts[i].Module
	}
	// As the store keeps it, so that the same document reads as the same
	// build when it is sent again.
	asked, err := b.Normalize()
	if err != nil {
		return View{}, false, fail(ErrInvalid, "%s", strings.TrimPrefix(err.Error(), meta.ErrInvalid.Error()+": "))
	}
	first := meta.BuildClaim{Repo: b.Artifacts[0].Repo, Package: b.Artifacts[0].Name}
	var stored meta.Build
	for range maxClaimAttempts {
		var claim meta.BuildClaim
		claim, err = s.o.Store.BuildNameClaim(ctx, name)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			claim = first
		case err != nil:
			return View{}, false, err
		case !may(c, claim.Repo, auth.ActionWrite, claim.Package):
			return View{}, false, fail(ErrForbidden, "the build name %s belongs to a package you may not publish; use another name", name)
		}
		stored, created, err = s.o.Store.PutBuild(ctx, b, claim)
		if !errors.Is(err, meta.ErrBuildClaimed) {
			break // Else someone took the name meanwhile, or gave it up.
		}
	}
	var ae *meta.BuildArtifactError
	switch {
	case errors.As(err, &ae) && errors.Is(err, meta.ErrNotFound):
		return View{}, false, inArtifact(ae.Index, fail(ErrNotFound, "the repository does not hold it"))
	case errors.As(err, &ae) && errors.Is(err, meta.ErrConflict):
		return View{}, false, inArtifact(ae.Index, fail(ErrConflict, "the repository holds other bytes than the sha256 names, or it changed just now"))
	case errors.Is(err, meta.ErrInvalid):
		return View{}, false, fail(ErrInvalid, "%s", strings.TrimPrefix(err.Error(), meta.ErrInvalid.Error()+": "))
	case errors.Is(err, meta.ErrBuildClaimed):
		return View{}, false, fail(ErrConflict, "the build name %s is being recorded by another request; retry", name)
	case err != nil:
		return View{}, false, err
	}
	if !created && !sameBuild(asked, stored) {
		return View{}, false, fail(ErrConflict, "build %s %s is recorded already, with other contents; a record does not change", name, number)
	}
	if created {
		s.audited(ctx, c, stored, meta.ActionBuildRecord, "recorded in")
	}
	v, _ = view(c, stored)
	return v, created, nil
}

func inArtifact(i int, err error) error { return inItem("artifacts", i, err) }

func inItem(list string, i int, err error) error {
	for _, kind := range []error{ErrInvalid, ErrNotFound, ErrForbidden, ErrConflict} {
		if errors.Is(err, kind) {
			return fail(kind, "%s[%d]: %s", list, i, strings.TrimPrefix(err.Error(), kind.Error()+": "))
		}
	}
	return err
}

// artifacts returns what ds, the field list of a document, name.
func (s *Service) artifacts(ctx context.Context, c Caller, list string, ds []DocumentArtifact) ([]meta.BuildArtifact, error) {
	var out []meta.BuildArtifact
	for i, d := range ds {
		a, err := s.artifact(ctx, c, d)
		if err != nil {
			return nil, inItem(list, i, err)
		}
		if slices.ContainsFunc(out, func(o meta.BuildArtifact) bool { return o.Compare(a) == 0 }) {
			return nil, inItem(list, i, fail(ErrInvalid, "it is listed twice"))
		}
		out = append(out, a)
	}
	return out, nil
}

// artifact returns the artifact d names as the store keys it, once c may
// publish it. Of a repository c may not publish to, it does not say whether
// there is one.
func (s *Service) artifact(ctx context.Context, c Caller, d DocumentArtifact) (meta.BuildArtifact, error) {
	a := meta.BuildArtifact{Repo: d.Repository}
	if d.Repository == "" || (d.Path != "") == (d.Package != "" || d.Version != "") || d.Path == "" && (d.Package == "" || d.Version == "") {
		return a, fail(ErrInvalid, "name a repository and either package and version or, in a generic repository, path")
	}
	for _, v := range []string{d.Repository, d.Package, d.Version, d.Path} {
		if len(v) > maxArtifactBytes || !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
			return a, fail(ErrInvalid, "a name, version or path must have at most %d bytes of UTF-8 text", maxArtifactBytes)
		}
	}
	repo, name, err := s.unit(ctx, c, auth.ActionWrite, d.Repository, d.Package+d.Path)
	if err != nil {
		return a, err
	}
	a.Ecosystem, a.Name = repo.Format, name
	switch {
	case repo.Format == config.FormatGeneric && d.Path == "":
		return a, fail(ErrInvalid, "the files of a generic repository have no version: name the path")
	case repo.Format != config.FormatGeneric && d.Path != "":
		return a, fail(ErrInvalid, "only a generic repository's files are named by path: name the package and the version")
	case d.SHA256 != "" && d.Path == "":
		return a, fail(ErrInvalid, "sha256 is that of a path; the answer lists the digests of a version")
	case d.SHA256 != "":
		digest, err := blob.ParseHex(d.SHA256)
		if err != nil {
			return a, fail(ErrInvalid, "sha256 must have 64 lowercase hex digits")
		}
		a.Files = []meta.PromotedFile{{Path: name, Digest: digest}}
	case repo.Format == config.FormatOCI:
		if a.Version, a.Tag, err = imageRef(name, d.Version); err != nil {
			return a, err
		}
	case d.Path == "":
		a.Version = versionKey(repo.Format, name, d.Version)
	}
	return a, nil
}

// unit returns the hosted repository repo and the name the package or path
// asked for is stored under, once c may do action to it.
func (s *Service) unit(ctx context.Context, c Caller, action auth.Action, repoName, asked string) (config.Repository, string, error) {
	refused := fail(ErrForbidden, "you may not %s it, or there is no such repository", map[auth.Action]string{auth.ActionRead: "read", auth.ActionWrite: "publish"}[action])
	repo, ok := s.o.Repository(repoName)
	if !ok || repo.Type != config.TypeHosted {
		if !may(c, repoName, action, asked) {
			return repo, "", refused
		}
		return repo, "", fail(ErrNotFound, "there is no hosted repository %s", repoName)
	}
	name, err := latest.StoredName(ctx, s.o.Store, repo, asked, func(name string) error {
		if !may(c, repo.Name, action, name) {
			return refused
		}
		return nil
	})
	if errors.Is(err, latest.ErrNotFound) {
		err = fail(ErrNotFound, "the repository does not hold it")
	}
	return repo, name, err
}

// versionKey is version as a hosted repository of format keys it.
func versionKey(format, name, version string) string {
	switch format {
	case config.FormatRPM:
		return strings.TrimPrefix(version, "0:")
	case config.FormatNuGet:
		return nuget.NormalizeVersion(version) // "1.0" is "1.0.0".
	}
	return provenance.ReleaseCoordinates(coord.Coordinates{Ecosystem: format, Name: name, Version: version}).Version
}

// imageRef parts ref, a tag or a manifest digest of image name.
func imageRef(name, ref string) (version, tag string, err error) {
	if !oci.ValidName(name) {
		return "", "", fail(ErrInvalid, "it is not an image name")
	}
	if strings.Contains(ref, ":") {
		d, err := oci.ParseDigest(ref)
		if err != nil {
			return "", "", fail(ErrInvalid, "the version of an image is a tag or a sha256 manifest digest")
		}
		return meta.OCIDigestVersion(d), "", nil
	}
	if !oci.ValidTag(ref) || meta.IsFallbackTag(ref) {
		return "", "", fail(ErrInvalid, "the version of an image is a tag or a sha256 manifest digest; a signature goes with its image")
	}
	return "", ref, nil
}

// sameBuild reports whether asked, a build to record, says what stored does.
func sameBuild(asked, stored meta.Build) bool {
	return asked.StartedAt.Equal(stored.StartedAt) && asked.URL == stored.URL && asked.Revision == stored.Revision && sameArtifacts(asked.Artifacts, stored.Artifacts) &&
		sameDetails(asked.BuildDetails, stored.BuildDetails)
}

// sameDetails reports whether two builds, as stores keep them, say the same
// beyond their artifacts.
func sameDetails(a, b meta.BuildDetails) bool {
	return a.FinishedAt.Equal(b.FinishedAt) && a.VCSURL == b.VCSURL && a.Branch == b.Branch && a.AgentName == b.AgentName && a.AgentVersion == b.AgentVersion &&
		maps.Equal(a.Environment, b.Environment) && slices.Equal(a.Issues, b.Issues) && slices.Equal(a.Dependencies, b.Dependencies)
}

// sameArtifacts reports whether asked, artifacts to record, name what stored
// are.
func sameArtifacts(asked, stored []meta.BuildArtifact) bool {
	if len(asked) != len(stored) {
		return false
	}
	byRef := func(a, b meta.BuildArtifact) int {
		if a.Tag != "" && b.Tag != "" {
			a.Version, b.Version = "", "" // Asked for by the tag alone.
		}
		return a.Compare(b)
	}
	// Two sets without repeats, of one size.
	for _, a := range asked {
		i := slices.IndexFunc(stored, func(b meta.BuildArtifact) bool { return a.Tag == b.Tag && byRef(a, b) == 0 })
		if i < 0 || a.Module != stored[i].Module || len(a.Files) > 0 && a.Files[0].Digest != stored[i].Files[0].Digest {
			return false
		}
	}
	return true
}

// audited records action for every artifact of b, in its repository.
func (s *Service) audited(ctx context.Context, c Caller, b meta.Build, action, verb string) {
	ctx = audit.WithOwner(ctx, c.Principal, c.OwnerUserID)
	for _, a := range b.Artifacts {
		co := coord.Coordinates{Ecosystem: a.Ecosystem, Name: a.Name, Version: a.Version}
		if err := s.o.Audit.Activity(ctx, audit.Request{Repo: a.Repo, ClientIP: c.ClientIP, Principal: c.Principal},
			audit.Activity{Action: action, Coordinates: co, Reason: verb + " build " + b.Name + " " + b.Number}); err != nil {
			s.o.Logger.LogAttrs(ctx, slog.LevelError, "builds: audit", slog.String("repo", a.Repo), slog.String("coords", co.String()), slog.String("error", err.Error()))
		}
	}
}

// View is a build as one caller sees it.
type View struct {
	meta.Build
	// Hidden is how many artifacts the caller may not read. They are not in
	// Artifacts, and CreatedBy is "" when there are any; Environment is
	// empty then as well: what a job recorded of itself is for those who
	// may read all it made.
	Hidden int
	// HiddenDependencies is how many dependencies name a repository the
	// caller may not read. They are not in Dependencies.
	HiddenDependencies int
}

// view returns b as c sees it; false when c may read none of it.
func view(c Caller, b meta.Build) (View, bool) {
	all := len(b.Artifacts)
	kept := readable(c, b.Artifacts)
	b.Artifacts = kept
	v := View{Build: b, Hidden: all - len(kept)}
	if v.Hidden > 0 {
		v.CreatedBy, v.Environment = "", nil
	}
	deps := make([]meta.BuildDependency, 0, len(b.Dependencies))
	for _, d := range b.Dependencies {
		if d.Repo != "" && !may(c, d.Repo, auth.ActionRead, d.Name) {
			v.HiddenDependencies++
			continue
		}
		deps = append(deps, d)
	}
	v.Dependencies = deps
	return v, len(kept) > 0
}

// readable returns those of as that c may read.
func readable(c Caller, as []meta.BuildArtifact) []meta.BuildArtifact {
	out := make([]meta.BuildArtifact, 0, len(as))
	for _, a := range as {
		if may(c, a.Repo, auth.ActionRead, a.Name) {
			out = append(out, a)
		}
	}
	return out
}

func noBuild(name, number string) error {
	return fail(ErrNotFound, "there is no build %s %s that you may read", name, number)
}

// Get returns a build with the state of every artifact.
func (s *Service) Get(ctx context.Context, c Caller, name, number string) (View, error) {
	if err := checkID(name, number); err != nil {
		return View{}, err
	}
	b, err := s.o.Store.GetBuild(ctx, name, number)
	if err != nil && !errors.Is(err, meta.ErrNotFound) {
		return View{}, err
	}
	v, ok := view(c, b)
	if err != nil || !ok {
		return View{}, noBuild(name, number)
	}
	return v, nil
}

// ListFilter selects builds: by Name, or those an artifact came from, given
// as in a Document.
type ListFilter struct {
	Name     string
	Artifact *DocumentArtifact
	Before   int64
	Limit    int
}

// List returns the builds f selects, the latest recorded first, without files
// and states. next is the cursor (Before) of the next page, or 0: a page may
// hold fewer than asked for, even none, and have a next one, when the caller
// may read few builds.
func (s *Service) List(ctx context.Context, c Caller, f ListFilter) (out []View, next int64, err error) {
	if f.Limit <= 0 {
		f.Limit = DefaultListLimit
	}
	mf := meta.BuildFilter{Name: f.Name, BeforeID: f.Before, Readable: c.Readable, Limit: min(f.Limit, MaxListLimit)}
	out = []View{}
	if f.Artifact != nil {
		if mf.Unit, err = s.stored(ctx, c, *f.Artifact); err != nil || mf.Unit == nil {
			return out, 0, err
		}
	}
	for range maxListPages {
		page, err := s.o.Store.ListBuilds(ctx, mf)
		if err != nil {
			return nil, 0, err
		}
		for i, b := range page {
			// Not a build c may see for another artifact: that it has this
			// one too would tell what a repository c may not read holds.
			if mf.Unit != nil && !slices.ContainsFunc(b.Matched, func(repo string) bool { return may(c, repo, auth.ActionRead, mf.Unit.Name) }) {
				continue
			}
			v, ok := view(c, b)
			if !ok {
				continue
			}
			if out = append(out, v); len(out) == mf.Limit {
				if i == len(page)-1 && len(page) < mf.Limit {
					return out, 0, nil
				}
				return out, b.ID, nil
			}
		}
		if len(page) < mf.Limit {
			return out, 0, nil
		}
		mf.BeforeID = page[len(page)-1].ID
	}
	return out, mf.BeforeID, nil
}

// stored returns the artifact d names with the files its repository holds
// for it now, once c may read it; nil for a tag that is not there. A version
// that was deleted has no files and is found by its name.
func (s *Service) stored(ctx context.Context, c Caller, d DocumentArtifact) (*meta.BuildUnit, error) {
	if d.Repository == "" || (d.Path != "") == (d.Package != "" || d.Version != "") || d.Path == "" && (d.Package == "" || d.Version == "") {
		return nil, fail(ErrInvalid, "name a repository and either package and version or, in a generic repository, path")
	}
	repo, name, err := s.unit(ctx, c, auth.ActionRead, d.Repository, d.Package+d.Path)
	if err != nil {
		return nil, err
	}
	u := &meta.BuildUnit{Repo: repo.Name, Ecosystem: repo.Format, Name: name}
	switch {
	case (repo.Format == config.FormatGeneric) != (d.Path != ""):
		return nil, fail(ErrInvalid, "a generic repository's file is named by path, anything else by package and version")
	case repo.Format == config.FormatOCI:
		version, tag, err := imageRef(name, d.Version)
		if err != nil {
			return nil, err
		}
		if tag != "" {
			digest, err := s.o.Store.GetOCITag(ctx, repo.Name, name, tag)
			switch {
			case errors.Is(err, meta.ErrNotFound):
				return nil, nil
			case err != nil:
				return nil, err
			}
			version = meta.OCIDigestVersion(digest)
		}
		u.Version = version
		return u, nil
	case d.Path == "":
		u.Version = versionKey(repo.Format, name, d.Version)
	}
	files, err := s.o.Store.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: repo.Name, Name: name, Version: u.Version, Limit: meta.MaxBuildFiles + 1})
	if err != nil {
		return nil, err
	}
	if len(files) <= meta.MaxBuildFiles { // No record has more.
		u.Files = meta.PromotedFiles(files)
	}
	return u, nil
}

// Delete removes the record of a build, not what it built, for a caller who
// may delete each of its artifacts: retention may be keeping them for the
// record.
func (s *Service) Delete(ctx context.Context, c Caller, name, number string) error {
	if err := checkID(name, number); err != nil {
		return err
	}
	b, err := s.o.Store.GetBuild(ctx, name, number)
	if errors.Is(err, meta.ErrNotFound) {
		return noBuild(name, number)
	}
	if err != nil {
		return err
	}
	for _, a := range b.Artifacts {
		if !may(c, a.Repo, auth.ActionDelete, a.Name) {
			if _, ok := view(c, b); !ok {
				return noBuild(name, number)
			}
			return fail(ErrForbidden, "deleting a build record takes the right to delete each of its artifacts")
		}
	}
	err = s.o.Store.DeleteBuild(ctx, name, number)
	if errors.Is(err, meta.ErrNotFound) {
		return noBuild(name, number)
	}
	if err != nil {
		return err
	}
	s.audited(ctx, c, b, meta.ActionBuildDelete, "deleted the record of")
	return nil
}

// Diff is what differs between two builds of a name, as one caller sees it.
type Diff struct {
	From, To View
	// Added are in To only and Removed in From only; Changed have one
	// version or content in each.
	Added, Removed []meta.BuildArtifact
	Changed        []Change
	Unchanged      int
	// The same for what the builds used, by module and name: a dependency
	// is changed when its version or content is another.
	DependenciesAdded, DependenciesRemoved []meta.BuildDependency
	DependenciesChanged                    []DependencyChange
	DependenciesUnchanged                  int
}

// DependencyChange is a dependency both builds used, in another version or
// with other content.
type DependencyChange struct{ From, To meta.BuildDependency }

// diffDependencies fills what differs between the dependencies of d's
// builds. One listed more than once under a module and name (two versions,
// two scopes) is paired only when all of it is the same.
func (d *Diff) diffDependencies() {
	type key struct{ module, name string }
	olds, news := map[key][]meta.BuildDependency{}, map[key][]meta.BuildDependency{}
	for _, x := range d.From.Dependencies {
		olds[key{x.Module, x.Name}] = append(olds[key{x.Module, x.Name}], x)
	}
	for _, y := range d.To.Dependencies {
		news[key{y.Module, y.Name}] = append(news[key{y.Module, y.Name}], y)
	}
	for _, x := range d.From.Dependencies {
		k := key{x.Module, x.Name}
		was, is := olds[k], news[k]
		switch {
		case slices.Contains(is, x):
			d.DependenciesUnchanged++
		case len(was) == 1 && len(is) == 1:
			d.DependenciesChanged = append(d.DependenciesChanged, DependencyChange{x, is[0]})
		default:
			d.DependenciesRemoved = append(d.DependenciesRemoved, x)
		}
	}
	for _, y := range d.To.Dependencies {
		k := key{y.Module, y.Name}
		if was, is := olds[k], news[k]; !slices.Contains(was, y) && (len(was) != 1 || len(is) != 1) {
			d.DependenciesAdded = append(d.DependenciesAdded, y)
		}
	}
}

// Change is a package or path that both builds have, with other content.
type Change struct{ From, To meta.BuildArtifact }

// Diff compares the builds from and to of name.
func (s *Service) Diff(ctx context.Context, c Caller, name, from, to string) (Diff, error) {
	a, err := s.Get(ctx, c, name, from)
	if err != nil {
		return Diff{}, err
	}
	b, err := s.Get(ctx, c, name, to)
	if err != nil {
		return Diff{}, err
	}
	d := Diff{From: a, To: b}
	d.diffDependencies()
	same := func(x, y meta.BuildArtifact) bool {
		return x.Repo == y.Repo && x.Name == y.Name && x.Version == y.Version && slices.Equal(x.Files, y.Files)
	}
	olds, news := slices.Clone(a.Artifacts), slices.Clone(b.Artifacts)
	olds = slices.DeleteFunc(olds, func(x meta.BuildArtifact) bool {
		i := slices.IndexFunc(news, func(y meta.BuildArtifact) bool { return same(x, y) })
		if i < 0 {
			return false
		}
		d.Unchanged++
		news = slices.Delete(news, i, i+1)
		return true
	})
	type unit struct{ repo, name string }
	count := map[unit][2]int{}
	for _, x := range olds {
		n := count[unit{x.Repo, x.Name}]
		n[0]++
		count[unit{x.Repo, x.Name}] = n
	}
	for _, y := range news {
		n := count[unit{y.Repo, y.Name}]
		n[1]++
		count[unit{y.Repo, y.Name}] = n
	}
	paired := func(x meta.BuildArtifact) bool { return count[unit{x.Repo, x.Name}] == [2]int{1, 1} }
	for _, x := range olds {
		if !paired(x) {
			d.Removed = append(d.Removed, x)
			continue
		}
		i := slices.IndexFunc(news, func(y meta.BuildArtifact) bool { return y.Repo == x.Repo && y.Name == x.Name })
		d.Changed = append(d.Changed, Change{x, news[i]})
	}
	for _, y := range news {
		if !paired(y) {
			d.Added = append(d.Added, y)
		}
	}
	return d, nil
}

// Promotion asks for a build's versions to be promoted.
type Promotion struct {
	// Promotions say where the versions of each repository go.
	Promotions []Route `json:"promotions"`
	// Skip are the build's repositories whose artifacts stay where they
	// are. A repository that is in neither is an error.
	Skip []string `json:"skip"`
}

// Route takes the versions a build has in From to To.
type Route struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Promoted is the outcome for one version, in the build's order.
type Promoted struct {
	promote.BuildItem
	promote.BuildOutcome
}

// Promote promotes the versions and generic files of a build as p says
// (promote.PromoteBuild). The error of a version that was refused is package
// promote's, and the outcomes then say what became of each; with any other
// error there are none.
func (s *Service) Promote(ctx context.Context, c Caller, name, number string, p Promotion) ([]Promoted, error) {
	b, err := s.Get(ctx, c, name, number)
	if err != nil {
		return nil, err
	}
	if b.Hidden > 0 {
		return nil, fail(ErrForbidden, "the build has artifacts you may not read, so you cannot promote it as a whole")
	}
	items, err := s.route(c, "build", b.Artifacts, p)
	if err != nil {
		return nil, err
	}
	outcomes, err := s.o.Promote.PromoteBuild(ctx, c, items)
	out := make([]Promoted, len(items))
	for i := range items {
		out[i] = Promoted{items[i], outcomes[i]}
	}
	return out, err
}

// route returns the promotions of the artifacts as of a build or a release
// (what), as p says.
func (s *Service) route(c Caller, what string, as []meta.BuildArtifact, p Promotion) ([]promote.BuildItem, error) {
	skip := ", or name it in skip"
	if what != "build" {
		skip = "" // A release is promoted whole.
	}
	routes := map[string]string{} // "" for a repository to skip.
	add := func(from, to string) error {
		if _, ok := routes[from]; ok {
			return fail(ErrInvalid, "repository %q is named twice", from)
		}
		if !slices.ContainsFunc(as, func(a meta.BuildArtifact) bool { return a.Repo == from }) {
			return fail(ErrInvalid, "the "+what+" has nothing in repository %q", from)
		}
		routes[from] = to
		return nil
	}
	for _, r := range p.Promotions {
		if r.From == "" || r.To == "" {
			return nil, fail(ErrInvalid, "each of promotions needs from and to")
		}
		if err := add(r.From, r.To); err != nil {
			return nil, err
		}
	}
	for _, repo := range p.Skip {
		if err := add(repo, ""); err != nil {
			return nil, err
		}
	}
	var items []promote.BuildItem
	for _, a := range as {
		to, ok := routes[a.Repo]
		switch {
		case !ok:
			return nil, fail(ErrInvalid, "the %s has artifacts in repository %s: say where they go in promotions%s", what, a.Repo, skip)
		case to == "":
			continue
		case a.Ecosystem == config.FormatGeneric && may(c, to, auth.ActionWrite, a.Name):
			// Known only to those who may write to it, as for any promotion.
			if t, ok := s.o.Repository(to); ok && t.Format != config.FormatGeneric {
				return nil, fail(ErrInvalid, "the files of generic repository %s go into another generic one, which %s is not: name one in promotions%s", a.Repo, to, skip)
			}
		}
		it := promote.BuildItem{Request: promote.Request{From: a.Repo, To: to, Package: a.Name, Version: a.Version}, Pin: promote.Pin{Files: a.Files},
			File: a.Ecosystem == config.FormatGeneric}
		if a.Ecosystem == config.FormatOCI {
			var err error
			if it.Pin.Digest, err = blob.ParseDigest(a.Version); err != nil {
				return nil, err
			}
			if a.Tag != "" {
				it.Request.Version = a.Tag
			}
		}
		items = append(items, it)
	}
	if len(items) == 0 {
		return nil, fail(ErrInvalid, "nothing to promote: promotions is empty")
	}
	return items, nil
}
