package promote

// Generic files have no version, so they are promoted by their path (ADR
// 0119): one file, or every file below a folder, to the same path of the
// target or to another one. Each file is a promotion of its own, by the
// steps of the package documentation with its target path as the
// coordinates, and in one transaction with its removal from the source for a
// move. A folder is checked whole before the first file is promoted.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/format/generic"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/policy"
)

// Bounds of one PromoteFiles call. Variables so that tests can shrink them.
var (
	// maxFiles is the most files one folder may have, as for its archive
	// and its deletion.
	maxFiles = 10_000
	// maxFilesScan is how many files the caller may not read are passed
	// over in search of one it may.
	maxFilesScan = 100_000
	// maxFilesTime is when a promotion stops between two files.
	maxFilesTime = 5 * time.Minute
	// maxFileFailures is how many files' failures the check reports before
	// it stops: each is audited.
	maxFileFailures = 100
)

const (
	filesPage = 1000
	// auditFlushEvery is how many files are promoted before their audit rows
	// are waited for: the recorder's queue is shared by every request and
	// drops what does not fit.
	auditFlushEvery = 500
	// fileTimeout bounds one file's promotion, which a client that goes away
	// does not cancel.
	fileTimeout = time.Minute
)

// ErrStopped is wrapped by the error of a folder's promotion that ran out of
// time, or whose client went away, between two files.
var ErrStopped = errors.New("promote: stopped")

// FilesRequest is a promotion of generic files.
type FilesRequest struct {
	// From and To name the source and target repositories.
	From string `json:"from"`
	To   string `json:"to"`
	// Path is a file or, with a '/' at its end, a folder: every file below
	// it.
	Path string `json:"path"`
	// ToPath is where it goes: the file's new path, or with a '/' at its end
	// the folder it goes into. A folder's files keep their paths below it,
	// and "/" is the repository's root. Empty is the same path as in From.
	ToPath string `json:"to_path,omitempty"`
	// Move removes each file from From once it is in To.
	Move bool `json:"move,omitempty"`
}

// FileOutcome is what became of one file of a FilesRequest.
type FileOutcome struct {
	Path, ToPath string
	// File is the source file as listed; zero for a single file that was
	// not found.
	File meta.HostedFile
	BuildOutcome
}

// fileRequest is one file's promotion.
type fileRequest struct {
	from, to     string
	path, toPath string
	move         bool
}

// resolve checks r (step 1) and returns it with ToPath filled in: a file
// path for a file, and for a folder a folder ending in '/', or "" for the
// root.
func (r FilesRequest) resolve() (FilesRequest, error) {
	var missing []string
	for _, f := range []struct{ name, v string }{{"from", r.From}, {"to", r.To}, {"path", r.Path}} {
		if strings.TrimSpace(f.v) == "" {
			missing = append(missing, f.name)
		}
	}
	folder := strings.HasSuffix(r.Path, "/")
	switch {
	case len(missing) > 0:
		return r, fmt.Errorf("%w: %s required", ErrInvalid, strings.Join(missing, ", "))
	case r.From == r.To:
		return r, fmt.Errorf("%w: from and to are the same repository", ErrInvalid)
	case r.Path == "/":
		// Most likely a script whose folder variable is empty.
		return r, fmt.Errorf("%w: the root of a repository is not promoted as a folder; name the folders in it", ErrInvalid)
	case r.ToPath == "":
		r.ToPath = r.Path
	case folder && !strings.HasSuffix(r.ToPath, "/"):
		return r, fmt.Errorf("%w: %s is a folder, so to_path must be one too: end it with '/'", ErrInvalid, r.Path)
	case !folder && strings.HasSuffix(r.ToPath, "/"):
		r.ToPath = strings.TrimPrefix(r.ToPath, "/") + r.Path[strings.LastIndexByte(r.Path, '/')+1:]
	case r.ToPath == "/":
		r.ToPath = ""
	}
	for _, f := range []struct{ name, v string }{{"path", r.Path}, {"to_path", r.ToPath}} {
		p := strings.TrimSuffix(f.v, "/")
		if folder && f.v == "" {
			continue
		}
		if err := checkFilePath(p); err != nil {
			return r, fmt.Errorf("%w: %s: %w", ErrInvalid, f.name, err)
		}
	}
	return r, nil
}

// checkFilePath refuses a path that a PUT would.
func checkFilePath(path string) error {
	_, err := generic.ReplayPath(path, "")
	return err
}

// PromoteFiles promotes the file or folder req names for c. The rights to
// every file and then the target's rules and what the target holds are
// checked first, and when one file does not pass nothing is promoted. Then
// each is promoted alone, checked again, in path order, until one fails.
// Those promoted by then stay. Repeating the call does the rest: a file the
// target holds with the same bytes is BuildUnchanged, or for a move removed
// from the source.
//
// A file added below a folder after it was listed is not promoted. The
// outcomes are nil when the request failed as a whole; else err is the first
// failure's error, or wraps ErrStopped.
func (s *Service) PromoteFiles(ctx context.Context, c Caller, req FilesRequest) ([]FileOutcome, error) {
	req, err := req.resolve()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeoutCause(ctx, maxFilesTime,
		fmt.Errorf("%w after %s, the longest one request may take", ErrStopped, maxFilesTime))
	defer cancel()
	out := []FileOutcome{{Path: req.Path, ToPath: req.ToPath}}
	if strings.HasSuffix(req.Path, "/") {
		files, err := s.folderFiles(ctx, c, req)
		if err != nil {
			if ctx.Err() != nil {
				err = stopped(ctx)
			}
			cs := coord.Coordinates{Ecosystem: config.FormatGeneric, Name: strings.TrimSuffix(req.ToPath, "/")}
			_, err = s.finish(audit.WithOwner(ctx, c.Principal, c.OwnerUserID), c, req.To, cs, Result{}, err)
			return nil, err
		}
		out = make([]FileOutcome, len(files))
		for i, f := range files {
			out[i] = FileOutcome{Path: f.Path, ToPath: req.ToPath + strings.TrimPrefix(f.Path, req.Path), File: f}
		}
	}
	units := make([]unit, len(out))
	for i := range out {
		units[i] = s.fileUnit(c, fileRequest{from: req.From, to: req.To, path: out[i].Path, toPath: out[i].ToPath, move: req.Move}, nil)
	}
	done, err := s.promoteUnits(ctx, units, maxFileFailures, stopped)
	for i := range out {
		out[i].BuildOutcome = done[i]
		if f := done[i].Result.source; !f.Digest.IsZero() {
			out[i].File = f
		}
	}
	return out, err
}

// stopped is the ErrStopped of a call whose ctx has ended, nil before.
func stopped(ctx context.Context) error {
	err := context.Cause(ctx)
	if err != nil && !errors.Is(err, ErrStopped) {
		err = fmt.Errorf("%w: %w", ErrStopped, err)
	}
	return err
}

// folderFiles returns the files below the folder req.Path of the source, in
// path order. A folder is taken whole or not at all, so one with a file the
// caller may not read beside one it may is refused, and one it sees nothing
// of is not found.
func (s *Service) folderFiles(ctx context.Context, c Caller, req FilesRequest) ([]meta.HostedFile, error) {
	if err := c.authorize(req.From, auth.ActionRead, ""); err != nil {
		return nil, err
	}
	// Only the source: nothing is said of the target before a right on it
	// was checked.
	src, ok := s.repos.Repository(req.From)
	if !ok {
		return nil, fmt.Errorf("%w: no repository %s", ErrNotFound, req.From)
	}
	if err := checkFileSource(req.From, src); err != nil {
		return nil, err
	}
	var out []meta.HostedFile
	var denied error
	after := ""
	for scanned := 0; scanned < maxFilesScan; scanned += filesPage {
		page, err := s.store.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: req.From, Prefix: req.Path, After: after, Limit: filesPage})
		if err != nil {
			return nil, fmt.Errorf("promote: files below %s in %s: %w", req.Path, req.From, err)
		}
		for _, f := range page {
			after = f.Path
			if err := c.authorize(req.From, auth.ActionRead, f.Path); err != nil {
				denied = err
			} else {
				out = append(out, f)
			}
			var de *auth.DeniedError
			switch {
			case len(out) > maxFiles:
				return nil, fmt.Errorf("%w: %s holds more than %d files, the most one request may promote; name its subfolders one by one", ErrInvalid, req.Path, maxFiles)
			case len(out) > 0 && errors.As(denied, &de):
				// Of the folder: the file's path is not for the caller.
				shown := *de
				shown.Path = req.Path
				return nil, &shown
			}
		}
		if len(page) < filesPage {
			break
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: repository %s has no files below %s", ErrNotFound, req.From, req.Path)
	}
	return out, nil
}

// fileUnit is the promotion of one file for promoteUnits. With pin the file
// must be the one a build recorded.
func (s *Service) fileUnit(c Caller, req fileRequest, pin *Pin) unit {
	return unit{
		rights: func() bool {
			return c.authorize(req.from, auth.ActionRead, req.path) == nil && c.authorize(req.to, auth.ActionWrite, req.toPath) == nil &&
				(!req.move || c.authorize(req.from, auth.ActionDelete, req.path) == nil)
		},
		run: func(ctx context.Context, check bool) (Result, error) {
			if !check {
				// Not cut off halfway, between the commit and its audit
				// events, by a client that goes away.
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), fileTimeout)
				defer cancel()
			}
			return s.runFile(ctx, c, req, pin, check)
		},
	}
}

// runFile is run for one generic file.
func (s *Service) runFile(ctx context.Context, c Caller, req fileRequest, pin *Pin, check bool) (Result, error) {
	ctx = audit.WithOwner(ctx, c.Principal, c.OwnerUserID)
	cs := coord.Coordinates{Ecosystem: config.FormatGeneric, Name: req.toPath}
	res, err := s.promoteFile(ctx, c, req, cs, pin, check)
	return s.finish(ctx, c, req.to, cs, res, err)
}

func (s *Service) promoteFile(ctx context.Context, c Caller, req fileRequest, cs coord.Coordinates, pin *Pin, check bool) (Result, error) {
	if err := c.authorize(req.from, auth.ActionRead, req.path); err != nil {
		return Result{}, err
	}
	if err := c.authorize(req.to, auth.ActionWrite, req.toPath); err != nil {
		return Result{}, err
	}
	if req.move {
		if err := c.authorize(req.from, auth.ActionDelete, req.path); err != nil {
			return Result{}, err
		}
	}
	if err := checkFilePath(req.toPath); err != nil {
		return Result{}, fmt.Errorf("%w: target path: %w", ErrInvalid, err)
	}
	src, srcOK := s.repos.Repository(req.from)
	dst, dstOK := s.repos.Repository(req.to)
	if err := checkRepositories(Request{From: req.from, To: req.to, Move: req.move}, true, src, srcOK, dst, dstOK); err != nil {
		return Result{}, err
	}
	notFound := fmt.Errorf("%w: repository %s has no file %s", ErrNotFound, req.from, req.path)
	file, err := s.store.GetHostedFile(ctx, req.from, req.path)
	switch {
	case errors.Is(err, meta.ErrNotFound):
		return Result{}, notFound
	case err != nil:
		return Result{}, fmt.Errorf("promote: %s: %w", req.from, err)
	}
	if pin != nil && !pin.holds([]meta.HostedFile{file}) {
		return Result{}, fmt.Errorf("%w: %s in repository %s is not the file the %s recorded", ErrConflict, req.path, req.from, pin.owner())
	}
	findings, reason, err := judge(ctx, dst, []policy.VersionInfo{{Coordinates: cs, Published: file.CreatedAt,
		ArtifactDigest: file.Digest.String(), SHA256: file.Digest.String()}})
	if err != nil {
		return Result{}, err
	}
	res := Result{Coordinates: cs, DryRunFindings: findings, PolicyReason: reason, source: file}
	redeploy := dst.Config.Hosted.Deployment == config.DeployAllowRedeploy
	held := fmt.Errorf("%w: repository %s already holds another file at %s and does not allow redeploying (hosted.deployment: %s)",
		ErrConflict, req.to, req.toPath, dst.Config.Hosted.Deployment)
	p := meta.FilePromotion{From: req.from, To: req.to, Path: req.path, ToPath: req.toPath, Expect: file,
		Move: req.move, Redeploy: redeploy, Actor: c.Principal, Time: s.now(),
		MaxBytes: dst.Config.QuotaBytes(), NamespaceMaxBytes: dst.Config.NamespaceQuotas()}
	failed := func(err error) error {
		var exists *meta.ExistsError
		var qe *meta.QuotaError
		switch {
		case errors.As(err, &qe):
			return fmt.Errorf("%w: %s", ErrConflict, qe.Error())
		case errors.As(err, &exists):
			return held
		case errors.Is(err, meta.ErrSourceChanged):
			return fmt.Errorf("%w: %s in repository %s changed during the promotion; retry", ErrConflict, req.path, req.from)
		case errors.Is(err, meta.ErrNotFound):
			return notFound
		}
		return fmt.Errorf("promote: %w", err)
	}
	if check {
		res.prepared = &prepared{unit: meta.ReleaseUnit{File: &p}, dst: dst, failed: failed}
		f, err := s.store.GetHostedFile(ctx, req.to, req.toPath)
		switch {
		case errors.Is(err, meta.ErrNotFound):
			return res, nil
		case err != nil:
			return Result{}, fmt.Errorf("promote: %s: %w", req.to, err)
		case f.Digest == file.Digest && !req.move:
			return res, errUnchanged
		case f.Digest == file.Digest || redeploy:
			return res, nil
		}
		return Result{}, held
	}
	out, err := s.store.PromoteHostedFile(ctx, p)
	switch {
	case err != nil:
		return Result{}, failed(err)
	case out.Unchanged && !req.move:
		return res, errUnchanged
	}
	res.Promotion = out.Promotion
	s.promoted(ctx, c, res)
	s.indexFile(ctx, req)
	return res, nil
}

// indexFile records a promoted file in the package search index (ADR 0026),
// as the PUT of one does, and removes a moved one as its DELETE does. A
// failure is logged and never fails the promotion, which has succeeded.
func (s *Service) indexFile(ctx context.Context, req fileRequest) {
	err := s.store.PutSearchEntry(ctx, meta.SearchEntry{Repo: req.to, Ecosystem: config.FormatGeneric, Name: req.toPath, UpdatedAt: s.now()})
	if req.move {
		err = errors.Join(err, meta.PruneSearchEntry(ctx, s.store, s.store, req.from, req.path))
	}
	if err != nil {
		s.log.ErrorContext(ctx, "promote: search index", "from", req.from, "to", req.to, "path", req.toPath, "err", err)
	}
}

// checkFileSource is step 3 for the source of a promotion of files.
func checkFileSource(name string, src Repository) error {
	switch {
	case src.Config.Format != config.FormatGeneric:
		return fmt.Errorf("%w: source %s is a %s repository; only a generic repository's files are promoted by path, anything else by package and version", ErrInvalid, name, src.Config.Format)
	case src.Config.Type != config.TypeHosted:
		return fmt.Errorf("%w: source %s is a %s repository; files are promoted out of hosted repositories only", ErrInvalid, name, src.Config.Type)
	}
	return nil
}
