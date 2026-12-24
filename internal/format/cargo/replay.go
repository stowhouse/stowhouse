package cargo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/version"
)

// Migration (ADR 0074) stores the crates of another registry in a hosted
// repository as `cargo publish` would have stored them: the metadata a
// publish carries is read from that registry's index line instead.

// CrateContentType is the Content-Type of a stored .crate file.
const CrateContentType = crateContentType

// HostedCratePath is where a hosted repository keeps version vers of crate
// name; ok is false when it would take neither.
func HostedCratePath(name, vers string) (path string, ok bool) {
	return cratePath(name, vers), validName(name) && validVersion(vers)
}

// IndexPath is the path of the index file of crate name below the root of
// a sparse registry.
func IndexPath(name string) string { return indexPath(strings.ToLower(name)) }

// ReplayedCrate is a crate of another registry as a hosted repository
// stores it.
type ReplayedCrate struct {
	// Name is the crate's name as the index spells it.
	Name string
	// Metadata is the version's stored metadata.
	Metadata []byte
	// Deprecated is the version's stored yanked mark, or "".
	Deprecated string
	// Published is the index line's "pubtime", zero without one.
	Published time.Time
}

// ErrReplay is wrapped by the errors of ReadReplayedCrate that are about
// the crate or its index line, not about the blob store.
var ErrReplay = errors.New("cargo: the crate cannot be stored")

// ReadReplayedCrate checks the stored .crate file d, version vers of crate
// name (compared as cargo compares names, "a_b" being "a-b"), against its
// line in index, the registry's index file of the crate, and returns it as a publish of the crate stores it. The line's checksum
// must be d, and its fields what a publish may state.
func ReadReplayedCrate(ctx context.Context, blobs blob.Store, d blob.Digest, index io.Reader, name, vers string) (ReplayedCrate, error) {
	var raw []byte
	err := eachLine(index, func(_ int, line []byte) error {
		f, ok := namedLine(line)
		if !ok || crateDir(f.name) != crateDir(name) || f.vers != vers {
			return nil
		}
		if raw != nil {
			return fmt.Errorf("%w: the index lists %s %s twice", errMalformed, name, vers)
		}
		raw = append([]byte{}, line...)
		return nil
	})
	if err != nil {
		return ReplayedCrate{}, fmt.Errorf("%w: %w", ErrReplay, err)
	}
	if raw == nil {
		return ReplayedCrate{}, fmt.Errorf("%w: the source's index has no line for %s %s", ErrReplay, name, vers)
	}
	var l indexLine
	if err := json.Unmarshal(raw, &l); err != nil {
		return ReplayedCrate{}, fmt.Errorf("%w: its index line: %w", ErrReplay, err)
	}
	if !strings.EqualFold(l.Cksum, d.Hex()) {
		return ReplayedCrate{}, fmt.Errorf("%w: the index states checksum %.80q, the file has %s", ErrReplay, l.Cksum, d.Hex())
	}
	line, err := l.publish().line()
	if err != nil {
		return ReplayedCrate{}, fmt.Errorf("%w: %w", ErrReplay, err)
	}
	line.Cksum = d.Hex()
	rc, _, err := blobs.Get(ctx, d)
	if err != nil {
		return ReplayedCrate{}, fmt.Errorf("cargo: reading %s: %w", d, err)
	}
	licences, err := crateLicences(rc, line.Name+"-"+vers)
	_ = rc.Close()
	if err != nil {
		return ReplayedCrate{}, fmt.Errorf("%w: %w", ErrReplay, err)
	}
	out := ReplayedCrate{Name: line.Name}
	if out.Metadata, err = json.Marshal(storedCrate{Index: line, Licences: licences}); err != nil {
		return ReplayedCrate{}, err
	}
	if l.Yanked {
		out.Deprecated = yankedMark
	}
	if t, err := time.Parse(time.RFC3339, l.Pubtime); err == nil {
		out.Published = t
	}
	return out, nil
}

// publish is the publish request l is the index line of: the inverse of
// publishRequest.line.
func (l indexLine) publish() *publishRequest {
	p := &publishRequest{Name: l.Name, Vers: l.Vers, Links: l.Links, Features: map[string][]string{}}
	if l.RustVersion != "" {
		p.RustVersion = &l.RustVersion
	}
	for _, fs := range []map[string][]string{l.Features, l.Features2} {
		for k, v := range fs {
			p.Features[k] = v
		}
	}
	for _, d := range l.Deps {
		pd := publishDep{Name: d.Name, VersionReq: d.Req, Features: d.Features, Optional: d.Optional,
			DefaultFeatures: d.DefaultFeatures, Target: d.Target, Registry: d.Registry}
		if d.Kind != "" {
			pd.Kind = &d.Kind
		}
		if d.Package != nil {
			pd.Name, pd.ExplicitNameInToml = *d.Package, &d.Name
		}
		p.Deps = append(p.Deps, pd)
	}
	return p
}

// StoredConflict says why repo cannot take version vers of crate name
// beside what it stores, or returns "": the crate is stored under another
// spelling, or holds a version that differs from vers in build metadata
// only (cargo takes "1.0.0+a" and "1.0.0+b" for one version, as crates.io
// does).
func StoredConflict(ctx context.Context, store meta.Hosted, repo, name, vers string) (string, error) {
	files, err := store.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: repo, Prefix: crateDir(name) + "/", Limit: 1})
	if err != nil || len(files) == 0 {
		return "", err
	}
	if stored := files[0].Name; stored != name {
		return fmt.Sprintf("crate %s exists as %s: crate names differing in case or in '-' and '_' are one crate", name, stored), nil
	}
	versions, err := store.ListHostedVersions(ctx, repo, name)
	if err != nil {
		return "", err
	}
	for _, v := range versions {
		if v.Version == vers {
			continue
		}
		if cmp, err := version.CompareSemVer(v.Version, vers); err == nil && cmp == 0 {
			return fmt.Sprintf("%s %s exists as %s: versions differing in build metadata only are one version", name, vers, v.Version), nil
		}
	}
	return "", nil
}
