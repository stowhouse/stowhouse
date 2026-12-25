package meta

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
)

// The Postgres half of retention (ADR 0040). Every conditional delete
// locks its unit's row FOR UPDATE first, as the unconditional deletes do,
// so a concurrent publish, promotion, dist-tag, tag push or download
// flush lands wholly before or after it; it then reads the state its
// Recheck needs in statements of its own (READ COMMITTED gives each a
// fresh snapshot) and deletes only when the recheck passes.

// TouchAccess implements Retention.
func (s *Postgres) TouchAccess(ctx context.Context, touches []AccessTouch, resolution time.Duration) (int64, error) {
	ts := SortTouches(touches)
	var total int64
	for start := 0; start < len(ts); start += AccessChunk {
		chunk := ts[start:min(start+AccessChunk, len(ts))]
		repos := make([]string, len(chunk))
		names := make([]string, len(chunk))
		versions := make([]string, len(chunk))
		ats := make([]time.Time, len(chunk))
		downloads := make([]int64, len(chunk))
		downloaded := make([]*time.Time, len(chunk)) // NULL: none
		for i, t := range chunk {
			repos[i], names[i], versions[i], ats[i], downloads[i] = t.Repo, t.Name, t.Version, t.At, t.Downloads
			if t.Downloads > 0 {
				downloaded[i] = &chunk[i].DownloadedAt
			}
		}
		// The count is added to the stored one, never set, so replicas
		// flushing the same unit lose nothing. A row written only for its
		// count keeps its last access: retention and replication see it move
		// once per resolution, as before counts. greatest ignores NULL.
		tag, err := s.pool.Exec(ctx, `INSERT INTO access (repo, name, version, last_accessed, downloads, last_downloaded)
			SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::timestamptz[], $5::bigint[], $6::timestamptz[])
			ON CONFLICT (repo, name, version) DO UPDATE SET
				last_accessed = CASE WHEN access.last_accessed < EXCLUDED.last_accessed - make_interval(secs => $7)
					THEN EXCLUDED.last_accessed ELSE access.last_accessed END,
				downloads = access.downloads + EXCLUDED.downloads,
				last_downloaded = greatest(access.last_downloaded, EXCLUDED.last_downloaded)
			WHERE EXCLUDED.downloads > 0
				OR access.last_accessed < EXCLUDED.last_accessed - make_interval(secs => $7)`,
			repos, names, versions, ats, downloads, downloaded, resolution.Seconds())
		if err != nil {
			return total, errRetention("touch access", err)
		}
		total += tag.RowsAffected()
	}
	return total, nil
}

// AccessTrackingSince implements Retention.
func (s *Postgres) AccessTrackingSince(ctx context.Context) (time.Time, error) {
	var t time.Time
	if err := s.pool.QueryRow(ctx, `SELECT tracking_since FROM access_state`).Scan(&t); err != nil {
		return time.Time{}, errRetention("access tracking start", err)
	}
	return fromDB(t), nil
}

// SetAccessTracking implements Retention.
func (s *Postgres) SetAccessTracking(ctx context.Context, enabled bool) (time.Time, error) {
	var t time.Time
	err := s.pool.QueryRow(ctx, `UPDATE access_state
		SET tracking_since = CASE WHEN $1 AND NOT enabled THEN now() ELSE tracking_since END, enabled = $1
		RETURNING tracking_since`, enabled).Scan(&t)
	if err != nil {
		return time.Time{}, errRetention("access tracking state", err)
	}
	return fromDB(t), nil
}

// GetAccess implements Retention.
func (s *Postgres) GetAccess(ctx context.Context, repo, name, version string) (time.Time, error) {
	if !storable(repo) || !storable(name) || !storable(version) {
		return time.Time{}, fmt.Errorf("meta: access %s %q %q: %w", repo, name, version, ErrNotFound)
	}
	var t time.Time
	err := s.pool.QueryRow(ctx, `SELECT last_accessed FROM access WHERE repo = $1 AND name = $2 AND version = $3`,
		repo, name, version).Scan(&t)
	if err != nil {
		return time.Time{}, wrapRead(err, "access %s %q %q", repo, name, version)
	}
	return fromDB(t), nil
}

// timeOrZero returns the time of a nullable timestamptz.
func timeOrZero(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return fromDB(t.Time)
}

// RetentionHostedVersions implements Retention.
func (s *Postgres) RetentionHostedVersions(ctx context.Context, repo, name string) ([]RetentionVersion, error) {
	if !storable(repo) || !storable(name) {
		return []RetentionVersion{}, nil
	}
	what := fmt.Sprintf("versions of %s %q", repo, name)
	rows, err := s.pool.Query(ctx, `SELECT v.version, v.created_at,
			(SELECT max(p.promoted_at) FROM promotions p WHERE p.target_repo = v.repo AND p.name = v.name AND p.version = v.version),
			a.last_accessed, a.imported_at,
			COALESCE((SELECT array_agg(t.tag ORDER BY t.tag) FROM hosted_dist_tags t
				WHERE t.repo = v.repo AND t.name = v.name AND t.version = v.version), '{}')
		FROM hosted_versions v
		LEFT JOIN access a ON a.repo = v.repo AND a.name = v.name AND a.version = v.version
		WHERE v.repo = $1 AND v.name = $2 ORDER BY v.version`, repo, name)
	if err != nil {
		return nil, errRetention(what, err)
	}
	vs, err := collect(rows, func(row pgx.Row) (RetentionVersion, error) {
		v := RetentionVersion{Name: name}
		var created time.Time
		var promoted, accessed, imported pgtype.Timestamptz
		if err := row.Scan(&v.Version, &created, &promoted, &accessed, &imported, &v.DistTags); err != nil {
			return v, err
		}
		v.CreatedAt, v.PromotedAt, v.LastAccessed, v.ImportedAt = fromDB(created), timeOrZero(promoted), timeOrZero(accessed), timeOrZero(imported)
		v.Files = []RetentionFile{}
		return v, nil
	})
	if err != nil {
		return nil, errRetention(what, err)
	}
	rows, err = s.pool.Query(ctx, `SELECT version, path, digest, size FROM hosted_files
		WHERE repo = $1 AND name = $2 AND version IS NOT NULL ORDER BY path`, repo, name)
	if err != nil {
		return nil, errRetention(what, err)
	}
	type fileOf struct {
		version string
		f       RetentionFile
	}
	files, err := collect(rows, func(row pgx.Row) (fileOf, error) {
		var fo fileOf
		var d []byte
		if err := row.Scan(&fo.version, &fo.f.Path, &d, &fo.f.Size); err != nil {
			return fo, err
		}
		var err error
		fo.f.Digest, err = digestFromDB(d)
		return fo, err
	})
	if err != nil {
		return nil, errRetention(what, err)
	}
	for _, fo := range files {
		if i, ok := slices.BinarySearchFunc(vs, fo.version, func(v RetentionVersion, s string) int { return cmp.Compare(v.Version, s) }); ok {
			vs[i].Files = append(vs[i].Files, fo.f)
		}
	}
	return vs, nil
}

// RetentionHostedFiles implements Retention.
func (s *Postgres) RetentionHostedFiles(ctx context.Context, repo, after string, limit int) ([]RetentionHostedFile, error) {
	if err := validateRetentionLimit(limit); err != nil {
		return nil, err
	}
	if !storable(repo) || !storable(after) {
		return []RetentionHostedFile{}, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT f.path, f.digest, f.size, f.created_at,
			(SELECT max(p.promoted_at) FROM promotions p WHERE p.target_repo = f.repo AND p.name = f.path AND p.version = ''),
			a.last_accessed, a.imported_at FROM hosted_files f
		LEFT JOIN access a ON a.repo = f.repo AND a.name = f.path AND a.version = ''
		WHERE f.repo = $1 AND f.version IS NULL AND f.path > $2 ORDER BY f.path LIMIT $3`, repo, after, limit)
	if err != nil {
		return nil, errRetention("files of "+repo, err)
	}
	out, err := collect(rows, func(row pgx.Row) (RetentionHostedFile, error) {
		var f RetentionHostedFile
		var d []byte
		var created time.Time
		var promoted, accessed, imported pgtype.Timestamptz
		if err := row.Scan(&f.Path, &d, &f.Size, &created, &promoted, &accessed, &imported); err != nil {
			return f, err
		}
		f.CreatedAt, f.PromotedAt, f.LastAccessed, f.ImportedAt = fromDB(created), timeOrZero(promoted), timeOrZero(accessed), timeOrZero(imported)
		var err error
		f.Digest, err = digestFromDB(d)
		return f, err
	})
	if err != nil {
		return nil, errRetention("files of "+repo, err)
	}
	return out, nil
}

// RetentionCachedVersions implements Retention.
func (s *Postgres) RetentionCachedVersions(ctx context.Context, repo, name string) ([]RetentionCached, error) {
	if !storable(repo) || !storable(name) {
		return []RetentionCached{}, nil
	}
	what := fmt.Sprintf("cached versions of %s %q", repo, name)
	rows, err := s.pool.Query(ctx, `SELECT version, last_accessed, imported_at FROM access WHERE repo = $1 AND name = $2`, repo, name)
	if err != nil {
		return nil, errRetention(what, err)
	}
	accessed, importedAt := map[string]time.Time{}, map[string]time.Time{}
	type acc struct {
		v   string
		t   time.Time
		imp pgtype.Timestamptz
	}
	as, err := collect(rows, func(row pgx.Row) (acc, error) {
		var a acc
		err := row.Scan(&a.v, &a.t, &a.imp)
		return a, err
	})
	if err != nil {
		return nil, errRetention(what, err)
	}
	for _, a := range as {
		accessed[a.v], importedAt[a.v] = fromDB(a.t), timeOrZero(a.imp)
	}
	rows, err = s.pool.Query(ctx, `SELECT ecosystem, version, filename, digest, size, created_at FROM artifacts
		WHERE repo = $1 AND name = $2`, repo, name)
	if err != nil {
		return nil, errRetention(what, err)
	}
	type art struct {
		eco, version string
		f            RetentionFile
		created      time.Time
	}
	arts, err := collect(rows, func(row pgx.Row) (art, error) {
		var a art
		var d []byte
		if err := row.Scan(&a.eco, &a.version, &a.f.Path, &d, &a.f.Size, &a.created); err != nil {
			return a, err
		}
		a.created = fromDB(a.created)
		var err error
		a.f.Digest, err = digestFromDB(d)
		return a, err
	})
	if err != nil {
		return nil, errRetention(what, err)
	}
	cached := make([]RetentionCached, 0, len(arts))
	for _, a := range arts {
		cached = append(cached, RetentionCached{Ecosystem: a.eco, Name: name, Version: a.version, CreatedAt: a.created,
			LastAccessed: accessed[a.version], ImportedAt: importedAt[a.version], Files: []RetentionFile{a.f}})
	}
	return groupCached(cached), nil
}

// groupCached merges per-file entries into one per (Ecosystem, Version),
// sorted, with the newest CreatedAt and files by name.
func groupCached(in []RetentionCached) []RetentionCached {
	slices.SortFunc(in, func(a, b RetentionCached) int {
		return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Version, b.Version))
	})
	out := []RetentionCached{}
	for _, c := range in {
		if n := len(out); n > 0 && out[n-1].Ecosystem == c.Ecosystem && out[n-1].Version == c.Version {
			last := &out[n-1]
			last.Files = append(last.Files, c.Files...)
			if c.CreatedAt.After(last.CreatedAt) {
				last.CreatedAt = c.CreatedAt
			}
			continue
		}
		out = append(out, c)
	}
	for i := range out {
		slices.SortFunc(out[i].Files, func(a, b RetentionFile) int { return cmp.Compare(a.Path, b.Path) })
	}
	return out
}

// GroupCached is groupCached for the in-memory store.
func GroupCached(in []RetentionCached) []RetentionCached { return groupCached(in) }

// ListOCINames implements Retention.
func (s *Postgres) ListOCINames(ctx context.Context, repo, after string, limit int) ([]string, error) {
	if err := validateRetentionLimit(limit); err != nil {
		return nil, err
	}
	if !storable(repo) || !storable(after) {
		return []string{}, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT name FROM (
			SELECT name FROM oci_manifests WHERE repo = $1 AND name > $2
			UNION SELECT name FROM oci_blob_links WHERE repo = $1 AND name > $2) n
		ORDER BY name LIMIT $3`, repo, after, limit)
	if err != nil {
		return nil, errRetention("image names of "+repo, err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, errRetention("image names of "+repo, err)
	}
	if names == nil {
		names = []string{}
	}
	return names, nil
}

// ociDigestVersionSQL is the access.version of manifest digest m.digest.
const ociDigestVersionSQL = `'sha256:' || encode(m.digest, 'hex')`

// RetentionOCIImage implements Retention.
func (s *Postgres) RetentionOCIImage(ctx context.Context, repo, name string) (RetentionOCIImage, error) {
	img := RetentionOCIImage{Tags: []RetentionOCITag{}, Manifests: []RetentionOCIManifest{}, Links: []RetentionOCILink{}}
	if !storable(repo) || !storable(name) {
		return img, nil
	}
	what := fmt.Sprintf("image %s %q", repo, name)
	rows, err := s.pool.Query(ctx, `SELECT tag, digest, updated_at FROM oci_tags WHERE repo = $1 AND name = $2 ORDER BY tag`, repo, name)
	if err != nil {
		return img, errRetention(what, err)
	}
	if img.Tags, err = collect(rows, scanRetentionTag); err != nil {
		return img, errRetention(what, err)
	}
	rows, err = s.pool.Query(ctx, `SELECT m.digest, m.subject, m.size, m.created_at, a.last_accessed FROM oci_manifests m
		LEFT JOIN access a ON a.repo = m.repo AND a.name = m.name AND a.version = `+ociDigestVersionSQL+`
		WHERE m.repo = $1 AND m.name = $2 ORDER BY m.digest`, repo, name)
	if err != nil {
		return img, errRetention(what, err)
	}
	img.Manifests, err = collect(rows, func(row pgx.Row) (RetentionOCIManifest, error) {
		m := RetentionOCIManifest{Children: []blob.Digest{}, Blobs: []blob.Digest{}}
		var d, subject []byte
		var created time.Time
		var accessed pgtype.Timestamptz
		if err := row.Scan(&d, &subject, &m.Size, &created, &accessed); err != nil {
			return m, err
		}
		m.CreatedAt, m.LastAccessed = fromDB(created), timeOrZero(accessed)
		var err error
		if m.Digest, err = digestFromDB(d); err != nil {
			return m, err
		}
		if subject != nil {
			m.Subject, err = digestFromDB(subject)
		}
		return m, err
	})
	if err != nil {
		return img, errRetention(what, err)
	}
	rows, err = s.pool.Query(ctx, `SELECT parent, kind, child FROM oci_manifest_refs WHERE repo = $1 AND name = $2
		ORDER BY parent, kind, child`, repo, name)
	if err != nil {
		return img, errRetention(what, err)
	}
	type ref struct {
		parent, child blob.Digest
		kind          string
	}
	refs, err := collect(rows, func(row pgx.Row) (ref, error) {
		var r ref
		var p, c []byte
		if err := row.Scan(&p, &r.kind, &c); err != nil {
			return r, err
		}
		var err error
		if r.parent, err = digestFromDB(p); err != nil {
			return r, err
		}
		r.child, err = digestFromDB(c)
		return r, err
	})
	if err != nil {
		return img, errRetention(what, err)
	}
	for _, r := range refs {
		i, ok := slices.BinarySearchFunc(img.Manifests, r.parent, func(m RetentionOCIManifest, d blob.Digest) int {
			return slices.Compare(m.Digest[:], d[:])
		})
		if !ok {
			continue
		}
		if r.kind == OCIRefManifest {
			img.Manifests[i].Children = append(img.Manifests[i].Children, r.child)
		} else {
			img.Manifests[i].Blobs = append(img.Manifests[i].Blobs, r.child)
		}
	}
	rows, err = s.pool.Query(ctx, `SELECT digest, created_at FROM oci_blob_links WHERE repo = $1 AND name = $2 ORDER BY digest`, repo, name)
	if err != nil {
		return img, errRetention(what, err)
	}
	img.Links, err = collect(rows, func(row pgx.Row) (RetentionOCILink, error) {
		var l RetentionOCILink
		var d []byte
		var created time.Time
		if err := row.Scan(&d, &created); err != nil {
			return l, err
		}
		l.CreatedAt = fromDB(created)
		var err error
		l.Digest, err = digestFromDB(d)
		return l, err
	})
	if err != nil {
		return img, errRetention(what, err)
	}
	return img, nil
}

func scanRetentionTag(row pgx.Row) (RetentionOCITag, error) {
	var t RetentionOCITag
	var d []byte
	var updated time.Time
	if err := row.Scan(&t.Tag, &d, &updated); err != nil {
		return t, err
	}
	t.UpdatedAt = fromDB(updated)
	var err error
	t.Digest, err = digestFromDB(d)
	return t, err
}

// lockedAccess reads, with its row locked, a unit's last access and the
// tracking start.
func lockedAccess(ctx context.Context, tx pgx.Tx, repo, name, version string) (accessed, since, imported time.Time, err error) {
	var a time.Time
	var imp pgtype.Timestamptz
	err = tx.QueryRow(ctx, `SELECT last_accessed, imported_at FROM access WHERE repo = $1 AND name = $2 AND version = $3 FOR UPDATE`,
		repo, name, version).Scan(&a, &imp)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return time.Time{}, time.Time{}, time.Time{}, fmt.Errorf("access: %w", err)
	default:
		accessed, imported = fromDB(a), timeOrZero(imp)
	}
	if err := tx.QueryRow(ctx, `SELECT tracking_since FROM access_state`).Scan(&since); err != nil {
		return time.Time{}, time.Time{}, time.Time{}, fmt.Errorf("access tracking start: %w", err)
	}
	return accessed, fromDB(since), imported, nil
}

func deleteAccess(ctx context.Context, tx pgx.Tx, repo, name, version string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM access WHERE repo = $1 AND name = $2 AND version = $3`, repo, name, version); err != nil {
		return fmt.Errorf("access: %w", err)
	}
	return nil
}

func scanVersionTime(row pgx.Row) (VersionTime, error) {
	var v VersionTime
	err := row.Scan(&v.Version, &v.CreatedAt)
	v.CreatedAt = fromDB(v.CreatedAt)
	return v, err
}

// DeleteHostedVersionIf implements Retention.
func (s *Postgres) DeleteHostedVersionIf(ctx context.Context, c HostedVersionCond) ([]HostedFile, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	if !storable(c.Repo) || !storable(c.Name) || !storable(c.Version) {
		return nil, errHostedNotFound("hosted version %s %q %q", c.Repo, c.Name, c.Version)
	}
	what := fmt.Sprintf("retention delete hosted version %s %q %q", c.Repo, c.Name, c.Version)
	var files []HostedFile
	err := s.withTrashPlan(ctx, what, c.Repo, `name = $2 AND version = $3`, []any{c.Name, c.Version}, func(plan trashPlan) error {
		return s.deleteHostedVersionIf(ctx, what, c, plan, &files)
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// deleteHostedVersionIf is DeleteHostedVersionIf's transaction under plan.
func (s *Postgres) deleteHostedVersionIf(ctx context.Context, what string, c HostedVersionCond, plan trashPlan, files *[]HostedFile) error {
	return s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		tok, err := s.guard(ctx, tx, plan.refs()...)
		if err != nil {
			return plan.guardErr(what, err)
		}
		var st HostedVersionState
		err = tx.QueryRow(ctx, `SELECT created_at FROM hosted_versions WHERE repo = $1 AND name = $2 AND version = $3 FOR UPDATE`,
			c.Repo, c.Name, c.Version).Scan(&st.CreatedAt)
		if err != nil {
			return wrapRead(err, "%s", what)
		}
		st.CreatedAt = fromDB(st.CreatedAt)
		var promoted pgtype.Timestamptz
		if err := tx.QueryRow(ctx, `SELECT max(promoted_at) FROM promotions WHERE target_repo = $1 AND name = $2 AND version = $3`,
			c.Repo, c.Name, c.Version).Scan(&promoted); err != nil {
			return fmt.Errorf("meta: %s: promotions: %w", what, err)
		}
		st.LastPromotion = timeOrZero(promoted)
		if st.LastAccessed, st.TrackingSince, st.ImportedAt, err = lockedAccess(ctx, tx, c.Repo, c.Name, c.Version); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		rows, err := tx.Query(ctx, `SELECT tag, version FROM hosted_dist_tags WHERE repo = $1 AND name = $2`, c.Repo, c.Name)
		if err != nil {
			return fmt.Errorf("meta: %s: dist-tags: %w", what, err)
		}
		type tv struct{ tag, version string }
		tags, err := collect(rows, func(row pgx.Row) (tv, error) {
			var t tv
			err := row.Scan(&t.tag, &t.version)
			return t, err
		})
		if err != nil {
			return fmt.Errorf("meta: %s: dist-tags: %w", what, err)
		}
		st.Tags = make(map[string]string, len(tags))
		for _, t := range tags {
			st.Tags[t.tag] = t.version
		}
		rows, err = tx.Query(ctx, `SELECT version, created_at FROM hosted_versions WHERE repo = $1 AND name = $2`, c.Repo, c.Name)
		if err != nil {
			return fmt.Errorf("meta: %s: versions: %w", what, err)
		}
		if st.Versions, err = collect(rows, scanVersionTime); err != nil {
			return fmt.Errorf("meta: %s: versions: %w", what, err)
		}
		if st.InBuild, err = inRecentBuild(ctx, tx, c.Repo, c.Name, c.Version, c.KeepBuilds); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if reason := c.Recheck(st); reason != "" {
			return kept(reason)
		}
		versions, err := plan.versions(ctx, tx, c.Repo, `name = $2 AND version = $3`, c.Name, c.Version)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM hosted_versions WHERE repo = $1 AND name = $2 AND version = $3`, c.Repo, c.Name, c.Version); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if *files, err = deleteHostedFiles(ctx, tx, c.Repo, `name = $2 AND version = $3`, c.Name, c.Version); err != nil {
			return fmt.Errorf("meta: %s: files: %w", what, err)
		}
		removed, err := deleteDistTags(ctx, tx, c.Repo, c.Name, &c.Version)
		if err != nil {
			return fmt.Errorf("meta: %s: dist-tags: %w", what, err)
		}
		if err := deleteAccess(ctx, tx, c.Repo, c.Name, c.Version); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := plan.write(ctx, tx, tok, c.Repo, versions, true, *files, removed); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return s.emit(ctx, tx, StoreEvent{Type: EventDeleted, Repos: []string{c.Repo}, Name: c.Name, Version: c.Version,
			Files: eventFiles(*files), VersionDeleted: true, Retention: true, Actor: AuditPrincipalSystem})
	})
}

// DeleteHostedFileIf implements Retention.
func (s *Postgres) DeleteHostedFileIf(ctx context.Context, c HostedFileCond) (HostedFile, error) {
	if err := c.validate(); err != nil {
		return HostedFile{}, err
	}
	if !storable(c.Repo) || !storable(c.Path) {
		return HostedFile{}, errHostedNotFound("hosted file %s %q", c.Repo, c.Path)
	}
	what := fmt.Sprintf("retention delete hosted file %s %q", c.Repo, c.Path)
	var f HostedFile
	err := s.withTrashPlan(ctx, what, c.Repo, `path = $2`, []any{c.Path}, func(plan trashPlan) error {
		return s.deleteHostedFileIf(ctx, what, c, plan, &f)
	})
	if err != nil {
		return HostedFile{}, err
	}
	return f, nil
}

// deleteHostedFileIf is DeleteHostedFileIf's transaction under plan.
func (s *Postgres) deleteHostedFileIf(ctx context.Context, what string, c HostedFileCond, plan trashPlan, f *HostedFile) error {
	return s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		tok, err := s.guard(ctx, tx, plan.refs()...)
		if err != nil {
			return plan.guardErr(what, err)
		}
		var st HostedFileState
		var d []byte
		var version *string
		err = tx.QueryRow(ctx, `SELECT digest, created_at, version FROM hosted_files WHERE repo = $1 AND path = $2 FOR UPDATE`,
			c.Repo, c.Path).Scan(&d, &st.CreatedAt, &version)
		if err != nil {
			return wrapRead(err, "%s", what)
		}
		st.CreatedAt = fromDB(st.CreatedAt)
		if version != nil {
			st.Version = *version
		}
		if st.Digest, err = digestFromDB(d); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		var promoted pgtype.Timestamptz
		if err := tx.QueryRow(ctx, `SELECT max(promoted_at) FROM promotions WHERE target_repo = $1 AND name = $2 AND version = ''`,
			c.Repo, c.Path).Scan(&promoted); err != nil {
			return fmt.Errorf("meta: %s: promotions: %w", what, err)
		}
		st.LastPromotion = timeOrZero(promoted)
		if st.LastAccessed, st.TrackingSince, st.ImportedAt, err = lockedAccess(ctx, tx, c.Repo, c.Path, ""); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if c.KeepNewer > 0 {
			dir := likePattern(Dir(c.Path))
			rows, err := tx.Query(ctx, `SELECT path, created_at FROM hosted_files WHERE repo = $1 AND version IS NULL
				AND path LIKE $2 ESCAPE '\' AND path NOT LIKE $3 ESCAPE '\'`, c.Repo, dir+"%", dir+"%/%")
			if err != nil {
				return fmt.Errorf("meta: %s: siblings: %w", what, err)
			}
			if st.Siblings, err = collect(rows, scanVersionTime); err != nil {
				return fmt.Errorf("meta: %s: siblings: %w", what, err)
			}
		}
		if st.InBuild, err = inRecentBuild(ctx, tx, c.Repo, c.Path, "", c.KeepBuilds); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if reason := c.Recheck(st); reason != "" {
			return kept(reason)
		}
		// The row of the file's version, if it has one: it stays, and the
		// entry keeps it as it is now.
		var versions []HostedVersion
		if st.Version != "" {
			var name string
			if err := tx.QueryRow(ctx, `SELECT name FROM hosted_files WHERE repo = $1 AND path = $2`, c.Repo, c.Path).Scan(&name); err != nil {
				return fmt.Errorf("meta: %s: %w", what, err)
			}
			if versions, err = plan.versions(ctx, tx, c.Repo, `name = $2 AND version = $3`, name, st.Version); err != nil {
				return fmt.Errorf("meta: %s: %w", what, err)
			}
		}
		if *f, err = scanHostedFile(c.Repo)(tx.QueryRow(ctx, `DELETE FROM hosted_files WHERE repo = $1 AND path = $2
			RETURNING `+hostedFileColumns, c.Repo, c.Path)); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := deleteAccess(ctx, tx, c.Repo, c.Path, ""); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := plan.write(ctx, tx, tok, c.Repo, versions, false, []HostedFile{*f}, nil); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return s.emit(ctx, tx, StoreEvent{Type: EventDeleted, Repos: []string{c.Repo}, Name: f.Name, Version: f.Version,
			Files: eventFiles([]HostedFile{*f}), Retention: true, Actor: AuditPrincipalSystem})
	})
}

// DeleteSnapshotBuildIf implements Retention. It locks the version's row
// before it reads the files, as PutHosted locks it before adding or
// replacing one and DeleteHostedFile before deleting one, so the files it
// judges are the files it deletes from.
func (s *Postgres) DeleteSnapshotBuildIf(ctx context.Context, c SnapshotBuildCond) ([]HostedFile, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	if !storable(c.Repo) || !storable(c.Name) || !storable(c.Version) {
		return nil, errHostedNotFound("hosted version %s %q %q", c.Repo, c.Name, c.Version)
	}
	paths := make([]string, len(c.Files))
	for i, f := range c.Files {
		if !storable(f.Path) {
			return nil, errHostedNotFound("hosted file %s %q", c.Repo, f.Path)
		}
		paths[i] = f.Path
	}
	for _, p := range c.Newer {
		if !storable(p) {
			// No file is stored at such a path.
			return nil, kept(KeptRank)
		}
	}
	what := fmt.Sprintf("retention delete snapshot build of %s %q %q", c.Repo, c.Name, c.Version)
	var files []HostedFile
	err := s.withTrashPlan(ctx, what, c.Repo, `name = $2 AND version = $3 AND path = ANY($4)`, []any{c.Name, c.Version, paths}, func(plan trashPlan) error {
		return s.deleteSnapshotBuildIf(ctx, what, c, paths, plan, &files)
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// deleteSnapshotBuildIf is DeleteSnapshotBuildIf's transaction under plan.
func (s *Postgres) deleteSnapshotBuildIf(ctx context.Context, what string, c SnapshotBuildCond, paths []string, plan trashPlan, files *[]HostedFile) error {
	return s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		tok, err := s.guard(ctx, tx, plan.refs()...)
		if err != nil {
			return plan.guardErr(what, err)
		}
		var one int
		err = tx.QueryRow(ctx, `SELECT 1 FROM hosted_versions WHERE repo = $1 AND name = $2 AND version = $3 FOR UPDATE`,
			c.Repo, c.Name, c.Version).Scan(&one)
		if err != nil {
			return wrapRead(err, "%s", what)
		}
		var st SnapshotBuildState
		if _, _, st.ImportedAt, err = lockedAccess(ctx, tx, c.Repo, c.Name, c.Version); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		// Only the build's own files are read. The newer builds' files are
		// counted, not fetched: the plan names up to keep_snapshot_builds
		// of them for each file of the build, the same ones for every
		// build it nominates, and this runs with the version locked.
		rows, err := tx.Query(ctx, `SELECT `+hostedFileColumns+` FROM hosted_files WHERE repo = $1 AND name = $2 AND version = $3
			AND path = ANY($4)`, c.Repo, c.Name, c.Version, paths)
		if err != nil {
			return fmt.Errorf("meta: %s: files: %w", what, err)
		}
		if st.Files, err = collect(rows, scanHostedFile(c.Repo)); err != nil {
			return fmt.Errorf("meta: %s: files: %w", what, err)
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM hosted_files WHERE repo = $1 AND name = $2 AND version = $3
			AND path = ANY($4)`, c.Repo, c.Name, c.Version, c.Newer).Scan(&st.NewerStored); err != nil {
			return fmt.Errorf("meta: %s: newer builds: %w", what, err)
		}
		if reason := c.Recheck(st); reason != "" {
			return kept(reason)
		}
		versions, err := plan.versions(ctx, tx, c.Repo, `name = $2 AND version = $3`, c.Name, c.Version)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if *files, err = deleteHostedFiles(ctx, tx, c.Repo, `name = $2 AND version = $3 AND path = ANY($4)`, c.Name, c.Version, paths); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := plan.write(ctx, tx, tok, c.Repo, versions, false, *files, nil); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return s.emit(ctx, tx, StoreEvent{Type: EventDeleted, Repos: []string{c.Repo}, Name: c.Name, Version: c.Version,
			Files: eventFiles(*files), Retention: true, Actor: AuditPrincipalSystem})
	})
}

// DeleteArtifactsIf implements Retention.
func (s *Postgres) DeleteArtifactsIf(ctx context.Context, c CachedCond) ([]Artifact, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	what := fmt.Sprintf("retention delete cached %s %s %q %q", c.Repo, c.Ecosystem, c.Name, c.Version)
	if !storable(c.Repo) || !storable(c.Ecosystem) || !storable(c.Name) || !storable(c.Version) {
		return nil, fmt.Errorf("meta: %s: %w", what, ErrNotFound)
	}
	var arts []Artifact
	err := s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT created_at FROM artifacts WHERE repo = $1 AND ecosystem = $2 AND name = $3 AND version = $4
			ORDER BY filename FOR UPDATE`, c.Repo, c.Ecosystem, c.Name, c.Version)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		created, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if len(created) == 0 {
			return fmt.Errorf("meta: %s: %w", what, ErrNotFound)
		}
		var st CachedState
		for _, t := range created {
			if t := fromDB(t); t.After(st.CreatedAt) {
				st.CreatedAt = t
			}
		}
		if st.LastAccessed, st.TrackingSince, st.ImportedAt, err = lockedAccess(ctx, tx, c.Repo, c.Name, c.Version); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if c.NameWide {
			var newest pgtype.Timestamptz
			if err := tx.QueryRow(ctx, `SELECT max(last_accessed) FROM access WHERE repo = $1 AND name = $2`, c.Repo, c.Name).Scan(&newest); err != nil {
				return fmt.Errorf("meta: %s: access: %w", what, err)
			}
			if t := timeOrZero(newest); t.After(st.LastAccessed) {
				st.LastAccessed = t
			}
		}
		if reason := c.Recheck(st); reason != "" {
			return kept(reason)
		}
		// Only the rows the scan locked and checked: a file cached after
		// the scan is a new row, younger than CreatedBefore, and stays.
		rows, err = tx.Query(ctx, `DELETE FROM artifacts WHERE repo = $1 AND ecosystem = $2 AND name = $3 AND version = $4
			AND created_at < $5
			RETURNING filename, digest, size, upstream_url, created_at`, c.Repo, c.Ecosystem, c.Name, c.Version, toDB(c.CreatedBefore))
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		co := coord.Coordinates{Ecosystem: c.Ecosystem, Name: c.Name, Version: c.Version}
		arts, err = collect(rows, func(row pgx.Row) (Artifact, error) {
			a := Artifact{ArtifactKey: ArtifactKey{Repo: c.Repo, Coordinates: co}}
			var d []byte
			if err := row.Scan(&a.Filename, &d, &a.Size, &a.UpstreamURL, &a.CreatedAt); err != nil {
				return a, err
			}
			a.CreatedAt = fromDB(a.CreatedAt)
			var err error
			a.Digest, err = digestFromDB(d)
			return a, err
		})
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if CachedFileIsDocument(c.Ecosystem) {
			if _, err := tx.Exec(ctx, `DELETE FROM documents WHERE repo = $1 AND key = $2`, c.Repo, c.Name); err != nil {
				return fmt.Errorf("meta: %s: document: %w", what, err)
			}
		}
		return deleteAccess(ctx, tx, c.Repo, c.Name, c.Version)
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(arts, func(a, b Artifact) int { return cmp.Compare(a.Filename, b.Filename) })
	return arts, nil
}

// DeleteOCITagIf implements Retention.
func (s *Postgres) DeleteOCITagIf(ctx context.Context, c OCITagCond) error {
	if err := c.validate(); err != nil {
		return err
	}
	what := fmt.Sprintf("retention delete oci tag %s %s:%s", c.Repo, c.Name, c.Tag)
	if !storable(c.Repo) || !storable(c.Name) || !storable(c.Tag) {
		return errOCINotFound("%s", what)
	}
	return s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		var st OCITagState
		var d []byte
		err := tx.QueryRow(ctx, `SELECT digest, updated_at FROM oci_tags WHERE repo = $1 AND name = $2 AND tag = $3 FOR UPDATE`,
			c.Repo, c.Name, c.Tag).Scan(&d, &st.UpdatedAt)
		if err != nil {
			return wrapRead(err, "%s", what)
		}
		st.UpdatedAt = fromDB(st.UpdatedAt)
		if st.Digest, err = digestFromDB(d); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		rows, err := tx.Query(ctx, `SELECT tag, digest, updated_at FROM oci_tags WHERE repo = $1 AND name = $2`, c.Repo, c.Name)
		if err != nil {
			return fmt.Errorf("meta: %s: tags: %w", what, err)
		}
		if st.Tags, err = collect(rows, scanRetentionTag); err != nil {
			return fmt.Errorf("meta: %s: tags: %w", what, err)
		}
		if st.InBuild, err = inRecentBuild(ctx, tx, c.Repo, c.Name, OCIDigestVersion(st.Digest), c.KeepBuilds); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if reason := c.Recheck(st); reason != "" {
			return kept(reason)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM oci_tags WHERE repo = $1 AND name = $2 AND tag = $3`, c.Repo, c.Name, c.Tag); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return s.emit(ctx, tx, StoreEvent{Type: EventDeleted, Repos: []string{c.Repo}, Name: c.Name, Version: OCIDigestVersion(st.Digest),
			Tags: []string{c.Tag}, Retention: true, Actor: AuditPrincipalSystem})
	})
}

// DeleteOCIManifestIf implements Retention.
func (s *Postgres) DeleteOCIManifestIf(ctx context.Context, c OCIManifestCond) ([]string, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	what := fmt.Sprintf("retention delete oci manifest %s %q %s", c.Repo, c.Name, c.Digest)
	if !storable(c.Repo) || !storable(c.Name) {
		return nil, errOCINotFound("%s", what)
	}
	version := OCIDigestVersion(c.Digest)
	var tags []string
	err := s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		var st OCIManifestState
		var subject []byte
		err := tx.QueryRow(ctx, `SELECT created_at, subject FROM oci_manifests WHERE repo = $1 AND name = $2 AND digest = $3 FOR UPDATE`,
			c.Repo, c.Name, c.Digest[:]).Scan(&st.CreatedAt, &subject)
		if err != nil {
			return wrapRead(err, "%s", what)
		}
		st.CreatedAt = fromDB(st.CreatedAt)
		// Read without a lock: the manifest row is held FOR UPDATE, so no
		// put can point a tag at it (a put holds the row FOR SHARE first),
		// and a tag a put moves away meanwhile only makes it less kept.
		rows, err := tx.Query(ctx, `SELECT tag FROM oci_tags WHERE repo = $1 AND name = $2 AND digest = $3 ORDER BY tag`,
			c.Repo, c.Name, c.Digest[:])
		if err != nil {
			return fmt.Errorf("meta: %s: tags: %w", what, err)
		}
		if st.Tags, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fmt.Errorf("meta: %s: tags: %w", what, err)
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM oci_manifest_refs WHERE repo = $1 AND name = $2 AND kind = $3 AND child = $4`,
			c.Repo, c.Name, OCIRefManifest, c.Digest[:]).Scan(&st.ReferencedBy); err != nil {
			return fmt.Errorf("meta: %s: references: %w", what, err)
		}
		if st.LastAccessed, st.TrackingSince, _, err = lockedAccess(ctx, tx, c.Repo, c.Name, version); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		var subj blob.Digest
		if subject != nil {
			if subj, err = digestFromDB(subject); err != nil {
				return fmt.Errorf("meta: %s: subject: %w", what, err)
			}
		}
		for _, sd := range OCISubjects(subj, st.Tags) {
			live, err := ociLive(ctx, tx, c, sd, st.TrackingSince, MaxOCISubjectDepth)
			if err != nil {
				return fmt.Errorf("meta: %s: subject: %w", what, err)
			}
			if live {
				st.SubjectLive = true
				break
			}
		}
		if st.InBuild, err = inRecentBuild(ctx, tx, c.Repo, c.Name, version, c.KeepBuilds); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if reason := c.Recheck(st); reason != "" {
			return kept(reason)
		}
		// Usage and tag rows are locked only now, in a put's order
		// (lockOCITagsOf), so the subject walk above holds neither: the
		// usage row is the whole repository's.
		if err := lockOCITagsOf(ctx, tx, c.Repo, c.Name, c.Digest); err != nil {
			return fmt.Errorf("meta: %s: tags: %w", what, err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM oci_tags WHERE repo = $1 AND name = $2 AND digest = $3`, c.Repo, c.Name, c.Digest[:]); err != nil {
			return fmt.Errorf("meta: %s: tags: %w", what, err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM oci_manifest_refs WHERE repo = $1 AND name = $2 AND parent = $3`,
			c.Repo, c.Name, c.Digest[:]); err != nil {
			return fmt.Errorf("meta: %s: references: %w", what, err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM oci_manifests WHERE repo = $1 AND name = $2 AND digest = $3`, c.Repo, c.Name, c.Digest[:]); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		tags = st.Tags
		if err := deleteAccess(ctx, tx, c.Repo, c.Name, version); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return s.emit(ctx, tx, StoreEvent{Type: EventDeleted, Repos: []string{c.Repo}, Name: c.Name, Version: version,
			Tags: tags, VersionDeleted: true, Retention: true, Actor: AuditPrincipalSystem})
	})
	if err != nil {
		return nil, err
	}
	if tags == nil {
		tags = []string{}
	}
	return tags, nil
}

// ociLive reports whether manifest d of c's image is held and kept alive:
// tagged (other than by a cosign fallback tag), referenced as a child,
// used since c.UnusedBefore, in a build c.KeepBuilds counts, or itself a referrer (by subject or fallback
// tag) of a live manifest, following at most depth hops. A chain longer
// than that is assumed live: the cutoff keeps, never deletes.
func ociLive(ctx context.Context, tx pgx.Tx, c OCIManifestCond, d blob.Digest, since time.Time, depth int) (bool, error) {
	if depth == 0 {
		return true, nil
	}
	var created time.Time
	var accessed pgtype.Timestamptz
	var subject []byte
	var tags []string
	var referenced bool
	err := tx.QueryRow(ctx, `SELECT m.created_at, a.last_accessed, m.subject,
			COALESCE((SELECT array_agg(t.tag ORDER BY t.tag) FROM oci_tags t WHERE t.repo = m.repo AND t.name = m.name AND t.digest = m.digest), '{}'),
			EXISTS (SELECT 1 FROM oci_manifest_refs r WHERE r.repo = m.repo AND r.name = m.name AND r.kind = $4 AND r.child = m.digest)
		FROM oci_manifests m
		LEFT JOIN access a ON a.repo = m.repo AND a.name = m.name AND a.version = `+ociDigestVersionSQL+`
		WHERE m.repo = $1 AND m.name = $2 AND m.digest = $3`, c.Repo, c.Name, d[:], OCIRefManifest).
		Scan(&created, &accessed, &subject, &tags, &referenced)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return false, nil
	case err != nil:
		return false, err
	}
	if in, err := inRecentBuild(ctx, tx, c.Repo, c.Name, OCIDigestVersion(d), c.KeepBuilds); err != nil || in {
		return in, err
	}
	if referenced || !LastUse(timeOrZero(accessed), fromDB(created), since).Before(c.UnusedBefore) {
		return true, nil
	}
	for _, t := range tags {
		if !IsFallbackTag(t) || MatchOCITag(c.Immutable, t) {
			return true, nil
		}
	}
	var subj blob.Digest
	if subject != nil {
		if subj, err = digestFromDB(subject); err != nil {
			return false, err
		}
	}
	for _, sd := range OCISubjects(subj, tags) {
		live, err := ociLive(ctx, tx, c, sd, since, depth-1)
		if err != nil || live {
			return live, err
		}
	}
	return false, nil
}

// DeleteOCIBlobLinkIf implements Retention.
func (s *Postgres) DeleteOCIBlobLinkIf(ctx context.Context, c OCILinkCond) error {
	if err := c.validate(); err != nil {
		return err
	}
	what := fmt.Sprintf("retention delete oci blob link %s %q %s", c.Repo, c.Name, c.Digest)
	if !storable(c.Repo) || !storable(c.Name) {
		return errOCINotFound("%s", what)
	}
	return s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		var created time.Time
		err := tx.QueryRow(ctx, `SELECT created_at FROM oci_blob_links WHERE repo = $1 AND name = $2 AND digest = $3 FOR UPDATE`,
			c.Repo, c.Name, c.Digest[:]).Scan(&created)
		if err != nil {
			return wrapRead(err, "%s", what)
		}
		var refs int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM oci_manifest_refs WHERE repo = $1 AND name = $2 AND kind = $3 AND child = $4`,
			c.Repo, c.Name, OCIRefBlob, c.Digest[:]).Scan(&refs); err != nil {
			return fmt.Errorf("meta: %s: references: %w", what, err)
		}
		if reason := c.Recheck(fromDB(created), refs); reason != "" {
			return kept(reason)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM oci_blob_links WHERE repo = $1 AND name = $2 AND digest = $3`, c.Repo, c.Name, c.Digest[:]); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		return nil
	})
}

// orphanAccessSQL is, per unit kind, the predicate of an access row a
// whose unit still exists.
var orphanAccessSQL = map[string]string{
	RetentionKindVersion: `EXISTS (SELECT 1 FROM hosted_versions h WHERE h.repo = a.repo AND h.name = a.name AND h.version = a.version)`,
	RetentionKindFile:    `EXISTS (SELECT 1 FROM hosted_files f WHERE f.repo = a.repo AND f.path = a.name AND a.version = '')`,
	// artifacts predates COLLATE "C": the access side takes its collation,
	// so the comparison is defined and artifacts' primary key applies.
	RetentionKindCached: `EXISTS (SELECT 1 FROM artifacts x WHERE x.repo = a.repo COLLATE "default"
		AND x.name = a.name COLLATE "default" AND x.version = a.version COLLATE "default")`,
	RetentionKindManifest: `EXISTS (SELECT 1 FROM oci_manifests m WHERE m.repo = a.repo AND m.name = a.name
		AND m.digest = CASE WHEN a.version ~ '^sha256:[0-9a-f]{64}$' THEN decode(substr(a.version, 8), 'hex') END)`,
}

// SweepOrphanAccess implements Retention.
func (s *Postgres) SweepOrphanAccess(ctx context.Context, repo, kind string, before time.Time, limit int) (int64, error) {
	if err := validateRetentionLimit(limit); err != nil {
		return 0, err
	}
	exists, ok := orphanAccessSQL[kind]
	if !ok {
		return 0, invalid("retention: sweep access of %s: unit kind %q", repo, kind)
	}
	if !storable(repo) {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM access WHERE ctid = ANY (ARRAY (
			SELECT a.ctid FROM access a WHERE a.repo = $1 AND a.last_accessed < $2 AND NOT `+exists+` LIMIT $3))
		AND last_accessed < $2`, repo, toDB(before), limit)
	if err != nil {
		return 0, errRetention("sweep access of "+repo, err)
	}
	return tag.RowsAffected(), nil
}

// factsSweepPage is how many facts one statement of SweepOrphanFacts
// considers.
const factsSweepPage = 1000

// SweepOrphanFacts implements Retention.
func (s *Postgres) SweepOrphanFacts(ctx context.Context, before time.Time) (int64, error) {
	// held is the check that no repository holds a fact's coordinates.
	// Facts are keyed by coordinates, not by repository, and kept while
	// any repository holds the version, so the lookups cannot name a
	// repository: hosted_versions is searched through its (name, version)
	// index (0017), artifacts through its primary key's columns after
	// repo, and oci_manifests through its digest index. An OCI manifest's
	// version is decoded only when it is "sha256:" and 64 hex digits, so
	// no stored version can make decode raise.
	held := func(t string) string {
		return `NOT EXISTS (SELECT 1 FROM hosted_versions h WHERE h.name = ` + t + `.name AND h.version = ` + t + `.version)
			AND NOT EXISTS (SELECT 1 FROM artifacts x WHERE x.ecosystem = ` + t + `.ecosystem COLLATE "default"
				AND x.name = ` + t + `.name COLLATE "default" AND x.version = ` + t + `.version COLLATE "default")
			AND NOT EXISTS (SELECT 1 FROM oci_manifests m WHERE m.name = ` + t + `.name
				AND m.digest = CASE WHEN ` + t + `.version ~ '^sha256:[0-9a-f]{64}$' THEN decode(substr(` + t + `.version, 8), 'hex') END)`
	}
	// Each page is the next factsSweepPage facts past the grace by id,
	// so the table is read once however many are orphaned, and each page
	// deletes in a transaction of its own. SBOMs (ADR 0036) follow the
	// attestations' rule without verified_at; their components and scan
	// results go with them (ON DELETE CASCADE). So do VEX documents
	// (ADR 0101).
	tables := []struct{ name, grace string }{
		{"attestations", `t.created_at < $1 AND (t.verified_at IS NULL OR t.verified_at < $1)`},
		{"sboms", `t.created_at < $1`},
		{"vex_documents", `t.created_at < $1`},
		// The records of content inspection (ADR 0140) are no facts, but
		// are keyed like them and are of no use once the version is gone.
		{"inspections", `t.inspected_at < $1`},
	}
	var n int64
	for _, tb := range tables {
		after := int64(0)
		for {
			var last pgtype.Int8
			var deleted int64
			err := s.inTx(ctx, "retention sweep facts", func(tx pgx.Tx) error {
				if err := tx.QueryRow(ctx, `SELECT max(id) FROM (SELECT id FROM `+tb.name+` t
					WHERE t.id > $2 AND `+tb.grace+` ORDER BY t.id LIMIT $3) p`,
					toDB(before), after, factsSweepPage).Scan(&last); err != nil {
					return fmt.Errorf("%s: %w", tb.name, err)
				}
				if !last.Valid {
					return nil
				}
				tag, err := tx.Exec(ctx, `DELETE FROM `+tb.name+` t WHERE t.id > $2 AND t.id <= $3 AND `+tb.grace+` AND `+held("t"),
					toDB(before), after, last.Int64)
				if err != nil {
					return fmt.Errorf("%s: %w", tb.name, err)
				}
				deleted = tag.RowsAffected()
				return nil
			})
			if err != nil {
				return n, errRetention("sweep facts", err)
			}
			if !last.Valid {
				break
			}
			n += deleted
			after = last.Int64
		}
	}
	return n, nil
}

const retentionRunColumns = `id, started_at, finished_at, mode, trigger, principal, state, forced, summary, error`

func scanRetentionRun(row pgx.Row) (RetentionRun, error) {
	var r RetentionRun
	var finished pgtype.Timestamptz
	var summary []byte
	if err := row.Scan(&r.ID, &r.StartedAt, &finished, &r.Mode, &r.Trigger, &r.Principal, &r.State, &r.Forced, &summary, &r.Error); err != nil {
		return r, err
	}
	r.StartedAt, r.FinishedAt = fromDB(r.StartedAt), timeOrZero(finished)
	if err := json.Unmarshal(summary, &r.Summary); err != nil {
		return r, fmt.Errorf("summary: %w", err)
	}
	return r, nil
}

func marshalSummary(s RetentionSummary) ([]byte, error) {
	if s.Repos == nil {
		s.Repos = []RetentionRepoSummary{}
	}
	return json.Marshal(s)
}

// StartRetentionRun implements Retention.
func (s *Postgres) StartRetentionRun(ctx context.Context, r RetentionRun) (int64, error) {
	r.State = RetentionRunning
	if err := r.validate(); err != nil {
		return 0, err
	}
	summary, err := marshalSummary(r.Summary)
	if err != nil {
		return 0, errRetention("start run", err)
	}
	var id int64
	if err := s.pool.QueryRow(ctx, `INSERT INTO retention_runs (started_at, mode, trigger, principal, state, forced, summary, error)
		VALUES (clock_timestamp(), $1, $2, $3, $4, $5, $6, '') RETURNING id`,
		r.Mode, r.Trigger, r.Principal, r.State, r.Forced, summary).Scan(&id); err != nil {
		return 0, errRetention("start run", err)
	}
	return id, nil
}

// FinishRetentionRun implements Retention.
func (s *Postgres) FinishRetentionRun(ctx context.Context, r RetentionRun) error {
	if err := r.validate(); err != nil {
		return err
	}
	summary, err := marshalSummary(r.Summary)
	if err != nil {
		return errRetention(fmt.Sprintf("finish run %d", r.ID), err)
	}
	// A transaction, so that the run's event is written with its end.
	return s.inTx(ctx, "finish retention run", func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE retention_runs SET finished_at = clock_timestamp(), state = $2, forced = $3, summary = $4, error = $5
			WHERE id = $1`, r.ID, r.State, r.Forced, summary, r.Error)
		if err != nil {
			return errRetention(fmt.Sprintf("finish run %d", r.ID), err)
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("meta: retention run %d: %w", r.ID, ErrNotFound)
		}
		return s.emitData(ctx, tx, EventRetentionFinished, nil, r.Principal, retentionEvent(r))
	})
}

// AddRetentionItems implements Retention.
func (s *Postgres) AddRetentionItems(ctx context.Context, items []RetentionItem) error {
	if len(items) == 0 {
		return nil
	}
	for _, it := range items {
		if err := it.validate(); err != nil {
			return err
		}
	}
	return s.inTx(ctx, "retention: add items", func(tx pgx.Tx) error {
		_, err := tx.CopyFrom(ctx, pgx.Identifier{"retention_items"},
			[]string{"run_id", "repo", "ecosystem", "kind", "name", "version", "action", "reason", "bytes", "age", "last_used"},
			pgx.CopyFromSlice(len(items), func(i int) ([]any, error) {
				it := items[i]
				return []any{it.RunID, it.Repo, it.Ecosystem, it.Kind, it.Name, it.Version, it.Action, it.Reason, it.Bytes,
					nullTime(it.Age), nullTime(it.LastUsed)}, nil
			}))
		if err != nil {
			return errRetention("add items", err)
		}
		return nil
	})
}

// ListRetentionRuns implements Retention.
func (s *Postgres) ListRetentionRuns(ctx context.Context, limit int) ([]RetentionRun, error) {
	if err := validateRetentionLimit(limit); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+retentionRunColumns+` FROM retention_runs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, errRetention("list runs", err)
	}
	runs, err := collect(rows, scanRetentionRun)
	if err != nil {
		return nil, errRetention("list runs", err)
	}
	return runs, nil
}

// GetRetentionRun implements Retention.
func (s *Postgres) GetRetentionRun(ctx context.Context, id int64) (RetentionRun, error) {
	r, err := scanRetentionRun(s.pool.QueryRow(ctx, `SELECT `+retentionRunColumns+` FROM retention_runs WHERE id = $1`, id))
	if err != nil {
		return RetentionRun{}, wrapRead(err, "retention run %d", id)
	}
	return r, nil
}

// ListRetentionItems implements Retention.
func (s *Postgres) ListRetentionItems(ctx context.Context, f RetentionItemFilter) (RetentionItemPage, error) {
	page := RetentionItemPage{Items: []RetentionItem{}, Seqs: []int64{}}
	if err := validateRetentionLimit(f.Limit); err != nil {
		return page, err
	}
	if !storable(f.Repo) || !storable(f.Action) {
		return page, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT seq, repo, ecosystem, kind, name, version, action, reason, bytes, age, last_used
		FROM retention_items WHERE run_id = $1 AND ($2 = '' OR repo = $2) AND ($3 = '' OR action = $3) AND seq > $4
		ORDER BY seq LIMIT $5`, f.RunID, f.Repo, f.Action, f.After, f.Limit)
	if err != nil {
		return page, errRetention("list items", err)
	}
	defer rows.Close()
	for rows.Next() {
		it := RetentionItem{RunID: f.RunID}
		var seq int64
		var age, used pgtype.Timestamptz
		if err := rows.Scan(&seq, &it.Repo, &it.Ecosystem, &it.Kind, &it.Name, &it.Version, &it.Action, &it.Reason, &it.Bytes, &age, &used); err != nil {
			return page, errRetention("list items", err)
		}
		it.Age, it.LastUsed = timeOrZero(age), timeOrZero(used)
		page.Items, page.Seqs = append(page.Items, it), append(page.Seqs, seq)
	}
	if err := rows.Err(); err != nil {
		return page, errRetention("list items", err)
	}
	return page, nil
}

// PurgeRetentionHistory implements Retention.
func (s *Postgres) PurgeRetentionHistory(ctx context.Context, before time.Time) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM retention_runs
		WHERE started_at < $1 AND (state <> $2 OR started_at < $3)`, toDB(before), RetentionRunning, toDB(before.Add(-RetentionRunningGrace))); err != nil {
		return errRetention("purge history", err)
	}
	return nil
}

// ArmRetention implements Retention.
func (s *Postgres) ArmRetention(ctx context.Context, repo, hash string, now time.Time) (time.Time, error) {
	if repo == "" || hash == "" {
		return time.Time{}, invalid("retention: arming needs a repository and a hash")
	}
	if err := checkStorable("retention arming", "repo", repo, "hash", hash); err != nil {
		return time.Time{}, err
	}
	var since time.Time
	err := s.pool.QueryRow(ctx, `WITH up AS (
			INSERT INTO retention_arming (repo, block_hash, since) VALUES ($1, $2, $3)
			ON CONFLICT (repo) DO UPDATE SET block_hash = EXCLUDED.block_hash, since = EXCLUDED.since
			WHERE retention_arming.block_hash <> EXCLUDED.block_hash
			RETURNING since)
		SELECT since FROM up
		UNION ALL SELECT since FROM retention_arming WHERE repo = $1 AND block_hash = $2
		LIMIT 1`, repo, hash, toDB(now)).Scan(&since)
	if err != nil {
		return time.Time{}, errRetention("arm "+repo, err)
	}
	return fromDB(since), nil
}

// PruneRetentionArmingSuffix implements Retention.
func (s *Postgres) PruneRetentionArmingSuffix(ctx context.Context, suffix string, keep []string) error {
	if suffix == "" {
		return invalid("retention: pruning arming by suffix needs a suffix")
	}
	if err := checkStorable("retention arming", "suffix", suffix); err != nil {
		return err
	}
	if keep == nil {
		keep = []string{}
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM retention_arming
		WHERE right(repo, char_length($1)) = $1 AND NOT (repo = ANY($2))`, suffix, keep); err != nil {
		return errRetention("prune arming by suffix", err)
	}
	return nil
}

// PruneRetentionArming implements Retention.
func (s *Postgres) PruneRetentionArming(ctx context.Context, repos []string) error {
	if repos == nil {
		repos = []string{}
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM retention_arming WHERE NOT (repo = ANY($1))`, repos); err != nil {
		return errRetention("prune arming", err)
	}
	return nil
}
