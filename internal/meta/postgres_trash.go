package meta

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/meta/blobguard"
)

// The trash can in Postgres (ADR 0137, migration 0070).
//
// A delete under a TrashIntent keeps TX-1 of ADR 0038: its guard is the
// transaction's first statement. The guard needs the digests of the files
// the delete will remove before the transaction reads them, so the delete
// reads them once outside it (planTrash). Inside, the guard proves each by
// its existing reference, the hosted_files row, and holds its GC lock
// shared to the commit; the rows are then deleted and the entry written
// under that lock, so a GC decision (lock exclusive) sees either the
// hosted_files row or the trash_blobs row, never neither. A file that
// changed between the read and the transaction has a digest the token
// does not cover: insertTrashEntry refuses it, the transaction rolls back
// having deleted nothing, and the delete starts again from the read.

// trashContentRecord is TrashContent as trash_entries.content stores it.
// Its JSON names are the schema: a field is added, never renamed.
type trashContentRecord struct {
	Version        *trashVersionRecord `json:"version,omitempty"`
	VersionDeleted bool                `json:"version_deleted,omitempty"`
	Files          []trashFileRecord   `json:"files"`
	DistTags       []string            `json:"dist_tags,omitempty"`
}

type trashVersionRecord struct {
	Name       string          `json:"name"`
	Version    string          `json:"version"`
	Metadata   json.RawMessage `json:"metadata"`
	Deprecated string          `json:"deprecated,omitempty"`
	Properties Properties      `json:"properties,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
	CreatedBy  string          `json:"created_by"`
}

type trashFileRecord struct {
	Path        string     `json:"path"`
	Name        string     `json:"name"`
	Version     string     `json:"version,omitempty"`
	Digest      string     `json:"sha256"`
	Size        int64      `json:"size"`
	ContentType string     `json:"content_type,omitempty"`
	SHA1        string     `json:"sha1"`
	SHA512      string     `json:"sha512,omitempty"`
	Properties  Properties `json:"properties,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	CreatedBy   string     `json:"created_by"`
}

func encodeTrashContent(c TrashContent) ([]byte, error) {
	rec := trashContentRecord{VersionDeleted: c.VersionDeleted, DistTags: c.DistTags, Files: make([]trashFileRecord, len(c.Files))}
	if v := c.Version; v != nil {
		rec.Version = &trashVersionRecord{Name: v.Name, Version: v.Version, Metadata: json.RawMessage(v.Metadata), Deprecated: v.Deprecated,
			Properties: v.Properties, CreatedAt: toDB(v.CreatedAt), CreatedBy: v.CreatedBy}
	}
	for i, f := range c.Files {
		rec.Files[i] = trashFileRecord{Path: f.Path, Name: f.Name, Version: f.Version, Digest: f.Digest.Hex(), Size: f.Size,
			ContentType: f.ContentType, SHA1: hex.EncodeToString(f.SHA1), SHA512: hex.EncodeToString(f.SHA512),
			Properties: f.Properties, CreatedAt: toDB(f.CreatedAt), CreatedBy: f.CreatedBy}
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("meta: trash content: %w", err)
	}
	return b, nil
}

func decodeTrashContent(repo string, b []byte) (TrashContent, error) {
	var rec trashContentRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return TrashContent{}, fmt.Errorf("meta: trash content: %w", err)
	}
	c := TrashContent{VersionDeleted: rec.VersionDeleted, DistTags: rec.DistTags, Files: make([]HostedFile, len(rec.Files))}
	if v := rec.Version; v != nil {
		c.Version = &HostedVersion{Repo: repo, Name: v.Name, Version: v.Version, Metadata: []byte(v.Metadata), Deprecated: v.Deprecated,
			Properties: v.Properties, CreatedAt: fromDB(v.CreatedAt), CreatedBy: v.CreatedBy}
	}
	for i, f := range rec.Files {
		d, err := blob.ParseHex(f.Digest)
		if err != nil {
			return TrashContent{}, fmt.Errorf("meta: trash content: file %q: %w", f.Path, err)
		}
		sha1, err := hex.DecodeString(f.SHA1)
		if err != nil {
			return TrashContent{}, fmt.Errorf("meta: trash content: file %q: sha1: %w", f.Path, err)
		}
		var sha512 []byte
		if f.SHA512 != "" {
			if sha512, err = hex.DecodeString(f.SHA512); err != nil {
				return TrashContent{}, fmt.Errorf("meta: trash content: file %q: sha512: %w", f.Path, err)
			}
		}
		c.Files[i] = HostedFile{Repo: repo, Path: f.Path, Name: f.Name, Version: f.Version, Digest: d, Size: f.Size,
			ContentType: f.ContentType, SHA1: sha1, SHA512: sha512, Properties: f.Properties,
			CreatedAt: fromDB(f.CreatedAt), CreatedBy: f.CreatedBy}
	}
	return c, nil
}

// trashPlan is what a delete read before its transaction: whether its
// context asks for the trash, and then the digests of the files it is
// about to delete.
type trashPlan struct {
	on      bool
	intent  TrashIntent
	digests []blob.Digest
	// emit writes the trash.moved event of an entry.
	emit func(ctx context.Context, tx pgx.Tx, e TrashEntry) error
}

// errTrashChanged is returned inside a delete's transaction when the files
// are not the ones its plan read: the delete plans again.
var errTrashChanged = errors.New("the files changed while they were being moved to the trash")

// trashAttempts is how many times a delete under a TrashIntent plans.
const trashAttempts = 5

// withTrashPlan runs fn, a delete of the files of repo matching where
// (over $1 = repo, then args), with the plan of the context's intent, and
// again with a new plan while fn fails because the files changed under it.
// Without an intent the plan is empty and fn runs once, as the delete did
// before the trash existed.
func (s *Postgres) withTrashPlan(ctx context.Context, what, repo, where string, args []any, fn func(trashPlan) error) error {
	intent, on, err := TrashFrom(ctx)
	if err != nil {
		return fmt.Errorf("meta: %s: %w", what, err)
	}
	if !on {
		return fn(trashPlan{})
	}
	for attempt := 1; ; attempt++ {
		rows, err := s.pool.Query(ctx, `SELECT DISTINCT digest FROM hosted_files WHERE repo = $1 AND `+where, append([]any{repo}, args...)...)
		if err != nil {
			return fmt.Errorf("meta: %s: files for the trash: %w", what, err)
		}
		ds, err := collect(rows, func(row pgx.Row) (blob.Digest, error) {
			var b []byte
			if err := row.Scan(&b); err != nil {
				return blob.Digest{}, err
			}
			return digestFromDB(b)
		})
		if err != nil {
			return fmt.Errorf("meta: %s: files for the trash: %w", what, err)
		}
		err = fn(trashPlan{on: true, intent: intent, digests: ds, emit: func(ctx context.Context, tx pgx.Tx, e TrashEntry) error {
			return s.emitData(ctx, tx, EventTrashMoved, []string{e.Repo}, e.DeletedBy, trashEvent(e))
		}})
		if !errors.Is(err, errTrashChanged) {
			return err
		}
		if attempt == trashAttempts || ctx.Err() != nil {
			return fmt.Errorf("meta: %s: %w: %w", what, ErrConflict, err)
		}
	}
}

// refs are the references the delete's guard proves: none without the
// trash, so the guard then sends no statement.
func (p trashPlan) refs() []BlobRef { return existingRefs(p.digests) }

// guardErr is the error of a delete whose guard failed with err. A digest
// a file's row references always passes the guard, so ErrBlobUnpinned
// means a file the plan read is gone or replaced: plan again.
func (p trashPlan) guardErr(what string, err error) error {
	if p.on && errors.Is(err, ErrBlobUnpinned) {
		return fmt.Errorf("meta: %s: %w: %w", what, errTrashChanged, err)
	}
	return fmt.Errorf("meta: %s: %w", what, err)
}

// versions reads, and locks until the commit, the rows of the versions of
// repo matching where (over $1 = repo, then args), as they are before the
// delete. Without the trash it reads nothing.
func (p trashPlan) versions(ctx context.Context, tx pgx.Tx, repo, where string, args ...any) ([]HostedVersion, error) {
	if !p.on {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT name, `+hostedVersionColumns+` FROM hosted_versions WHERE repo = $1 AND `+where+`
		ORDER BY name, version FOR UPDATE`, append([]any{repo}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("versions for the trash: %w", err)
	}
	vs, err := collect(rows, func(row pgx.Row) (HostedVersion, error) {
		v := HostedVersion{Repo: repo}
		var created time.Time
		var properties []byte
		err := row.Scan(&v.Name, &v.Version, &v.Metadata, &v.Deprecated, &created, &v.CreatedBy, &properties)
		if err != nil {
			return HostedVersion{}, err
		}
		if v.Properties, err = propertiesFromDB(properties); err != nil {
			return HostedVersion{}, err
		}
		v.CreatedAt = fromDB(created)
		return v, nil
	})
	if err != nil {
		return nil, fmt.Errorf("versions for the trash: %w", err)
	}
	return vs, nil
}

// write moves what the delete removed to the trash: versions as
// trashPlan.versions read them, deleted whether their rows went,
// files the files removed and tags the dist-tags removed. Without the
// trash it writes nothing.
func (p trashPlan) write(ctx context.Context, tx pgx.Tx, tok *blobguard.Token, repo string, versions []HostedVersion, deleted bool, files []HostedFile, tags map[string]string) error {
	if !p.on {
		return nil
	}
	for _, e := range NewTrashEntries(p.intent, repo, versions, deleted, files, tags) {
		id, err := insertTrashEntry(ctx, tx, tok, e)
		if err != nil {
			if errors.Is(err, ErrBlobUnpinned) {
				return fmt.Errorf("%w: %w", errTrashChanged, err)
			}
			return fmt.Errorf("trash: %w", err)
		}
		if e.ID = id; p.emit != nil {
			if err := p.emit(ctx, tx, e); err != nil {
				return err
			}
		}
	}
	return nil
}

// deleteDistTags deletes the dist-tags of the package naming version, or
// all of them when version is nil, and returns them, tag to version.
func deleteDistTags(ctx context.Context, tx pgx.Tx, repo, name string, version *string) (map[string]string, error) {
	rows, err := tx.Query(ctx, `DELETE FROM hosted_dist_tags WHERE repo = $1 AND name = $2 AND ($3::text IS NULL OR version = $3)
		RETURNING tag, version`, repo, name, version)
	if err != nil {
		return nil, err
	}
	type tv struct{ tag, version string }
	tags, err := collect(rows, func(row pgx.Row) (tv, error) {
		var t tv
		err := row.Scan(&t.tag, &t.version)
		return t, err
	})
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(tags))
	for _, t := range tags {
		out[t.tag] = t.version
	}
	return out, nil
}

const trashEntryColumns = `id, repo, kind, name, version, deleted_at, deleted_by, cause, expires_at, files, size`

func scanTrashEntry(row pgx.Row, content *[]byte) (TrashEntry, error) {
	var e TrashEntry
	dest := []any{&e.ID, &e.Repo, &e.Kind, &e.Name, &e.Version, &e.DeletedAt, &e.DeletedBy, &e.Cause, &e.ExpiresAt, &e.Files, &e.Size}
	if content != nil {
		dest = append(dest, content)
	}
	if err := row.Scan(dest...); err != nil {
		return TrashEntry{}, err
	}
	e.DeletedAt, e.ExpiresAt = fromDB(e.DeletedAt), fromDB(e.ExpiresAt)
	return e, nil
}

func scanTrashSummary(row pgx.Row) (TrashEntry, error) { return scanTrashEntry(row, nil) }

// ListTrash implements Trash.
func (s *Postgres) ListTrash(ctx context.Context, f TrashFilter) ([]TrashEntry, error) {
	f, err := f.Normalize()
	if err != nil {
		return nil, err
	}
	if !storable(f.Repo) || !storable(f.Name) || !storable(f.DeletedBy) {
		return []TrashEntry{}, nil
	}
	var where []string
	var args []any
	add := func(cond string, arg any) {
		args = append(args, arg)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if f.Repo != "" {
		add("repo = $%d", f.Repo)
	}
	if f.Name != "" {
		add("name = $%d", f.Name)
	}
	if f.DeletedBy != "" {
		add("deleted_by = $%d", f.DeletedBy)
	}
	if f.Cause != "" {
		add("cause = $%d", f.Cause)
	}
	if !f.Since.IsZero() {
		add("deleted_at >= $%d", f.Since)
	}
	if !f.Until.IsZero() {
		add("deleted_at < $%d", f.Until)
	}
	if f.Before > 0 {
		add("id < $%d", f.Before)
	}
	q := `SELECT ` + trashEntryColumns + ` FROM trash_entries`
	if len(where) > 0 {
		q += ` WHERE ` + strings.Join(where, " AND ")
	}
	args = append(args, f.Limit)
	rows, err := s.pool.Query(ctx, q+fmt.Sprintf(` ORDER BY id DESC LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("meta: list trash: %w", err)
	}
	out, err := collect(rows, scanTrashSummary)
	if err != nil {
		return nil, fmt.Errorf("meta: list trash: %w", err)
	}
	return out, nil
}

// GetTrashEntry implements Trash.
func (s *Postgres) GetTrashEntry(ctx context.Context, id int64) (TrashEntry, error) {
	var content []byte
	e, err := scanTrashEntry(s.pool.QueryRow(ctx, `SELECT `+trashEntryColumns+`, content FROM trash_entries WHERE id = $1`, id), &content)
	if err != nil {
		return TrashEntry{}, wrapRead(err, "trash entry %d", id)
	}
	if e.Content, err = decodeTrashContent(e.Repo, content); err != nil {
		return TrashEntry{}, err
	}
	return e, nil
}

// RestoreTrash implements Trash. The entry is read before the transaction
// for its digests, as a delete reads its files (TX-1): the guard proves
// each by the entry's own trash_blobs row, the entry is then locked, so a
// purge or another restore of it waits and finds it gone, and the files
// are written as a publish writes them, under the guard's locks, before
// the entry's references go with it.
func (s *Postgres) RestoreTrash(ctx context.Context, r TrashRestore) (TrashRestored, error) {
	if r.Actor == "" || !storable(r.Actor) {
		return TrashRestored{}, invalid("trash restore: an actor is required")
	}
	now := toDB(r.Now)
	if r.Now.IsZero() {
		now = toDB(time.Now())
	}
	e, err := s.GetTrashEntry(ctx, r.ID)
	if err != nil {
		return TrashRestored{}, err
	}
	if r.Repo != "" && e.Repo != r.Repo {
		return TrashRestored{}, errTrashNotFound(r.ID)
	}
	p, err := e.RestorePublish(r)
	if err != nil {
		return TrashRestored{}, err
	}
	if p, err = p.Normalize(); err != nil {
		return TrashRestored{}, err
	}
	what := fmt.Sprintf("restore trash entry %d (%s %q %q)", e.ID, e.Repo, e.Name, e.Version)
	res := TrashRestored{Entry: e}
	err = s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		res.SkippedDistTags = nil
		tok, err := s.guard(ctx, tx, existingRefs(e.Content.Digests())...)
		if err != nil {
			if errors.Is(err, ErrBlobUnpinned) {
				// Nothing references a blob of the entry: it was purged or
				// restored since it was read.
				return errTrashNotFound(e.ID)
			}
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM trash_entries WHERE id = $1 FOR UPDATE`, e.ID).Scan(&one); err != nil {
			return wrapRead(err, "trash entry %d", e.ID)
		}
		put, err := putHostedTx(ctx, tx, tok, p, what)
		if err != nil {
			return err
		}
		for _, tag := range e.Content.DistTags {
			ct, err := tx.Exec(ctx, `INSERT INTO hosted_dist_tags (repo, name, tag, version) VALUES ($1, $2, $3, $4)
				ON CONFLICT (repo, name, tag) DO NOTHING`, e.Repo, e.Name, tag, e.Version)
			if err != nil {
				return fmt.Errorf("meta: %s: dist-tag %q: %w", what, tag, err)
			}
			if ct.RowsAffected() == 0 {
				res.SkippedDistTags = append(res.SkippedDistTags, tag)
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO access (repo, name, version, last_accessed, imported_at) VALUES ($1, $2, $3, $4, $4)
			ON CONFLICT (repo, name, version) DO UPDATE SET
				last_accessed = greatest(access.last_accessed, EXCLUDED.last_accessed),
				imported_at = greatest(access.imported_at, EXCLUDED.imported_at)`, e.Repo, e.Name, e.Version, now); err != nil {
			return fmt.Errorf("meta: %s: access: %w", what, err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM trash_entries WHERE id = $1`, e.ID); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := s.emitData(ctx, tx, EventTrashRestored, []string{e.Repo}, r.Actor, trashEvent(e)); err != nil {
			return err
		}
		return s.emit(ctx, tx, publishedEvent(p, put, r.Actor))
	})
	if err != nil {
		return TrashRestored{}, err
	}
	return res, nil
}

// PurgeTrash implements Trash.
func (s *Postgres) PurgeTrash(ctx context.Context, id int64, repo string) (TrashEntry, error) {
	if !storable(repo) {
		return TrashEntry{}, errTrashNotFound(id)
	}
	var e TrashEntry
	// A transaction, so that the event is written with the purge.
	err := s.inTx(ctx, "purge trash entry", func(tx pgx.Tx) (err error) {
		if e, err = scanTrashSummary(tx.QueryRow(ctx, `DELETE FROM trash_entries WHERE id = $1 AND ($2 = '' OR repo = $2)
			RETURNING `+trashEntryColumns, id, repo)); err != nil {
			return wrapRead(err, "trash entry %d", id)
		}
		return s.emitData(ctx, tx, EventTrashPurged, []string{e.Repo}, "", trashEvent(e))
	})
	if err != nil {
		return TrashEntry{}, err
	}
	return e, nil
}

// PurgeTrashBefore implements Trash.
func (s *Postgres) PurgeTrashBefore(ctx context.Context, repo string, expiresBefore time.Time, limit int) ([]TrashEntry, error) {
	f, err := TrashFilter{Limit: limit}.Normalize()
	if err != nil {
		return nil, err
	}
	if !storable(repo) {
		return []TrashEntry{}, nil
	}
	var before *time.Time
	if !expiresBefore.IsZero() {
		t := toDB(expiresBefore)
		before = &t
	}
	// SKIP LOCKED: an entry a restore holds is left for it.
	var out []TrashEntry
	err = s.inTx(ctx, "purge trash", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `DELETE FROM trash_entries WHERE id IN (
				SELECT id FROM trash_entries WHERE ($1 = '' OR repo = $1) AND ($2::timestamptz IS NULL OR expires_at < $2)
				ORDER BY id LIMIT $3 FOR UPDATE SKIP LOCKED)
			RETURNING `+trashEntryColumns, repo, before, f.Limit)
		if err != nil {
			return fmt.Errorf("meta: purge trash: %w", err)
		}
		if out, err = collect(rows, scanTrashSummary); err != nil {
			return fmt.Errorf("meta: purge trash: %w", err)
		}
		for _, e := range out {
			if err := s.emitData(ctx, tx, EventTrashPurged, []string{e.Repo}, AuditPrincipalSystem, trashEvent(e)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b TrashEntry) int { return int(a.ID - b.ID) })
	return out, nil
}

// TrashUsage implements Trash.
func (s *Postgres) TrashUsage(ctx context.Context) ([]TrashUsage, error) {
	rows, err := s.pool.Query(ctx, `SELECT repo, count(*), coalesce(sum(size), 0)::bigint FROM trash_entries GROUP BY repo ORDER BY repo COLLATE "C"`)
	if err != nil {
		return nil, fmt.Errorf("meta: trash usage: %w", err)
	}
	out, err := collect(rows, func(row pgx.Row) (TrashUsage, error) {
		var u TrashUsage
		err := row.Scan(&u.Repo, &u.Entries, &u.Bytes)
		return u, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: trash usage: %w", err)
	}
	return out, nil
}
