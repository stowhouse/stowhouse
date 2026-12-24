package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// ExportSnapshot implements Exporter with one REPEATABLE READ, read-only
// transaction: every query in it sees the database as of its first
// statement, whatever commits meanwhile. Rows stream from the server as fn
// consumes them; nothing is collected whole.
func (s *Postgres) ExportSnapshot(ctx context.Context, fn func(ExportSnapshot) error) (err error) {
	// The snapshot is fixed under the replication feed's lock, so the
	// highest change sequence number it sees (ExportInfo.ChangesSeq) has
	// every lower one committed before it (ADR 0045).
	var started bool
	tx, release, err := s.feedSnapshot(ctx, `SELECT true`, nil, &started)
	// An export is not in a hurry: it waits out long commits in turns,
	// giving writers the lock between them.
	for errors.Is(err, ErrFeedBusy) {
		select {
		case <-ctx.Done():
			return fmt.Errorf("meta: export snapshot: %w", errors.Join(err, ctx.Err()))
		case <-time.After(feedLockTimeout / 2):
		}
		tx, release, err = s.feedSnapshot(ctx, `SELECT true`, nil, &started)
	}
	if err != nil {
		return fmt.Errorf("meta: export snapshot: %w", err)
	}
	defer release()
	defer func() {
		if err != nil {
			err = errors.Join(err, rollback(tx))
		}
	}()
	if err := fn(pgSnapshot{tx: tx, latest: s.latest}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("meta: export snapshot: %w", err)
	}
	return nil
}

type pgSnapshot struct {
	tx     pgx.Tx
	latest int
}

// each runs q and calls scan for every row, stopping at its first error.
func (p pgSnapshot) each(ctx context.Context, what, q string, args []any, scan func(pgx.Row) error) error {
	rows, err := p.tx.Query(ctx, q, args...)
	if err != nil {
		return fmt.Errorf("meta: export %s: %w", what, err)
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("meta: export %s: %w", what, err)
	}
	return nil
}

// repoArgs are the parameters of a "($1 OR repo = ANY($2))" filter.
func repoArgs(repos []string) []any {
	if repos == nil {
		return []any{true, []string{}}
	}
	return []any{false, repos}
}

// scanErr wraps a scan failure of what.
func scanErr(what string, err error) error { return fmt.Errorf("meta: export %s: %w", what, err) }

func (p pgSnapshot) Info(ctx context.Context) (ExportInfo, error) {
	var info ExportInfo
	if err := p.tx.QueryRow(ctx, `SELECT (SELECT install_id FROM gc_state),
		(SELECT coalesce(max(version), 0) FROM schema_migrations),
		(SELECT greatest(coalesce((SELECT max(seq) FROM repository_changes), 0),
			coalesce((SELECT max(horizon) FROM repository_change_horizons), 0)))`).Scan(&info.InstallID, &info.SchemaMigration, &info.ChangesSeq); err != nil {
		return ExportInfo{}, fmt.Errorf("meta: export info: %w", err)
	}
	return info, nil
}

func (p pgSnapshot) RuntimeRules(ctx context.Context, fn func(RuntimeRule) error) error {
	return p.each(ctx, "runtime rules", `SELECT `+runtimeRuleColumns+` FROM runtime_rules ORDER BY name COLLATE "C"`, nil,
		func(row pgx.Row) error {
			r, err := scanRuntimeRule(row)
			if err != nil {
				return scanErr("runtime rules", err)
			}
			return fn(r)
		})
}

func (p pgSnapshot) RuntimeRepositories(ctx context.Context, fn func(RuntimeRepository) error) error {
	return p.each(ctx, "runtime repositories", `SELECT `+runtimeRepoColumns+` FROM runtime_repositories ORDER BY name COLLATE "C"`, nil,
		func(row pgx.Row) error {
			r, err := scanRuntimeRepo(row)
			if err != nil {
				return scanErr("runtime repositories", err)
			}
			slices.Sort(r.RuleRefs)
			return fn(r)
		})
}

func (p pgSnapshot) FederationRules(ctx context.Context, fn func(FederationRule) error) error {
	return p.each(ctx, "federation rules", `SELECT `+federationRuleColumns+` FROM federation_rules ORDER BY name`, nil,
		func(row pgx.Row) error {
			r, err := scanFederationRule(row)
			if err != nil {
				return scanErr("federation rules", err)
			}
			return fn(r)
		})
}

func (p pgSnapshot) Versions(ctx context.Context, repos []string, cache bool, fn func(ExportVersion) error) error {
	args := repoArgs(repos)
	err := p.each(ctx, "hosted versions", `SELECT repo, name, version FROM hosted_versions WHERE ($1 OR repo = ANY($2))`, args,
		func(row pgx.Row) error {
			v := ExportVersion{Kind: ExportVersionHosted}
			if err := row.Scan(&v.Repo, &v.Name, &v.Version); err != nil {
				return scanErr("hosted versions", err)
			}
			return fn(v)
		})
	if err != nil {
		return err
	}
	err = p.each(ctx, "oci manifests", `SELECT repo, name, digest FROM oci_manifests WHERE ($1 OR repo = ANY($2))`, args,
		func(row pgx.Row) error {
			v := ExportVersion{Kind: ExportVersionOCI}
			var digest []byte
			if err := row.Scan(&v.Repo, &v.Name, &digest); err != nil {
				return scanErr("oci manifests", err)
			}
			d, err := digestFromDB(digest)
			if err != nil {
				return scanErr("oci manifests", err)
			}
			v.Version = d.String()
			return fn(v)
		})
	if err != nil || !cache {
		return err
	}
	return p.each(ctx, "artifacts", `SELECT DISTINCT repo, ecosystem, name, version FROM artifacts WHERE ($1 OR repo = ANY($2))`, args,
		func(row pgx.Row) error {
			v := ExportVersion{Kind: ExportVersionArtifact}
			if err := row.Scan(&v.Repo, &v.Ecosystem, &v.Name, &v.Version); err != nil {
				return scanErr("artifacts", err)
			}
			return fn(v)
		})
}

func (p pgSnapshot) Attestations(ctx context.Context, fn func(Attestation) error) error {
	return p.each(ctx, "attestations", `SELECT `+attestationColumns+` FROM attestations
		ORDER BY ecosystem, name, version, artifact_digest, bundle_digest`, nil,
		func(row pgx.Row) error {
			a, err := scanAttestation(row)
			if err != nil {
				return scanErr("attestations", err)
			}
			a.ID = 0
			return fn(a)
		})
}

// sbomRowsSQL selects SBOMs with their components, for scanSBOMRow. The
// components come as one JSON array per SBOM, each element [name,
// version, purl, licences], in document order: licences are arrays of
// differing lengths, which a SQL array cannot nest.
const sbomRowsSQL = `SELECT s.ecosystem, s.name, s.version, s.artifact_digest, s.format, s.spec_version,
			s.document_name, s.tool, s.document_digest, s.document_size, s.components, s.source, s.created_at, s.created_by,
			CASE s.encoding WHEN 'json' THEN '' ELSE s.encoding END, c.comps
		FROM sboms s
		LEFT JOIN LATERAL (
			SELECT jsonb_agg(jsonb_build_array(sc.name, sc.version, sc.purl, sc.licences) ORDER BY sc.ordinal) AS comps
			FROM sbom_components sc WHERE sc.sbom_id = s.id
		) c ON true`

// scanSBOMRow scans a row of sbomRowsSQL; the SBOM's ID is zero.
func scanSBOMRow(row pgx.Row) (SBOM, []SBOMComponent, error) {
	var s SBOM
	var artifact, document, comps []byte
	var created time.Time
	if err := row.Scan(&s.Coordinates.Ecosystem, &s.Coordinates.Name, &s.Coordinates.Version, &artifact,
		&s.Format, &s.SpecVersion, &s.Name, &s.Tool, &document, &s.DocumentSize, &s.Components, &s.Source,
		&created, &s.CreatedBy, &s.Encoding, &comps); err != nil {
		return SBOM{}, nil, err
	}
	var err error
	if s.ArtifactDigest, err = digestFromDB(artifact); err != nil {
		return SBOM{}, nil, err
	}
	if s.DocumentDigest, err = digestFromDB(document); err != nil {
		return SBOM{}, nil, err
	}
	s.CreatedAt = fromDB(created)
	components, err := decodeSBOMComponents(comps)
	if err != nil {
		return SBOM{}, nil, err
	}
	return s, components, nil
}

func (p pgSnapshot) SBOMs(ctx context.Context, fn func(SBOM, []SBOMComponent) error) error {
	return p.each(ctx, "sboms", sbomRowsSQL+`
		ORDER BY s.ecosystem, s.name, s.version, s.artifact_digest, s.document_digest`, nil,
		func(row pgx.Row) error {
			s, components, err := scanSBOMRow(row)
			if err != nil {
				return scanErr("sboms", err)
			}
			return fn(s, components)
		})
}

// decodeSBOMComponents decodes the [name, version, purl, licences]
// arrays SBOMs aggregates; NULL (no components) is an empty list.
func decodeSBOMComponents(b []byte) ([]SBOMComponent, error) {
	out := []SBOMComponent{}
	if b == nil {
		return out, nil
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(b, &rows); err != nil {
		return nil, err
	}
	for _, r := range rows {
		var c SBOMComponent
		var lic []string
		if err := json.Unmarshal(r, &[]any{&c.Name, &c.Version, &c.PURL, &lic}); err != nil {
			return nil, err
		}
		if len(lic) > 0 {
			c.Licences = lic
		}
		out = append(out, c)
	}
	return out, nil
}

func (p pgSnapshot) HostedClaims(ctx context.Context, repos []string, fn func(HostedClaim) error) error {
	return p.each(ctx, "hosted claims", `SELECT repo, name, claimed_at, claimed_by FROM hosted_names
		WHERE ($1 OR repo = ANY($2)) ORDER BY repo, name`, repoArgs(repos),
		func(row pgx.Row) error {
			var c HostedClaim
			var at time.Time
			if err := row.Scan(&c.Repo, &c.Name, &at, &c.ClaimedBy); err != nil {
				return scanErr("hosted claims", err)
			}
			c.ClaimedAt = fromDB(at)
			return fn(c)
		})
}

// hostedVersionRowsSQL selects hosted versions with their files, for
// scanHostedVersionRow. The files come as parallel arrays, each ordered
// by path, from one lateral aggregate per version: one streaming query,
// no JSON round trip of timestamps.
const hostedVersionRowsSQL = `SELECT v.repo, v.name, v.version, v.metadata, v.deprecated, v.created_at, v.created_by, v.properties,
			f.paths, f.digests, f.sizes, f.types, f.sha1s, f.sha512s, f.created, f.creators
		FROM hosted_versions v
		LEFT JOIN LATERAL (
			SELECT array_agg(path ORDER BY path) AS paths, array_agg(digest ORDER BY path) AS digests,
				array_agg(size ORDER BY path) AS sizes, array_agg(content_type ORDER BY path) AS types,
				array_agg(sha1 ORDER BY path) AS sha1s, array_agg(sha512 ORDER BY path) AS sha512s,
				array_agg(created_at ORDER BY path) AS created, array_agg(created_by ORDER BY path) AS creators
			FROM hosted_files hf WHERE hf.repo = v.repo AND hf.name = v.name AND hf.version = v.version
		) f ON true`

// scanHostedVersionRow scans a row of hostedVersionRowsSQL.
func scanHostedVersionRow(row pgx.Row) (HostedVersion, []HostedFile, error) {
	var v HostedVersion
	var created time.Time
	var paths, types, creators []string
	var digests, sha1s, sha512s [][]byte
	var properties []byte
	var sizes []int64
	var fileTimes []time.Time
	if err := row.Scan(&v.Repo, &v.Name, &v.Version, &v.Metadata, &v.Deprecated, &created, &v.CreatedBy, &properties,
		&paths, &digests, &sizes, &types, &sha1s, &sha512s, &fileTimes, &creators); err != nil {
		return HostedVersion{}, nil, err
	}
	v.CreatedAt = fromDB(created)
	var err error
	if v.Properties, err = propertiesFromDB(properties); err != nil {
		return HostedVersion{}, nil, err
	}
	files := make([]HostedFile, len(paths))
	for i := range paths {
		d, err := digestFromDB(digests[i])
		if err != nil {
			return HostedVersion{}, nil, err
		}
		files[i] = HostedFile{Repo: v.Repo, Path: paths[i], Name: v.Name, Version: v.Version, Digest: d,
			Size: sizes[i], ContentType: types[i], SHA1: sha1s[i], SHA512: sha512s[i],
			CreatedAt: fromDB(fileTimes[i]), CreatedBy: creators[i]}
	}
	return v, files, nil
}

func (p pgSnapshot) HostedVersions(ctx context.Context, repos []string, fn func(HostedVersion, []HostedFile) error) error {
	return p.each(ctx, "hosted versions", hostedVersionRowsSQL+`
		WHERE ($1 OR v.repo = ANY($2)) ORDER BY v.repo, v.name, v.version`, repoArgs(repos),
		func(row pgx.Row) error {
			v, files, err := scanHostedVersionRow(row)
			if err != nil {
				return scanErr("hosted versions", err)
			}
			return fn(v, files)
		})
}

// scanVersionlessFile scans "repo, "+hostedFileColumns.
func scanVersionlessFile(row pgx.Row) (HostedFile, error) {
	var f HostedFile
	var version *string
	var digest, properties []byte
	var created time.Time
	if err := row.Scan(&f.Repo, &f.Path, &f.Name, &version, &digest, &f.Size, &f.ContentType, &f.SHA1, &f.SHA512, &created, &f.CreatedBy, &properties); err != nil {
		return HostedFile{}, err
	}
	d, err := digestFromDB(digest)
	if err != nil {
		return HostedFile{}, err
	}
	f.Digest, f.CreatedAt = d, fromDB(created)
	f.Properties, err = propertiesFromDB(properties)
	return f, err
}

func (p pgSnapshot) HostedFiles(ctx context.Context, repos []string, fn func(HostedFile) error) error {
	return p.each(ctx, "hosted files", `SELECT repo, `+hostedFileColumns+` FROM hosted_files
		WHERE version IS NULL AND ($1 OR repo = ANY($2)) ORDER BY repo, path`, repoArgs(repos),
		func(row pgx.Row) error {
			f, err := scanVersionlessFile(row)
			if err != nil {
				return scanErr("hosted files", err)
			}
			return fn(f)
		})
}

func (p pgSnapshot) HostedDistTags(ctx context.Context, repos []string, fn func(HostedDistTag) error) error {
	return p.each(ctx, "hosted dist-tags", `SELECT repo, name, tag, version FROM hosted_dist_tags
		WHERE ($1 OR repo = ANY($2)) ORDER BY repo, name, tag`, repoArgs(repos),
		func(row pgx.Row) error {
			var t HostedDistTag
			if err := row.Scan(&t.Repo, &t.Name, &t.Tag, &t.Version); err != nil {
				return scanErr("hosted dist-tags", err)
			}
			return fn(t)
		})
}

func (p pgSnapshot) OCIBlobLinks(ctx context.Context, repos []string, fn func(OCIBlobLink) error) error {
	return p.each(ctx, "oci blob links", `SELECT repo, name, digest, created_at, created_by FROM oci_blob_links
		WHERE ($1 OR repo = ANY($2)) ORDER BY repo, name, digest`, repoArgs(repos),
		func(row pgx.Row) error {
			var l OCIBlobLink
			var digest []byte
			var created time.Time
			if err := row.Scan(&l.Repo, &l.Name, &digest, &created, &l.CreatedBy); err != nil {
				return scanErr("oci blob links", err)
			}
			d, err := digestFromDB(digest)
			if err != nil {
				return scanErr("oci blob links", err)
			}
			l.Digest, l.CreatedAt = d, fromDB(created)
			return fn(l)
		})
}

// manifestRowsSQL selects OCI manifests with their references, for
// scanManifestRow.
const manifestRowsSQL = `SELECT m.repo, m.name, m.digest, m.media_type, m.artifact_type, m.subject, m.annotations, m.size,
			m.created_at, m.created_by, r.kinds, r.children
		FROM oci_manifests m
		LEFT JOIN LATERAL (
			SELECT array_agg(kind ORDER BY kind, child) AS kinds, array_agg(child ORDER BY kind, child) AS children
			FROM oci_manifest_refs mr WHERE mr.repo = m.repo AND mr.name = m.name AND mr.parent = m.digest
		) r ON true`

// scanManifestRow scans a row of manifestRowsSQL.
func scanManifestRow(row pgx.Row) (OCIManifest, []OCIRef, error) {
	var m OCIManifest
	var digest, subject []byte
	var created time.Time
	var kinds []string
	var children [][]byte
	if err := row.Scan(&m.Repo, &m.Name, &digest, &m.MediaType, &m.ArtifactType, &subject, &m.Annotations, &m.Size,
		&created, &m.CreatedBy, &kinds, &children); err != nil {
		return OCIManifest{}, nil, err
	}
	var err error
	if m.Digest, err = digestFromDB(digest); err != nil {
		return OCIManifest{}, nil, err
	}
	if subject != nil {
		if m.Subject, err = digestFromDB(subject); err != nil {
			return OCIManifest{}, nil, err
		}
	}
	m.CreatedAt = fromDB(created)
	refs := make([]OCIRef, len(kinds))
	for i := range kinds {
		d, err := digestFromDB(children[i])
		if err != nil {
			return OCIManifest{}, nil, err
		}
		refs[i] = OCIRef{Kind: kinds[i], Digest: d}
	}
	return m, refs, nil
}

func (p pgSnapshot) OCIManifests(ctx context.Context, repos []string, fn func(OCIManifest, []OCIRef) error) error {
	return p.each(ctx, "oci manifests", manifestRowsSQL+`
		WHERE ($1 OR m.repo = ANY($2)) ORDER BY m.repo, m.name, m.digest`, repoArgs(repos),
		func(row pgx.Row) error {
			m, refs, err := scanManifestRow(row)
			if err != nil {
				return scanErr("oci manifests", err)
			}
			return fn(m, refs)
		})
}

func (p pgSnapshot) OCITags(ctx context.Context, repos []string, fn func(OCITag) error) error {
	return p.each(ctx, "oci tags", `SELECT repo, name, tag, digest, updated_at FROM oci_tags
		WHERE ($1 OR repo = ANY($2)) ORDER BY repo, name, tag`, repoArgs(repos),
		func(row pgx.Row) error {
			t, err := scanOCITag(row)
			if err != nil {
				return scanErr("oci tags", err)
			}
			return fn(t)
		})
}

func (p pgSnapshot) Promotions(ctx context.Context, repos []string, fn func(Promotion) error) error {
	return p.each(ctx, "promotions", `SELECT id, source_repo, target_repo, name, version, moved, replaced, files, promoted_at, promoted_by
		FROM promotions WHERE version <> '' AND ($1 OR source_repo = ANY($2) OR target_repo = ANY($2)) ORDER BY id`, repoArgs(repos),
		func(row pgx.Row) error {
			var pr Promotion
			var files []byte
			var at time.Time
			if err := row.Scan(&pr.ID, &pr.From, &pr.To, &pr.Name, &pr.Version, &pr.Move, &pr.Replaced, &files, &at, &pr.Actor); err != nil {
				return scanErr("promotions", err)
			}
			var err error
			if pr.Files, err = decodePromotedFiles(files); err != nil {
				return scanErr("promotions", err)
			}
			pr.Time = fromDB(at)
			return fn(pr)
		})
}

func (p pgSnapshot) Documents(ctx context.Context, repos []string, fn func(Document) error) error {
	return p.each(ctx, "documents", `SELECT repo, key, etag, last_modified, content_type, fetched_at, digest, size
		FROM documents WHERE NOT not_found AND ($1 OR repo = ANY($2)) ORDER BY repo COLLATE "C", key COLLATE "C"`, repoArgs(repos),
		func(row pgx.Row) error {
			var d Document
			var etag, lastModified, contentType, digest []byte
			var fetched time.Time
			if err := row.Scan(&d.Repo, &d.Key, &etag, &lastModified, &contentType, &fetched, &digest, &d.Size); err != nil {
				return scanErr("documents", err)
			}
			dg, err := digestFromDB(digest)
			if err != nil {
				return scanErr("documents", err)
			}
			d.ETag, d.LastModified, d.ContentType = string(etag), string(lastModified), string(contentType)
			d.FetchedAt, d.Digest = fromDB(fetched), dg
			return fn(d)
		})
}

func (p pgSnapshot) Artifacts(ctx context.Context, repos []string, fn func(Artifact) error) error {
	return p.each(ctx, "artifacts", `SELECT repo, ecosystem, name, version, filename, digest, size, upstream_url, created_at
		FROM artifacts WHERE ($1 OR repo = ANY($2))
		ORDER BY repo COLLATE "C", ecosystem COLLATE "C", name COLLATE "C", version COLLATE "C", filename COLLATE "C"`, repoArgs(repos),
		func(row pgx.Row) error {
			var a Artifact
			var digest []byte
			var created time.Time
			if err := row.Scan(&a.Repo, &a.Coordinates.Ecosystem, &a.Coordinates.Name, &a.Coordinates.Version, &a.Filename,
				&digest, &a.Size, &a.UpstreamURL, &created); err != nil {
				return scanErr("artifacts", err)
			}
			d, err := digestFromDB(digest)
			if err != nil {
				return scanErr("artifacts", err)
			}
			a.Digest, a.CreatedAt = d, fromDB(created)
			return fn(a)
		})
}

func (p pgSnapshot) FeedStates(ctx context.Context, fn func(FeedState) error) error {
	return p.each(ctx, "osv feeds", `SELECT ecosystem, etag, last_modified, last_attempt, last_success, last_error, records
		FROM osv_feeds ORDER BY ecosystem COLLATE "C"`, nil,
		func(row pgx.Row) error {
			var st FeedState
			var etag, lastModified []byte
			var attempt, success pgtype.Timestamptz
			if err := row.Scan(&st.Ecosystem, &etag, &lastModified, &attempt, &success, &st.LastError, &st.Records); err != nil {
				return scanErr("osv feeds", err)
			}
			st.ETag, st.LastModified = string(etag), string(lastModified)
			st.LastAttempt, st.LastSuccess = fromNullDB(attempt), fromNullDB(success)
			return fn(st)
		})
}

func (p pgSnapshot) Malicious(ctx context.Context, ecosystem string, fn func(MaliciousRecord) error) error {
	return p.each(ctx, "osv records", `SELECT name, id, summary, modified, versions, ranges FROM osv_malicious
		WHERE ecosystem = $1 ORDER BY name COLLATE "C", id`, []any{ecosystem},
		func(row pgx.Row) error {
			r := MaliciousRecord{Ecosystem: ecosystem}
			var modified pgtype.Timestamptz
			var versions, ranges []byte
			if err := row.Scan(&r.Name, &r.ID, &r.Summary, &modified, &versions, &ranges); err != nil {
				return scanErr("osv records", err)
			}
			r.Modified = fromNullDB(modified)
			if err := json.Unmarshal(versions, &r.Versions); err != nil {
				return scanErr("osv records", err)
			}
			if err := json.Unmarshal(ranges, &r.Ranges); err != nil {
				return scanErr("osv records", err)
			}
			return fn(r)
		})
}
