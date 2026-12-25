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

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
)

// BuildNameClaim implements Builds.
func (s *Postgres) BuildNameClaim(ctx context.Context, name string) (BuildClaim, error) {
	if !storable(name) {
		return BuildClaim{}, fmt.Errorf("meta: build name %q: %w", name, ErrNotFound)
	}
	var c BuildClaim
	err := s.pool.QueryRow(ctx, `SELECT repo, package FROM build_names WHERE name = $1`, name).Scan(&c.Repo, &c.Package)
	if err != nil {
		return BuildClaim{}, wrapRead(err, "build name %q", name)
	}
	return c, nil
}

// PutBuild implements Builds. The name's row is locked first, so of two
// requests for one build the second waits and then finds the record. The
// artifacts' rows are locked FOR SHARE in repository, name and version order,
// which a publish, a delete and retention wait for: a version is recorded as
// it is, and one that retention was about to delete is in a build before it
// decides, or gone.
func (s *Postgres) PutBuild(ctx context.Context, b Build, claim BuildClaim) (Build, bool, error) {
	b, err := b.Normalize()
	if err != nil {
		return Build{}, false, err
	}
	if claim.Repo == "" || claim.Package == "" || !storable(claim.Repo) || !storable(claim.Package) {
		return Build{}, false, invalid("build %q: the claim needs a repository and a package", b.Name)
	}
	what := fmt.Sprintf("put build %q %q", b.Name, b.Number)
	var out Build
	var created bool
	err = s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		out, created = b, false
		out.Artifacts = slices.Clone(b.Artifacts)
		var held BuildClaim
		// An update that changes nothing locks the row and returns it.
		if err := tx.QueryRow(ctx, `INSERT INTO build_names AS n (name, repo, package, claimed_at, claimed_by) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (name) DO UPDATE SET name = n.name RETURNING repo, package`,
			b.Name, claim.Repo, claim.Package, b.CreatedAt, b.CreatedBy).Scan(&held.Repo, &held.Package); err != nil {
			return fmt.Errorf("meta: %s: name: %w", what, err)
		}
		if held != claim {
			return fmt.Errorf("meta: %s: %w", what, ErrBuildClaimed)
		}
		existing, err := getBuild(ctx, tx, b.Name, b.Number)
		switch {
		case err == nil:
			out = existing
			return nil
		case !errors.Is(err, ErrNotFound):
			return err
		}
		if err := lockBuildArtifacts(ctx, tx, out.Artifacts, MaxBuildFiles); err != nil {
			return err
		}
		details, err := buildDetailsToDB(b.BuildDetails)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := tx.QueryRow(ctx, `INSERT INTO builds (name, number, started_at, url, revision, created_at, created_by, finished_at, details)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
			b.Name, b.Number, nullTime(b.StartedAt), b.URL, b.Revision, b.CreatedAt, b.CreatedBy, nullTime(b.FinishedAt), details).Scan(&out.ID); err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if err := insertArtifacts(ctx, tx, "build_artifacts", "build_id", out.ID, out.Artifacts); err != nil {
			return fmt.Errorf("meta: %s: artifacts: %w", what, err)
		}
		if err := insertBuildDetails(ctx, tx, out); err != nil {
			return fmt.Errorf("meta: %s: details: %w", what, err)
		}
		created = true
		return s.emitData(ctx, tx, EventBuildRecorded, artifactRepos(out.Artifacts), b.CreatedBy,
			BuildEventData{Name: b.Name, Number: b.Number, Revision: b.Revision, Artifacts: len(out.Artifacts)})
	})
	if err != nil {
		return Build{}, false, err
	}
	return out, created, nil
}

// lockBuildArtifacts locks what as name, in Compare's order, sets their files
// as stored and leaves them in that order. More than limit files are an
// ErrInvalid.
func lockBuildArtifacts(ctx context.Context, tx pgx.Tx, as []BuildArtifact, limit int) error {
	order := make([]int, len(as))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(i, j int) int { return as[i].Compare(as[j]) })
	room := limit
	for _, i := range order {
		a, err := lockBuildArtifact(ctx, tx, as[i], room+1)
		if err != nil {
			return &BuildArtifactError{i, err}
		}
		if room -= len(a.Files); room < 0 {
			return invalid("the artifacts have more than %d files together, and no more are taken", limit)
		}
		as[i] = a
	}
	return checkArtifactFiles(as, limit)
}

// insertArtifacts writes as, just locked, as the rows of owner id in table.
func insertArtifacts(ctx context.Context, tx pgx.Tx, table, owner string, id int64, as []BuildArtifact) error {
	batch := &pgx.Batch{}
	for i, a := range as {
		files, err := encodePromotedFiles(a.Files)
		if err != nil {
			return err
		}
		batch.Queue(`INSERT INTO `+table+` (`+owner+`, position, repo, ecosystem, name, version, tag, files)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, id, i, a.Repo, a.Ecosystem, a.Name, a.Version, a.Tag, files)
		as[i].State = BuildArtifactPresent
	}
	return tx.SendBatch(ctx, batch).Close()
}

// getArtifacts reads the rows of owner id in table, each with its State.
func getArtifacts(ctx context.Context, q queryer, table, owner string, id int64) ([]BuildArtifact, error) {
	rows, err := q.Query(ctx, `SELECT a.repo, a.ecosystem, a.name, a.version, a.tag, a.files, `+buildStateSQL+`, `+artifactModule(table)+`
		FROM `+table+` a WHERE a.`+owner+` = $1 ORDER BY a.position`, id)
	if err != nil {
		return nil, err
	}
	return collect(rows, func(row pgx.Row) (BuildArtifact, error) {
		var a BuildArtifact
		var files []byte
		if err := row.Scan(&a.Repo, &a.Ecosystem, &a.Name, &a.Version, &a.Tag, &files, &a.State, &a.Module); err != nil {
			return a, err
		}
		var err error
		a.Files, err = decodePromotedFiles(files)
		return a, err
	})
}

// listArtifacts reads the rows of the owners ids in table, without files and
// state, and gives each to add.
func listArtifacts(ctx context.Context, q queryer, table, owner string, ids []int64, add func(id int64, a BuildArtifact)) error {
	rows, err := q.Query(ctx, `SELECT a.`+owner+`, a.repo, a.ecosystem, a.name, a.version, a.tag, `+artifactModule(table)+` FROM `+table+` a
		WHERE a.`+owner+` = ANY($1) ORDER BY a.`+owner+`, a.position`, ids)
	if err != nil {
		return err
	}
	_, err = collect(rows, func(row pgx.Row) (struct{}, error) {
		var id int64
		var a BuildArtifact
		if err := row.Scan(&id, &a.Repo, &a.Ecosystem, &a.Name, &a.Version, &a.Tag, &a.Module); err != nil {
			return struct{}{}, err
		}
		add(id, a)
		return struct{}{}, nil
	})
	return err
}

// artifactModule is the module of row a of table: only a build's artifacts
// have one (migration build_details).
func artifactModule(table string) string {
	if table == "build_artifacts" {
		return "a.module"
	}
	return "''"
}

// buildDetailsJSON is the details column of builds: what is read with the
// record and never searched by an index.
type buildDetailsJSON struct {
	VCSURL       string            `json:"vcs_url,omitempty"`
	Branch       string            `json:"branch,omitempty"`
	Agent        string            `json:"agent,omitempty"`
	AgentVersion string            `json:"agent_version,omitempty"`
	Environment  map[string]string `json:"environment,omitempty"`
	Issues       []buildIssueJSON  `json:"issues,omitempty"`
}

type buildIssueJSON struct {
	Key     string `json:"key,omitempty"`
	URL     string `json:"url,omitempty"`
	Summary string `json:"summary,omitempty"`
}

// buildDetailsToDB is d as the details column stores it: NULL for none.
func buildDetailsToDB(d BuildDetails) (any, error) {
	j := buildDetailsJSON{VCSURL: d.VCSURL, Branch: d.Branch, Agent: d.AgentName, AgentVersion: d.AgentVersion, Environment: d.Environment}
	for _, i := range d.Issues {
		j.Issues = append(j.Issues, buildIssueJSON(i))
	}
	if j.VCSURL == "" && j.Branch == "" && j.Agent == "" && j.AgentVersion == "" && len(j.Environment) == 0 && len(j.Issues) == 0 {
		return nil, nil
	}
	return json.Marshal(j)
}

// buildDetailsFromDB reads a details column into d.
func buildDetailsFromDB(b []byte, d *BuildDetails) error {
	if len(b) == 0 {
		return nil
	}
	var j buildDetailsJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return fmt.Errorf("meta: stored build details: %w", err)
	}
	d.VCSURL, d.Branch, d.AgentName, d.AgentVersion, d.Environment = j.VCSURL, j.Branch, j.Agent, j.AgentVersion, j.Environment
	for _, i := range j.Issues {
		d.Issues = append(d.Issues, BuildIssue(i))
	}
	return nil
}

// insertBuildDetails writes the modules of b's artifacts, just inserted, and
// its dependencies.
func insertBuildDetails(ctx context.Context, tx pgx.Tx, b Build) error {
	batch := &pgx.Batch{}
	for i, a := range b.Artifacts {
		if a.Module != "" {
			batch.Queue(`UPDATE build_artifacts SET module = $3 WHERE build_id = $1 AND position = $2`, b.ID, i, a.Module)
		}
	}
	for i, d := range b.Dependencies {
		var digest []byte
		if !d.Digest.IsZero() {
			digest = d.Digest[:]
		}
		batch.Queue(`INSERT INTO build_dependencies (build_id, position, module, repo, name, version, sha256, scope)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, b.ID, i, d.Module, d.Repo, d.Name, d.Version, digest, d.Scope)
	}
	if batch.Len() == 0 {
		return nil
	}
	return tx.SendBatch(ctx, batch).Close()
}

// getBuildDependencies reads the dependencies of build id.
func getBuildDependencies(ctx context.Context, q queryer, id int64) ([]BuildDependency, error) {
	rows, err := q.Query(ctx, `SELECT module, repo, name, version, sha256, scope FROM build_dependencies WHERE build_id = $1 ORDER BY position`, id)
	if err != nil {
		return nil, err
	}
	out, err := collect(rows, func(row pgx.Row) (BuildDependency, error) {
		var d BuildDependency
		var digest []byte
		err := row.Scan(&d.Module, &d.Repo, &d.Name, &d.Version, &digest, &d.Scope)
		if len(digest) == len(d.Digest) {
			copy(d.Digest[:], digest)
		}
		return d, err
	})
	if len(out) == 0 {
		out = nil
	}
	return out, err
}

// lockBuildArtifact locks what a names FOR SHARE and returns a with the
// files stored, at most limit of them.
func lockBuildArtifact(ctx context.Context, tx pgx.Tx, a BuildArtifact, limit int) (BuildArtifact, error) {
	if a.Ecosystem == config.FormatOCI {
		return lockBuildImage(ctx, tx, a)
	}
	var rows pgx.Rows
	var err error
	if a.Version == "" {
		rows, err = tx.Query(ctx, `SELECT `+hostedFileColumns+` FROM hosted_files
			WHERE repo = $1 AND path = $2 AND version IS NULL FOR SHARE`, a.Repo, a.Name)
	} else {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM hosted_versions WHERE repo = $1 AND name = $2 AND version = $3 FOR SHARE`,
			a.Repo, a.Name, a.Version).Scan(&one); err != nil {
			return a, wrapRead(err, "hosted version %s %q %q", a.Repo, a.Name, a.Version)
		}
		rows, err = tx.Query(ctx, `SELECT `+hostedFileColumns+` FROM hosted_files
			WHERE repo = $1 AND name = $2 AND version = $3 ORDER BY path LIMIT $4`, a.Repo, a.Name, a.Version, limit)
	}
	if err != nil {
		return a, fmt.Errorf("meta: files of %s %q %q: %w", a.Repo, a.Name, a.Version, err)
	}
	files, err := collect(rows, scanHostedFile(a.Repo))
	if err != nil {
		return a, fmt.Errorf("meta: files of %s %q %q: %w", a.Repo, a.Name, a.Version, err)
	}
	if a.Version == "" && len(files) == 0 {
		return a, errHostedNotFound("hosted file %s %q", a.Repo, a.Name)
	}
	return a.SetStored(PromotedFiles(files))
}

// lockBuildImage is lockBuildArtifact for an image. The manifest is locked
// before the tag, as a push and a delete do.
func lockBuildImage(ctx context.Context, tx pgx.Tx, a BuildArtifact) (BuildArtifact, error) {
	tagged := func(lock string) (blob.Digest, error) {
		var d []byte
		if err := tx.QueryRow(ctx, `SELECT digest FROM oci_tags WHERE repo = $1 AND name = $2 AND tag = $3`+lock, a.Repo, a.Name, a.Tag).Scan(&d); err != nil {
			return blob.Digest{}, wrapRead(err, "oci tag %s %s:%s", a.Repo, a.Name, a.Tag)
		}
		return digestFromDB(d)
	}
	var d blob.Digest
	var err error
	if a.Tag != "" {
		d, err = tagged("")
	} else if d, err = blob.ParseDigest(a.Version); err != nil {
		err = errOCINotFound("oci manifest %s %q %q", a.Repo, a.Name, a.Version)
	}
	if err != nil {
		return a, err
	}
	var one int
	if err := tx.QueryRow(ctx, `SELECT 1 FROM oci_manifests WHERE repo = $1 AND name = $2 AND digest = $3 FOR SHARE`,
		a.Repo, a.Name, d[:]).Scan(&one); err != nil {
		return a, wrapRead(err, "oci manifest %s %q %s", a.Repo, a.Name, d)
	}
	if a.Tag != "" {
		if now, err := tagged(" FOR SHARE"); err != nil {
			return a, err
		} else if now != d {
			return a, ErrBuildArtifactChanged
		}
	}
	a.Version = OCIDigestVersion(d)
	return a, nil
}

const buildColumns = `b.id, b.name, b.number, b.started_at, b.url, b.revision, b.created_at, b.created_by`

func scanBuild(row pgx.Row, more ...any) (Build, error) {
	var b Build
	var started pgtype.Timestamptz
	var created time.Time
	if err := row.Scan(append([]any{&b.ID, &b.Name, &b.Number, &started, &b.URL, &b.Revision, &created, &b.CreatedBy}, more...)...); err != nil {
		return Build{}, err
	}
	b.StartedAt, b.CreatedAt = timeOrZero(started), fromDB(created)
	return b, nil
}

// buildStateSQL is the state of artifact a now. The stored files are put
// together as encodePromotedFiles writes them, and compared as jsonb.
var buildStateSQL = fmt.Sprintf(`CASE
	WHEN a.ecosystem = '%s' THEN CASE WHEN EXISTS (SELECT 1 FROM oci_manifests m WHERE m.repo = a.repo AND m.name = a.name
		AND m.digest = decode(substr(a.version, 8), 'hex')) THEN '%s' ELSE '%s' END
	WHEN a.version = '' AND NOT EXISTS (SELECT 1 FROM hosted_files f WHERE f.repo = a.repo AND f.path = a.name AND f.version IS NULL) THEN '%[3]s'
	WHEN a.version <> '' AND NOT EXISTS (SELECT 1 FROM hosted_versions v WHERE v.repo = a.repo AND v.name = a.name AND v.version = a.version) THEN '%[3]s'
	WHEN a.files = COALESCE((SELECT jsonb_agg(jsonb_build_object('path', f.path, 'sha256', encode(f.digest, 'hex'), 'size', f.size) ORDER BY f.path)
		FROM hosted_files f WHERE f.repo = a.repo AND f.name = a.name AND f.version IS NOT DISTINCT FROM NULLIF(a.version, '')), '[]') THEN '%[2]s'
	ELSE '%[4]s' END`, config.FormatOCI, BuildArtifactPresent, BuildArtifactGone, BuildArtifactChanged)

// queryer is a pool or a transaction.
type queryer interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func getBuild(ctx context.Context, q queryer, name, number string) (Build, error) {
	var finished pgtype.Timestamptz
	var details []byte
	b, err := scanBuild(q.QueryRow(ctx, `SELECT `+buildColumns+`, b.finished_at, b.details FROM builds b WHERE b.name = $1 AND b.number = $2`, name, number), &finished, &details)
	if err != nil {
		return Build{}, wrapRead(err, "build %q %q", name, number)
	}
	b.FinishedAt = timeOrZero(finished)
	if err := buildDetailsFromDB(details, &b.BuildDetails); err != nil {
		return Build{}, err
	}
	if b.Dependencies, err = getBuildDependencies(ctx, q, b.ID); err != nil {
		return Build{}, fmt.Errorf("meta: build %q %q: dependencies: %w", name, number, err)
	}
	if b.Artifacts, err = getArtifacts(ctx, q, "build_artifacts", "build_id", b.ID); err != nil {
		return Build{}, fmt.Errorf("meta: build %q %q: artifacts: %w", name, number, err)
	}
	return b, nil
}

// GetBuild implements Builds.
func (s *Postgres) GetBuild(ctx context.Context, name, number string) (Build, error) {
	if !storable(name) || !storable(number) {
		return Build{}, errBuildNotFound(name, number)
	}
	return getBuild(ctx, s.pool, name, number)
}

// ListBuilds implements Builds.
func (s *Postgres) ListBuilds(ctx context.Context, f BuildFilter) ([]Build, error) {
	var readable []string // nil is SQL's NULL: no filter
	if f.Readable != nil {
		if readable = storableOnly(f.Readable); len(readable) == 0 {
			return []Build{}, nil
		}
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultAuditLimit
	}
	if !storable(f.Name) {
		return []Build{}, nil
	}
	args := []any{f.Name, f.BeforeID, readable, int64(limit)}
	q := `SELECT ` + buildColumns + `, '{}'::text[] FROM builds b
		WHERE ($1::text = '' OR b.name = $1) AND ($2::bigint = 0 OR b.id < $2)
			AND ($3::text[] IS NULL OR EXISTS (SELECT 1 FROM build_artifacts a WHERE a.build_id = b.id AND a.repo = ANY($3)))
		ORDER BY b.id DESC LIMIT $4`
	if u := f.Unit; u != nil {
		if !storable(u.Repo) || !storable(u.Ecosystem) || !storable(u.Name) || !storable(u.Version) {
			return []Build{}, nil
		}
		files, err := encodePromotedFiles(u.Files)
		if err != nil {
			return nil, fmt.Errorf("meta: list builds: %w", err)
		}
		// An image's version is its content; of anything else the files
		// are, and none say nothing.
		args = append(args, u.Repo, u.Ecosystem, u.Name, u.Version, files, u.Ecosystem == config.FormatOCI)
		q = `SELECT ` + buildColumns + `, m.repos FROM builds b
			JOIN (SELECT a.build_id, array_agg(DISTINCT a.repo) AS repos FROM build_artifacts a
				WHERE a.name = $7 AND a.version = $8 AND a.ecosystem = $6 AND ($3::text[] IS NULL OR a.repo = ANY($3))
					AND (a.repo = $5 OR $10 OR a.files = $9::jsonb AND a.files <> '[]') GROUP BY a.build_id) m ON m.build_id = b.id
			WHERE ($1::text = '' OR b.name = $1) AND ($2::bigint = 0 OR b.id < $2)
			ORDER BY b.id DESC LIMIT $4`
	}
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("meta: list builds: %w", err)
	}
	out, err := collect(rows, func(row pgx.Row) (Build, error) {
		var matched []string
		b, err := scanBuild(row, &matched)
		slices.Sort(matched)
		b.Matched = matched
		return b, err
	})
	if err != nil {
		return nil, fmt.Errorf("meta: list builds: %w", err)
	}
	byID := make(map[int64]int, len(out))
	ids := make([]int64, len(out))
	for i, b := range out {
		ids[i], byID[b.ID] = b.ID, i
	}
	if err := listArtifacts(ctx, s.pool, "build_artifacts", "build_id", ids, func(id int64, a BuildArtifact) {
		b := &out[byID[id]]
		b.Artifacts = append(b.Artifacts, a)
	}); err != nil {
		return nil, fmt.Errorf("meta: list builds: artifacts: %w", err)
	}
	return out, nil
}

// DeleteBuild implements Builds.
func (s *Postgres) DeleteBuild(ctx context.Context, name, number string) error {
	if !storable(name) || !storable(number) {
		return errBuildNotFound(name, number)
	}
	what := fmt.Sprintf("delete build %q %q", name, number)
	return s.inTxRetry(ctx, what, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM build_names WHERE name = $1 FOR UPDATE`, name); err != nil {
			return fmt.Errorf("meta: %s: name: %w", what, err)
		}
		tag, err := tx.Exec(ctx, `DELETE FROM builds WHERE name = $1 AND number = $2`, name, number)
		if err != nil {
			return fmt.Errorf("meta: %s: %w", what, err)
		}
		if tag.RowsAffected() == 0 {
			return errBuildNotFound(name, number)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM build_names n WHERE n.name = $1 AND NOT EXISTS (SELECT 1 FROM builds b WHERE b.name = n.name)`, name); err != nil {
			return fmt.Errorf("meta: %s: name: %w", what, err)
		}
		return nil
	})
}

// recentBuildSQL is true for a build b among the last $1 of its name.
const recentBuildSQL = `(SELECT count(*) FROM (SELECT 1 FROM builds n WHERE n.name = b.name AND n.id > b.id LIMIT $1) newer) < $1`

// RecentBuildUnits implements Builds.
func (s *Postgres) RecentBuildUnits(ctx context.Context, repo string, last int) ([]BuildUnit, error) {
	if last <= 0 || !storable(repo) {
		return []BuildUnit{}, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT a.ecosystem, a.name, a.version FROM build_artifacts a JOIN builds b ON b.id = a.build_id
		WHERE a.repo = $2 AND `+recentBuildSQL+` ORDER BY a.name, a.version, a.ecosystem`, int64(last), repo)
	if err != nil {
		return nil, fmt.Errorf("meta: recent builds of %s: %w", repo, err)
	}
	out, err := collect(rows, func(row pgx.Row) (BuildUnit, error) {
		u := BuildUnit{Repo: repo}
		return u, row.Scan(&u.Ecosystem, &u.Name, &u.Version)
	})
	if err != nil {
		return nil, fmt.Errorf("meta: recent builds of %s: %w", repo, err)
	}
	return out, nil
}

// inRecentBuild reports whether one of the last builds of its name recorded
// the unit, whose row the caller has locked: PutBuild locks it too, so a
// build is seen here or finds the unit deleted. last 0 asks nothing.
func inRecentBuild(ctx context.Context, tx pgx.Tx, repo, name, version string, last int) (bool, error) {
	if last <= 0 {
		return false, nil
	}
	var in bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM build_artifacts a JOIN builds b ON b.id = a.build_id
		WHERE a.repo = $2 AND a.name = $3 AND a.version = $4 AND `+recentBuildSQL+`)`, int64(last), repo, name, version).Scan(&in); err != nil {
		return false, fmt.Errorf("builds: %w", err)
	}
	return in, nil
}
