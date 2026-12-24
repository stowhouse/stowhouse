//go:build e2e

package e2e

import (
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format/npm"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/retention"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// retentionConfig is a node with an npm staging repository that keeps
// its newest five versions and a read-only prod repository that only
// promotion fills, which keeps one version besides what was promoted in.
// Tokens: "publisher" writes staging, "promoter" writes prod, "installer"
// reads prod. %[1]s..%[3]s are their sha256s; the doubled verbs are boot's.
const retentionConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm-staging, format: npm, type: hosted, retention: {keep_last: 5, protect: {dist_tags: []}}}
  - {name: npm-prod, format: npm, type: hosted, hosted: {deployment: read_only}, retention: {keep_last: 1}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[1]s, repositories: [npm-staging], scopes: [read, write]}
    - {name: promoter, sha256: %[2]s, repositories: [npm-staging, npm-prod], scopes: [read, write]}
    - {name: installer, sha256: %[3]s, repositories: [npm-staging, npm-prod], scopes: [read]}
`

// TestRetention publishes 30 versions to staging with npm publish,
// promotes two of them into prod, ages everything by a month in the
// database (retention's floors protect anything published today), and
// runs retention in delete mode: staging keeps its newest five, prod keeps
// both promoted versions, and npm still installs them from prod, whose
// files share their blobs with the versions deleted from staging.
func TestRetention(t *testing.T) {
	t.Parallel()
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s unset: retention's floors need the versions aged in the database, which only the Postgres store allows", dsnEnv)
	}
	npmBin := testutil.LookClient(t, "npm")
	pubTok, pubDigest := newToken(t)
	promTok, promDigest := newToken(t)
	instTok, instDigest := newToken(t)
	n := boot(t, fmt.Sprintf(retentionConfig, pubDigest, promDigest, instDigest), 60*time.Second)
	staging, prod := n.url+"/repository/npm-staging", n.url+"/repository/npm-prod"
	const name = "@e2e/retained"

	for i := range 30 {
		v := fmt.Sprintf("1.0.%d", i)
		if out, err := npmRun(t, npmBin, npmHostedPackage(t, name, v), staging, pubTok, "publish"); err != nil {
			t.Fatalf("npm publish %s@%s: %v\n%s", name, v, err, out)
		}
	}
	for _, v := range []string{"1.0.3", "1.0.7"} {
		if code, body := promotePost(t, n.url, promTok, `{"from":"npm-staging","to":"npm-prod","package":"`+name+`","version":"`+v+`"}`); code != http.StatusCreated {
			t.Fatalf("promote %s = %d %v", v, code, body)
		}
	}

	cfg, err := config.Load(n.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	ageByAMonth(t, dsn, cfg.Storage.Metadata.Postgres.Schema)

	setenv(t, nodeDSNEnv, dsn)
	ms, err := meta.Open(t.Context(), cfg.Storage.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	defer ms.Close()
	r, err := retention.New(retention.Options{Config: cfg.Retention, Store: ms, Latest: npm.PickLatest,
		Repositories: func() []config.Repository { return cfg.Repositories }})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.Do(t.Context(), retention.Request{Mode: meta.RetentionModeDelete, Force: true, Trigger: retention.TriggerCLI, Principal: "e2e"})
	if err != nil {
		t.Fatalf("retention: %v", err)
	}
	for _, s := range rep.Summary.Repos {
		t.Logf("%s: %+v", s.Repo, s)
	}

	versions := func(registry string) []string {
		doc := npmHostedPackument(t, registry, instTok, name)
		vs, _ := doc["versions"].(map[string]any)
		var out []string
		for v := range vs {
			out = append(out, v)
		}
		slices.Sort(out)
		return out
	}
	if got, want := versions(staging), []string{"1.0.25", "1.0.26", "1.0.27", "1.0.28", "1.0.29"}; !slices.Equal(got, want) {
		t.Errorf("staging versions = %v, want %v", got, want)
	}
	if got, want := versions(prod), []string{"1.0.3", "1.0.7"}; !slices.Equal(got, want) {
		t.Errorf("prod versions = %v, want %v", got, want)
	}
	// The promoted versions' files, whose blobs staging's deleted copies
	// referenced too, still install from prod.
	for _, v := range []string{"1.0.3", "1.0.7"} {
		if got := npmHostedInstall(t, npmBin, prod, instTok, name, v); got != v {
			t.Errorf("installed %s from prod, want %s", got, v)
		}
	}
}

// ageByAMonth moves every publish, promotion and the start of access
// tracking a month into the past in schema, as if the node had been
// running that long.
func ageByAMonth(t *testing.T, dsn, schema string) {
	t.Helper()
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	s := pgx.Identifier{schema}.Sanitize()
	for _, q := range []string{
		`UPDATE ` + s + `.hosted_versions SET created_at = created_at - interval '30 days'`,
		`UPDATE ` + s + `.hosted_files SET created_at = created_at - interval '30 days'`,
		`UPDATE ` + s + `.oci_manifests SET created_at = created_at - interval '30 days'`,
		`UPDATE ` + s + `.oci_tags SET updated_at = updated_at - interval '30 days'`,
		`UPDATE ` + s + `.promotions SET promoted_at = promoted_at - interval '30 days'`,
		`UPDATE ` + s + `.access SET last_accessed = last_accessed - interval '30 days'`,
		`UPDATE ` + s + `.access_state SET tracking_since = tracking_since - interval '60 days'`,
	} {
		if _, err := conn.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

// retentionVersionsConfig is a node whose blocks are limited to versions by
// pattern (ADR 0129): nightlies of npm packages, and the tags of pull requests.
const retentionVersionsConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - {name: npm-staging, format: npm, type: hosted, retention: {versions: ["*-nightly*"], release_type: prerelease, keep_last: 1}}
  - {name: images, format: oci, type: hosted, retention: {versions: ["pr-*"], keep_last_tags: 1, untagged_after: 1d}}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: ci, sha256: %[1]s, repositories: ["*"], scopes: [read, write]}
`

// TestRetentionVersions publishes nightlies and releases with npm and tags
// images with crane, ages them, and checks that a dry run reports and a delete
// run removes the old nightlies and pull request tags, and nothing else.
func TestRetentionVersions(t *testing.T) {
	t.Parallel()
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s unset: retention's floors need the versions aged in the database, which only the Postgres store allows", dsnEnv)
	}
	npmBin, crane := testutil.LookClient(t, "npm"), testutil.LookClient(t, "crane")
	tok, digest := newToken(t)
	n := boot(t, fmt.Sprintf(retentionVersionsConfig, digest), 60*time.Second)
	registry := n.url + "/repository/npm-staging"
	const name = "e2e-nightlies"
	for _, v := range []string{"1.0.0-nightly.1", "1.0.0", "1.1.0-nightly.1", "1.1.0-rc.1", "1.1.0-nightly.2", "1.1.0"} {
		tag := "latest"
		if strings.Contains(v, "-") {
			tag = "next"
		}
		if out, err := npmRun(t, npmBin, npmHostedPackage(t, name, v), registry, tok, "publish", "--tag", tag); err != nil {
			t.Fatalf("npm publish %s: %v\n%s", v, err, out)
		}
	}
	c := newOCIClients(t, n, tok)
	prDigest := ""
	for _, tag := range []string{"pr-1", "main-1", "pr-2", "main-2"} {
		writeLayer(t, filepath.Join(c.dir, "layer.tar"), "file.txt", tag)
		out := c.must(crane, "append", "--insecure", "--oci-empty-base", "-f", "layer.tar", "-t", c.ref("app")+":"+tag)
		if tag == "pr-1" {
			// Not asked of the server: that would be a use of the manifest.
			_, prDigest, _ = strings.Cut(strings.TrimSpace(out), "@")
		}
	}

	cfg, err := config.Load(n.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	ageByAMonth(t, dsn, cfg.Storage.Metadata.Postgres.Schema)
	setenv(t, nodeDSNEnv, dsn)
	ms, err := meta.Open(t.Context(), cfg.Storage.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	defer ms.Close()
	r, err := retention.New(retention.Options{Config: cfg.Retention, Store: ms, Latest: npm.PickLatest,
		Repositories: func() []config.Repository { return cfg.Repositories }})
	if err != nil {
		t.Fatal(err)
	}
	units := func(mode, action string) []string {
		t.Helper()
		rep, err := r.Do(t.Context(), retention.Request{Mode: mode, Force: mode == meta.RetentionModeDelete, Trigger: retention.TriggerCLI, Principal: "e2e"})
		if err != nil {
			t.Fatalf("retention: %v", err)
		}
		page, err := ms.ListRetentionItems(t.Context(), meta.RetentionItemFilter{RunID: rep.ID, Action: action, Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, it := range page.Items {
			if it.Kind != meta.RetentionKindBlobLink {
				out = append(out, it.Kind+" "+it.Version)
			}
		}
		slices.Sort(out)
		return out
	}
	want := []string{"manifest " + prDigest, "tag pr-1", "version 1.0.0-nightly.1", "version 1.1.0-nightly.1"}
	if got := units(meta.RetentionModeDryRun, meta.RetentionWouldDelete); !slices.Equal(got, want) {
		t.Errorf("the dry run would delete %v, want %v", got, want)
	}
	if got := units(meta.RetentionModeDelete, meta.RetentionDeleted); !slices.Equal(got, want) {
		t.Errorf("deleted %v, want %v", got, want)
	}

	doc := npmHostedPackument(t, registry, tok, name)
	vs, _ := doc["versions"].(map[string]any)
	if got, want := slices.Sorted(maps.Keys(vs)), []string{"1.0.0", "1.1.0", "1.1.0-nightly.2", "1.1.0-rc.1"}; !slices.Equal(got, want) {
		t.Errorf("npm versions = %v, want %v", got, want)
	}
	tags := strings.Fields(c.must(crane, "ls", "--insecure", c.ref("app")))
	slices.Sort(tags)
	if want := []string{"main-1", "main-2", "pr-2"}; !slices.Equal(tags, want) {
		t.Errorf("tags = %v, want %v", tags, want)
	}
	for _, tag := range tags {
		c.must(crane, "pull", "--insecure", c.ref("app")+":"+tag, tag+".tar")
	}
}
