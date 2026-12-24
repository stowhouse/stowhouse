//go:build e2e

package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
	"github.com/stowhouse/stowhouse/test/load"
)

// The HA exit test's knobs and bounds (ADR 0028). The bounds are generous
// so a busy CI runner does not flake; the logs print the measured values.
const (
	// haDurationEnv overrides the length of the node-loss load phase
	// (default haDefaultDuration). The plan's 90 s works too; 45 s keeps
	// the e2e job shorter with the same timeline in thirds.
	haDurationEnv     = "STOWHOUSE_E2E_HA_DURATION"
	haDefaultDuration = 45 * time.Second
	haWorkers         = 32
	// haPostgresPhase is the length of the second phase's load; every
	// stowhouse session is terminated haTerminateAfter into it.
	haPostgresPhase  = 20 * time.Second
	haTerminateAfter = 5 * time.Second
	// haSyncInterval is osv.sync_interval and haPollInterval
	// runtime_repositories.poll_interval in the nodes' configuration.
	haSyncInterval = 3 * time.Second
	haPollInterval = time.Second
	// haSlack is added to "within one interval" bounds: the lock release
	// by the dead session, a tick's phase and a loaded runner.
	haSlack = 5 * time.Second
	// haP99 bounds the p99 latency of idempotent operations through the
	// balancer over the node-loss phase, including retried requests.
	haP99 = 3 * time.Second
	// haReadyBudget bounds how long every replica may stay not ready
	// after all its Postgres sessions are terminated.
	haReadyBudget = 30 * time.Second
	// haTerminateGrace extends the window in which a read may fail after
	// the terminate statement returns: a read whose first attempt hit a
	// terminated session is answered (or fails) within it.
	haTerminateGrace = 2 * time.Second
)

// haConfig is one replica: an npm, a PyPI and an oci proxy of the fakes
// with an enforcing osv-malicious rule on the first two (so readiness
// waits for the first OSV sync), a hosted npm repository, the UI (for the
// admin API) and runtime repositories. Every replica gets its own OSV URL
// (%[3]q, the stalling front's /<replica> prefix) and audit file, and all
// share one schema and blob directory. Formatted once by haCluster.start.
const haConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s, base_url: %[1]q}
storage:
  blob: {type: fs, fs: {path: %[2]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %[4]s, max_conns: 8}
repositories:
  - name: npm
    format: npm
    type: proxy
    upstream: {url: %[5]q, timeout: 60s}
    policy: [osv-malicious]
  - name: pypi
    format: pypi
    type: proxy
    upstream: {url: %[6]q, timeout: 60s}
    policy: [osv-malicious]
  - name: oci
    format: oci
    type: proxy
    upstream: {url: %[7]q, timeout: 60s}
  - {name: npm-hosted, format: npm, type: hosted}
policy:
  rules:
    - {name: osv-malicious, type: osv-malicious, on_error: fail-closed}
osv:
  url: %[3]q
  sync_interval: 3s
  timeout: 5m
  ecosystems: [npm, PyPI]
audit: {output: %[8]q}
auth:
  tokens:
    - {name: ha, sha256: %[9]s, repositories: ["*"], scopes: [read, write]}
    - {name: ha-admin, sha256: %[10]s, repositories: ["*"], scopes: [read, admin]}
ui:
  enabled: true
  oidc:
    issuer: %[11]q
    client_id: %[12]s
    client_secret_env: ` + oidcSecretEnv + `
    admin_groups: [stowhouse-admins]
runtime_repositories:
  enabled: true
  poll_interval: 1s
  allow_private_upstreams: true
`

// TestHANodeLoss is the node-loss half of the M5 exit test (ADR 0028):
// three `stowhouse serve` processes on one Postgres schema and one blob
// directory, behind load.Balancer, under a mixed load from 32 workers. A
// third of the way in, the replica holding the OSV sync's advisory lock
// (made to hold it by stalling its download) is SIGKILLed mid-request; two
// thirds in, a replacement starts. Then every stowhouse session is
// terminated with pg_terminate_backend under load. It needs Postgres
// (STOWHOUSE_TEST_POSTGRES_DSN): only real processes can be killed, and
// only Postgres has sessions to lose. A real node drain (kubectl drain)
// is a manual runbook item (docs/operations.md, "High availability").
//
// It runs in parallel with the other tests on a database of its own, since it
// terminates every stowhouse session in the database. max_conns keeps its
// replicas from using up the server's max_connections. The latency bound is
// many times what a loaded machine measures.
func TestHANodeLoss(t *testing.T) {
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s unset: the HA test runs only against Postgres, with real processes", dsnEnv)
	}
	t.Parallel()
	dsn = haDatabase(t, dsn)
	duration := haDefaultDuration
	if v := os.Getenv(haDurationEnv); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 15*time.Second {
			t.Fatalf("%s=%q: want a duration of at least 15s", haDurationEnv, v)
		}
		duration = d
	}
	t.Logf("node-loss phase %v with %d workers; p99 bound %v", duration, haWorkers, haP99)

	// Fakes: nothing leaves the machine.
	old := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	npmUp := fakeupstream.NewNPM(t)
	npmUp.Add(t, "ha-lib", "1.0.0", nil, old)
	pypiUp := fakeupstream.NewPyPI(t)
	pypiUp.Add(t, "ha-lib", "1.0.0", nil, old)
	ociUp := fakeupstream.NewOCI(t)
	ociUp.RequireAuth(false)
	img := ociUp.AddImage(t, "acme/ha", "1.0", "linux/amd64")
	feed := fakeupstream.NewOSV(t)
	feed.Set(t, "npm", fakeupstream.RecordedOSV(t, "npm")...)
	feed.Set(t, "PyPI", fakeupstream.RecordedOSV(t, "PyPI")...)
	osvFront := newStallingOSV(t, feed.URL)
	idp := testutil.NewOIDCProvider(t, oidcSecret, false)
	token, digest := newToken(t)
	adminToken, adminDigest := newToken(t)

	c := newHACluster(t, dsn, func(name, baseURL, blobs, schema, auditPath string) string {
		return fmt.Sprintf(haConfig, baseURL, blobs, osvFront.url+"/"+name, schema, npmUp.URL, pypiUp.URL, ociUp.URL,
			auditPath, digest, adminDigest, idp.URL, idp.ClientID)
	})
	for _, name := range []string{"r1", "r2", "r3"} {
		c.start(t, name) // one at a time: the first migrates the schema
	}

	lb := load.NewBalancer(load.BalancerOptions{})
	for _, n := range c.live() {
		if err := lb.Add(n.name, n.url); err != nil {
			t.Fatal(err)
		}
	}
	lbCtx, stopLB := context.WithCancel(context.Background())
	lbDone := make(chan struct{})
	go func() { lb.Run(lbCtx); close(lbDone) }()
	t.Cleanup(func() { stopLB(); <-lbDone })
	front := httptest.NewServer(lb)
	t.Cleanup(front.Close)
	waitBalancerReady(t, lb, 3)

	user := load.Target{URL: front.URL, Token: token}
	admin := load.Target{URL: front.URL, Token: adminToken}
	client := &http.Client{Timeout: 2 * time.Minute}
	ops, logs := haOps(t, client, user, admin, npmUp.URL, img)

	// Phase 1: node loss.
	var rep1 *load.Report
	loadDone := make(chan error, 1)
	go func() {
		var err error
		rep1, err = load.Run(t.Context(), load.Config{Workers: haWorkers, Duration: duration, Ops: ops, Client: client, Seed: 1})
		loadDone <- err
	}()
	start := time.Now()
	// One deliberately contended version, by every worker at once.
	contended := load.NPMContended("contended-burst", 1, user, "/repository/npm-hosted", haContendedPkg, haContendedVer, logs.publishes)
	for _, err := range load.Burst(t.Context(), haWorkers, contended, client) {
		if err != nil {
			t.Logf("contended burst attempt: %v", err)
		}
	}

	sleepUntil(t, start.Add(duration/3))
	holder, eco := osvFront.stallNext(t, 3*haSyncInterval+haSlack)
	var survivors []*haNode
	for _, n := range c.live() {
		if n.name != holder {
			survivors = append(survivors, n)
		}
	}
	before := map[string]float64{}
	for _, n := range survivors {
		before[n.name] = osvSyncs(t, n, eco)
	}
	victim := c.kill(t, holder, lb)
	killedAt := time.Now()
	t.Logf("SIGKILLed %s at %v, holding the %s OSV lock (in a stalled download)", victim.name, killedAt.Sub(start).Round(time.Millisecond), eco)
	resumed := waitOSVResume(t, survivors, before, osvFront, eco, killedAt)
	t.Logf("%s OSV sync resumed on %s %v after the kill (bound %v)", eco, resumed.name, time.Since(killedAt).Round(time.Millisecond), haSyncInterval+haSlack)

	sleepUntil(t, start.Add(2*duration/3))
	t0 := time.Now()
	repl := c.start(t, "r4")
	if err := lb.Add(repl.name, repl.url); err != nil {
		t.Fatal(err)
	}
	t.Logf("replacement %s ready %v after its start, at %v", repl.name, time.Since(t0).Round(time.Millisecond), time.Since(start).Round(time.Millisecond))
	checkRuntimePropagation(t, c.live()[0], repl, adminToken, token, npmUp.URL)

	if err := <-loadDone; err != nil {
		t.Fatal(err)
	}
	t.Logf("node-loss phase: %v, balancer retries %d, ejections %d\n%s", rep1.Elapsed.Round(time.Millisecond), lb.Retries(), lb.Ejections(), rep1)
	checkReport(t, "node-loss", rep1, termWindow{})
	if p99 := rep1.Latency(func(o *load.OpReport) bool { return o.Idempotent }).Quantile(0.99); p99 > haP99 {
		t.Errorf("node-loss phase: idempotent p99 %v, bound %v", p99, haP99)
	} else {
		t.Logf("node-loss phase: idempotent p99 %v (bound %v)", p99, haP99)
	}

	// Phase 2: every stowhouse session terminated under load.
	var rep2 *load.Report
	go func() {
		var err error
		rep2, err = load.Run(t.Context(), load.Config{Workers: haWorkers, Duration: haPostgresPhase, Ops: ops, Client: client, Seed: 2})
		loadDone <- err
	}()
	time.Sleep(haTerminateAfter) // a point in the load, not a wait for correctness
	termStart := time.Now()
	terminated := terminateSessions(t, dsn)
	termAt := time.Now()
	t.Logf("terminated %d stowhouse sessions", terminated)
	for _, n := range c.live() {
		waitReadyWithin(t, n, termAt, haReadyBudget)
	}
	if err := <-loadDone; err != nil {
		t.Fatal(err)
	}
	t.Logf("Postgres phase: balancer retries %d\n%s", lb.Retries(), rep2)
	checkReport(t, "Postgres", rep2, termWindow{from: termStart, to: termAt.Add(haTerminateGrace)})

	// The stored state, on every live replica.
	live := c.live()
	checkPublishes(t, live, c.all(), token, logs.publishes)
	checkEdits(t, live, adminToken, token, logs.edits)
}

// haDatabase creates a database of the test's own on dsn's server, dropped at
// cleanup, so that terminateSessions, which ends the sessions of the current
// database, ends no other test's.
func haDatabase(t *testing.T, dsn string) string {
	t.Helper()
	db := "e2e_ha_" + randHex(6)
	admin := func(sql string) error {
		conn, err := pgx.Connect(context.Background(), dsn)
		if err != nil {
			return err
		}
		defer conn.Close(context.Background())
		_, err = conn.Exec(context.Background(), sql)
		return err
	}
	if err := admin("CREATE DATABASE " + pgx.Identifier{db}.Sanitize() + " TEMPLATE template0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := admin("DROP DATABASE IF EXISTS " + pgx.Identifier{db}.Sanitize() + " WITH (FORCE)"); err != nil {
			t.Errorf("drop database: %v", err)
		}
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + db
	return u.String()
}

// The contended package and version every worker publishes.
const (
	haContendedPkg = "ha-contended"
	haContendedVer = "1.0.0"
)

type haLogs struct {
	publishes *load.PublishLog
	edits     *load.EditLog
}

// haOps discovers the proxied files' paths and digests through the
// balancer and returns the load mix.
func haOps(t *testing.T, c *http.Client, user, admin load.Target, npmUpstream string, img fakeupstream.OCIImage) ([]load.Op, haLogs) {
	t.Helper()
	ctx := t.Context()
	fetch := func(path string, hdr ...string) []byte {
		t.Helper()
		r, err := user.Fetch(ctx, c, http.MethodGet, path, nil, nil, hdr...)
		if err != nil {
			t.Fatalf("discovering %s: %v", path, err)
		}
		return r.Body
	}
	pathOf := func(raw string) string {
		t.Helper()
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u.EscapedPath()
	}

	var packument struct {
		Versions map[string]struct {
			Dist struct{ Tarball string } `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(fetch("/repository/npm/ha-lib"), &packument); err != nil {
		t.Fatal(err)
	}
	tarball := pathOf(packument.Versions["1.0.0"].Dist.Tarball)
	tarballSum := load.SHA256(fetch(tarball))

	const simpleJSON = "application/vnd.pypi.simple.v1+json"
	var simple struct {
		Files []struct {
			URL    string            `json:"url"`
			Hashes map[string]string `json:"hashes"`
		} `json:"files"`
	}
	page := "/repository/pypi/simple/ha-lib/"
	if err := json.Unmarshal(fetch(page, "Accept", simpleJSON), &simple); err != nil || len(simple.Files) != 1 {
		t.Fatalf("simple page: %v %+v", err, simple)
	}
	base, _ := url.Parse(user.URL + page)
	wheelURL, err := base.Parse(simple.Files[0].URL)
	if err != nil {
		t.Fatal(err)
	}
	wheel, wheelSum := wheelURL.EscapedPath(), simple.Files[0].Hashes["sha256"]

	const ociIndex = "application/vnd.oci.image.index.v1+json"
	manifest := "/v2/oci/acme/ha/manifests/" + img.Index
	blob := "/v2/oci/acme/ha/blobs/" + img.Blobs[len(img.Blobs)-1]
	fetch(manifest, "Accept", ociIndex)
	fetch(blob)

	logs := haLogs{publishes: &load.PublishLog{}, edits: &load.EditLog{}}
	spec := func(name string, marker int) []byte {
		return fmt.Appendf(nil, `{"name":%q,"format":"npm","type":"proxy","upstream":{"url":%q,"timeout":"%ds"}}`, name, npmUpstream, editTimeoutBase+marker)
	}
	return []load.Op{
		load.Get("npm-packument", 20, user, "/repository/npm/ha-lib", "", ""),
		load.Get("npm-tarball", 20, user, tarball, "", tarballSum),
		load.Get("pypi-simple", 15, user, page, simpleJSON, ""),
		load.Get("pypi-wheel", 15, user, wheel, "", wheelSum),
		load.Get("oci-manifest", 10, user, manifest, ociIndex, strings.TrimPrefix(img.Index, "sha256:")),
		load.Get("oci-blob", 10, user, blob, "", strings.TrimPrefix(img.Blobs[len(img.Blobs)-1], "sha256:")),
		load.NPMPublish("npm-publish", 2, user, "/repository/npm-hosted", "ha-pub", logs.publishes),
		load.NPMContended("npm-contended", 1, user, "/repository/npm-hosted", haContendedPkg, haContendedVer, logs.publishes),
		load.RepositoryEdit("runtime-edit", 1, admin, "ha-rt", spec, logs.edits),
	}, logs
}

// checkReport fails the test for every idempotent operation that did not
// succeed: what the client saw after the balancer's single retry.
// termWindow is the moment every stowhouse session is being terminated:
// from just before the terminate statement until haTerminateGrace after it
// returned. Zero for the node-loss phase.
type termWindow struct{ from, to time.Time }

// overlaps reports whether f was in flight during w.
func (w termWindow) overlaps(f load.Failure) bool {
	return !w.from.IsZero() && f.Start.Before(w.to) && f.End.After(w.from)
}

// checkReport fails the test for every idempotent operation that did not
// succeed, what the client saw after the balancer's single retry, except,
// in the Postgres phase, reads in flight while the sessions were being
// terminated: ADR 0028 retries a read once, on a live connection, and
// pg_terminate_backend ends the sessions one after another, so a read can
// lose its first connection and then the live one it retried on. At most
// one such failure per worker is allowed, and none outside the window.
func checkReport(t *testing.T, phase string, r *load.Report, w termWindow) {
	t.Helper()
	inWindow := 0
	for _, f := range r.IdempotentFailureList() {
		if w.overlaps(f) {
			inWindow++
			t.Logf("%s phase: idempotent failure in flight during the terminate (allowed): %s", phase, f.Err)
			continue
		}
		t.Errorf("%s phase: idempotent operation failed after the balancer's retry (%v to %v): %s",
			phase, f.Start.Format(time.RFC3339Nano), f.End.Format(time.RFC3339Nano), f.Err)
	}
	if inWindow > haWorkers {
		t.Errorf("%s phase: %d idempotent failures during the terminate, more than one per worker (%d)", phase, inWindow, haWorkers)
	}
	if n := r.IdempotentFailures(); n > int64(len(r.IdempotentFailureList())) {
		t.Errorf("%s phase: %d idempotent failures, more than the report lists", phase, n)
	}
	for _, o := range r.Ops {
		if o.Total() == 0 {
			t.Errorf("%s phase: operation %s never ran", phase, o.Name)
		}
		if !o.Idempotent {
			for _, e := range o.Errors {
				t.Logf("%s phase: %s (non-idempotent, allowed): %s", phase, o.Name, e)
			}
		}
	}
}

// checkPublishes checks every publish attempt against what each live
// replica serves: a successful publish is listed with a readable tarball
// of the published bytes; a cleanly failed one is absent; an ambiguous one
// is either complete or absent, never listed without its tarball; nothing
// unattempted is listed; the contended version has exactly one winner; and
// the audit files of every replica that ran (the killed one included,
// since audit lines are written before the answer) record every
// successful publish.
func checkPublishes(t *testing.T, live, all []*haNode, token string, log *load.PublishLog) {
	t.Helper()
	pkgs, attempts := log.Packages()
	audited := map[string]bool{}
	for _, n := range all {
		for _, l := range readAudit(t, n.auditPath) {
			if l.Action == "hosted_publish" {
				audited[l.Coords] = true
			}
		}
	}
	var published atomic.Int64
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, pkg := range pkgs {
		for _, n := range live {
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				checkPackage(t, n, n == live[0], token, pkg, attempts[pkg], audited, &published)
			})
		}
	}
	wg.Wait()
	t.Logf("checked %d publish attempts (%d succeeded) on %d replicas", len(log.All()), published.Load(), len(live))
	if published.Load() == 0 {
		t.Error("no publish succeeded")
	}
}

// checkPackage is checkPublishes for one package on one replica.
func checkPackage(t *testing.T, n *haNode, first bool, token, pkg string, attempts []load.Publish, audited map[string]bool, published *atomic.Int64) {
	t.Helper()
	versions := hostedVersions(t, n, token, pkg)
	byVer := map[string][]load.Publish{}
	for _, p := range attempts {
		byVer[p.Version] = append(byVer[p.Version], p)
	}
	for v := range versions {
		if _, ok := byVer[v]; !ok {
			t.Errorf("%s: %s@%s is listed but was never published", n.name, pkg, v)
		}
	}
	for v, ps := range byVer {
		won, ambiguous := 0, 0
		for _, p := range ps {
			switch {
			case p.Outcome == load.OK && !p.Conflict:
				won++
			case p.Outcome == load.Ambiguous:
				ambiguous++
			}
		}
		_, listed := versions[v]
		switch {
		case won > 1:
			t.Errorf("%s@%s: %d publishes succeeded, want at most one", pkg, v, won)
		case won == 1 && !listed:
			t.Errorf("%s: %s@%s was published but is not listed", n.name, pkg, v)
		case won == 0 && ambiguous == 0 && listed:
			t.Errorf("%s: %s@%s is listed but every publish failed cleanly: %+v", n.name, pkg, v, ps)
		}
		if pkg == haContendedPkg && !listed {
			t.Errorf("%s: the contended version %s@%s has no winner", n.name, pkg, v)
		}
		if listed {
			checkTarball(t, n, token, pkg, v, ps)
		}
		if won == 1 && first {
			published.Add(1)
			if !audited["npm:"+pkg+"@"+v] {
				t.Errorf("audit log has no hosted_publish of npm:%s@%s", pkg, v)
			}
		}
	}
}

// hostedVersions returns the versions n lists for pkg in the hosted
// repository (none for a 404).
func hostedVersions(t *testing.T, n *haNode, token, pkg string) map[string]json.RawMessage {
	t.Helper()
	code, body, err := haGet(t, n.url+"/repository/npm-hosted/"+pkg, token)
	if err == nil && code == http.StatusNotFound {
		return nil
	}
	var doc struct {
		Versions map[string]json.RawMessage `json:"versions"`
	}
	if err != nil || code != http.StatusOK || json.Unmarshal([]byte(body), &doc) != nil {
		t.Errorf("%s: packument of %s = %d %v\n%s", n.name, pkg, code, err, body)
		return nil
	}
	return doc.Versions
}

// checkTarball checks n serves pkg@v's tarball as one of the attempts
// published it.
func checkTarball(t *testing.T, n *haNode, token, pkg, v string, ps []load.Publish) {
	t.Helper()
	code, body, err := haGet(t, n.url+load.NPMTarballPath("/repository/npm-hosted", pkg, v), token)
	if err != nil || code != http.StatusOK {
		t.Errorf("%s: %s@%s is listed but its tarball is not readable (half-written): %d %v", n.name, pkg, v, code, err)
		return
	}
	sum := load.SHA256([]byte(body))
	if !slices.ContainsFunc(ps, func(p load.Publish) bool { return p.SHA256 == sum }) {
		t.Errorf("%s: %s@%s tarball sha256 %s matches no publish attempt", n.name, pkg, v, sum)
	}
}

// editTimeoutBase plus an edit's marker is the upstream timeout, in
// seconds, its spec sets: the stored repository shows which edit wrote it.
const editTimeoutBase = 30

// storedRepo is a runtime repository as one replica's admin API shows it:
// absent (Version 0), or at Version with the marker of the edit that
// wrote it.
type storedRepo struct {
	Version int64
	Marker  int
}

// checkEdits checks every runtime repository the edits touched: all live
// replicas agree on its version and content, the content is that of the
// last acknowledged edit (at that edit's version) or of a later ambiguous
// edit that may have been applied (at a later version), and each one that
// exists is served on every replica.
func checkEdits(t *testing.T, live []*haNode, adminToken, token string, log *load.EditLog) {
	t.Helper()
	names, repos := log.Repos()
	if len(names) == 0 {
		t.Fatal("no runtime repository edits ran")
	}
	for _, name := range names {
		possible := load.PossibleStates(repos[name])
		var first storedRepo
		for i, n := range live {
			got := readStoredRepo(t, n, adminToken, name)
			if i == 0 {
				first = got
			} else if got != first {
				t.Errorf("runtime repository %s: %s has %+v, %s has %+v", name, live[0].name, first, n.name, got)
			}
			if !editExplains(got, possible) {
				t.Errorf("%s: runtime repository %s is %+v, which no possible edit explains: %+v (all attempts %+v)", n.name, name, got, possible, repos[name])
			}
			if got.Version > 0 {
				waitServed(t, n, "/repository/"+name+"/ha-lib", token, haPollInterval+haSlack)
			}
		}
	}
	t.Logf("checked %d runtime repositories on %d replicas", len(names), len(live))
}

// editExplains reports whether got is one of the possible states: no
// repository; the last acknowledged edit's content at its version; or an
// ambiguous edit's content at a version after it.
func editExplains(got storedRepo, possible []load.Edit) bool {
	// possible[0] is the last acknowledged edit, or the zero Edit (no
	// repository, version 0).
	base := possible[0]
	if got == (storedRepo{Version: base.Version, Marker: base.Marker}) {
		return true
	}
	for _, e := range possible[1:] {
		if got.Version > base.Version && got.Marker == e.Marker {
			return true
		}
	}
	return false
}

// readStoredRepo reads runtime repository name from n's admin API.
func readStoredRepo(t *testing.T, n *haNode, adminToken, name string) storedRepo {
	t.Helper()
	code, body, err := haDo(t, http.MethodGet, n.url+"/api/v1/repositories/"+name, adminToken, "")
	if err == nil && code == http.StatusNotFound {
		return storedRepo{}
	}
	var doc struct {
		Version int64 `json:"version"`
		Config  struct {
			Upstream struct {
				Timeout json.RawMessage `json:"timeout"`
			} `json:"upstream"`
		} `json:"config"`
	}
	if err != nil || code != http.StatusOK || json.Unmarshal([]byte(body), &doc) != nil {
		t.Fatalf("%s: GET repository %s = %d %v\n%s", n.name, name, code, err, body)
	}
	var d time.Duration
	var str string
	if json.Unmarshal(doc.Config.Upstream.Timeout, &str) == nil {
		var perr error
		if d, perr = time.ParseDuration(str); perr != nil {
			t.Fatalf("%s: repository %s timeout %q: %v", n.name, name, str, perr)
		}
	} else if json.Unmarshal(doc.Config.Upstream.Timeout, &d) != nil {
		t.Fatalf("%s: repository %s has no readable upstream timeout:\n%s", n.name, name, body)
	}
	return storedRepo{Version: doc.Version, Marker: int(d/time.Second) - editTimeoutBase}
}

// waitServed waits until n answers 200 to path, within budget.
func waitServed(t *testing.T, n *haNode, path, token string, budget time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for {
		code, body, err := haGet(t, n.url+path, token)
		if err == nil && code == http.StatusOK {
			return time.Since(start)
		}
		if time.Since(start) > budget {
			t.Fatalf("%s: %s = %d %v after %v\n%s", n.name, path, code, err, budget, body)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// checkRuntimePropagation checks the replacement serves runtime state: a
// runtime repository created through another replica after it started is
// served by it within the poll interval (plus slack).
func checkRuntimePropagation(t *testing.T, writer, repl *haNode, adminToken, token, npmUpstream string) {
	t.Helper()
	code, body, _ := haDo(t, http.MethodPost, writer.url+"/api/v1/repositories", adminToken,
		fmt.Sprintf(`{"name":"ha-probe","format":"npm","type":"proxy","upstream":{"url":%q}}`, npmUpstream))
	if code != http.StatusCreated {
		t.Fatalf("create ha-probe through %s = %d\n%s", writer.name, code, body)
	}
	took := waitServed(t, repl, "/repository/ha-probe/ha-lib", token, haPollInterval+haSlack)
	t.Logf("replacement %s served a runtime repository created on %s %v later (poll interval %v)", repl.name, writer.name, took.Round(time.Millisecond), haPollInterval)
}

// waitOSVResume waits until a survivor completes a sync of eco after the
// kill, seen both by the OSV front and in the survivor's
// stowhouse_osv_sync_total, within one sync interval plus slack.
func waitOSVResume(t *testing.T, survivors []*haNode, before map[string]float64, f *stallingOSV, eco string, killedAt time.Time) *haNode {
	t.Helper()
	budget := haSyncInterval + haSlack
	for {
		for _, n := range survivors {
			if f.servedSince(n.name, eco, killedAt) && osvSyncs(t, n, eco) > before[n.name] {
				return n
			}
		}
		if time.Since(killedAt) > budget {
			t.Fatalf("no survivor synced %s within %v of the lock holder's death", eco, budget)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// osvSyncs is n's count of completed (updated or not modified) syncs of
// eco, from /metrics.
func osvSyncs(t *testing.T, n *haNode, eco string) float64 {
	t.Helper()
	code, body, err := haGet(t, n.url+"/metrics", "")
	if err != nil || code != http.StatusOK {
		t.Fatalf("%s: /metrics = %d %v", n.name, code, err)
	}
	var sum float64
	sc := bufio.NewScanner(strings.NewReader(body))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "stowhouse_osv_sync_total{") || !strings.Contains(line, `ecosystem="`+eco+`"`) ||
			!strings.Contains(line, `outcome="updated"`) && !strings.Contains(line, `outcome="not_modified"`) {
			continue
		}
		f := strings.Fields(line)
		v, err := strconv.ParseFloat(f[len(f)-1], 64)
		if err != nil {
			t.Fatalf("%s: metric line %q: %v", n.name, line, err)
		}
		sum += v
	}
	return sum
}

// terminateSessions ends every stowhouse session on the database, as a
// Postgres restart does, and returns how many.
func terminateSessions(t *testing.T, dsn string) int {
	t.Helper()
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var n int
	err = conn.QueryRow(ctx, `SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity
		WHERE application_name LIKE 'stowhouse/%' AND datname = current_database() AND pid <> pg_backend_pid()`).Scan(&n)
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("found no stowhouse sessions to terminate")
	}
	return n
}

// waitReadyWithin waits until n's /readyz answers 200, failing after
// budget since from.
func waitReadyWithin(t *testing.T, n *haNode, from time.Time, budget time.Duration) {
	t.Helper()
	for {
		code, _, err := haGet(t, n.url+"/readyz", "")
		if err == nil && code == http.StatusOK {
			t.Logf("%s ready %v after the sessions were terminated (budget %v)", n.name, time.Since(from).Round(time.Millisecond), budget)
			return
		}
		if time.Since(from) > budget {
			t.Fatalf("%s not ready %v after its sessions were terminated: %d %v\n%s", n.name, budget, code, err, n.logs.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func waitBalancerReady(t *testing.T, lb *load.Balancer, want int) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for len(lb.Ready()) < want {
		if time.Now().After(deadline) {
			t.Fatalf("balancer has %v ready, want %d", lb.Ready(), want)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// sleepUntil waits for a point on the test's timeline.
func sleepUntil(t *testing.T, at time.Time) {
	t.Helper()
	select {
	case <-time.After(time.Until(at)):
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
}

// haGet is a GET of target with token as a bearer token (none when
// empty).
func haGet(t *testing.T, target, token string) (int, string, error) {
	t.Helper()
	return haDo(t, http.MethodGet, target, token, "")
}

// haDo sends method to target, a replica's URL, with token as a bearer
// token and body as JSON, and reads the answer.
func haDo(t *testing.T, method, target, token, body string) (int, string, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body)) //nolint:gosec // G704: the test's own replicas.
	if err != nil {
		return 0, "", err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // G704: the test's own replicas.
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, load.MaxBody))
	return resp.StatusCode, string(b), err
}

func readAudit(t *testing.T, path string) []auditLine {
	t.Helper()
	return (&node{auditPath: path}).audit(t)
}

// --- the cluster ---------------------------------------------------------

// haNode is one `stowhouse serve` process.
type haNode struct {
	name, url, auditPath string
	cmd                  *exec.Cmd
	logs                 *testutil.SyncBuffer
	exited               chan struct{}
	killed               bool
}

// haCluster runs replicas of one built binary on one schema and blob
// directory.
type haCluster struct {
	dsn, bin, dir, schema string
	config                func(name, baseURL, blobs, schema, auditPath string) string

	mu    sync.Mutex
	nodes []*haNode
}

func newHACluster(t *testing.T, dsn string, config func(name, baseURL, blobs, schema, auditPath string) string) *haCluster {
	t.Helper()
	c := &haCluster{dsn: dsn, dir: t.TempDir(), schema: "e2e_" + randHex(6), config: config}
	dropSchemaAtCleanup(t, dsn, c.schema)
	c.bin = buildStowhouse(t)
	return c
}

// start runs replica name and waits until it is ready.
func (c *haCluster) start(t *testing.T, name string) *haNode {
	t.Helper()
	addr := freeAddr(t)
	n := &haNode{name: name, url: "http://" + addr, auditPath: filepath.Join(c.dir, "audit-"+name+".log"),
		logs: &testutil.SyncBuffer{}, exited: make(chan struct{})}
	cfgPath := filepath.Join(c.dir, "stowhouse-"+name+".yaml")
	src := c.config(name, n.url, filepath.Join(c.dir, "blobs"), c.schema, n.auditPath)
	if err := os.WriteFile(cfgPath, []byte(src), 0o600); err != nil { //nolint:gosec // G703: cfgPath is in t.TempDir.
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), c.bin, "check-config", "-config", cfgPath).CombinedOutput(); err != nil { //nolint:gosec // Test binary.
		t.Fatalf("check-config: %v\n%s", err, out)
	}
	n.cmd = exec.Command(c.bin, "serve", "-config", cfgPath, "-listen", addr) //nolint:gosec,noctx // Stopped by signals.
	n.cmd.Env = append(os.Environ(), nodeDSNEnv+"="+c.dsn)
	n.cmd.Stdout, n.cmd.Stderr = n.logs, n.logs
	if err := n.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var waitErr error
	go func() { waitErr = n.cmd.Wait(); close(n.exited) }()
	t.Cleanup(func() {
		if n.killed {
			return
		}
		_ = n.cmd.Process.Signal(os.Interrupt)
		select {
		case <-n.exited:
			if waitErr != nil {
				t.Errorf("%s exited with %v\n%s", n.name, waitErr, n.logs.String())
			}
		case <-time.After(30 * time.Second):
			_ = n.cmd.Process.Kill()
			t.Errorf("%s did not stop within 30s of SIGINT", n.name)
		}
	})
	c.mu.Lock()
	c.nodes = append(c.nodes, n)
	c.mu.Unlock()
	waitReady(t, &node{url: n.url, logs: n.logs, exited: n.exited}, 90*time.Second)
	return n
}

// live returns the replicas not killed, in start order.
func (c *haCluster) live() []*haNode {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*haNode
	for _, n := range c.nodes {
		if !n.killed {
			out = append(out, n)
		}
	}
	return out
}

// all returns every replica started, killed ones included.
func (c *haCluster) all() []*haNode {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.nodes)
}

// kill SIGKILLs replica name (node loss, no drain) and takes it out of
// the balancer.
func (c *haCluster) kill(t *testing.T, name string, lb *load.Balancer) *haNode {
	t.Helper()
	var victim *haNode
	for _, n := range c.live() {
		if n.name == name {
			victim = n
		}
	}
	if victim == nil {
		t.Fatalf("the stalled OSV download came from %q, not a live replica", name)
	}
	if err := victim.cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	<-victim.exited
	c.mu.Lock()
	victim.killed = true
	c.mu.Unlock()
	lb.Remove(victim.name)
	return victim
}

// --- the OSV front ---------------------------------------------------------

// stallingOSV is a front to the fake OSV bucket that gives each replica its
// own base URL (/<replica>), so it knows who downloads what, and can stall
// downloads: a replica stalled in a download holds that ecosystem's sync
// lock (osv.Syncer holds it while it downloads).
type stallingOSV struct {
	url string

	mu      sync.Mutex
	armed   bool
	stalled chan [2]string // replica, ecosystem of the first stalled request
	served  []osvServe
}

type osvServe struct {
	replica, eco string
	at           time.Time
}

func newStallingOSV(t *testing.T, upstream string) *stallingOSV {
	t.Helper()
	u, err := url.Parse(upstream)
	if err != nil {
		t.Fatal(err)
	}
	f := &stallingOSV{}
	proxy := httputil.NewSingleHostReverseProxy(u)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		replica, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		eco := strings.TrimSuffix(rest, "/all.zip")
		f.mu.Lock()
		armed, ch := f.armed, f.stalled
		if armed {
			f.armed = false
		}
		f.mu.Unlock()
		if armed {
			ch <- [2]string{replica, eco}
			// Hold the download until the replica dies (or the test ends).
			<-r.Context().Done()
			return
		}
		r.URL.Path = "/" + rest
		rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
		proxy.ServeHTTP(rec, r)
		if rec.code == http.StatusOK || rec.code == http.StatusNotModified {
			f.mu.Lock()
			f.served = append(f.served, osvServe{replica: replica, eco: eco, at: time.Now()})
			f.mu.Unlock()
		}
	}))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

// stallNext stalls the next download and returns who made it, failing
// after budget.
func (f *stallingOSV) stallNext(t *testing.T, budget time.Duration) (replica, eco string) {
	t.Helper()
	ch := make(chan [2]string, 1)
	f.mu.Lock()
	f.armed, f.stalled = true, ch
	f.mu.Unlock()
	select {
	case got := <-ch:
		return got[0], got[1]
	case <-time.After(budget):
		t.Fatalf("no OSV download started within %v", budget)
	}
	return "", ""
}

// servedSince reports whether replica completed a download (200 or 304)
// of eco after at.
func (f *stallingOSV) servedSince(replica, eco string, at time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.served, func(s osvServe) bool { return s.replica == replica && s.eco == eco && s.at.After(at) })
}

type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.code = code
	r.ResponseWriter.WriteHeader(code)
}

// Flush lets the reverse proxy flush through the recorder.
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
