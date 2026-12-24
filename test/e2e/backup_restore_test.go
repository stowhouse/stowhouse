//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/testutil"
)

// backupConfig is a node with hosted repositories, the admin API (for robot
// tokens), and garbage collection's delays at their minimum, so that a test
// can age a mark past them. The schema is the default, public: each
// installation of these tests has a database of its own, as in production.
// %[1]s and %[2]s are the sha256s of the tokens "rw" and "admin", %[3]q
// the node's own URL, %[4]q the blob directory and %[5]q the audit log.
const backupConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %[3]q}
storage:
  blob: {type: fs, fs: {path: %[4]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `}
gc: {min_age: 1h, sweep_delay: 1h, max_delete_fraction: 1, max_window_fraction: 1}
repositories:
  - {name: npmhosted, format: npm, type: hosted}
  - {name: files, format: generic, type: hosted}
  - {name: images, format: oci, type: hosted}
osv: {enabled: false}
audit: {output: %[5]q}
auth:
  tokens:
    - {name: rw, sha256: %[1]s, repositories: ["*"], scopes: [read, write, delete]}
    - {name: admin, sha256: %[2]s, repositories: ["*"], scopes: [read, admin]}
ui: {enabled: true, local_users: {enabled: true}}
`

// backupSourceConfig is a replication source, and backupTargetConfig its
// target. Both take the sha256s, URL, blob directory and audit log as
// backupConfig does, but %[2]s is the replica's token on the source and
// unused on the target, and %[3]q is the source's URL on the target.
const (
	backupSourceConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s, base_url: %[3]q}
storage:
  blob: {type: fs, fs: {path: %[4]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `}
replication: {source: true}
repositories:
  - {name: files, format: generic, type: hosted}
osv: {enabled: false}
audit: {output: %[5]q}
auth:
  tokens:
    - {name: rw, sha256: %[1]s, repositories: ["*"], scopes: [read, write, delete]}
    - {name: replica, sha256: %[2]s, repositories: [files], scopes: [replicate]}
`
	backupTargetConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
  blob: {type: fs, fs: {path: %[4]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `}
repositories:
  - name: files
    format: generic
    type: hosted
    replication: {source_url: %[3]q, token_env: ` + backupReplTokenEnv + `, interval: 200ms}
osv: {enabled: false}
audit: {output: %[5]q}
auth:
  tokens:
    - {name: rw, sha256: %[1]s, repositories: ["*"], scopes: [read]}
    - {name: unused, sha256: %[2]s, repositories: ["*"], scopes: [read]}
`
	// backupReplTokenEnv holds the replica's source token; TestReplication,
	// which runs in parallel, sets its own variable to another token.
	backupReplTokenEnv = "STOWHOUSE_E2E_BACKUP_REPLICA_TOKEN" //nolint:gosec // The name of a variable, not a credential.
)

// install is one installation: a database of its own and a blob directory,
// which a test backs up, destroys and restores under the same
// configuration.
type install struct {
	*node
	admin   *pgx.ConnConfig // the test server's own database, for CREATE and DROP DATABASE
	db      string
	addr    string
	cfgPath string
	blobs   string
	tools   pgTools
}

// pgTools are pg_dump and pg_restore.
type pgTools struct{ dump, restore string }

// lookPGTools returns pg_dump and pg_restore of the test server's major
// version, the pair the runbook asks for. pg_dump refuses a server newer
// than itself, and a dump by a newer one may not load into this server. As
// with every client, a missing one skips the test, or fails it with
// STOWHOUSE_REQUIRE_CLIENTS=1 (CI), and so does one of another version.
func lookPGTools(t *testing.T, server *pgx.ConnConfig) pgTools {
	t.Helper()
	p := pgTools{dump: testutil.LookClient(t, "pg_dump"), restore: testutil.LookClient(t, "pg_restore")}
	conn, err := pgx.ConnectConfig(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	var num int
	if err := conn.QueryRow(t.Context(), `SELECT current_setting('server_version_num')::int`).Scan(&num); err != nil {
		t.Fatal(err)
	}
	for _, bin := range []string{p.dump, p.restore} {
		out, err := exec.CommandContext(t.Context(), bin, "--version").CombinedOutput() //nolint:gosec // Test runs the client under test.
		if err != nil {
			t.Fatalf("%s --version: %v\n%s", bin, err, out)
		}
		major, ok := pgMajor(string(out))
		if ok && major == num/10000 {
			continue
		}
		msg := fmt.Sprintf("%s is %q, but the test server is PostgreSQL %d: install the client tools of that major version", bin, strings.TrimSpace(string(out)), num/10000)
		if os.Getenv(testutil.RequireClientsEnv) == "1" {
			t.Fatalf("%s (%s=1)", msg, testutil.RequireClientsEnv)
		}
		t.Skip(msg)
	}
	return p
}

var pgVersionOutput = regexp.MustCompile(`\(PostgreSQL\) (\d+)`)

// pgMajor returns the major version in the --version output of a
// PostgreSQL client.
func pgMajor(out string) (int, bool) {
	m := pgVersionOutput.FindStringSubmatch(out)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	return n, err == nil
}

func TestPGMajor(t *testing.T) {
	t.Parallel()
	for out, want := range map[string]int{
		"pg_dump (PostgreSQL) 16.16 (Ubuntu 16.16-0ubuntu0.24.04.1)\n": 16,
		"pg_restore (PostgreSQL) 18beta1\n":                            18,
		"pg_dump: command failed\n":                                    0,
	} {
		if got, ok := pgMajor(out); got != want || ok != (want != 0) {
			t.Errorf("pgMajor(%q) = %d, %t, want %d", out, got, ok, want)
		}
	}
}

// newInstall creates a database and boots an installation of cfg (see
// backupConfig) on it. url is %[3]q, the node's own URL when empty.
func newInstall(t *testing.T, cfg, rwDigest, otherDigest, url string) *install {
	t.Helper()
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s unset: a backup is a dump of a Postgres database", dsnEnv)
	}
	admin, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	in := &install{admin: admin, db: "e2e_backup_" + randHex(6), addr: freeAddr(t), tools: lookPGTools(t, admin),
		cfgPath: filepath.Join(dir, "stowhouse.yaml"), blobs: filepath.Join(dir, "blobs")}
	if url == "" {
		url = "http://" + in.addr
	}
	auditPath := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(in.cfgPath, []byte(fmt.Sprintf(cfg, rwDigest, otherDigest, url, in.blobs, auditPath)), 0o600); err != nil {
		t.Fatal(err)
	}
	in.createDatabase(t)
	t.Cleanup(func() { in.dropDatabase(t) })
	in.start(t)
	return in
}

// start boots the node on its configuration, database and blob directory.
func (in *install) start(t *testing.T) {
	t.Helper()
	n := bootBinary(t, in.cfgPath, in.dsn(), in.addr)
	n.cfgPath, n.auditPath = in.cfgPath, filepath.Join(filepath.Dir(in.cfgPath), "audit.log")
	waitReady(t, n, 60*time.Second)
	in.node = n
}

// dsn is the connection string of the installation's database.
func (in *install) dsn() string {
	u := url.URL{Scheme: "postgres", User: url.UserPassword(in.admin.User, in.admin.Password),
		Host: net.JoinHostPort(in.admin.Host, strconv.Itoa(int(in.admin.Port))), Path: "/" + in.db, RawQuery: "sslmode=" + in.sslmode()}
	return u.String()
}

func (in *install) sslmode() string {
	if in.admin.TLSConfig == nil {
		return "disable"
	}
	return "require"
}

// adminExec runs a statement in the test server's own database.
func (in *install) adminExec(t *testing.T, q string) {
	t.Helper()
	ctx := context.WithoutCancel(t.Context()) // Also runs in a cleanup.
	conn, err := pgx.ConnectConfig(ctx, in.admin)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, q); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func (in *install) createDatabase(t *testing.T) {
	t.Helper()
	in.adminExec(t, "CREATE DATABASE "+pgx.Identifier{in.db}.Sanitize()+" TEMPLATE template0")
}

func (in *install) dropDatabase(t *testing.T) {
	t.Helper()
	in.adminExec(t, "DROP DATABASE IF EXISTS "+pgx.Identifier{in.db}.Sanitize()+" WITH (FORCE)")
}

// exec runs a statement in the installation's database.
func (in *install) exec(t *testing.T, q string, args ...any) int64 {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), in.dsn())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(t.Context())
	tag, err := conn.Exec(t.Context(), q, args...)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return tag.RowsAffected()
}

// pg runs a PostgreSQL client with the connection in the PG* variables, as
// the runbook does.
func (in *install) pg(t *testing.T, bin string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), bin, args...) //nolint:gosec // Test runs the client under test.
	cmd.Env = append(os.Environ(), "PGHOST="+in.admin.Host, "PGPORT="+strconv.Itoa(int(in.admin.Port)), "PGUSER="+in.admin.User,
		"PGPASSWORD="+in.admin.Password, "PGSSLMODE="+in.sslmode(), "PGDATABASE="+in.db)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %s: %v\n%s", filepath.Base(bin), strings.Join(args, " "), err, out)
	}
}

// dumpDatabase is the database half of a backup, taken while the node
// serves; it returns the dump file.
func (in *install) dumpDatabase(t *testing.T) string {
	t.Helper()
	dump := filepath.Join(t.TempDir(), "stowhouse.dump")
	in.pg(t, in.tools.dump, "--format=custom", "--no-owner", "--file="+dump)
	return dump
}

// copyBlobs is the blob half, also taken while the node serves; it returns
// the copy.
func (in *install) copyBlobs(t *testing.T) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "blobs")
	copyBlobDir(t, in.blobs, dst)
	return dst
}

func copyBlobDir(t *testing.T, src, dst string) {
	t.Helper()
	if out, err := exec.CommandContext(t.Context(), "cp", "-a", src, dst).CombinedOutput(); err != nil { //nolint:gosec // Test directories.
		t.Fatalf("cp: %v\n%s", err, out)
	}
}

// destroy stops the node and loses both stores.
func (in *install) destroy(t *testing.T) {
	t.Helper()
	in.stop(t)
	in.dropDatabase(t)
	if err := os.RemoveAll(in.blobs); err != nil {
		t.Fatal(err)
	}
}

// restore loads both halves of a backup into an empty database and blob
// directory. It does not start the node.
func (in *install) restore(t *testing.T, dump, blobs string) {
	t.Helper()
	copyBlobDir(t, blobs, in.blobs)
	in.createDatabase(t)
	in.pg(t, in.tools.restore, "--exit-on-error", "--single-transaction", "--no-owner", "--dbname="+in.db, dump)
}

// cli runs a stowhouse command with -config and returns its exit status,
// stdout and stderr.
func (in *install) cli(t *testing.T, command string, args ...string) (int, string, string) {
	t.Helper()
	full := append(strings.Fields(command), "-config", in.cfgPath)
	cmd := exec.CommandContext(t.Context(), buildStowhouse(t), append(full, args...)...) //nolint:gosec // Test binary.
	cmd.Env = append(os.Environ(), nodeDSNEnv+"="+in.dsn())
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		t.Fatalf("stowhouse %s: %v", command, err)
	}
	return cmd.ProcessState.ExitCode(), stdout.String(), stderr.String()
}

// mustCLI is cli for a command that must succeed.
func (in *install) mustCLI(t *testing.T, command string, args ...string) string {
	t.Helper()
	code, stdout, stderr := in.cli(t, command, args...)
	if code != 0 {
		t.Fatalf("stowhouse %s %v = exit %d\n%s%s", command, args, code, stdout, stderr)
	}
	return stdout
}

// refusedCLI runs a command that must fail with want in its message.
func (in *install) refusedCLI(t *testing.T, want, command string, args ...string) {
	t.Helper()
	if code, stdout, stderr := in.cli(t, command, args...); code != 1 || !strings.Contains(stderr, want) {
		t.Errorf("stowhouse %s %v = exit %d, want 1 with %q\n%s%s", command, args, code, want, stdout, stderr)
	}
}

// putFile publishes content to the generic repository.
func (in *install) putFile(t *testing.T, token, path, content string) {
	t.Helper()
	if code, body := bearer(t, http.MethodPut, in.fileURL(path), token, content); code != http.StatusCreated {
		t.Fatalf("PUT %s = %d\n%s", path, code, body)
	}
}

func (in *install) deleteFile(t *testing.T, token, path string) {
	t.Helper()
	if code, body := bearer(t, http.MethodDelete, in.fileURL(path), token, ""); code/100 != 2 {
		t.Fatalf("DELETE %s = %d\n%s", path, code, body)
	}
}

func (in *install) fileURL(path string) string { return in.url + "/repository/files/files/" + path }

// readBack GETs every path (path to sha256 digest) with token and compares
// the digest of the bytes served.
func (in *install) readBack(t *testing.T, token string, want map[string]string) {
	t.Helper()
	for _, p := range slices.Sorted(maps.Keys(want)) {
		code, body, err := tokenGet(t, in.url+p, token)
		if err != nil || code != http.StatusOK {
			t.Errorf("GET %s after the restore = %d %v\n%s", p, code, err, body)
			continue
		}
		if got := ociSHA256([]byte(body)); got != want[p] {
			t.Errorf("GET %s after the restore: digest %s, want %s", p, got, want[p])
		}
	}
}

// blobPath is where the filesystem store below root keeps digest.
func blobPath(root, digest string) string {
	h := strings.TrimPrefix(digest, "sha256:")
	return filepath.Join(root, "sha256", h[:2], h)
}

// age makes the blob and any garbage collection mark on it two hours old,
// past the configuration's min_age and sweep_delay.
func (in *install) age(t *testing.T, digest string) {
	t.Helper()
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(blobPath(in.blobs, digest), old, old); err != nil {
		t.Fatal(err)
	}
	in.exec(t, `UPDATE gc_candidates SET marked_at = marked_at - interval '2 hours' WHERE encode(digest, 'hex') = $1`,
		strings.TrimPrefix(digest, "sha256:"))
}

// robotToken creates a robot token that reads the generic repository.
func (in *install) robotToken(t *testing.T, admin, name string) string {
	t.Helper()
	code, body := bearer(t, http.MethodPost, in.url+"/api/v1/tokens", admin, `{"name":"`+name+`","repositories":["files"],"scopes":["read"]}`)
	var a struct{ Token string }
	if err := json.Unmarshal([]byte(body), &a); code != http.StatusCreated || err != nil || a.Token == "" {
		t.Fatalf("create token %s = %d %v", name, code, err)
	}
	return a.Token
}

func (in *install) revokeToken(t *testing.T, admin, name string) {
	t.Helper()
	if code, body := bearer(t, http.MethodDelete, in.url+"/api/v1/tokens/"+name, admin, ""); code/100 != 2 {
		t.Fatalf("revoke token %s = %d\n%s", name, code, body)
	}
}

// TestBackupRestore is the backup and restore runbook of
// docs/operations.md, in the order it gives: the database is dumped first
// and the blob store copied after it, both while the node serves and
// changes, so the blob copy is newer than the dump. Both stores are then
// destroyed and restored, and every npm tarball, file, OCI manifest and
// blob that was there at the dump is read back by digest, one deleted
// between the two halves included. It also pins what the runbook warns
// of: content published after the dump is an unreferenced blob, delete runs
// are refused until the ownership marker is reset, and a token revoked
// after the dump works again.
func TestBackupRestore(t *testing.T) {
	t.Parallel()
	rw, rwDig := newToken(t)
	admin, adminDig := newToken(t)
	in := newInstall(t, backupConfig, rwDig, adminDig, "")

	want := map[string]string{} // path to digest, as of the dump
	in.putFile(t, rw, "kept.txt", "kept")
	in.putFile(t, rw, "deleted-later.txt", "deleted after the dump")
	for _, f := range []struct{ path, content string }{{"kept.txt", "kept"}, {"deleted-later.txt", "deleted after the dump"}} {
		want["/repository/files/files/"+f.path] = ociSHA256([]byte(f.content))
	}
	tgz := ociGzip(t, ociTar(t, "package/package.json", `{"name":"backed-up","version":"1.0.0"}`))
	if code, body := putPublish(t, in.url+"/repository/npmhosted/backed-up", rw, npmPublishBody("backed-up", "1.0.0", tgz, nil)); code != http.StatusCreated {
		t.Fatalf("npm publish = %d\n%s", code, body)
	}
	want["/repository/npmhosted/backed-up/-/backed-up-1.0.0.tgz"] = ociSHA256(tgz)
	img := preloadOCIConformance(t, in.url, "images/app", "ci", rw)
	for _, d := range []string{img.image, img.index, img.referrer} {
		want["/v2/images/app/manifests/"+d] = d
	}
	for _, d := range img.blobs {
		want["/v2/images/app/blobs/"+d] = d
	}
	in.readBack(t, rw, want)
	revoked := in.robotToken(t, admin, "revoked-later")
	// A delete run has written the store's ownership marker, as on any
	// installation with garbage collection on.
	in.mustCLI(t, "gc", "-delete")

	dump := in.dumpDatabase(t)
	const late = "published after the dump"
	in.putFile(t, rw, "late.txt", late)
	in.deleteFile(t, rw, "deleted-later.txt")
	in.revokeToken(t, admin, "revoked-later")
	if code, _, err := tokenGet(t, in.fileURL("kept.txt"), revoked); err != nil || code != http.StatusUnauthorized {
		t.Fatalf("GET with the revoked token = %d %v, want 401", code, err)
	}
	// A delete run between the halves marks the deleted file's blob, and
	// the next one keeps it: a mark is younger than sweep_delay for that
	// long after the dump, which is what makes the order safe.
	deleted := want["/repository/files/files/deleted-later.txt"]
	in.exec(t, `DELETE FROM gc_pins`)
	in.age(t, deleted)
	for range 2 {
		in.mustCLI(t, "gc", "-delete")
	}
	if n := in.exec(t, `SELECT 1 FROM gc_candidates WHERE state = 'marked' AND encode(digest, 'hex') = $1`, strings.TrimPrefix(deleted, "sha256:")); n != 1 {
		t.Errorf("the deleted file's blob has %d marks, want 1", n)
	}
	blobs := in.copyBlobs(t)

	in.destroy(t)
	in.restore(t, dump, blobs)

	// Before the node starts: every reference has its blob, and the late
	// file's blob is stored with no reference.
	if out := in.mustCLI(t, "gc check"); !strings.Contains(out, "no dangling references") {
		t.Errorf("gc check = %q", out)
	}
	var x struct {
		Stored     bool  `json:"stored"`
		References []any `json:"references"`
	}
	if out := in.mustCLI(t, "gc explain", ociSHA256([]byte(late))); json.Unmarshal([]byte(out), &x) != nil || !x.Stored || len(x.References) != 0 {
		t.Errorf("gc explain of the late blob = %s, want stored and unreferenced", out)
	}
	in.refusedCLI(t, "reset-marker", "gc", "-delete")
	in.mustCLI(t, "gc reset-marker")
	in.mustCLI(t, "gc", "-delete")

	in.start(t)
	in.readBack(t, rw, want)
	if code, body, err := tokenGet(t, in.fileURL("late.txt"), rw); err != nil || code != http.StatusNotFound {
		t.Errorf("GET of the file published after the dump = %d %v, want 404\n%s", code, err, body)
	}
	in.putFile(t, rw, "late.txt", late)
	in.readBack(t, rw, map[string]string{"/repository/files/files/late.txt": ociSHA256([]byte(late))})

	// The revocation is undone by the restore, and has to be made again.
	if code, _, err := tokenGet(t, in.fileURL("kept.txt"), revoked); err != nil || code != http.StatusOK {
		t.Errorf("GET with the token revoked after the dump = %d %v; the runbook says it works again", code, err)
	}
	in.revokeToken(t, admin, "revoked-later")
	if code, _, err := tokenGet(t, in.fileURL("kept.txt"), revoked); err != nil || code != http.StatusUnauthorized {
		t.Errorf("GET with the token revoked again = %d %v, want 401", code, err)
	}
}

// TestRestoreBlobsMissing restores a database whose blob store lacks two
// blobs it references, for the two reasons there are: the blob store was
// copied before the dump, and garbage collection deleted a blob after the
// dump and before the copy. gc check names exactly those two and exits 1,
// delete runs are refused, everything else is served, and bringing a blob
// back, or deleting the file and publishing it again, repairs it.
func TestRestoreBlobsMissing(t *testing.T) {
	t.Parallel()
	rw, rwDig := newToken(t)
	_, adminDig := newToken(t)
	in := newInstall(t, backupConfig, rwDig, adminDig, "")
	const kept, collected, newer = "kept", "collected before the copy", "published after the copy"
	keptDig, collectedDig, newerDig := ociSHA256([]byte(kept)), ociSHA256([]byte(collected)), ociSHA256([]byte(newer))
	path := func(p string) string { return "/repository/files/files/" + p }

	in.putFile(t, rw, "kept.txt", kept)
	in.putFile(t, rw, "collected.txt", collected)
	in.putFile(t, rw, "newer.txt", newer)
	all := in.copyBlobs(t) // what a versioned bucket would still hold
	dump := in.dumpDatabase(t)

	// Garbage collection deletes a blob the dump references: its file is
	// deleted, and the copy comes later than sweep_delay after that.
	in.deleteFile(t, rw, "collected.txt")
	in.mustCLI(t, "gc", "-delete") // The first run only switches enforcement on.
	in.exec(t, `DELETE FROM gc_pins`)
	in.age(t, collectedDig)
	in.mustCLI(t, "gc", "-delete") // Marks it.
	in.age(t, collectedDig)
	in.mustCLI(t, "gc", "-delete") // Deletes it.
	if exists(blobPath(in.blobs, collectedDig)) {
		t.Fatal("garbage collection did not delete the blob")
	}
	blobs := in.copyBlobs(t)
	// A copy that ended before the dump lacks what was published between.
	if err := os.Remove(blobPath(blobs, newerDig)); err != nil {
		t.Fatal(err)
	}

	in.destroy(t)
	in.restore(t, dump, blobs)

	missing := []string{collectedDig, newerDig}
	slices.Sort(missing)
	code, out, stderr := in.cli(t, "gc check")
	if got := strings.Fields(out); code != 1 || !slices.Equal(got, missing) {
		t.Fatalf("gc check = exit %d %v, want exit 1 with %v\n%s", code, got, missing, stderr)
	}
	in.mustCLI(t, "gc reset-marker")
	in.refusedCLI(t, "gc check", "gc", "-delete")

	in.start(t)
	in.readBack(t, rw, map[string]string{path("kept.txt"): keptDig})
	for _, p := range []string{"collected.txt", "newer.txt"} {
		if code, body, err := tokenGet(t, in.fileURL(p), rw); err != nil || code < 500 {
			t.Errorf("GET of %s, whose blob is missing = %d %v, want a server error\n%s", p, code, err, body)
		}
	}

	// One comes back from a copy of the blob, the other is published again.
	copyBlobDir(t, blobPath(all, collectedDig), blobPath(in.blobs, collectedDig))
	in.deleteFile(t, rw, "newer.txt")
	in.putFile(t, rw, "newer.txt", newer)
	in.mustCLI(t, "gc check")
	in.mustCLI(t, "gc", "-delete")
	in.readBack(t, rw, map[string]string{path("kept.txt"): keptDig, path("collected.txt"): collectedDig, path("newer.txt"): newerDig})
}

// TestRestoredReplicationSource restores a replication source to a dump
// older than its target's cursor. The restored source is the same
// installation to the target and gives its new changes sequence numbers the
// target has passed, so the target reports no error and never sees them; a
// re-seed in place makes it the source's copy again, and also repairs a
// target that lacks a blob.
func TestRestoredReplicationSource(t *testing.T) {
	t.Parallel()
	rw, rwDig := newToken(t)
	repl, replDig := newToken(t)
	setenv(t, backupReplTokenEnv, repl)
	src := newInstall(t, backupSourceConfig, rwDig, replDig, "")
	tgt := newInstall(t, backupTargetConfig, rwDig, replDig, src.url)
	served := func(p string) bool {
		code, _, err := tokenGet(t, tgt.fileURL(p), rw)
		return err == nil && code == http.StatusOK
	}

	src.putFile(t, rw, "before.txt", "before the dump")
	eventually(t, "the first file replicated", tgt.node, func() bool { return served("before.txt") })
	dump := src.dumpDatabase(t)
	for i := range 3 {
		src.putFile(t, rw, fmt.Sprintf("lost-%d.txt", i), fmt.Sprintf("lost %d", i))
	}
	eventually(t, "the later files replicated", tgt.node, func() bool { return served("lost-2.txt") })
	blobs := src.copyBlobs(t)

	src.destroy(t)
	src.restore(t, dump, blobs)
	src.start(t)
	src.putFile(t, rw, "after.txt", "after the restore")

	// Two rounds that began after the file was published.
	for range 2 {
		now := time.Now()
		eventually(t, "a round of the target", tgt.node, func() bool {
			return tgt.exec(t, `SELECT 1 FROM replication_state WHERE repo = 'files' AND last_success > $1 AND last_error = ''`, now) == 1
		})
	}
	if served("after.txt") || !served("lost-0.txt") {
		t.Error("the target followed the restored source; the runbook says it does not until it is re-seeded")
	}

	// A re-seed also fetches the blobs the target itself lost.
	lost := ociSHA256([]byte("before the dump"))
	if err := os.Remove(blobPath(tgt.blobs, lost)); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := tgt.cli(t, "gc check"); code != 1 || strings.TrimSpace(out) != lost {
		t.Errorf("gc check of the target = exit %d %q, want exit 1 with %s", code, out, lost)
	}

	tgt.mustCLI(t, "replication reseed", "-apply", "files")
	tgt.mustCLI(t, "gc check")
	for p, want := range map[string]bool{"before.txt": true, "after.txt": true, "lost-0.txt": false, "lost-1.txt": false, "lost-2.txt": false} {
		if got := served(p); got != want {
			t.Errorf("the re-seeded target serves %s: %t, want %t", p, got, want)
		}
	}
	src.putFile(t, rw, "resumed.txt", "replicated again")
	eventually(t, "replication resumed", tgt.node, func() bool { return served("resumed.txt") })
}
