//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/stowhouse/stowhouse/internal/blobmove"
	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakecloud"
)

// moveNodeConfig is a node of the move: %[1]s is the storage.blob block and
// what follows it, %[2]s the sha256 of the token and %[3]q the audit log.
const moveNodeConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 0s}
storage:
%[1]s
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, max_conns: 4}
repositories:
  - {name: files, format: generic, type: hosted}
osv: {enabled: false}
audit: {output: %[3]q}
auth:
  tokens:
    - {name: rw, sha256: %[2]s, repositories: ["*"], scopes: [read, write, delete]}
`

// moveEnv is two replicas on one database, and the keys of the second
// store.
type moveEnv struct {
	*install
	digest   string
	replicas []*install
}

func moveKeys(s3 *fakecloud.S3) []string {
	return []string{"E2E_MOVE_KEY_ID=" + s3.AccessKeyID, "E2E_MOVE_SECRET=secret"}
}

// roll restarts each replica on the storage block, one after the other, and
// runs between after the first.
func (e *moveEnv) roll(t *testing.T, storage string, env []string, between func()) {
	t.Helper()
	for i, r := range e.replicas {
		if r.node != nil {
			r.stop(t)
		}
		if err := os.WriteFile(r.cfgPath, []byte(fmt.Sprintf(moveNodeConfig, storage, e.digest, r.cfgPath+".audit.log")), 0o600); err != nil {
			t.Fatal(err)
		}
		n := bootBinary(t, r.cfgPath, e.dsn(), r.addr, env...)
		waitReady(t, n, 60*time.Second)
		r.node = n
		if i == 0 && between != nil {
			between()
		}
	}
}

// moveClient publishes files and reads back what it published, through
// whichever replica answers, as behind a load balancer.
type moveClient struct {
	addrs []string
	token string

	mu    sync.Mutex
	files map[string]string // path to content
}

// errNoReplica: every replica was between two processes.
var errNoReplica = errors.New("no replica answered")

// do sends one request to the first replica that can be reached.
func (c *moveClient) do(ctx context.Context, method, path, body string, first int) (int, string, error) {
	var last error
	for i := range 2 * len(c.addrs) {
		addr := c.addrs[(first+i)%len(c.addrs)]
		req, err := http.NewRequestWithContext(ctx, method, "http://"+addr+"/repository/files/files/"+path, strings.NewReader(body))
		if err != nil {
			return 0, "", err
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			last = err // That replica is restarting.
			continue
		}
		b, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			last = err
			continue
		}
		return resp.StatusCode, string(b), nil
	}
	return 0, "", fmt.Errorf("%w: %w", errNoReplica, last)
}

func (c *moveClient) publish(ctx context.Context, path, content string, first int) error {
	code, body, err := c.do(ctx, http.MethodPut, path, content, first)
	if err != nil {
		return err
	}
	if code/100 != 2 {
		return fmt.Errorf("PUT %s = %d %s", path, code, body)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.files[path] = content
	return nil
}

func (c *moveClient) known() map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.files)
}

func (c *moveClient) read(ctx context.Context, path, want string, first int) error {
	code, body, err := c.do(ctx, http.MethodGet, path, "", first)
	if err != nil {
		return err
	}
	if code != http.StatusOK || body != want {
		return fmt.Errorf("GET %s = %d %q, want %q", path, code, body, want)
	}
	return nil
}

// work publishes and reads until ctx ends. A request that no replica takes
// is not an error: with two of them, both may be between two processes.
func (c *moveClient) work(ctx context.Context, t *testing.T) {
	for n := 0; ctx.Err() == nil; n++ {
		path := fmt.Sprintf("live/%d.txt", n)
		err := c.publish(ctx, path, "live "+path, n)
		if err == nil {
			// The other replica sees it at once, whatever store it is in.
			err = c.read(ctx, path, "live "+path, n+1)
		}
		files := c.known()
		if paths := slices.Sorted(maps.Keys(files)); err == nil && len(paths) > 0 {
			p := paths[n*7%len(paths)]
			err = c.read(ctx, p, files[p], n)
		}
		if err != nil && ctx.Err() == nil && !errors.Is(err, errNoReplica) {
			t.Errorf("client: %v", err)
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// TestMoveBlobs is the runbook "Moving the blobs to another store" of
// docs/operations.md: a filesystem store moves to S3 under two replicas and
// a client that goes on publishing and downloading; the first copy is
// interrupted. At the end the old store is taken away.
func TestMoveBlobs(t *testing.T) {
	t.Parallel()
	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		t.Skipf("%s unset: the replicas share a Postgres database", dsnEnv)
	}
	admin, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	bucket := fakecloud.NewS3(t)
	srv := httptest.NewServer(bucket)
	t.Cleanup(srv.Close)
	keys := moveKeys(bucket)

	dir := t.TempDir()
	token, digest := newToken(t)
	// A database of its own: sessions of other releases or tests in it
	// would count as replicas.
	e := &moveEnv{install: &install{admin: admin, db: "e2e_move_" + randHex(6), blobs: filepath.Join(dir, "blobs")}, digest: digest}
	e.createDatabase(t)
	t.Cleanup(func() { e.dropDatabase(t) })
	client := &moveClient{token: token, files: map[string]string{}}
	for i := range 2 {
		r := &install{admin: admin, db: e.db, addr: freeAddr(t), cfgPath: filepath.Join(dir, fmt.Sprintf("replica%d.yaml", i))}
		e.replicas = append(e.replicas, r)
		client.addrs = append(client.addrs, r.addr)
	}
	old := fmt.Sprintf("{type: fs, fs: {path: %q}}", e.blobs)
	s3 := fmt.Sprintf("{type: s3, s3: {endpoint: %q, region: us-east-1, bucket: %s, path_style: true, access_key_id_env: E2E_MOVE_KEY_ID, secret_access_key_env: E2E_MOVE_SECRET}}", srv.URL, bucket.Bucket)
	oldAlone := "  blob: " + old
	before := "  blob: " + old + "\n  blob_move: {to: " + s3 + "}"
	after := "  blob: " + s3 + "\n  blob_move: {from: " + old + "}"
	newAlone := "  blob: " + s3

	// blobs runs stowhouse blobs with the configuration in storage.
	cliPath := filepath.Join(dir, "cli.yaml")
	command := func(storage string, args ...string) *exec.Cmd {
		t.Helper()
		if err := os.WriteFile(cliPath, []byte(fmt.Sprintf(moveNodeConfig, storage, digest, cliPath+".audit.log")), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), buildStowhouse(t), append(args, "-config", cliPath)...) //nolint:gosec // Test binary.
		cmd.Env = append(append(os.Environ(), nodeDSNEnv+"="+e.dsn()), keys...)
		return cmd
	}
	blobs := func(storage, cmd string, wantCode int) blobmove.Report {
		t.Helper()
		c := command(storage, "blobs", cmd)
		var stdout, stderr strings.Builder
		c.Stdout, c.Stderr = &stdout, &stderr
		if err := c.Run(); c.ProcessState == nil || c.ProcessState.ExitCode() != wantCode {
			t.Fatalf("blobs %s: %v, want exit %d\n%s%s", cmd, err, wantCode, stdout.String(), stderr.String())
		}
		var rep blobmove.Report
		if err := json.Unmarshal([]byte(stdout.String()), &rep); err != nil {
			t.Fatalf("report of blobs %s: %v\n%s", cmd, err, stdout.String())
		}
		return rep
	}
	refused := func(storage, want string) {
		t.Helper()
		if out, err := command(storage, "gc").CombinedOutput(); err == nil || !strings.Contains(string(out), want) {
			t.Errorf("stowhouse gc = %v, want a refusal with %q\n%s", err, want, out)
		}
	}

	e.roll(t, oldAlone, nil, nil)
	for i := range 30 {
		if err := client.publish(t.Context(), fmt.Sprintf("seed/%d.txt", i), fmt.Sprintf("seed %d", i), i); err != nil {
			t.Fatal(err)
		}
	}
	ctx, stop := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { client.work(ctx, t) })
	t.Cleanup(func() { stop(); wg.Wait() })

	// Skipping the first step is refused while a replica knows only the
	// old store.
	refused(after, "reads only the other blob store")

	e.roll(t, before, keys, nil)
	refused(newAlone, "not finished")

	// The first copy is interrupted while it uploads its tenth blob. Until
	// the switch nothing but the copy writes blobs to the bucket.
	reached, release := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	uploads := map[string]int{}
	bucket.SetIntercept(func(_ http.ResponseWriter, r *http.Request, key string) bool {
		if r.Method != http.MethodPut || !strings.HasPrefix(key, "sha256/") {
			return false
		}
		mu.Lock()
		uploads[key]++
		n := len(uploads)
		mu.Unlock()
		if n == 10 {
			close(reached)
			<-release
			return true // Not stored.
		}
		return false
	})
	first := command(before, "blobs", "copy", "-parallel", "1")
	log := &testutil.SyncBuffer{}
	first.Stdout, first.Stderr = log, log
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reached:
	case <-time.After(2 * time.Minute):
		t.Fatalf("the copy uploaded nothing\n%s", log.String())
	}
	if err := first.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := first.Wait(); err == nil || !strings.Contains(log.String(), "run it again to go on") {
		t.Fatalf("interrupted copy: %v\n%s", err, log.String())
	}
	close(release)
	bucket.SetIntercept(func(_ http.ResponseWriter, r *http.Request, key string) bool {
		if r.Method == http.MethodPut && strings.HasPrefix(key, "sha256/") {
			mu.Lock()
			uploads[key]++
			mu.Unlock()
		}
		return false
	})
	rep := blobs(before, "copy", 0)
	if !rep.OK || rep.Phase != blobmove.BeforeSwitch || rep.Copied < 21 || rep.Missing != 0 {
		t.Errorf("resumed copy = %+v", rep)
	}
	mu.Lock()
	twice := 0
	for _, n := range uploads {
		if n > 1 {
			twice++
		}
	}
	mu.Unlock()
	if twice > 1 {
		t.Errorf("%d blobs were uploaded twice, want at most the interrupted one", twice)
	}
	bucket.SetIntercept(nil)

	// Written to the old store after the copy.
	if err := client.publish(t.Context(), "late.txt", "late", 0); err != nil {
		t.Fatal(err)
	}
	e.roll(t, after, keys, func() {
		// The second replica still writes to the old store.
		if rep := blobs(after, "copy", 1); rep.OK || len(rep.OtherWriters) == 0 {
			t.Errorf("copy in the middle of the rollout = %+v", rep)
		}
		if err := client.publish(t.Context(), "later.txt", "later", 1); err != nil {
			t.Error(err)
		}
	})
	refused(newAlone, "not finished")
	if rep := blobs(after, "check", 1); rep.OK || rep.Remaining == 0 || rep.Missing != 0 {
		t.Errorf("check after the switch = %+v", rep)
	}
	if rep := blobs(after, "copy", 0); !rep.OK || rep.Remaining != 0 || rep.Missing != 0 || len(rep.OtherWriters) != 0 {
		t.Errorf("last copy = %+v", rep)
	}

	e.roll(t, newAlone, keys, nil)
	stop()
	wg.Wait()
	refused(oldAlone, "not finished")
	if err := os.Rename(e.blobs, e.blobs+".gone"); err != nil {
		t.Fatal(err)
	}
	files := client.known()
	for path, content := range files {
		for i := range client.addrs {
			if err := client.read(t.Context(), path, content, i); err != nil {
				t.Error(err)
			}
		}
	}
	if len(files) < 33 {
		t.Errorf("the client published %d files", len(files))
	}
}
