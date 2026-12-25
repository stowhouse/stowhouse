//go:build e2e

package e2e

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil"
	"github.com/stowhouse/stowhouse/internal/testutil/fakeupstream"
)

// requireREnv, set to "1", fails the test of R itself where it would skip
// for want of Rscript.
const requireREnv = "STOWHOUSE_REQUIRE_R"

// cranConfig is a node with a proxy of a CRAN mirror, a hosted repository
// and a group of both. %[1]s is the mirror's URL, %[2]s and %[3]s the
// sha256 of a token that may write and of one that may only read. The
// doubled verbs are boot's.
const cranConfig = `version: 1
file_definitions_enabled: true
server: {listen: "127.0.0.1:0", shutdown_drain_delay: 1s}
storage:
  blob: {type: fs, fs: {path: %%[1]q}}
  metadata:
    type: postgres
    postgres: {dsn_env: ` + nodeDSNEnv + `, schema: %%[3]s}
repositories:
  - name: cran
    format: cran
    type: proxy
    upstream: {url: %[1]q}
    policy: [no-evil, no-old]
  - {name: r-int, format: cran, type: hosted}
  - name: r
    format: cran
    type: group
    group: {members: [r-int, cran], writable_member: r-int}
policy:
  rules:
    - name: no-evil
      type: package-list
      package_list: {deny: [{ecosystem: cran, packages: ["evil*"], reason: not here}]}
    - name: no-old
      type: package-list
      package_list: {deny: [{ecosystem: cran, packages: ["**"], versions: ["<1.0"], reason: too old}]}
osv: {enabled: false}
audit: {output: %%[2]q}
auth:
  tokens:
    - {name: publisher, sha256: %[2]s, repositories: ["*"], scopes: [read, write]}
    - {name: reader, sha256: %[3]s, repositories: ["*"], scopes: [read]}
`

// cranDo sends a request to a repository path of n as R and curl do: with
// the token as the password of basic authentication.
func cranDo(t *testing.T, n *node, method, path, token string, body []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, n.url+"/repository/"+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("stowhouse", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, b
}

// cranMirror is a mirror with packages policy allows and refuses.
func cranMirror(t *testing.T) *fakeupstream.CRAN {
	t.Helper()
	mirror := fakeupstream.NewCRAN(t)
	mirror.Add(t, "src/contrib", "alpha", "1.2.0", map[string]string{"Depends": "R (>= 3.5.0), base0"})
	mirror.Add(t, "src/contrib", "base0", "1.4-1", nil)
	mirror.Add(t, "src/contrib", "old", "0.9", nil)
	mirror.Add(t, "src/contrib", "evilpkg", "1.0", nil)
	mirror.Add(t, "src/contrib", "corpkit", "9.0", nil) // A public package with an internal name.
	return mirror
}

// TestExitCRANProtocol reads a proxy, a hosted repository and a group of
// both over HTTP with the requests of install.packages: PACKAGES.gz of
// src/contrib, then the file it lists, checked against its MD5sum.
func TestExitCRANProtocol(t *testing.T) {
	t.Parallel()
	mirror := cranMirror(t)
	write, writeSum := newToken(t)
	read, readSum := newToken(t)
	n := boot(t, fmt.Sprintf(cranConfig, mirror.URL, writeSum, readSum), 60*time.Second)

	index := func(repo string) string {
		t.Helper()
		status, b := cranDo(t, n, http.MethodGet, repo+"/src/contrib/PACKAGES.gz", read, nil)
		if status != http.StatusOK {
			t.Fatalf("%s PACKAGES.gz = %d %s", repo, status, b)
		}
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		plain, err := io.ReadAll(zr)
		if err != nil {
			t.Fatal(err)
		}
		return string(plain)
	}
	install := func(repo, file string) {
		t.Helper()
		status, b := cranDo(t, n, http.MethodGet, repo+"/src/contrib/"+file, read, nil)
		if status != http.StatusOK {
			t.Fatalf("%s %s = %d %s", repo, file, status, b)
		}
		if !strings.Contains(index(repo), "MD5sum: "+fakeupstream.CRANMD5(b)+"\n") {
			t.Errorf("%s: the index does not have the MD5sum of %s", repo, file)
		}
	}
	idx := index("cran")
	for _, want := range []string{"Package: alpha\nVersion: 1.2.0\nDepends: R (>= 3.5.0), base0\n", "Package: base0\nVersion: 1.4-1\n"} {
		if !strings.Contains(idx, want) {
			t.Errorf("the proxy's index lacks %q:\n%s", want, idx)
		}
	}
	for _, refused := range []string{"Package: old\n", "Package: evilpkg\n"} {
		if strings.Contains(idx, refused) {
			t.Errorf("the proxy's index has %q", refused)
		}
	}
	install("cran", "alpha_1.2.0.tar.gz")
	if status, _ := cranDo(t, n, http.MethodGet, "cran/src/contrib/old_0.9.tar.gz", read, nil); status != http.StatusForbidden {
		t.Errorf("a refused version = %d", status)
	}
	n.requireRefusal(t, "cran:old@0.9", "no-old", "too old")
	if status, _ := cranDo(t, n, http.MethodGet, "cran/src/contrib/PACKAGES.rds", read, nil); status != http.StatusNotFound {
		t.Errorf("PACKAGES.rds = %d", status)
	}
	if status, _ := cranDo(t, n, http.MethodGet, "cran/src/contrib/PACKAGES", "stw_"+strings.Repeat("0", 40), nil); status != http.StatusUnauthorized {
		t.Errorf("a token nobody has = %d", status)
	}

	// An upload through the group is the hosted member's, and its name is
	// no longer the public package's.
	pkg := fakeupstream.CRANSource(t, "corpkit", "1.0", nil)
	if status, b := cranDo(t, n, http.MethodPut, "r/src/contrib/corpkit_1.0.tar.gz", read, pkg); status != http.StatusForbidden {
		t.Errorf("an upload with a token that may only read = %d %s", status, b)
	}
	if status, b := cranDo(t, n, http.MethodPut, "r/src/contrib/corpkit_1.0.tar.gz", write, pkg); status != http.StatusCreated {
		t.Fatalf("upload = %d %s", status, b)
	}
	idx = index("r")
	if !strings.Contains(idx, "Package: corpkit\nVersion: 1.0\n") || strings.Contains(idx, "Version: 9.0") || !strings.Contains(idx, "Package: alpha\n") {
		t.Errorf("the group's index:\n%s", idx)
	}
	install("r", "corpkit_1.0.tar.gz")
	install("r", "alpha_1.2.0.tar.gz")
	if status, _ := cranDo(t, n, http.MethodGet, "r/src/contrib/corpkit_9.0.tar.gz", read, nil); status != http.StatusNotFound {
		t.Errorf("the public package of an internal name = %d", status)
	}
	if !slices.ContainsFunc(n.audit(t), func(l auditLine) bool {
		return l.Action == "hosted_publish" && l.Coords == "cran:corpkit@1.0" && l.Principal == "publisher"
	}) {
		t.Error("audit log lacks the publish of corpkit 1.0")
	}
}

// TestExitCRANWithR installs packages with R itself, through the group,
// configured as the client setup page says. It needs Rscript; the fake
// mirror's packages are pure R, so no compiler is.
func TestExitCRANWithR(t *testing.T) {
	t.Parallel()
	rscript, err := exec.LookPath("Rscript")
	if err != nil {
		if os.Getenv(requireREnv) == "1" || os.Getenv(testutil.RequireClientsEnv) == "1" {
			t.Fatal("Rscript is not on PATH")
		}
		t.Skip("Rscript is not on PATH")
	}
	mirror := cranMirror(t)
	write, writeSum := newToken(t)
	read, readSum := newToken(t)
	n := boot(t, fmt.Sprintf(cranConfig, mirror.URL, writeSum, readSum), 60*time.Second)
	if status, b := cranDo(t, n, http.MethodPut, "r/src/contrib/corpkit_1.0.tar.gz", write, fakeupstream.CRANSource(t, "corpkit", "1.0", nil)); status != http.StatusCreated {
		t.Fatalf("upload = %d %s", status, b)
	}

	home := t.TempDir()
	lib := filepath.Join(home, "lib")
	if err := os.Mkdir(lib, 0o700); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf(`options(repos = c(CRAN = sprintf(%q, Sys.getenv("STOWHOUSE_TOKEN"))), warn = 2)
lib <- %q
av <- available.packages()
stopifnot("alpha" %%in%% rownames(av), "corpkit" %%in%% rownames(av), !("old" %%in%% rownames(av)), !("evilpkg" %%in%% rownames(av)))
stopifnot(av["corpkit", "Version"] == "1.0")
install.packages(c("alpha", "corpkit"), lib = lib, type = "source")
stopifnot(as.character(packageVersion("alpha", lib.loc = lib)) == "1.2.0")
stopifnot(as.character(packageVersion("base0", lib.loc = lib)) == "1.4.1")
stopifnot(as.character(packageVersion("corpkit", lib.loc = lib)) == "1.0")
library(alpha, lib.loc = lib)
stopifnot(hello() == "alpha 1.2.0")
`, strings.Replace(n.url, "://", "://stowhouse:%s@", 1)+"/repository/r", lib)
	file := filepath.Join(home, "install.R")
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), rscript, "--vanilla", file) //nolint:gosec // Test runs the Rscript found on PATH.
	cmd.Dir = home
	cmd.Env = append([]string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "TMPDIR=" + home, "STOWHOUSE_TOKEN=" + read, "LC_ALL=C.UTF-8"}, testutil.LoaderEnv()...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Rscript: %v\n%s", err, out)
	}
	if !slices.ContainsFunc(n.audit(t), func(l auditLine) bool {
		return l.Action == "serve" && l.Coords == "cran:alpha@1.2.0" && l.Principal == "reader"
	}) {
		t.Error("audit log lacks the serve of alpha 1.2.0")
	}
}
