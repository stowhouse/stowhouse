package scan

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// TestMain doubles the test binary as the fake scanner the exec driver
// runs (ADR 0042: real scanners run only in the weekly online job). The
// driver passes only variables with the scanner's prefix, so the mode is
// TRIVY_FAKE_MODE or GRYPE_FAKE_MODE; TRIVY_FAKE_OUT and GRYPE_FAKE_OUT
// name the file whose content the fake prints.
//
// It doubles as the stowhouse binary for the sandbox helper too (ADR
// 0051): a driver with a sandbox runs os.Executable() SandboxCommand.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == SandboxCommand {
		os.Exit(SandboxMain(os.Args[2:], os.Stderr))
	}
	for _, prefix := range []string{"TRIVY_", "GRYPE_"} {
		if mode := os.Getenv(prefix + "FAKE_MODE"); mode != "" {
			os.Exit(fakeScanner(prefix, mode, os.Args[1:]))
		}
	}
	os.Exit(m.Run())
}

// fakeScanner acts as trivy or grype in mode and returns the exit status.
func fakeScanner(prefix, mode string, args []string) int {
	switch mode {
	case "ok":
		if !fakeArgsOK(prefix, args) {
			return 4
		}
		out, err := os.ReadFile(os.Getenv(prefix + "FAKE_OUT")) //nolint:gosec // The test sets the fixture path.
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 5
		}
		_, _ = os.Stdout.Write(out)
		return 0
	case "fail":
		fmt.Fprint(os.Stderr, strings.Repeat("noise\n", 2000)+"FATAL\x00 database\n\tlocked\xff")
		return 3
	case "env":
		fmt.Fprint(os.Stderr, strings.Join(os.Environ(), " "))
		return 1
	case "hang":
		time.Sleep(time.Minute)
		return 0
	case "probe":
		// Report where the scanner runs and the modes of its document and the
		// document's directory, then fail, as only a failure's output is
		// reported.
		file := args[len(args)-1]
		cwd, _ := os.Getwd()
		fst, ferr := os.Stat(file)               //nolint:gosec // The driver under test names its own temporary file.
		dst, derr := os.Stat(filepath.Dir(file)) //nolint:gosec // As above.
		if ferr != nil || derr != nil {
			fmt.Fprintln(os.Stderr, ferr, derr)
			return 6
		}
		fmt.Fprintf(os.Stderr, "cwd=%s file=%s filemode=%o dirmode=%o", cwd, file, fst.Mode().Perm(), dst.Mode().Perm())
		return 1
	case "spawn":
		// Start a helper that would outlive a kill of this process alone,
		// note its pid in FAKE_OUT, and hang.
		self, _ := os.Executable()
		child := exec.Command(self) //nolint:gosec,noctx // The test binary as the fake's helper.
		child.Env = append(os.Environ(), prefix+"FAKE_MODE=hang")
		if err := child.Start(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 7
		}
		//nolint:gosec // The test names the file the fake writes its helper's pid to.
		if err := os.WriteFile(os.Getenv(prefix+"FAKE_PID"), []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 8
		}
		time.Sleep(time.Minute)
		return 0
	case "confine":
		// Try each access in FAKE_CHECKS (r:PATH reads, w:PATH writes, c:HOST:PORT
		// connects; PATH sbom is the document, tmp a file in TMPDIR, parent-environ
		// and parent-mem the environment and the memory of the process that ran it;
		// caps:held checks that it holds no capability) and report each as ok or
		// denied, then fail, as only a failure's output is reported.
		var out []string
		for check := range strings.SplitSeq(os.Getenv(prefix+"FAKE_CHECKS"), ",") {
			op, target, _ := strings.Cut(check, ":")
			switch target {
			case "sbom":
				target = args[len(args)-1]
			case "tmp":
				target = filepath.Join(os.Getenv("TMPDIR"), "fake-tmp")
			case "parent-environ":
				target = fmt.Sprintf("/proc/%d/environ", os.Getppid())
			case "parent-mem":
				target = fmt.Sprintf("/proc/%d/mem", os.Getppid())
			}
			var err error
			switch op {
			case "caps":
				// The capability sets the fake runs with that are not
				// empty; the bounding set counts for root only, whose
				// next execve would fill the permitted set from it.
				status, _ := os.ReadFile("/proc/self/status")
				for line := range strings.SplitSeq(string(status), "\n") {
					name, value, _ := strings.Cut(line, ":\t")
					if !strings.HasPrefix(name, "Cap") || strings.Trim(value, "0") == "" ||
						name == "CapBnd" && os.Geteuid() != 0 {
						continue
					}
					err = errors.Join(err, errors.New(name+"="+value))
				}
			case "r":
				_, err = os.ReadFile(target) //nolint:gosec // The test names what the fake tries.
			case "w":
				err = os.WriteFile(target, []byte("x"), 0o600) //nolint:gosec // As above.
			case "c":
				var c net.Conn
				d := net.Dialer{Timeout: 5 * time.Second}
				if c, err = d.DialContext(context.Background(), "tcp", target); err == nil { //nolint:gosec // The test names the address.
					_ = c.Close()
				}
			}
			result := "ok"
			switch {
			case errors.Is(err, fs.ErrPermission):
				result = "denied"
			case err != nil:
				result = "error(" + err.Error() + ")"
			}
			out = append(out, check+"="+result)
		}
		// A newline ends the report, so what the runtime prints on exit
		// (a coverage build's GOCOVERDIR warning) stays a field of its own.
		fmt.Fprintln(os.Stderr, strings.Join(out, " "))
		return 1
	case "flood":
		chunk := []byte(strings.Repeat("x", 64<<10))
		for range 64 {
			if _, err := os.Stdout.Write(chunk); err != nil {
				return 0
			}
		}
		return 0
	}
	fmt.Fprintln(os.Stderr, "unknown fake mode", mode)
	return 2
}

// fakeArgsOK checks the argument vector a driver passes: the version
// command, or a scan of a private, non-empty temporary file.
func fakeArgsOK(prefix string, args []string) bool {
	if len(args) >= 2 && (args[0] == "version" || args[0] == "db") {
		return true
	}
	var file string
	switch {
	case prefix == "TRIVY_" && len(args) >= 5 && args[0] == "sbom" && args[1] == "--format" && args[2] == "json":
		file = args[len(args)-1]
	case prefix == "GRYPE_" && len(args) >= 3 && strings.HasPrefix(args[0], "sbom:") && args[1] == "-o" && args[2] == "json":
		file = strings.TrimPrefix(args[0], "sbom:")
	default:
		fmt.Fprintln(os.Stderr, "unexpected arguments", args)
		return false
	}
	st, err := os.Stat(file) //nolint:gosec // The driver under test names its own temporary file.
	if err != nil || st.Size() == 0 || st.Mode().Perm() != 0o600 {
		fmt.Fprintln(os.Stderr, "bad document file", file, err)
		return false
	}
	return true
}

func readFixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeDriver is a Driver answering from fields, counting scans.
type fakeDriver struct {
	name, kind string

	mu      sync.Mutex
	db      string
	dbErr   error
	report  Report
	scanErr error
	scans   map[string]int // by document
	block   chan struct{}
}

func newFakeDriver(name string) *fakeDriver {
	return &fakeDriver{name: name, kind: "trivy", db: "db1", scans: map[string]int{}, report: Report{Findings: []meta.ScanFinding{}}}
}

func (f *fakeDriver) Name() string { return f.name }
func (f *fakeDriver) Kind() string { return f.kind }

func (f *fakeDriver) DBVersion(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.db, f.dbErr
}

func (f *fakeDriver) Scan(ctx context.Context, doc []byte) (Report, error) {
	f.mu.Lock()
	f.scans[string(doc)]++
	block, rep, err := f.block, f.report, f.scanErr
	f.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return Report{}, ctx.Err()
		}
	}
	return rep, err
}

func (f *fakeDriver) set(fn func(f *fakeDriver)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeDriver) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.scans {
		n += c
	}
	return n
}

// exclusiveStore is a testutil.Store whose lock is exclusive, as Postgres's
// is across replicas.
type exclusiveStore struct {
	*testutil.Store
	mu     sync.Mutex
	held   map[string]bool
	tryErr error
	// failPut fails PutScanResult.
	failPut error
}

func (s *exclusiveStore) PutScanResult(ctx context.Context, r meta.ScanResult) (meta.ScanResult, error) {
	s.mu.Lock()
	err := s.failPut
	s.mu.Unlock()
	if err != nil {
		return meta.ScanResult{}, err
	}
	return s.Store.PutScanResult(ctx, r)
}

func (s *exclusiveStore) TryLock(_ context.Context, name string) (func(), bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tryErr != nil {
		return nil, false, s.tryErr
	}
	if s.held[name] {
		return nil, false, nil
	}
	s.held[name] = true
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.held, name)
	}, true, nil
}

func newExclusiveStore() *exclusiveStore {
	return &exclusiveStore{Store: testutil.NewStore(), held: map[string]bool{}}
}

// env is a store and blob store holding SBOMs.
type env struct {
	store *exclusiveStore
	blobs blob.Store
	ing   *sbom.Ingester
}

func newEnv(t *testing.T) *env {
	t.Helper()
	blobs, err := blob.NewFS(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := newExclusiveStore()
	testutil.Pin(blobs, st.Store)
	return &env{store: st, blobs: blobs, ing: sbom.NewIngester(st, blobs, nil)}
}

// putSBOM stores a small CycloneDX document naming component for version
// c (npm:<name>@<version>) of the artifact with the given bytes.
func (e *env) putSBOM(t *testing.T, c, artifact, component string) meta.SBOM {
	t.Helper()
	co, err := coord.Parse(c)
	if err != nil {
		t.Fatal(err)
	}
	doc := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":%q,"version":"1.0.0"}]}`, component)
	row, _, err := e.ing.Ingest(context.Background(), sbom.Subject{Coordinates: co, ArtifactDigest: blob.Sum([]byte(artifact)),
		Source: meta.SBOMSourceUpload, Actor: "ci"}, meta.SBOMFormatCycloneDX, strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	return row
}

var errBoom = errors.New("boom")
