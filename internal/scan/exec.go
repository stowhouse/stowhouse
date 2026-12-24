package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/stowhouse/stowhouse/internal/config"
)

var (
	// ErrOutputTooLarge is wrapped by the error of a scanner whose report
	// is longer than scan.max_output_bytes.
	ErrOutputTooLarge = errors.New("scan: scanner output too large")
	// ErrTimeout is wrapped by the error of a scanner that ran longer than
	// scan.timeout.
	ErrTimeout = errors.New("scan: scanner timed out")
)

// execDriver runs a scanner binary (ADR 0042).
type execDriver struct {
	name, kind, path string
	args             []string
	env              []string
	timeout          time.Duration
	maxOutput        int64
	tempDir          string
	format           format
	// sandbox confines each run (ADR 0051); nil runs the scanner
	// directly.
	sandbox *sandbox
}

func newExecDriver(sc config.Scanner, cfg config.Scan, sb *sandbox) (*execDriver, error) {
	f, ok := formats[sc.Driver]
	if !ok {
		return nil, fmt.Errorf("scan: scanner %q: unknown driver %q", sc.Name, sc.Driver)
	}
	return &execDriver{
		name: sc.Name, kind: sc.Driver, path: sc.Path, args: sc.Args,
		env:     scannerEnv(os.Environ(), config.ScanEnvPrefix(sc.Driver), sc.Env),
		timeout: cfg.Timeout.Std(), maxOutput: cfg.MaxOutputBytes, tempDir: cfg.TempDir, format: f, sandbox: sb,
	}, nil
}

// scannerEnv is the environment a scanner gets from environ: PATH and
// TMPDIR, the variables starting with prefix, and those named in extra,
// less config.ScanEnvDenied (those that would change the output,
// configuration file, exit code or ignore list). Nothing else of
// stowhouse's environment (database and object store credentials)
// reaches the scanner, and never its HOME: runEnv gives each run one of
// its own.
func scannerEnv(environ []string, prefix string, extra []string) []string {
	var out []string
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || config.ScanEnvDenied(k) {
			continue
		}
		if k == "HOME" {
			continue
		}
		if k == "PATH" || k == "TMPDIR" || strings.HasPrefix(k, prefix) || slices.Contains(extra, k) {
			out = append(out, kv)
		}
	}
	return out
}

// xdgDirs are the XDG base directory variables runEnv points beneath a
// run's directory, with the directory each gets there.
var xdgDirs = []struct{ name, dir string }{
	{"XDG_CONFIG_HOME", ".config"},
	{"XDG_CACHE_HOME", ".cache"},
	{"XDG_DATA_HOME", ".local/share"},
}

// runEnv is the environment of one run in dir: the driver's, with HOME
// and the XDG base directories inside dir, so the scanner reads no
// configuration of the service account (~/.grype.yaml, ~/.trivy/) and
// keeps no state outside the run. A cache the operator sets explicitly
// (TRIVY_CACHE_DIR, GRYPE_DB_CACHE_DIR, or an XDG variable named in the
// scanner's env) is passed as it is and wins over these defaults.
func (d *execDriver) runEnv(dir string) []string {
	env := append(slices.Clone(d.env), "HOME="+dir)
	for _, x := range xdgDirs {
		if !slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, x.name+"=") }) {
			env = append(env, x.name+"="+filepath.Join(dir, x.dir))
		}
	}
	return env
}

func (d *execDriver) Name() string { return d.name }
func (d *execDriver) Kind() string { return d.kind }

// DBVersion runs the driver's version command and parses its output.
func (d *execDriver) DBVersion(ctx context.Context) (string, error) {
	dir, err := d.workDir()
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	out, err := d.run(ctx, dir, d.format.versionArgs, min(d.maxOutput, versionOutput))
	if err != nil {
		return "", err
	}
	v, err := d.format.parseDB(out)
	if err != nil {
		return "", fmt.Errorf("scan: %s database version: %w", d.name, err)
	}
	return v, nil
}

// workDir creates the private (0700) directory one run of the scanner
// works in: its working directory, and the home of the document it scans,
// so nothing another run or user left in a shared directory (a .trivyignore,
// a .grype.yaml) is read, and the scanner's HOME and XDG directories. The
// caller removes it.
func (d *execDriver) workDir() (string, error) {
	dir, err := os.MkdirTemp(d.tempDir, "stowhouse-scan-*")
	if err != nil {
		return "", fmt.Errorf("scan: %s: temporary file: %w", d.name, err)
	}
	return dir, nil
}

// Scan writes the document to a private (0600) file in a private
// directory, runs the scanner on it there and parses the report. The
// directory goes on every path.
func (d *execDriver) Scan(ctx context.Context, document []byte) (Report, error) {
	dir, err := d.workDir()
	if err != nil {
		return Report{}, err
	}
	defer os.RemoveAll(dir)
	name := filepath.Join(dir, "sbom.json")
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // A fixed name in a directory this run created.
	if err != nil {
		return Report{}, fmt.Errorf("scan: %s: temporary file: %w", d.name, err)
	}
	_, werr := f.Write(document)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return Report{}, fmt.Errorf("scan: %s: temporary file: %w", d.name, werr)
	}
	out, err := d.run(ctx, dir, d.format.scanArgs(name, d.args), d.maxOutput)
	if err != nil {
		return Report{}, err
	}
	rep, err := d.format.parseReport(out)
	if err != nil {
		return Report{}, fmt.Errorf("scan: %s report: %w", d.name, err)
	}
	return rep, nil
}

// run runs the scanner with args in dir, no shell, no standard input and
// the driver's environment, for at most the driver's timeout, and returns
// its standard output, which may be at most limit bytes: a longer output
// kills the scanner and fails the run. The scanner leads a process group
// of its own, and a kill (timeout, output bound, shutdown) kills the whole
// group, so no helper it started outlives it. The error of a failed run
// carries the end of its standard error. With a sandbox the command is
// the SandboxCommand helper, which confines itself and executes the
// scanner in its place (same pid and process group), and TMPDIR is dir,
// the one temporary directory the scanner may write.
func (d *execDriver) run(ctx context.Context, dir string, args []string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	path, env := d.path, d.runEnv(dir)
	if d.sandbox != nil {
		env = append(slices.DeleteFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "TMPDIR=") }), "TMPDIR="+dir)
		path, args = d.sandbox.command(dir, env, d.path, args)
	}
	//nolint:gosec // The operator configures the scanner binary; the arguments are the driver's and the operator's, run without a shell.
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = env
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return killGroup(cmd.Process.Pid) }
	cmd.WaitDelay = waitDelay
	stdout := &boundedBuffer{limit: limit, exceeded: cancel}
	stderr := &tailBuffer{limit: maxStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := cmd.Run()
	switch {
	case stdout.over():
		return nil, fmt.Errorf("%w: %s wrote more than %d bytes", ErrOutputTooLarge, d.name, limit)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return nil, fmt.Errorf("%w: %s ran longer than %s", ErrTimeout, d.name, d.timeout)
	case err != nil:
		if msg := stderr.String(); msg != "" {
			return nil, fmt.Errorf("scan: %s: %w: %s", d.name, err, msg)
		}
		return nil, fmt.Errorf("scan: %s: %w", d.name, err)
	}
	return stdout.Bytes(), nil
}

// killGroup kills the process group pid leads. A group already gone (the
// scanner exited as its context ended) is os.ErrProcessDone, which
// exec.Cmd does not count as a failure of the run.
func killGroup(pid int) error {
	err := syscall.Kill(-pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}

// boundedBuffer keeps up to limit bytes; a write past it calls exceeded
// (which kills the process) and fails.
type boundedBuffer struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	limit    int64
	exceeded func()
	tooLarge bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if int64(b.buf.Len())+int64(len(p)) > b.limit {
		b.tooLarge = true
		b.exceeded()
		return 0, ErrOutputTooLarge
	}
	return b.buf.Write(p)
}

func (b *boundedBuffer) over() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tooLarge
}

func (b *boundedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Bytes()
}

// tailBuffer keeps the last limit bytes written.
type tailBuffer struct {
	mu    sync.Mutex
	buf   []byte
	limit int
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.limit {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-t.limit:]...)
	}
	return len(p), nil
}

// String returns the kept bytes as one line of valid UTF-8 without control
// characters.
func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(string(t.buf), ""))
	return strings.Join(strings.Fields(s), " ")
}
