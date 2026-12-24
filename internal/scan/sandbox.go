package scan

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
)

// SandboxCommand is the hidden subcommand of the stowhouse binary that
// confines a scanner run and executes the scanner in its place (ADR
// 0051): stowhouse runs its own executable as
//
//	stowhouse __scan-sandbox [-required] [-read P]... [-write P]... [-connect N]... -- SCANNER ARGS...
//
// and the helper, now the scanner's process (same pid, process group,
// working directory and environment), sets no_new_privs, disables core
// dumps, restricts itself with Landlock and executes SCANNER. It is not
// for people to run and is not listed in the help.
const SandboxCommand = "__scan-sandbox"

// sandboxExitStatus is the helper's exit status when it fails before the
// scanner runs (as a shell's for a command found but not executable).
const sandboxExitStatus = 126

// errLandlockUnavailable is wrapped by the error of a kernel, seccomp
// profile or platform without Landlock.
var errLandlockUnavailable = errors.New("landlock is unavailable")

// sandboxWriteEnv are the environment variables naming a directory a
// sandboxed scanner may write beneath, and sandboxReadEnv those it may
// read: the caches and configuration directory the operator sets (runEnv
// passes them as they are).
var (
	sandboxWriteEnv = []string{"TRIVY_CACHE_DIR", "GRYPE_DB_CACHE_DIR", "XDG_CACHE_HOME", "XDG_DATA_HOME"}
	sandboxReadEnv  = []string{"XDG_CONFIG_HOME"}
)

// sandbox is how an exec driver confines its runs: through the helper at
// self, allowed the operator's paths and ports.
type sandbox struct {
	self        string
	required    bool
	read, write []string
	ports       []int
}

// probeLandlock returns the kernel's Landlock ABI version, or an error
// wrapping errLandlockUnavailable. A variable, so tests can stand in for a
// kernel without Landlock.
var probeLandlock = landlockABI

// newSandbox returns the sandbox of cfg's runs, or nil to run scanners
// directly. It probes Landlock once: under ScanSandboxRequired a platform,
// kernel or seccomp profile without it fails, and under ScanSandboxAuto it
// logs one warning and runs the helper (Linux) or the scanner directly
// (elsewhere) without the file system and network restrictions.
func newSandbox(cfg config.Scan, log *slog.Logger) (*sandbox, error) {
	if cfg.Sandbox != config.ScanSandboxAuto && cfg.Sandbox != config.ScanSandboxRequired {
		return nil, nil
	}
	required := cfg.Sandbox == config.ScanSandboxRequired
	abi, err := probeLandlock()
	if err == nil && runtime.GOOS != "linux" {
		err = fmt.Errorf("%w on %s", errLandlockUnavailable, runtime.GOOS)
	}
	if err != nil && !errors.Is(err, errLandlockUnavailable) {
		return nil, fmt.Errorf("scan: scan.sandbox: Landlock probe: %w", err)
	}
	if err != nil {
		if required {
			return nil, fmt.Errorf("scan: scan.sandbox is required but %w", err)
		}
		log.Warn("scan: scanners run without a file system and network sandbox (scan.sandbox: auto)", slog.String("reason", err.Error()))
		if runtime.GOOS != "linux" {
			return nil, nil
		}
	}
	self, xerr := selfExecutable()
	if xerr != nil {
		if required {
			return nil, fmt.Errorf("scan: scan.sandbox is required but the stowhouse executable is unknown: %w", xerr)
		}
		log.Warn("scan: scanners run without a sandbox: the stowhouse executable is unknown", slog.String("error", xerr.Error()))
		return nil, nil
	}
	if err == nil {
		log.Info("scan: scanners run in a Landlock sandbox", slog.Int("abi", abi), slog.Bool("network", abi >= landlockNetABI))
	}
	return &sandbox{self: self, required: required, read: cfg.SandboxAllowRead, write: cfg.SandboxAllowWrite, ports: cfg.SandboxAllowConnectPorts}, nil
}

// landlockNetABI is the first Landlock ABI that restricts TCP (Linux 6.7).
const landlockNetABI = 4

// command returns the helper's path and arguments that run the scanner at
// path with args in the run directory dir and environment env: the
// operator's paths, dir and the directories env names (sandboxWriteEnv,
// sandboxReadEnv) when they are absolute.
func (s *sandbox) command(dir string, env []string, path string, args []string) (string, []string) {
	argv := []string{SandboxCommand}
	if s.required {
		argv = append(argv, "-required")
	}
	read, write := slices.Clone(s.read), append(slices.Clone(s.write), dir)
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if !filepath.IsAbs(v) {
			continue
		}
		switch {
		case slices.Contains(sandboxWriteEnv, k):
			write = append(write, filepath.Clean(v))
		case slices.Contains(sandboxReadEnv, k):
			read = append(read, filepath.Clean(v))
		}
	}
	for _, p := range read {
		argv = append(argv, "-read", p)
	}
	for _, p := range write {
		argv = append(argv, "-write", p)
	}
	for _, p := range s.ports {
		argv = append(argv, "-connect", strconv.Itoa(p))
	}
	return s.self, append(append(argv, "--", path), args...)
}

// sandboxPolicy is what the helper is told to allow.
type sandboxPolicy struct {
	required    bool
	read, write []string
	ports       []uint16
}

// parseSandboxArgs parses the helper's arguments (after SandboxCommand)
// into its policy and the scanner's argument vector.
func parseSandboxArgs(args []string) (sandboxPolicy, []string, error) {
	var p sandboxPolicy
	fs := flag.NewFlagSet(SandboxCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&p.required, "required", false, "")
	fs.Func("read", "", func(v string) error { return appendPath(&p.read, v) })
	fs.Func("write", "", func(v string) error { return appendPath(&p.write, v) })
	fs.Func("connect", "", func(v string) error {
		n, err := strconv.ParseUint(v, 10, 16)
		if err != nil || n == 0 {
			return fmt.Errorf("bad port %q", v)
		}
		p.ports = append(p.ports, uint16(n))
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return p, nil, err
	}
	argv := fs.Args()
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
		return p, nil, errors.New("usage: stowhouse " + SandboxCommand + " [flags] -- /path/to/scanner [args]")
	}
	return p, argv, nil
}

func appendPath(dst *[]string, v string) error {
	if !filepath.IsAbs(v) {
		return fmt.Errorf("path %q is not absolute", v)
	}
	*dst = append(*dst, filepath.Clean(v))
	return nil
}

// SandboxMain runs the SandboxCommand helper with args (those after the
// command). It returns only on failure, with the exit status; on success
// the scanner has replaced the process.
func SandboxMain(args []string, stderr io.Writer) int {
	p, argv, err := parseSandboxArgs(args)
	if err == nil {
		err = sandboxExec(p, argv)
	}
	fmt.Fprintf(stderr, "stowhouse %s: %v\n", SandboxCommand, err)
	return sandboxExitStatus
}
