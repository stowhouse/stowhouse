package wasmpolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/testutil/wasmtest"
)

// pluginDir holds the modules the tests build, shared by every test.
var pluginDir string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "wasmpolicy-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	pluginDir = dir
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

var builds struct {
	mu   sync.Mutex
	done map[string]error
}

// buildGo builds the Go package in dir (relative to this package, run from
// modDir) for GOOS=wasip1 GOARCH=wasm as a reactor, and returns
// the module's path and SHA-256. Each build happens once per test binary.
func buildGo(t testing.TB, modDir, pkg, out string) (string, string) {
	t.Helper()
	path := filepath.Join(pluginDir, out)
	builds.mu.Lock()
	defer builds.mu.Unlock()
	if builds.done == nil {
		builds.done = map[string]error{}
	}
	err, ok := builds.done[out]
	if !ok {
		args := []string{"build", "-buildmode=c-shared", "-o", path}
		cmd := exec.CommandContext(t.Context(), "go", append(args, pkg)...) //nolint:gosec // The go tool, with arguments the tests choose.
		cmd.Dir = modDir
		// GOFIPS140 may be set for this test run (make test-fips); a WASI guest
		// built with it panics at its start.
		cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0", "GOFLAGS=", "GOFIPS140=off")
		if b, cerr := cmd.CombinedOutput(); cerr != nil {
			err = fmt.Errorf("go build %s: %w\n%s", pkg, cerr, b)
		}
		builds.done[out] = err
	}
	if err != nil {
		t.Fatal(err)
	}
	return path, fileSHA(t, path)
}

// testPlugin builds testdata/plugin.
func testPlugin(t testing.TB) (string, string) {
	return buildGo(t, ".", "./testdata/plugin", "plugin.wasm")
}

func fileSHA(t testing.TB, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// writeRaw writes a hand-assembled module and returns its path and hash.
func writeRaw(t testing.TB, m wasmtest.Module) (string, string) {
	t.Helper()
	b := m.Bytes()
	s := sha256.Sum256(b)
	h := hex.EncodeToString(s[:])
	path := filepath.Join(pluginDir, h+".wasm")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, h
}

func loadRaw(t testing.TB, m wasmtest.Module, o Options) *Module {
	t.Helper()
	path, h := writeRaw(t, m)
	mod, err := Load(context.Background(), path, h, o)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return mod
}

// loadPlugin loads testdata/plugin. A zero timeout is 5s rather than the
// default, so that a busy test machine does not fail a call that is not
// about timeouts, and the pool is the test's own unless o names one.
func loadPlugin(t testing.TB, o Options) *Module {
	t.Helper()
	if o.Timeout == 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Pool == "" {
		o.Pool = t.Name()
	}
	path, h := testPlugin(t)
	keepPlugin.once.Do(func() {
		keepPlugin.m, keepPlugin.err = Load(context.Background(), path, h, Options{Pool: "keep"})
	})
	if keepPlugin.err != nil {
		t.Fatalf("Load: %v", keepPlugin.err)
	}
	m, err := Load(context.Background(), path, h, o)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return m
}

// keepPlugin holds testdata/plugin compiled until the test binary exits.
// Compiling it is most of this package's test time under the race
// detector, and the last Module to go frees the code.
var keepPlugin struct {
	once sync.Once
	m    *Module
	err  error
}

var now = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

// input is an Input whose config selects the test plugin's mode.
func input(name, config string) Input {
	pub := now.Add(-48 * time.Hour)
	return Input{
		Stage:       "artifact",
		Now:         now,
		Coordinates: Coordinates{Ecosystem: "npm", Name: name, Version: "1.0.0"},
		Published:   &pub,
		Licences:    []string{"MIT"},
		Config:      json.RawMessage(config),
	}
}

func TestEvaluateGoodVerdict(t *testing.T) {
	t.Parallel()
	m := loadPlugin(t, Options{})
	out, err := m.Evaluate(context.Background(), input("left-pad", `{"mode":"echo"}`))
	if err != nil {
		t.Fatal(err)
	}
	if out.Verdict != "allow" || !out.ValidUntil.Equal(now.Add(time.Hour)) {
		t.Errorf("out = %+v", out)
	}
	// The plugin saw the ABI v1 input document.
	var seen map[string]any
	if err := json.Unmarshal([]byte(out.Reason), &seen); err != nil {
		t.Fatalf("reason %q: %v", out.Reason, err)
	}
	want := `{"attestation":{"hint":"unknown"},"config":{"mode":"echo"},"coordinates":{"ecosystem":"npm","name":"left-pad","version":"1.0.0"},` +
		`"licences":["MIT"],"now":"2026-11-26T12:00:00Z","published":"2026-11-24T12:00:00Z","scan":{},"stage":"artifact"}`
	if got, _ := json.Marshal(seen); string(got) != want {
		t.Errorf("input seen by the plugin:\n got %s\nwant %s", got, want)
	}

	for _, v := range []string{"deny", "hold", "allow"} {
		out, err := m.Evaluate(context.Background(), input("x", `{"mode":"verdict","verdict":"`+v+`"}`))
		if err != nil || out.Verdict != v || out.Reason != "x says "+v {
			t.Errorf("verdict %s: %+v, %v", v, out, err)
		}
	}
}

func TestEvaluateUnknownFactsAreNull(t *testing.T) {
	t.Parallel()
	m := loadPlugin(t, Options{})
	in := Input{Stage: "publish", Now: now, Coordinates: Coordinates{Ecosystem: "generic", Name: "f"}}
	in.Config = json.RawMessage(`{"mode":"echo"}`)
	out, err := m.Evaluate(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"published":null`, `"licences":null`, `"version":""`} {
		if !strings.Contains(out.Reason, want) {
			t.Errorf("input %s lacks %s", out.Reason, want)
		}
	}
}

// TestEvaluateAttestationAndScan checks how the attestation hint and the
// scan results reach the plugin: no results is an empty scan object,
// results present but none found is an empty list, and a finding's lists
// are arrays.
func TestEvaluateAttestationAndScan(t *testing.T) {
	t.Parallel()
	m := loadPlugin(t, Options{})
	in := input("x", `{"mode":"echo"}`)
	in.Attestation.Hint = HintPresent
	out, err := m.Evaluate(context.Background(), in)
	if err != nil || !strings.Contains(out.Reason, `"attestation":{"hint":"present"},"scan":{}`) {
		t.Errorf("no scan read: %+v, %v", out, err)
	}
	in.Scan.Results = []ScanResult{}
	if out, err = m.Evaluate(context.Background(), in); err != nil || !strings.Contains(out.Reason, `"scan":{"results":[]}`) {
		t.Errorf("no scan found: %+v, %v", out, err)
	}
	in.Scan.Results = []ScanResult{{Scanner: "trivy", DBVersion: "2", ArtifactDigest: "sha256:ab", ScannedAt: now,
		Findings: []ScanFinding{{ID: "CVE-1", Aliases: []string{}, Package: "p", Severity: "high", FixedVersions: []string{"2"}}}}}
	want := `"scan":{"results":[{"scanner":"trivy","db_version":"2","artifact_digest":"sha256:ab","scanned_at":"` + now.Format(time.RFC3339) +
		`","findings":[{"id":"CVE-1","aliases":[],"package":"p","version":"","purl":"","severity":"high","fixed_versions":["2"]}]}]}`
	if out, err = m.Evaluate(context.Background(), in); err != nil || !strings.Contains(out.Reason, want) {
		t.Errorf("a finding: %+v, %v; want %s", out, err, want)
	}
}

func TestEvaluateHostFunctionsAreInert(t *testing.T) {
	t.Parallel()
	m := loadPlugin(t, Options{})
	out, err := m.Evaluate(context.Background(), input("x", `{"mode":"host"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.Reason, "slept=true rand=") || !strings.HasSuffix(out.Reason, " args=0 env=0") {
		t.Errorf("reason = %q", out.Reason)
	}
}

// TestEvaluateFailures checks every way a plugin can fail is an error, and
// that the module still answers afterwards: the failed instance was
// discarded, not returned to the pool.
func TestEvaluateFailures(t *testing.T) {
	t.Parallel()
	// The loop case has a short timeout of its own; the others have time
	// to spare, so that a busy machine does not turn them into timeouts.
	var logs syncBuffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	m := loadPlugin(t, Options{MaxMemoryPages: 1024, Logger: logger})
	short := loadPlugin(t, Options{Timeout: 200 * time.Millisecond, MaxMemoryPages: 1024, Logger: logger})
	for _, tc := range []struct {
		mode, config string
		want, log    string
		is           error
	}{
		{mode: "panic", want: "evaluate failed: wasm error: unreachable", log: "panic: plugin panicked on pkg goroutine 1 [running]:"},
		{mode: "exit", want: "evaluate failed: exited with code 3"},
		{mode: "loop", want: "plugin exceeded its timeout of 200ms in evaluate", is: ErrTimeout},
		{mode: "hoard", config: `,"mib":128`, want: "evaluate failed: wasm error: unreachable", log: "runtime: out of memory: cannot allocate"},
		{mode: "badjson", want: "unexpected EOF", is: ErrMalformedOutput},
		{mode: "oversized", want: "65537 bytes, over the limit of 65536", is: ErrMalformedOutput},
		{mode: "outside", want: "64 bytes at 0xfffffff0, outside its", is: ErrMalformedOutput},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			m := m
			if tc.mode == "loop" {
				m = short
			}
			_, err := m.Evaluate(context.Background(), input("pkg", `{"mode":"`+tc.mode+`"`+tc.config+`}`))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Errorf("err = %v, want it to wrap %v", err, tc.is)
			}
			// What the plugin wrote to stderr is logged, never in the
			// error, which reaches clients in the refusal reason.
			if err != nil && strings.Contains(err.Error(), "stderr") {
				t.Errorf("err = %v, carries stderr", err)
			}
			if tc.log != "" && !strings.Contains(logs.String(), tc.log) {
				t.Errorf("log %q lacks %q", logs.String(), tc.log)
			}
			out, err := m.Evaluate(context.Background(), input("next", `{"mode":"verdict","verdict":"allow"}`))
			if err != nil || out.Verdict != "allow" {
				t.Errorf("after the failure: %+v, %v", out, err)
			}
		})
	}
}

func TestEvaluateContextEnded(t *testing.T) {
	t.Parallel()
	m := loadPlugin(t, Options{Timeout: 10 * time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	_, err := m.Evaluate(ctx, input("x", `{"mode":"loop"}`))
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrTimeout) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

// TestEvaluateConcurrent runs many evaluations at once through the pool;
// with -race it checks instances are never shared by two calls.
func TestEvaluateConcurrent(t *testing.T) {
	t.Parallel()
	m := loadPlugin(t, Options{Timeout: 10 * time.Second})
	var wg sync.WaitGroup
	errs := make(chan error, 32*10)
	for g := range 32 {
		wg.Go(func() {
			for i := range 10 {
				name := fmt.Sprintf("p%d-%d", g, i)
				out, err := m.Evaluate(context.Background(), input(name, `{"mode":"verdict","verdict":"deny"}`))
				if err != nil || out.Reason != name+" says deny" {
					errs <- fmt.Errorf("%s: %+v, %w", name, out, err)
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if n := len(m.p.idle); n == 0 || n+len(m.p.tokens) != cap(m.p.idle) {
		t.Errorf("%d idle instances and %d free slots, cap %d", n, len(m.p.tokens), cap(m.p.idle))
	}
}

func TestLoadSharesCompiledModules(t *testing.T) {
	t.Parallel()
	a := loadPlugin(t, Options{})
	b := loadPlugin(t, Options{Timeout: 2 * time.Second})
	c := loadPlugin(t, Options{MaxMemoryPages: 2048})
	if a.c != b.c || a.c == c.c {
		t.Error("a module is compiled once per memory limit")
	}
	if a.Hash() != c.Hash() || len(a.Hash()) != 64 {
		t.Errorf("hashes %s, %s", a.Hash(), c.Hash())
	}
}

func TestLoadRefuses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pluginPath, pluginHash := testPlugin(t)
	fsPath, fsHash := buildGo(t, ".", "./testdata/pluginfs", "plugin-fs.wasm")
	notWasm := filepath.Join(pluginDir, "not.wasm")
	if err := os.WriteFile(notWasm, []byte("not wasm"), 0o600); err != nil {
		t.Fatal(err)
	}
	good := wasmtest.ABIModule(wasmtest.Packed(1024, 18), `{"verdict":"allow"}`)
	noABI := good
	noABI.Funcs = good.Funcs[1:]
	badSig := good
	badSig.Funcs = []wasmtest.Func{good.Funcs[0], {Export: "alloc", Params: []byte{wasmtest.I64}, Results: []byte{wasmtest.I32}, Body: wasmtest.I32Const(0)}, good.Funcs[2]}
	foreign := good
	foreign.Imports = []wasmtest.Import{{Module: "env", Name: "http_get", Params: []byte{wasmtest.I32}, Results: []byte{wasmtest.I32}}}
	wrongWASI := good
	wrongWASI.Imports = []wasmtest.Import{{Module: wasiModule, Name: "fd_write", Params: []byte{wasmtest.I32}}}
	unknownWASI := good
	unknownWASI.Imports = []wasmtest.Import{{Module: wasiModule, Name: "sock_accept", Params: []byte{wasmtest.I32, wasmtest.I32, wasmtest.I32}, Results: []byte{wasmtest.I32}}}
	noMem := good
	noMem.NoMemory, noMem.Data = true, nil
	memName := good
	memName.MemName = "mem"
	bigMem := good
	bigMem.MemMin = 20
	importsMem := good
	importsMem.ImportMemory, importsMem.NoMemory, importsMem.Data = true, true, nil
	initTrap := good
	initTrap.Funcs = append(initTrap.Funcs[:3:3], wasmtest.Func{Export: "_initialize", Body: []byte{wasmtest.OpUnreachable}})

	raw := func(m wasmtest.Module) (string, string) { return writeRaw(t, m) }
	for _, tc := range []struct {
		name       string
		path, hash string
		o          Options
		want       string
	}{
		{"hash mismatch", pluginPath, strings.Repeat("0", 64), Options{}, "but the configuration pins 0000"},
		{"missing file", filepath.Join(pluginDir, "missing.wasm"), pluginHash, Options{}, "read module"},
		{"negative timeout", pluginPath, pluginHash, Options{Timeout: -1}, "negative timeout"},
		{"too many pages", pluginPath, pluginHash, Options{MaxMemoryPages: MaxMemoryPages + 1}, "max memory pages 65537 over 65536"},
		{"not wasm", notWasm, fileSHA(t, notWasm), Options{}, "invalid magic number"},
		{"file system imports", fsPath, fsHash, Options{}, "imports wasi_snapshot_preview1.path_open, which stowhouse does not provide"},
		{"no ABI export", "", "", Options{}, "does not export function stowhouse_abi_v1"},
		{"bad signature", "", "", Options{}, "exports alloc with the wrong signature (ABI v1: (i32) -> (i32))"},
		{"foreign import", "", "", Options{}, "imports env.http_get, which stowhouse does not provide"},
		{"wrong WASI signature", "", "", Options{}, "imports wasi_snapshot_preview1.fd_write with the wrong signature"},
		{"unknown WASI function", "", "", Options{}, "imports wasi_snapshot_preview1.sock_accept, which stowhouse does not provide"},
		{"no memory", "", "", Options{}, `does not export its memory as "memory"`},
		{"imported memory", "", "", Options{}, "imports a memory; a plugin must define and export its own"},
		{"memory named otherwise", "", "", Options{}, `does not export its memory as "memory"`},
		{"memory over the limit", "", "", Options{MaxMemoryPages: 10}, "min 20 pages (1 Mi) over limit of 10 pages"},
		{"initialize traps", "", "", Options{}, "instantiate failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, hash := tc.path, tc.hash
			if path == "" {
				path, hash = raw(map[string]wasmtest.Module{
					"no ABI export": noABI, "bad signature": badSig, "foreign import": foreign,
					"wrong WASI signature": wrongWASI, "unknown WASI function": unknownWASI,
					"no memory": noMem, "imported memory": importsMem, "memory named otherwise": memName, "memory over the limit": bigMem,
					"initialize traps": initTrap,
				}[tc.name])
			}
			_, err := Load(ctx, path, hash, tc.o)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestRawModules covers the ABI's edges with hand-assembled modules.
func TestRawModules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	in := input("x", `{}`)
	t.Run("good", func(t *testing.T) {
		m := loadRaw(t, wasmtest.ABIModule(wasmtest.Packed(1024, 34), `{"verdict":"hold","reason":"wait"}`), Options{})
		if out, err := m.Evaluate(ctx, in); err != nil || out.Verdict != "hold" || out.Reason != "wait" {
			t.Errorf("%+v, %v", out, err)
		}
	})
	for _, tc := range []struct {
		name string
		mod  wasmtest.Module
		want string
	}{
		{"trap", wasmtest.ABIModule([]byte{wasmtest.OpUnreachable}, ""), "evaluate failed: wasm error: unreachable"},
		{"infinite loop", wasmtest.ABIModule(wasmtest.InfiniteLoop(), ""), "plugin exceeded its timeout of 50ms in evaluate"},
		{"output too long", wasmtest.ABIModule(wasmtest.Packed(1024, MaxOutputBytes+1), ""), "65537 bytes, over the limit"},
		{"output outside memory", wasmtest.ABIModule(wasmtest.Packed(65530, 100), ""), "100 bytes at 0xfffa, outside its 65536-byte memory"},
		{"empty output", wasmtest.ABIModule(wasmtest.Packed(0, 0), ""), "malformed plugin output: EOF"},
		{"alloc outside memory", func() wasmtest.Module {
			m := wasmtest.ABIModule(wasmtest.Packed(0, 0), "")
			m.Funcs[1].Body = wasmtest.I32Const(-16)
			return m
		}(), "alloc(", // the input length varies
		},
		{"alloc traps", func() wasmtest.Module {
			m := wasmtest.ABIModule(wasmtest.Packed(0, 0), "")
			m.Funcs[1].Body = []byte{wasmtest.OpUnreachable}
			return m
		}(), "alloc failed: wasm error: unreachable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := loadRaw(t, tc.mod, Options{})
			_, err := m.Evaluate(ctx, in)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestPoolsAreSeparate checks two callers (two repositories, two configs)
// with the same module never share an instance: a plugin that counts its
// calls counts each caller's alone. A caller that names the same pool
// shares it.
func TestPoolsAreSeparate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	a := loadPlugin(t, Options{Pool: t.Name() + "/repo-a"})
	b := loadPlugin(t, Options{Pool: t.Name() + "/repo-b"})
	again := loadPlugin(t, Options{Pool: t.Name() + "/repo-a"})
	count := func(m *Module) string {
		out, err := m.Evaluate(ctx, input("x", `{"mode":"count"}`))
		if err != nil {
			t.Fatal(err)
		}
		return out.Reason
	}
	// Load warmed each pool with one instance, and sequential calls reuse
	// it, so the count is the pool's.
	for i, want := range []string{"call 1", "call 2"} {
		if got := count(a); got != want {
			t.Errorf("repo-a call %d: %q, want %q", i+1, got, want)
		}
	}
	if got := count(b); got != "call 1" {
		t.Errorf("repo-b saw repo-a's state: %q", got)
	}
	if a.p != again.p || a.p == b.p || a.c != b.c {
		t.Error("pools are per caller; compiled code is shared")
	}
	if got := count(again); got != "call 3" {
		t.Errorf("the same pool name: %q, want call 3", got)
	}
}

// TestHostValuesComeFromTheInput checks the clock and the random stream a
// plugin reads through its runtime are the same for the same input,
// however many calls came before, and that the clock reads the input's
// now.
func TestHostValuesComeFromTheInput(t *testing.T) {
	t.Parallel()
	m := loadPlugin(t, Options{MaxInstances: 1})
	ctx := context.Background()
	in := input("x", `{"mode":"hostvals"}`)
	first, err := m.Evaluate(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(first.Reason, "now="+now.Format(time.RFC3339Nano)+" rand=") {
		t.Errorf("reason %q: the clock does not read the input's now", first.Reason)
	}
	for range 3 {
		if _, err := m.Evaluate(ctx, input("y", `{"mode":"count"}`)); err != nil {
			t.Fatal(err)
		}
		again, err := m.Evaluate(ctx, in)
		if err != nil || again.Reason != first.Reason {
			t.Errorf("same input, later call: %q, %v; want %q", again.Reason, err, first.Reason)
		}
	}
	later := in
	later.Now = now.Add(time.Hour)
	out, err := m.Evaluate(ctx, later)
	if err != nil || !strings.HasPrefix(out.Reason, "now="+later.Now.Format(time.RFC3339Nano)) {
		t.Errorf("another now: %q, %v", out.Reason, err)
	}
}

// TestInstanceCap checks a pool never runs more instances than its cap,
// however many calls arrive at once; the others wait their turn.
func TestInstanceCap(t *testing.T) {
	t.Parallel()
	m := loadPlugin(t, Options{MaxInstances: 2, Timeout: 30 * time.Second})
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Go(func() {
			if _, err := m.Evaluate(context.Background(), input("x", `{"mode":"spin","spin":2000000}`)); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if n := m.p.created.Load(); n > 2 {
		t.Errorf("%d instances created, cap 2", n)
	}
	if len(m.p.idle)+len(m.p.tokens) != 2 {
		t.Errorf("%d idle and %d free slots after the calls, want 2 in all", len(m.p.idle), len(m.p.tokens))
	}
}

// TestWaitForAnInstance checks a call waiting for an instance stops when
// its context ends, and when its timeout passes while it waits.
func TestWaitForAnInstance(t *testing.T) {
	t.Parallel()
	busy := loadPlugin(t, Options{MaxInstances: 1, Timeout: time.Minute})
	short := loadPlugin(t, Options{MaxInstances: 1, Timeout: 100 * time.Millisecond})
	if busy.p != short.p {
		t.Fatal("the two modules should share one pool")
	}
	hold, release := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := busy.Evaluate(hold, input("x", `{"mode":"loop"}`))
		done <- err
	}()
	for len(busy.p.idle) > 0 { // until the loop has the only instance
		time.Sleep(time.Millisecond)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	_, err := busy.Evaluate(ctx, input("x", `{"mode":"count"}`))
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "waiting for an instance") {
		t.Errorf("cancelled while waiting: %v", err)
	}
	_, err = short.Evaluate(context.Background(), input("x", `{"mode":"count"}`))
	if !errors.Is(err, ErrTimeout) || !strings.Contains(err.Error(), "waiting for an instance (all 1 busy)") {
		t.Errorf("timed out while waiting: %v", err)
	}

	release()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("the busy call: %v", err)
	}
	// Its instance was discarded; the next call creates one in its slot.
	if out, err := short.Evaluate(context.Background(), input("x", `{"mode":"count"}`)); err != nil || out.Reason != "call 1" {
		t.Errorf("after the busy call: %+v, %v", out, err)
	}
}

// TestModuleClose checks a pool lives while some Module uses it: the last
// Close closes its idle instances and removes it, so the next Load starts
// a fresh pool, while an earlier Close leaves it warm.
func TestModuleClose(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	count := func(m *Module) string {
		out, err := m.Evaluate(ctx, input("x", `{"mode":"count"}`))
		if err != nil {
			t.Fatal(err)
		}
		return out.Reason
	}
	old := loadPlugin(t, Options{})
	_ = count(old) // call 1
	// An engine rebuilt with the same rule loads before closing the old.
	next := loadPlugin(t, Options{})
	old.Close()
	old.Close() // idempotent
	if next.p != old.p {
		t.Fatal("the rebuilt module did not find the pool")
	}
	if got := count(next); got != "call 2" {
		t.Errorf("after the swap: %q, want the warm instance's call 2", got)
	}

	inst := <-next.p.idle
	next.p.idle <- inst
	next.Close()
	pools.mu.Lock()
	_, kept := pools.m[next.p.key]
	pools.mu.Unlock()
	if !inst.mod.IsClosed() || kept {
		t.Errorf("after the last Close: idle instance closed %v, pool kept %v", inst.mod.IsClosed(), kept)
	}
	// A module evaluated after Close still answers, on an instance it
	// does not keep.
	if got := count(next); got != "call 1" || len(next.p.idle) != 0 || len(next.p.tokens) != cap(next.p.tokens) {
		t.Errorf("after Close: %q, %d idle, %d free slots", got, len(next.p.idle), len(next.p.tokens))
	}
	fresh := loadPlugin(t, Options{})
	if fresh.p == next.p || count(fresh) != "call 1" {
		t.Error("a Load after the last Close reused the closed pool")
	}
	fresh.Close()
}

// TestCloseWhileInUse checks an instance busy when its pool closes is
// closed when its call returns, not kept.
func TestCloseWhileInUse(t *testing.T) {
	t.Parallel()
	m := loadPlugin(t, Options{MaxInstances: 1, Timeout: 30 * time.Second})
	done := make(chan error, 1)
	go func() {
		_, err := m.Evaluate(context.Background(), input("x", `{"mode":"spin","spin":50000000}`))
		done <- err
	}()
	for len(m.p.idle) > 0 {
		time.Sleep(time.Millisecond)
	}
	m.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(m.p.idle) != 0 || len(m.p.tokens) != 1 {
		t.Errorf("after the call: %d idle, %d free slots; want 0 and 1", len(m.p.idle), len(m.p.tokens))
	}
}

// TestNoTimeLeftAfterWaiting checks a call whose wait used the whole
// timeout returns ErrTimeout without running, and leaves the instance in
// the pool.
func TestNoTimeLeftAfterWaiting(t *testing.T) {
	t.Parallel()
	m := loadPlugin(t, Options{MaxInstances: 1, Timeout: time.Nanosecond})
	_, err := m.Evaluate(context.Background(), input("x", `{"mode":"count"}`))
	if !errors.Is(err, ErrTimeout) || !strings.Contains(err.Error(), "waiting for an instance") {
		t.Errorf("err = %v", err)
	}
	if len(m.p.idle) != 1 || m.p.created.Load() != 1 {
		t.Errorf("%d idle, %d created; want the one instance back", len(m.p.idle), m.p.created.Load())
	}
}

// TestLoadNegativeInstances checks Load refuses a negative cap.
func TestLoadNegativeInstances(t *testing.T) {
	t.Parallel()
	path, h := testPlugin(t)
	if _, err := Load(context.Background(), path, h, Options{MaxInstances: -1}); err == nil || !strings.Contains(err.Error(), "negative max instances") {
		t.Errorf("err = %v", err)
	}
}

// syncBuffer is a bytes.Buffer safe for concurrent writes, for logs.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestEvaluateEncodeError(t *testing.T) {
	t.Parallel()
	m := loadRaw(t, wasmtest.ABIModule(wasmtest.Packed(1024, 18), `{"verdict":"allow"}`), Options{})
	in := input("x", `{`)
	if _, err := m.Evaluate(context.Background(), in); err == nil || !strings.Contains(err.Error(), "encode input") {
		t.Errorf("err = %v", err)
	}
}

// TestExamplePlugin builds examples/policy-plugin, the plugin the
// operations guide documents, and checks its policy.
func TestExamplePlugin(t *testing.T) {
	t.Parallel()
	path, h := buildGo(t, filepath.Join("..", "..", "examples", "policy-plugin"), ".", "example.wasm")
	m, err := Load(context.Background(), path, h, Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	cfg := `{"deny":["internal-*","@corp/*"]}`
	for name, want := range map[string]string{
		"internal-tools": `deny: name internal-tools matches denied pattern "internal-*"`,
		"@corp/ui":       `deny: name @corp/ui matches denied pattern "@corp/*"`,
		"left-pad":       "allow: name matches no denied pattern",
	} {
		out, err := m.Evaluate(context.Background(), input(name, cfg))
		if err != nil || out.Verdict+": "+out.Reason != want {
			t.Errorf("%s: %+v, %v; want %s", name, out, err, want)
		}
	}
	// A bad pattern is an answer stowhouse refuses, so on_error decides.
	if _, err := m.Evaluate(context.Background(), input("x", `{"deny":["["]}`)); !errors.Is(err, ErrMalformedOutput) {
		t.Errorf("bad pattern: %v", err)
	}
}

// compiledEntry returns the cache's compiled module for hash at the
// default memory limit, or nil.
func compiledEntry(hash string) *compiled {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if e := cache.m[cacheKey{hash, DefaultMaxMemoryPages}]; e != nil {
		return e.c
	}
	return nil
}

// collectUntil runs the garbage collector until done reports true, which
// it must within a few seconds.
func collectUntil(t *testing.T, what string, done func() bool) {
	t.Helper()
	for range 200 {
		runtime.GC()
		if done() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s did not happen after the garbage collector ran", what)
}

// TestCompiledModuleEviction checks a compiled module stays while some
// Module using it is reachable, closed or not, and is freed once none is,
// so a later Load compiles it again.
func TestCompiledModuleEviction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path, h := writeRaw(t, wasmtest.Output(`{"verdict":"allow","reason":"evict me"}`))
	load := func(pool string) *Module {
		t.Helper()
		m, err := Load(ctx, path, h, Options{Pool: pool, Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	a, b := load(t.Name()+"/a"), load(t.Name()+"/b")
	first := a.c
	if b.c != first || compiledEntry(h) != first {
		t.Fatal("two Loads of one module did not share its compilation")
	}
	a.Close()
	a = nil //nolint:ineffassign,wastedassign // Drops the reference for the collector.
	runtime.GC()
	runtime.GC()
	if compiledEntry(h) != first {
		t.Fatal("the compiled module went while a Module using it was reachable")
	}
	// Closed but reachable, b still answers: an engine closed on a swap
	// serves the requests still in flight on it.
	b.Close()
	if out, err := b.Evaluate(ctx, input("x", "null")); err != nil || out.Reason != "evict me" {
		t.Fatalf("closed module: %+v, %v", out, err)
	}
	b = nil //nolint:ineffassign,wastedassign // Drops the reference for the collector.
	collectUntil(t, "eviction", func() bool { return compiledEntry(h) == nil })

	// A module dropped without Close gives back its pool and its
	// compilation too.
	c := load(t.Name() + "/c")
	if c.c == first {
		t.Error("a Load after the eviction reused the freed compilation")
	}
	key := c.p.key
	if out, err := c.Evaluate(ctx, input("x", "null")); err != nil || out.Reason != "evict me" {
		t.Fatalf("recompiled module: %+v, %v", out, err)
	}
	c = nil //nolint:ineffassign,wastedassign // Drops the reference for the collector.
	collectUntil(t, "eviction of an unclosed module", func() bool {
		pools.mu.Lock()
		_, open := pools.m[key]
		pools.mu.Unlock()
		return !open && compiledEntry(h) == nil
	})
}

// TestFailedLoadReleasesCompilation checks a Load that compiles a module
// and then fails (its instance cannot start) does not keep it compiled.
func TestFailedLoadReleasesCompilation(t *testing.T) {
	t.Parallel()
	m := wasmtest.Output(`{"verdict":"allow"}`)
	m.Funcs = append(m.Funcs, wasmtest.Func{Export: "_initialize", Body: []byte{wasmtest.OpUnreachable}})
	path, h := writeRaw(t, m)
	if _, err := Load(context.Background(), path, h, Options{Pool: t.Name()}); err == nil {
		t.Fatal("Load of a module whose _initialize traps succeeded")
	}
	if compiledEntry(h) != nil {
		t.Error("a failed Load kept the module compiled")
	}
}
