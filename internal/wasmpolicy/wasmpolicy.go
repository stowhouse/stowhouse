// Package wasmpolicy runs policy plugins: WebAssembly modules that judge a
// package version (ADR 0033). It is the runtime behind the wasm policy rule
// and knows nothing of the policy engine: it loads a module pinned by its
// SHA-256, runs it in wazero with no host capabilities (see the host
// functions in host.go), a time budget and a memory limit, and speaks ABI
// v1 (abi.go).
//
// A module is compiled once per (hash, memory limit), through a
// compilation cache every runtime shares, so engines rebuilt after a
// configuration change reuse the compiled code. The compiled code is
// freed once no loaded Module that uses it is reachable.
//
// Instances are not shared that widely. Each pool of instances belongs to
// one caller identity (Options.Pool: for the policy rule, one rule of one
// repository with one config), so no instance ever serves two repositories
// or two configs, and a plugin's globals cannot carry one repository's
// inputs into another's answers. A pool holds at most Options.MaxInstances
// live instances; a call takes an idle one, creates one when the pool is
// below its cap, or waits for one. An instance returns to the pool only
// after a call that succeeded; one whose call failed in any way (a trap,
// the timeout, an exit, a malformed answer) is closed, and the next call
// that needs an instance pays its initialisation. A pool lives while an
// open Module uses it; Module.Close gives a Module's share back.
//
// Plugins must be stateless: the output must be a function of the input.
// The host resets everything it provides at the start of each call (the
// clocks read the input's now, the random stream restarts from its fixed
// seed), but a plugin's own globals and memory persist between calls on
// the same instance, and the decision cache assumes they do not matter.
package wasmpolicy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/sys"
)

const (
	// DefaultTimeout bounds one evaluation when Options.Timeout is zero.
	DefaultTimeout = 50 * time.Millisecond
	// DefaultMaxMemoryPages is the memory limit, in 64 KiB pages (32 MiB),
	// when Options.MaxMemoryPages is zero.
	DefaultMaxMemoryPages = 512
	// MaxMemoryPages is the largest memory limit WebAssembly allows (4 GiB).
	MaxMemoryPages = 65536
	// minInitTimeout is the least time an instance's _initialize is given,
	// whatever the evaluation timeout: a Go runtime starting up takes a few
	// milliseconds, more under the race detector.
	minInitTimeout = 5 * time.Second
)

// DefaultMaxInstances is a pool's cap on live instances when
// Options.MaxInstances is zero.
func DefaultMaxInstances() int { return runtime.GOMAXPROCS(0) }

// Options configure a loaded module.
type Options struct {
	// Timeout bounds one evaluation, including any wait for an instance
	// but not the initialisation of a new one. Zero means DefaultTimeout.
	Timeout time.Duration
	// MaxMemoryPages caps the module's linear memory, in 64 KiB pages.
	// Zero means DefaultMaxMemoryPages; at most MaxMemoryPages.
	MaxMemoryPages uint32
	// MaxInstances caps the live instances of the module's pool. Zero
	// means DefaultMaxInstances.
	MaxInstances int
	// Pool identifies the caller whose instances the module's pool holds.
	// Modules loaded with the same Pool, hash, memory limit and
	// MaxInstances share a pool and so may see each other's plugin state;
	// callers that must not (two repositories, two configs) pass
	// different values.
	Pool string
	// Logger receives what a failed plugin wrote to stderr, which is kept
	// out of errors because errors reach clients in refusal reasons. Nil
	// means slog.Default().
	Logger *slog.Logger
}

// Module is a loaded plugin. It is safe for concurrent use. Close releases
// its hold on its pool; its hold on the compiled module goes when the
// garbage collector finds it unreachable, since a closed Module still
// evaluates (on fresh instances), and only then can nothing call it.
type Module struct {
	c       *compiled
	p       *pool
	timeout time.Duration
	log     *slog.Logger
	// closed is its own allocation so that the Module's cleanup can read
	// it without keeping the Module reachable.
	closed *atomic.Bool
}

// compiled is a module compiled for one memory limit, with its runtime.
type compiled struct {
	key  cacheKey
	hash string
	rt   wazero.Runtime
	mod  wazero.CompiledModule
}

type cacheKey struct {
	hash  string
	pages uint32
}

// cache holds the modules compiled by this process that some loaded
// Module uses. An entry lives while its reference count is positive: each
// Load takes a reference, and each Module gives it back when the garbage
// collector finds the Module unreachable (or Load fails after compiling).
// The last reference closes the compiled code and its runtime and removes
// the entry, so a later Load compiles the module again. A failed
// compilation is not kept.
var cache struct {
	mu   sync.Mutex
	code wazero.CompilationCache
	m    map[cacheKey]*cacheEntry
}

// cacheEntry is one module's compilation, done once; ready is closed when
// c or err is set. refs, guarded by cache.mu, counts the Loads that took
// the entry and have not given it back.
type cacheEntry struct {
	ready chan struct{}
	c     *compiled
	err   error
	refs  int
}

// pool holds the instances of one compiled module for one caller. idle
// holds instances waiting for a call; tokens holds one entry per instance
// the pool may still create. len(idle) + len(tokens) + instances in use is
// always the pool's cap.
type pool struct {
	c       *compiled
	key     poolKey
	idle    chan *instance
	tokens  chan struct{}
	created atomic.Int64 // instances created, for tests
	// refs counts the open Modules using the pool; pools.mu guards it.
	refs int
	// mu orders release against close: once closed is set, no instance
	// enters idle again.
	mu     sync.Mutex
	closed bool
}

type poolKey struct {
	name  string
	hash  string
	pages uint32
	max   int
}

// pools holds every open pool by its key. A pool lives while some open
// Module uses it: Load takes a reference and Module.Close gives it back
// (or the Module's cleanup, if it becomes unreachable unclosed), and the
// last one closes the pool's idle instances and removes it (an instance
// in use is closed when its call returns). A caller that replaces a
// Module with one of the same key loads the new one before closing the
// old, and so finds the pool warm. Compiled modules outlive Close: they
// go when their Modules are unreachable (see cache).
var pools struct {
	mu sync.Mutex
	m  map[poolKey]*pool
}

// Load reads the module at path, checks that its SHA-256 is wantSHA256
// (lowercase hex), compiles it (or reuses the compiled module), checks its
// imports and exports against ABI v1 and returns it with its pool. A new
// pool is warmed with one instance, created within the initialisation
// budget (the timeout, and at least 5s), so a module that cannot start
// fails here rather than at its first evaluation.
func Load(ctx context.Context, path, wantSHA256 string, o Options) (*Module, error) {
	if o.Timeout < 0 {
		return nil, fmt.Errorf("wasmpolicy: negative timeout %s", o.Timeout)
	}
	if o.Timeout == 0 {
		o.Timeout = DefaultTimeout
	}
	if o.MaxMemoryPages == 0 {
		o.MaxMemoryPages = DefaultMaxMemoryPages
	}
	if o.MaxMemoryPages > MaxMemoryPages {
		return nil, fmt.Errorf("wasmpolicy: max memory pages %d over %d", o.MaxMemoryPages, MaxMemoryPages)
	}
	if o.MaxInstances < 0 {
		return nil, fmt.Errorf("wasmpolicy: negative max instances %d", o.MaxInstances)
	}
	if o.MaxInstances == 0 {
		o.MaxInstances = DefaultMaxInstances()
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("wasmpolicy: read module: %w", err)
	}
	sum := sha256.Sum256(b)
	got := hex.EncodeToString(sum[:])
	if got != wantSHA256 {
		return nil, fmt.Errorf("wasmpolicy: module %s has sha256 %s, but the configuration pins %s; refusing to load it", path, got, wantSHA256)
	}
	c, err := compile(ctx, got, b, o.MaxMemoryPages)
	if err != nil {
		return nil, fmt.Errorf("wasmpolicy: module %s: %w", path, err)
	}
	m := &Module{c: c, timeout: o.Timeout, log: o.Logger, closed: new(atomic.Bool)}
	m.p, err = getPool(ctx, c, poolKey{name: o.Pool, hash: got, pages: o.MaxMemoryPages, max: o.MaxInstances}, m.initTimeout())
	if err != nil {
		c.release()
		var pe *pluginError
		if errors.As(err, &pe) && pe.stderr != "" {
			// The operator reads this at startup; no client sees it.
			return nil, fmt.Errorf("wasmpolicy: module %s: %w; stderr: %s", path, err, pe.stderr)
		}
		return nil, fmt.Errorf("wasmpolicy: module %s: %w", path, err)
	}
	runtime.AddCleanup(m, moduleHandle.drop, moduleHandle{c: c, p: m.p, closed: m.closed})
	return m, nil
}

// moduleHandle is what a Module's cleanup releases: its share of its pool,
// if Close was never called, and its reference to the compiled module.
type moduleHandle struct {
	c      *compiled
	p      *pool
	closed *atomic.Bool
}

// drop runs once the Module is unreachable.
func (h moduleHandle) drop() {
	if !h.closed.Swap(true) {
		h.p.unref()
	}
	h.c.release()
}

// getPool returns the pool for k, creating and warming it on first use.
func getPool(ctx context.Context, c *compiled, k poolKey, initTimeout time.Duration) (*pool, error) {
	pools.mu.Lock()
	defer pools.mu.Unlock()
	if p, ok := pools.m[k]; ok {
		p.refs++
		return p, nil
	}
	p := &pool{c: c, key: k, idle: make(chan *instance, k.max), tokens: make(chan struct{}, k.max), refs: 1}
	for range k.max - 1 {
		p.tokens <- struct{}{}
	}
	inst, err := p.instantiate(ctx, initTimeout)
	if err != nil {
		return nil, err
	}
	p.idle <- inst
	if pools.m == nil {
		pools.m = map[poolKey]*pool{}
	}
	pools.m[k] = p
	return p, nil
}

// Close gives back m's reference to its pool; the last one closes the
// pool. Evaluations still running finish, and a later Evaluate on m still
// works, on instances created for it and closed after it. Close is
// idempotent.
func (m *Module) Close() {
	if m.closed.Swap(true) {
		return
	}
	m.p.unref()
}

// unref gives back one Module's reference to p; the last one closes p and
// removes it from pools.
func (p *pool) unref() {
	pools.mu.Lock()
	p.refs--
	last := p.refs == 0
	if last {
		delete(pools.m, p.key)
	}
	pools.mu.Unlock()
	if last {
		p.close()
	}
}

// CompiledModules returns how many compiled modules this process holds:
// one per distinct module and memory limit that a reachable Module uses
// (or a Load is compiling).
func CompiledModules() int {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return len(cache.m)
}

// OpenPoolsNamed returns how many open pools belong to the caller identity
// name (Options.Pool): one per module, memory limit and cap it uses.
func OpenPoolsNamed(name string) int {
	pools.mu.Lock()
	defer pools.mu.Unlock()
	n := 0
	for k := range pools.m {
		if k.name == name {
			n++
		}
	}
	return n
}

// OpenPools returns how many instance pools are open in this process: one
// per distinct caller identity, module, memory limit and cap that an open
// Module uses.
func OpenPools() int {
	pools.mu.Lock()
	defer pools.mu.Unlock()
	return len(pools.m)
}

// close closes the pool's idle instances; instances in use are closed when
// they come back (release).
func (p *pool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for {
		select {
		case inst := <-p.idle:
			_ = inst.mod.Close(context.Background())
			p.tokens <- struct{}{}
		default:
			return
		}
	}
}

// Hash returns the module's SHA-256 as lowercase hex.
func (m *Module) Hash() string { return m.c.hash }

func (m *Module) initTimeout() time.Duration { return max(m.timeout, minInitTimeout) }

// compile returns the compiled module for hash and pages, compiling b
// when no reachable Module holds it, with a reference the caller gives
// back with release. Calls for different modules compile concurrently;
// calls for the same one wait for the first.
func compile(ctx context.Context, hash string, b []byte, pages uint32) (*compiled, error) {
	k := cacheKey{hash, pages}
	cache.mu.Lock()
	if cache.m == nil {
		cache.m = map[cacheKey]*cacheEntry{}
		cache.code = wazero.NewCompilationCache()
	}
	e, ok := cache.m[k]
	if ok {
		e.refs++
		cache.mu.Unlock()
		<-e.ready
		return e.c, e.err
	}
	e = &cacheEntry{ready: make(chan struct{}), refs: 1}
	cache.m[k] = e
	code := cache.code
	cache.mu.Unlock()

	e.c, e.err = compileNew(ctx, k, b, code)
	if e.err != nil {
		cache.mu.Lock()
		delete(cache.m, k)
		cache.mu.Unlock()
	}
	close(e.ready)
	return e.c, e.err
}

// release gives back one reference to c; the last one removes it from the
// cache and frees its compiled code and runtime. By then no instance of it
// is running: every Module that could create one is unreachable, and the
// pools those Modules used are closed.
func (c *compiled) release() {
	cache.mu.Lock()
	e := cache.m[c.key]
	if e == nil || e.c != c {
		cache.mu.Unlock()
		return
	}
	e.refs--
	last := e.refs == 0
	if last {
		delete(cache.m, c.key)
	}
	cache.mu.Unlock()
	if last {
		ctx := context.Background()
		_ = c.mod.Close(ctx)
		_ = c.rt.Close(ctx)
	}
}

// compileNew compiles b in a new runtime limited to k.pages, sharing code.
func compileNew(ctx context.Context, k cacheKey, b []byte, code wazero.CompilationCache) (*compiled, error) {
	rt := newRuntime(ctx, wazero.NewRuntimeConfig().
		WithCompilationCache(code).
		WithMemoryLimitPages(k.pages).
		WithCloseOnContextDone(true))
	mod, err := rt.CompileModule(ctx, b)
	if err == nil {
		err = checkABI(mod)
	}
	if err == nil {
		err = instantiateHost(ctx, rt)
	}
	if err != nil {
		_ = rt.Close(ctx)
		return nil, err
	}
	return &compiled{key: k, hash: k.hash, rt: rt, mod: mod}, nil
}

// runtimeMu serialises wazero.NewRuntimeWithConfig: in wazero v1.12.0 it
// reads and lazily writes a package-level version string without
// synchronisation, so two runtimes created at once race.
var runtimeMu sync.Mutex

func newRuntime(ctx context.Context, cfg wazero.RuntimeConfig) wazero.Runtime {
	runtimeMu.Lock()
	defer runtimeMu.Unlock()
	return wazero.NewRuntimeWithConfig(ctx, cfg)
}

// checkABI checks the module imports only host functions stowhouse
// provides, with their signatures, and exports what ABI v1 requires.
func checkABI(mod wazero.CompiledModule) error {
	var problems []string
	for _, f := range mod.ImportedFunctions() {
		module, name, _ := f.Import()
		h, ok := hostFuncs[name]
		switch {
		case module != wasiModule || !ok:
			problems = append(problems, fmt.Sprintf("imports %s.%s, which stowhouse does not provide (plugins get no host capabilities)", module, name))
		case !slices.Equal(f.ParamTypes(), h.params) || !slices.Equal(f.ResultTypes(), h.results):
			problems = append(problems, fmt.Sprintf("imports %s.%s with the wrong signature", module, name))
		}
	}
	if len(mod.ImportedMemories()) > 0 {
		problems = append(problems, "imports a memory; a plugin must define and export its own")
	}
	exports := mod.ExportedFunctions()
	want := []struct {
		name            string
		params, results []api.ValueType
	}{
		{ABIExport, nil, nil},
		{"alloc", []api.ValueType{i32}, []api.ValueType{i32}},
		{"evaluate", []api.ValueType{i32, i32}, []api.ValueType{i64}},
	}
	for _, w := range want {
		f, ok := exports[w.name]
		switch {
		case !ok:
			problems = append(problems, "does not export function "+w.name)
		case !slices.Equal(f.ParamTypes(), w.params) || !slices.Equal(f.ResultTypes(), w.results):
			problems = append(problems, fmt.Sprintf("exports %s with the wrong signature (ABI v1: %s)", w.name, signature(w.params, w.results)))
		}
	}
	if _, ok := mod.ExportedMemories()["memory"]; !ok {
		problems = append(problems, "does not export its memory as \"memory\"")
	}
	if len(problems) > 0 {
		return fmt.Errorf("not a stowhouse ABI v1 plugin: %s", strings.Join(problems, "; "))
	}
	return nil
}

func signature(params, results []api.ValueType) string {
	names := func(ts []api.ValueType) string {
		s := make([]string, len(ts))
		for i, t := range ts {
			s[i] = api.ValueTypeName(t)
		}
		return strings.Join(s, ", ")
	}
	return fmt.Sprintf("(%s) -> (%s)", names(params), names(results))
}

// instance is one instantiated module.
type instance struct {
	mod   api.Module
	alloc api.Function
	eval  api.Function
	state *hostState
}

// instantiate creates an instance of the pool's module, running its
// _initialize, if any, within timeout.
func (p *pool) instantiate(ctx context.Context, timeout time.Duration) (*instance, error) {
	p.created.Add(1)
	st := newHostState()
	ictx, cancel := context.WithTimeout(withState(ctx, st), timeout)
	defer cancel()
	mod, err := p.c.rt.InstantiateModule(ictx, p.c.mod, wazero.NewModuleConfig().
		WithName("").
		WithStartFunctions("_initialize"))
	if err != nil {
		return nil, callError(ctx, ictx, "instantiate", err, timeout, st)
	}
	return &instance{mod: mod, alloc: mod.ExportedFunction("alloc"), eval: mod.ExportedFunction("evaluate"), state: st}, nil
}

// acquire returns an idle instance, or nil and the right to create one, or
// ctx's error when it ends first. It prefers an idle instance.
func (p *pool) acquire(ctx context.Context) (*instance, error) {
	select {
	case inst := <-p.idle:
		return inst, nil
	default:
	}
	select {
	case inst := <-p.idle:
		return inst, nil
	case <-p.tokens:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// release returns inst to the pool after a call that succeeded, or closes
// it (if any) and gives back its slot. A closed pool keeps no instance.
func (p *pool) release(inst *instance, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ok && !p.closed {
		p.idle <- inst
		return
	}
	if inst != nil {
		_ = inst.mod.Close(context.Background())
	}
	p.tokens <- struct{}{}
}

// Evaluate runs the plugin on in and parses its answer. Any failure of
// the plugin (a trap, an exit, the timeout, the memory limit, an output
// that is out of bounds, too long or malformed) is an error; when ctx
// itself ends, the error wraps ctx.Err(). Waiting for an instance counts
// against the timeout; initialising a new one does not. An unset
// attestation hint is sent as HintUnknown.
func (m *Module) Evaluate(ctx context.Context, in Input) (Output, error) {
	if in.Attestation.Hint == "" {
		in.Attestation.Hint = HintUnknown
	}
	doc, err := json.Marshal(in)
	if err != nil {
		return Output{}, fmt.Errorf("wasmpolicy: encode input: %w", err)
	}
	start := time.Now()
	wctx, cancel := context.WithTimeout(ctx, m.timeout)
	inst, err := m.p.acquire(wctx)
	cancel()
	switch {
	case err != nil && ctx.Err() != nil:
		return Output{}, fmt.Errorf("wasmpolicy: waiting for an instance: %w", ctx.Err())
	case err != nil:
		return Output{}, fmt.Errorf("%w of %s waiting for an instance (all %d busy)", ErrTimeout, m.timeout, cap(m.p.idle))
	}
	remaining := m.timeout - time.Since(start)
	// Whatever happens below, even a panic, the slot goes back: with the
	// instance after a call that succeeded or never started, else without.
	// The deferred call also keeps m reachable, and so its compiled module
	// open, until the instance is back.
	healthy := false
	defer func() { m.p.release(inst, healthy) }()
	if inst == nil {
		if inst, err = m.p.instantiate(ctx, m.initTimeout()); err != nil {
			m.logStderr(err)
			return Output{}, err
		}
	}
	if remaining <= 0 {
		// The wait used the whole timeout. The instance has not run, so
		// it goes back to the pool unharmed.
		healthy = true
		return Output{}, fmt.Errorf("%w of %s waiting for an instance", ErrTimeout, m.timeout)
	}
	out, err := m.call(ctx, inst, doc, in.Now, remaining)
	if err != nil {
		m.logStderr(err)
		return Output{}, err
	}
	healthy = true
	return out, nil
}

// logStderr logs what a failed plugin wrote to stderr, if anything.
func (m *Module) logStderr(err error) {
	var pe *pluginError
	if errors.As(err, &pe) && pe.stderr != "" {
		m.log.Warn("wasm policy plugin failed", "module", m.c.hash, "error", pe.msg, "stderr", pe.stderr)
	}
}

// call resets inst's host state for now, writes doc into inst, calls
// evaluate within timeout and parses the output.
func (m *Module) call(ctx context.Context, inst *instance, doc []byte, now time.Time, timeout time.Duration) (Output, error) {
	st := inst.state
	st.reset(now)
	cctx, cancel := context.WithTimeout(withState(ctx, st), timeout)
	defer cancel()
	res, err := inst.alloc.Call(cctx, uint64(len(doc)))
	if err != nil {
		return Output{}, callError(ctx, cctx, "alloc", err, m.timeout, st)
	}
	ptr := api.DecodeU32(res[0])
	mem := inst.mod.Memory()
	if !mem.Write(ptr, doc) {
		return Output{}, fmt.Errorf("wasmpolicy: plugin: alloc(%d) returned %#x, outside its %d-byte memory", len(doc), ptr, mem.Size())
	}
	res, err = inst.eval.Call(cctx, uint64(ptr), uint64(len(doc)))
	if err != nil {
		return Output{}, callError(ctx, cctx, "evaluate", err, m.timeout, st)
	}
	optr, olen := api.DecodeU32(res[0]>>32), api.DecodeU32(res[0])
	if olen > MaxOutputBytes {
		return Output{}, fmt.Errorf("wasmpolicy: plugin: %w: %d bytes, over the limit of %d", ErrMalformedOutput, olen, MaxOutputBytes)
	}
	view, ok := mem.Read(optr, olen)
	if !ok {
		return Output{}, fmt.Errorf("wasmpolicy: plugin: %w: %d bytes at %#x, outside its %d-byte memory", ErrMalformedOutput, olen, optr, mem.Size())
	}
	out, err := ParseOutput(view)
	if err != nil {
		return Output{}, fmt.Errorf("wasmpolicy: plugin: %w", err)
	}
	return out, nil
}

// ErrTimeout is wrapped by the error of a call that ran out of time.
var ErrTimeout = errors.New("wasmpolicy: plugin exceeded its timeout")

// pluginError is a plugin's failure. Its message is safe to show a client;
// stderr, what the plugin wrote there, is for the logs only.
type pluginError struct {
	msg    string
	stderr string
}

func (e *pluginError) Error() string { return e.msg }

// callError explains err, the failure of the call fn made with cctx (a
// child of ctx bounded by timeout). It wraps ctx.Err() when ctx ended,
// ErrTimeout when only the timeout did, and otherwise says how the plugin
// failed, keeping its stderr apart.
func callError(ctx, cctx context.Context, fn string, err error, timeout time.Duration, st *hostState) error {
	if ctx.Err() != nil {
		return fmt.Errorf("wasmpolicy: plugin %s: %w", fn, ctx.Err())
	}
	if errors.Is(cctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w of %s in %s", ErrTimeout, timeout, fn)
	}
	// The error's first line ("wasm error: unreachable"), without the
	// wasm stack trace that follows.
	msg, _, _ := strings.Cut(err.Error(), "\n")
	if exit, ok := errors.AsType[*sys.ExitError](err); ok {
		msg = fmt.Sprintf("exited with code %d", exit.ExitCode())
	}
	return &pluginError{
		msg:    fmt.Sprintf("wasmpolicy: plugin %s failed: %s", fn, msg),
		stderr: oneLine(string(st.stderr), stderrLimit),
	}
}

// oneLine returns s as valid UTF-8 on one line, its whitespace runs
// collapsed to one space, cut to at most n bytes with "..." appended.
func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(strings.ToValidUTF8(s, "?")), " ")
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
