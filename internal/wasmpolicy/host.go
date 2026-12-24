package wasmpolicy

import (
	"context"
	"encoding/binary"
	"math"
	"math/rand/v2"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/sys"
)

// The host functions. A plugin gets no host capability: no file system,
// network, clock, randomness, arguments or environment. Toolchains that
// target WASI (Go's GOOS=wasip1 runtime among them) import a few WASI
// functions whatever the program does, so stowhouse provides exactly the
// ones below, under the module name wasi_snapshot_preview1, and refuses at
// load a module that imports anything else. Each is inert:
//
//   - args_sizes_get, environ_sizes_get: zero arguments, zero variables.
//     args_get, environ_get: write nothing.
//   - clock_time_get: fake clocks that stand still. At the start of each
//     call the realtime clock is set to the input's now and the other
//     clocks to a fixed value; only a poll_oneoff clock subscription (a
//     sleep) moves them, by its timeout. They tell nothing about real time
//     or about earlier calls.
//   - random_get: a deterministic stream (ChaCha8 with a fixed seed,
//     restarted at the start of each call). It is not random and must not
//     be used as if it were.
//   - poll_oneoff: answers every clock subscription at once, advancing the
//     fake clocks, and every file descriptor subscription with EBADF.
//   - fd_write: to descriptors 1 and 2 accepted and discarded, except that
//     the first stderrLimit bytes written to 2 during one call are kept and
//     logged if that call fails (a Go panic's message); they never reach a
//     client. At most maxIovecs vectors per call (EINVAL beyond). Any other
//     descriptor: EBADF.
//   - fd_read, fd_close, fd_fdstat_get, fd_fdstat_set_flags,
//     fd_prestat_get, fd_prestat_dir_name: EBADF (there are no
//     descriptors, so no preopened directories).
//   - sched_yield: returns at once.
//   - proc_exit: ends the instance with the exit code, which fails the
//     call; the instance is discarded.
const wasiModule = "wasi_snapshot_preview1"

// stderrLimit bounds what one call keeps of the plugin's stderr.
const stderrLimit = 512

// maxIovecs bounds the vectors of one fd_write, so their size cannot wrap.
const maxIovecs = 1024

// WASI errno values.
const (
	errnoSuccess = 0
	errnoBadf    = 8
	errnoFault   = 21
	errnoInval   = 28
)

const (
	i32 = api.ValueTypeI32
	i64 = api.ValueTypeI64
)

// hostFunc is one host function: its WASI signature and implementation.
type hostFunc struct {
	params, results []api.ValueType
	fn              func(ctx context.Context, m api.Module, st *hostState, stack []uint64)
}

// hostFuncs are the functions a plugin may import from wasiModule.
var hostFuncs = map[string]hostFunc{
	"args_sizes_get":      {[]api.ValueType{i32, i32}, []api.ValueType{i32}, zeroSizes},
	"environ_sizes_get":   {[]api.ValueType{i32, i32}, []api.ValueType{i32}, zeroSizes},
	"args_get":            {[]api.ValueType{i32, i32}, []api.ValueType{i32}, success},
	"environ_get":         {[]api.ValueType{i32, i32}, []api.ValueType{i32}, success},
	"clock_time_get":      {[]api.ValueType{i32, i64, i32}, []api.ValueType{i32}, clockTimeGet},
	"random_get":          {[]api.ValueType{i32, i32}, []api.ValueType{i32}, randomGet},
	"poll_oneoff":         {[]api.ValueType{i32, i32, i32, i32}, []api.ValueType{i32}, pollOneoff},
	"fd_write":            {[]api.ValueType{i32, i32, i32, i32}, []api.ValueType{i32}, fdWrite},
	"fd_read":             {[]api.ValueType{i32, i32, i32, i32}, []api.ValueType{i32}, badf},
	"fd_close":            {[]api.ValueType{i32}, []api.ValueType{i32}, badf},
	"fd_fdstat_get":       {[]api.ValueType{i32, i32}, []api.ValueType{i32}, badf},
	"fd_fdstat_set_flags": {[]api.ValueType{i32, i32}, []api.ValueType{i32}, badf},
	"fd_prestat_get":      {[]api.ValueType{i32, i32}, []api.ValueType{i32}, badf},
	"fd_prestat_dir_name": {[]api.ValueType{i32, i32, i32}, []api.ValueType{i32}, badf},
	"sched_yield":         {nil, []api.ValueType{i32}, success},
	"proc_exit":           {[]api.ValueType{i32}, nil, procExit},
}

// hostState is one instance's host-side state. Every call into the
// instance carries it in its context (withState), so the shared host
// functions find the state of the instance that called them.
type hostState struct {
	// realtime and mono are the fake clocks, in nanoseconds: the realtime
	// clock and every other clock id.
	realtime, mono uint64
	rng            *rand.ChaCha8
	stderr         []byte
}

// rngSeed is random_get's fixed seed; monoBase is where the monotonic
// clock stands at the start of every call.
var rngSeed = [32]byte{'s', 't', 'o', 'w', 'h', 'o', 'u', 's', 'e'}

const monoBase = 1 << 40

func newHostState() *hostState {
	return &hostState{mono: monoBase, rng: rand.NewChaCha8(rngSeed)}
}

// reset puts everything the host provides back to where it stands at the
// start of a call judged at now, so nothing it returns depends on earlier
// calls.
func (st *hostState) reset(now time.Time) {
	st.realtime = uint64(max(now.UnixNano(), 0))
	st.mono = monoBase
	st.rng = rand.NewChaCha8(rngSeed)
	st.stderr = st.stderr[:0]
}

// clock returns the fake clock id reads.
func (st *hostState) clock(id uint32) uint64 {
	if id == clockRealtime {
		return st.realtime
	}
	return st.mono
}

// advance moves both fake clocks forward by d.
func (st *hostState) advance(d uint64) {
	st.realtime += d
	st.mono += d
}

type stateKey struct{}

func withState(ctx context.Context, st *hostState) context.Context {
	return context.WithValue(ctx, stateKey{}, st)
}

// instantiateHost adds the host functions to rt.
func instantiateHost(ctx context.Context, rt wazero.Runtime) error {
	b := rt.NewHostModuleBuilder(wasiModule)
	for name, f := range hostFuncs {
		fn := f.fn
		b.NewFunctionBuilder().WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, m api.Module, stack []uint64) {
			st, _ := ctx.Value(stateKey{}).(*hostState)
			if st == nil {
				// Not reached: every call into an instance carries its
				// state. A fresh one keeps the function inert regardless.
				st = newHostState()
			}
			fn(ctx, m, st, stack)
		}), f.params, f.results).Export(name)
	}
	_, err := b.Instantiate(ctx)
	return err
}

func success(_ context.Context, _ api.Module, _ *hostState, stack []uint64) {
	stack[0] = errnoSuccess
}

func badf(_ context.Context, _ api.Module, _ *hostState, stack []uint64) {
	stack[0] = errnoBadf
}

// zeroSizes writes a count and a buffer size of zero.
func zeroSizes(_ context.Context, m api.Module, _ *hostState, stack []uint64) {
	mem := m.Memory()
	if !mem.WriteUint32Le(api.DecodeU32(stack[0]), 0) || !mem.WriteUint32Le(api.DecodeU32(stack[1]), 0) {
		stack[0] = errnoFault
		return
	}
	stack[0] = errnoSuccess
}

func clockTimeGet(_ context.Context, m api.Module, st *hostState, stack []uint64) {
	if !m.Memory().WriteUint64Le(api.DecodeU32(stack[2]), st.clock(api.DecodeU32(stack[0]))) {
		stack[0] = errnoFault
		return
	}
	stack[0] = errnoSuccess
}

func randomGet(_ context.Context, m api.Module, st *hostState, stack []uint64) {
	buf, ok := m.Memory().Read(api.DecodeU32(stack[0]), api.DecodeU32(stack[1]))
	if !ok {
		stack[0] = errnoFault
		return
	}
	_, _ = st.rng.Read(buf)
	stack[0] = errnoSuccess
}

// Layout of a WASI subscription (48 bytes) and event (32 bytes).
const (
	subSize       = 48
	eventSize     = 32
	subTag        = 8
	subClockID    = 16
	subClockTime  = 24
	subClockFlags = 40
	eventErrno    = 8
	eventType     = 10
	tagClock      = 0
	abstime       = 1
	clockRealtime = 0
)

func pollOneoff(_ context.Context, m api.Module, st *hostState, stack []uint64) {
	in, out, n, neventsPtr := api.DecodeU32(stack[0]), api.DecodeU32(stack[1]), api.DecodeU32(stack[2]), api.DecodeU32(stack[3])
	if n == 0 {
		stack[0] = errnoInval
		return
	}
	if uint64(n)*subSize > 1<<32 {
		stack[0] = errnoFault
		return
	}
	mem := m.Memory()
	subs, ok1 := mem.Read(in, n*subSize)
	events, ok2 := mem.Read(out, n*eventSize)
	if !ok1 || !ok2 {
		stack[0] = errnoFault
		return
	}
	for i := range n {
		s := subs[i*subSize : (i+1)*subSize]
		e := events[i*eventSize : (i+1)*eventSize]
		clear(e)
		copy(e[:8], s[:8]) // userdata
		e[eventType] = s[subTag]
		if s[subTag] != tagClock {
			binary.LittleEndian.PutUint16(e[eventErrno:], errnoBadf)
			continue
		}
		t := binary.LittleEndian.Uint64(s[subClockTime:])
		if binary.LittleEndian.Uint16(s[subClockFlags:])&abstime != 0 {
			cur := st.clock(binary.LittleEndian.Uint32(s[subClockID:]))
			t = max(t, cur) - cur
		}
		st.advance(t)
	}
	if !mem.WriteUint32Le(neventsPtr, n) {
		stack[0] = errnoFault
		return
	}
	stack[0] = errnoSuccess
}

func fdWrite(_ context.Context, m api.Module, st *hostState, stack []uint64) {
	fd, iovs, n, nwrittenPtr := api.DecodeU32(stack[0]), api.DecodeU32(stack[1]), api.DecodeU32(stack[2]), api.DecodeU32(stack[3])
	if fd != 1 && fd != 2 {
		stack[0] = errnoBadf
		return
	}
	if n > maxIovecs {
		stack[0] = errnoInval
		return
	}
	mem := m.Memory()
	vecs, ok := mem.Read(iovs, n*8)
	if !ok {
		stack[0] = errnoFault
		return
	}
	var total uint32
	for i := range n {
		ptr := binary.LittleEndian.Uint32(vecs[i*8:])
		l := binary.LittleEndian.Uint32(vecs[i*8+4:])
		buf, ok := mem.Read(ptr, l)
		if !ok {
			stack[0] = errnoFault
			return
		}
		if l > math.MaxUint32-total {
			break // a partial write: the count must fit in 32 bits
		}
		if fd == 2 && len(st.stderr) < stderrLimit {
			st.stderr = append(st.stderr, buf[:min(len(buf), stderrLimit-len(st.stderr))]...)
		}
		total += l
	}
	if !mem.WriteUint32Le(nwrittenPtr, total) {
		stack[0] = errnoFault
		return
	}
	stack[0] = errnoSuccess
}

func procExit(ctx context.Context, m api.Module, _ *hostState, stack []uint64) {
	code := api.DecodeU32(stack[0])
	_ = m.CloseWithExitCode(ctx, code)
	panic(sys.NewExitError(code))
}
