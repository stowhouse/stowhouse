package wasmpolicy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/sys"

	"github.com/stowhouse/stowhouse/internal/testutil/wasmtest"
)

// hostModule instantiates a one-page module whose memory the host functions
// are called against directly.
func hostModule(t *testing.T) api.Module {
	t.Helper()
	ctx := context.Background()
	rt := newRuntime(ctx, wazero.NewRuntimeConfig())
	t.Cleanup(func() { _ = rt.Close(ctx) })
	m, err := rt.Instantiate(ctx, wasmtest.Module{MemMin: 1, Funcs: []wasmtest.Func{{Export: "f"}}}.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// call runs the host function name with params and returns its errno.
func call(m api.Module, st *hostState, name string, params ...uint64) uint64 {
	stack := make([]uint64, max(len(params), 1))
	copy(stack, params)
	hostFuncs[name].fn(context.Background(), m, st, stack)
	return stack[0]
}

const bad = 0xfffffff0 // an address outside the one-page memory

func TestHostSimpleFunctions(t *testing.T) {
	t.Parallel()
	m := hostModule(t)
	st := newHostState()
	mem := m.Memory()
	mem.WriteUint64Le(100, ^uint64(0))
	for _, name := range []string{"args_sizes_get", "environ_sizes_get"} {
		if e := call(m, st, name, 100, 104); e != errnoSuccess {
			t.Errorf("%s = %d", name, e)
		}
		if v, _ := mem.ReadUint64Le(100); v != 0 {
			t.Errorf("%s wrote %#x", name, v)
		}
		if e := call(m, st, name, bad, 104); e != errnoFault {
			t.Errorf("%s with a bad pointer = %d", name, e)
		}
	}
	for _, name := range []string{"args_get", "environ_get", "sched_yield"} {
		if e := call(m, st, name, 0, 0); e != errnoSuccess {
			t.Errorf("%s = %d", name, e)
		}
	}
	for _, name := range []string{"fd_read", "fd_close", "fd_fdstat_get", "fd_fdstat_set_flags", "fd_prestat_get", "fd_prestat_dir_name"} {
		if e := call(m, st, name, 3, 0, 0, 0); e != errnoBadf {
			t.Errorf("%s = %d, want EBADF", name, e)
		}
	}
}

func TestHostClockAndRandom(t *testing.T) {
	t.Parallel()
	m := hostModule(t)
	st := newHostState()
	mem := m.Memory()
	read := func(id uint64) uint64 {
		if e := call(m, st, "clock_time_get", id, 0, 200); e != errnoSuccess {
			t.Fatalf("clock_time_get = %d", e)
		}
		v, _ := mem.ReadUint64Le(200)
		return v
	}
	// The clocks stand still: the realtime clock reads the call's now, the
	// others a fixed value, however often they are read.
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	st.reset(now)
	if a, b, mono := read(0), read(0), read(1); a != uint64(now.UnixNano()) || b != a || mono != monoBase {
		t.Errorf("clock reads %d, %d, monotonic %d", a, b, mono)
	}
	st.advance(5)
	st.reset(now.Add(time.Hour))
	if a, mono := read(0), read(1); a != uint64(now.Add(time.Hour).UnixNano()) || mono != monoBase {
		t.Errorf("after reset: %d, monotonic %d", a, mono)
	}
	st.reset(time.Unix(-5, 0))
	if a := read(0); a != 0 {
		t.Errorf("a now before the epoch reads %d, want 0", a)
	}
	if e := call(m, st, "clock_time_get", 0, 0, bad); e != errnoFault {
		t.Errorf("clock_time_get with a bad pointer = %d", e)
	}

	// The same sequence for every fresh instance and after every reset:
	// deterministic, not random.
	random := func(st *hostState) []byte {
		if e := call(m, st, "random_get", 300, 16); e != errnoSuccess {
			t.Fatalf("random_get = %d", e)
		}
		b, _ := mem.Read(300, 16)
		return bytes.Clone(b)
	}
	a, b := random(newHostState()), random(newHostState())
	random(st)
	st.reset(now)
	c := random(st)
	if !bytes.Equal(a, b) || !bytes.Equal(a, c) || bytes.Equal(a, make([]byte, 16)) {
		t.Errorf("random_get gave %x, %x and after a reset %x", a, b, c)
	}
	if e := call(m, st, "random_get", bad, 16); e != errnoFault {
		t.Errorf("random_get with a bad pointer = %d", e)
	}
}

func TestHostPollOneoff(t *testing.T) {
	t.Parallel()
	m := hostModule(t)
	mem := m.Memory()
	const in, out, nev = 1000, 2000, 3000
	sub := func(i uint32, userdata uint64, tag byte, timeout uint64, flags uint16) {
		s := make([]byte, subSize)
		binary.LittleEndian.PutUint64(s, userdata)
		s[subTag] = tag
		binary.LittleEndian.PutUint64(s[subClockTime:], timeout)
		binary.LittleEndian.PutUint16(s[subClockFlags:], flags)
		mem.Write(in+i*subSize, s)
	}
	st := newHostState()
	st.reset(time.Unix(0, 0))
	sub(0, 7, tagClock, 5_000, 0)           // relative: +5µs
	sub(1, 8, 1, 0, 0)                      // fd_read: no descriptors
	sub(2, 9, tagClock, 1_000_000, abstime) // absolute: to 1ms
	if e := call(m, st, "poll_oneoff", in, out, 3, nev); e != errnoSuccess {
		t.Fatalf("poll_oneoff = %d", e)
	}
	if n, _ := mem.ReadUint32Le(nev); n != 3 {
		t.Errorf("nevents = %d", n)
	}
	ev, _ := mem.Read(out, 3*eventSize)
	for i, want := range []struct {
		userdata uint64
		errno    uint16
		typ      byte
	}{{7, 0, tagClock}, {8, errnoBadf, 1}, {9, 0, tagClock}} {
		e := ev[i*eventSize:]
		if binary.LittleEndian.Uint64(e) != want.userdata || binary.LittleEndian.Uint16(e[eventErrno:]) != want.errno || e[eventType] != want.typ {
			t.Errorf("event %d = %x", i, e[:eventSize])
		}
	}
	if st.realtime != 1_000_000 || st.mono != monoBase+1_000_000 {
		t.Errorf("clocks = %d, %d; want 1000000 and monoBase+1000000", st.realtime, st.mono)
	}

	for _, tc := range []struct {
		name               string
		in, out, n, events uint64
		want               uint64
	}{
		{"no subscriptions", in, out, 0, nev, errnoInval},
		{"too many", in, out, 1 << 30, nev, errnoFault},
		{"subscriptions outside memory", bad, out, 1, nev, errnoFault},
		{"events outside memory", in, bad, 1, nev, errnoFault},
		{"nevents outside memory", in, out, 1, bad, errnoFault},
	} {
		if e := call(m, newHostState(), "poll_oneoff", tc.in, tc.out, tc.n, tc.events); e != tc.want {
			t.Errorf("%s: poll_oneoff = %d, want %d", tc.name, e, tc.want)
		}
	}
}

func TestHostFdWrite(t *testing.T) {
	t.Parallel()
	m := hostModule(t)
	mem := m.Memory()
	text := strings.Repeat("x", stderrLimit-10) + "0123456789abcdef"
	mem.Write(5000, []byte(text))
	iov := func(at, ptr, n uint32) {
		mem.WriteUint32Le(at, ptr)
		mem.WriteUint32Le(at+4, n)
	}
	iov(100, 5000, stderrLimit-10)
	iov(108, 5000+stderrLimit-10, 16)
	st := newHostState()
	if e := call(m, st, "fd_write", 2, 100, 2, 200); e != errnoSuccess {
		t.Fatalf("fd_write = %d", e)
	}
	if n, _ := mem.ReadUint32Le(200); n != stderrLimit+6 {
		t.Errorf("nwritten = %d", n)
	}
	if string(st.stderr) != text[:stderrLimit] {
		t.Errorf("kept %d bytes of stderr, want the first %d", len(st.stderr), stderrLimit)
	}
	out := newHostState()
	if e := call(m, out, "fd_write", 1, 100, 2, 200); e != errnoSuccess || len(out.stderr) != 0 {
		t.Errorf("stdout: errno %d, kept %q", e, out.stderr)
	}

	iov(300, bad, 4)
	for _, tc := range []struct {
		name                 string
		fd, iovs, n, written uint64
		want                 uint64
	}{
		{"other descriptor", 3, 100, 1, 200, errnoBadf},
		{"too many vectors", 1, 100, maxIovecs + 1, 200, errnoInval},
		{"wrapping vector count", 1, 100, 1 << 29, 200, errnoInval},
		{"vectors outside memory", 1, bad, 1, 200, errnoFault},
		{"buffer outside memory", 1, 300, 1, 200, errnoFault},
		{"nwritten outside memory", 1, 100, 1, bad, errnoFault},
	} {
		if e := call(m, newHostState(), "fd_write", tc.fd, tc.iovs, tc.n, tc.written); e != tc.want {
			t.Errorf("%s: fd_write = %d, want %d", tc.name, e, tc.want)
		}
	}
}

func TestHostProcExit(t *testing.T) {
	t.Parallel()
	m := hostModule(t)
	defer func() {
		var exit *sys.ExitError
		err, _ := recover().(error)
		if !errors.As(err, &exit) || exit.ExitCode() != 4 {
			t.Errorf("recovered %v, want exit code 4", err)
		}
		if !m.IsClosed() {
			t.Error("module not closed")
		}
	}()
	call(m, newHostState(), "proc_exit", 4)
}

// TestHostWithoutState calls a host function from a module with a context
// that carries no instance state: the function still works, on a fresh
// state.
func TestHostWithoutState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	rt := newRuntime(ctx, wazero.NewRuntimeConfig())
	defer func() { _ = rt.Close(ctx) }()
	if err := instantiateHost(ctx, rt); err != nil {
		t.Fatal(err)
	}
	mod := wasmtest.Module{
		MemMin:  1,
		Imports: []wasmtest.Import{{Module: wasiModule, Name: "sched_yield", Results: []byte{wasmtest.I32}}},
		Funcs:   []wasmtest.Func{{Export: "y", Results: []byte{wasmtest.I32}, Body: []byte{wasmtest.OpCall, 0}}},
	}
	m, err := rt.Instantiate(ctx, mod.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	res, err := m.ExportedFunction("y").Call(ctx)
	if err != nil || res[0] != errnoSuccess {
		t.Errorf("sched_yield = %v, %v", res, err)
	}
}
