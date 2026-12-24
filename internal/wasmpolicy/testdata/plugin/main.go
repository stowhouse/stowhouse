//go:build wasip1

// Command plugin is the wasmpolicy tests' plugin. Its config's mode picks
// a behaviour, good or bad, so that one module exercises the ABI's error
// paths through a real Go runtime.
package main

import (
	crand "crypto/rand"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"time"
	"unsafe"
)

var in, out, hoard []byte

// calls counts evaluations on this instance: the state a stateless plugin
// must not let into its answers, which the tests use to see which
// instance served a call.
var calls int

//go:wasmexport stowhouse_abi_v1
func abiV1() {}

//go:wasmexport alloc
func alloc(n uint32) uint32 {
	in = make([]byte, n)
	if n == 0 {
		return 0
	}
	return uint32(uintptr(unsafe.Pointer(&in[0])))
}

//go:wasmexport evaluate
func evaluate(_, n uint32) uint64 {
	var doc struct {
		Stage       string `json:"stage"`
		Now         time.Time
		Coordinates struct{ Name string }
		Config      struct {
			Mode    string
			Verdict string
			MiB     int
			Spin    int
		}
	}
	if err := json.Unmarshal(in[:n], &doc); err != nil {
		panic(err)
	}
	calls++
	switch doc.Config.Mode {
	case "count":
		out = fmt.Appendf(nil, `{"verdict":"allow","reason":"call %d"}`, calls)
	case "hostvals":
		// What the host provides, read through the Go runtime: the clock
		// and the random stream.
		var b [8]byte
		_, _ = crand.Read(b[:])
		out = fmt.Appendf(nil, `{"verdict":"allow","reason":"now=%s rand=%x"}`, time.Now().UTC().Format(time.RFC3339Nano), b)
	case "spin":
		// Busy for a while, then answer: holds its instance.
		x := 0
		for i := range doc.Config.Spin {
			x ^= i
		}
		out = fmt.Appendf(nil, `{"verdict":"allow","reason":"spun %d"}`, x&1)
	case "echo":
		// The input as the plugin saw it, back in the reason.
		b, _ := json.Marshal(json.RawMessage(in[:n]))
		out, _ = json.Marshal(map[string]string{
			"verdict":     "allow",
			"reason":      strings.NewReplacer("\n", " ").Replace(string(b)),
			"valid_until": doc.Now.Add(time.Hour).Format(time.RFC3339Nano),
		})
	case "verdict":
		out = fmt.Appendf(nil, `{"verdict":%q,"reason":"%s says %s"}`, doc.Config.Verdict, doc.Coordinates.Name, doc.Config.Verdict)
	case "host":
		// What the host functions give: a fake clock that a sleep
		// advances at once, deterministic randomness, no arguments or
		// environment, discarded output.
		start := time.Now()
		time.Sleep(time.Hour)
		fmt.Println("to stdout")
		fmt.Fprintln(os.Stderr, "to stderr")
		out = fmt.Appendf(nil, `{"verdict":"allow","reason":"slept=%v rand=%d args=%d env=%d"}`,
			time.Since(start) >= time.Hour, rand.Uint64()%1000, len(os.Args), len(os.Environ()))
	case "panic":
		panic("plugin panicked on " + doc.Coordinates.Name)
	case "exit":
		os.Exit(3)
	case "loop":
		for i := 0; ; i++ {
			_ = i
		}
	case "hoard":
		// In one piece: growing to it copies all of it time and again.
		hoard = make([]byte, doc.Config.MiB<<20)
		out = []byte(`{"verdict":"allow"}`)
	case "badjson":
		out = []byte(`{"verdict":`)
	case "oversized":
		out = make([]byte, 64<<10+1)
	case "outside":
		return 0xfffffff0<<32 | 64
	default:
		out = []byte(`{"verdict":"deny","reason":"unknown mode"}`)
	}
	return uint64(uintptr(unsafe.Pointer(&out[0])))<<32 | uint64(len(out))
}

func main() {}
