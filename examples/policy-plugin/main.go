//go:build wasip1

package main

// This file is the ABI v1 glue between stowhouse and the policy in
// policy.go. Copy it unchanged into a plugin of your own.
//
// Build with the standard Go toolchain (no TinyGo needed):
//
//	GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o policy.wasm .
//
// -buildmode=c-shared makes a WASI reactor: the Go runtime starts once, in
// _initialize, when stowhouse creates an instance, and evaluate is then
// called once per version judged, on a pooled instance that may serve many
// evaluations in turn (never two at once).

import "unsafe"

// in holds the input buffer between alloc and evaluate; out holds the
// output until the next call, as ABI v1 requires. Both live in globals so
// that the garbage collector does not free them while stowhouse reads or
// writes them.
var in, out []byte

// abiV1 declares that this module speaks stowhouse's ABI v1.
//
//go:wasmexport stowhouse_abi_v1
func abiV1() {}

// alloc returns a buffer of n bytes for stowhouse to write the input to.
//
//go:wasmexport alloc
func alloc(n uint32) uint32 {
	in = make([]byte, n)
	if n == 0 {
		return 0
	}
	return uint32(uintptr(unsafe.Pointer(&in[0])))
}

// evaluate judges the input stowhouse wrote to the buffer alloc returned
// and returns the output's address and length packed into one uint64.
//
//go:wasmexport evaluate
func evaluate(_, n uint32) uint64 {
	out = decide(in[:n])
	if len(out) == 0 {
		return 0
	}
	return uint64(uintptr(unsafe.Pointer(&out[0])))<<32 | uint64(len(out))
}
