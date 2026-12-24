// Package wasmtest writes minimal WebAssembly binaries for tests: modules
// the Go toolchain would not produce, such as missing or mistyped exports,
// foreign imports, bad output pointers or a memory over a limit. Only what
// the stowhouse tests need is here.
package wasmtest

import (
	"bytes"
	"encoding/binary"
)

// Value types.
const (
	I32 = 0x7f
	I64 = 0x7e
)

// Instructions.
const (
	OpUnreachable = 0x00
	OpLoop        = 0x03
	OpBr          = 0x0c
	OpEnd         = 0x0b
	OpCall        = 0x10
	opI32Const    = 0x41
	opI64Const    = 0x42
	blockEmpty    = 0x40
)

// Func is a function defined by the module.
type Func struct {
	Params, Results []byte
	// Body is the instructions, without locals or the final end.
	Body []byte
	// Export is the name the function is exported as, or "" for none.
	Export string
}

// Import is an imported function.
type Import struct {
	Module, Name    string
	Params, Results []byte
}

// Module describes a module. Imported functions come first in the function
// index space, then Funcs.
type Module struct {
	Imports []Import
	Funcs   []Func
	// MemMin is the memory's minimum in pages. NoMemory leaves the memory
	// out; MemName exports it under a name other than "memory".
	MemMin   uint32
	NoMemory bool
	MemName  string
	// ImportMemory adds an imported memory, env.memory.
	ImportMemory bool
	// Data is copied into memory at DataAt.
	Data   []byte
	DataAt int32
}

func uleb(v uint64) []byte {
	var b []byte
	for {
		c := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			c |= 0x80
		}
		b = append(b, c)
		if v == 0 {
			return b
		}
	}
}

func sleb(v int64) []byte {
	var b []byte
	for {
		c := byte(v & 0x7f)
		v >>= 7
		done := (v == 0 && c&0x40 == 0) || (v == -1 && c&0x40 != 0)
		if !done {
			c |= 0x80
		}
		b = append(b, c)
		if done {
			return b
		}
	}
}

func name(s string) []byte { return append(uleb(uint64(len(s))), s...) }

func vec(items ...[]byte) []byte {
	b := uleb(uint64(len(items)))
	for _, it := range items {
		b = append(b, it...)
	}
	return b
}

func section(id byte, body []byte) []byte {
	return append(append([]byte{id}, uleb(uint64(len(body)))...), body...)
}

func funcType(params, results []byte) []byte {
	return append(append([]byte{0x60}, vec(bytesOf(params)...)...), vec(bytesOf(results)...)...)
}

func bytesOf(b []byte) [][]byte {
	out := make([][]byte, len(b))
	for i := range b {
		out[i] = b[i : i+1]
	}
	return out
}

// I32Const and I64Const are constant instructions.
func I32Const(v int32) []byte { return append([]byte{opI32Const}, sleb(int64(v))...) }

// I64Const is an i64.const instruction.
func I64Const(v int64) []byte { return append([]byte{opI64Const}, sleb(v)...) }

// Packed is an ABI v1 evaluate body returning ptr and n packed into an i64.
func Packed(ptr, n uint32) []byte { return I64Const(int64(ptr)<<32 | int64(n)) }

// InfiniteLoop is a body that never returns.
func InfiniteLoop() []byte { return []byte{OpLoop, blockEmpty, OpBr, 0, OpEnd, OpUnreachable} }

// Bytes encodes the module.
func (m Module) Bytes() []byte {
	var types, imports, funcs, exports, codes [][]byte
	for i, im := range m.Imports {
		types = append(types, funcType(im.Params, im.Results))
		imports = append(imports, append(append(name(im.Module), name(im.Name)...), append([]byte{0}, uleb(uint64(i))...)...))
	}
	if m.ImportMemory {
		imports = append(imports, append(append(name("env"), name("memory")...), 2, 0, 1))
	}
	for i, f := range m.Funcs {
		ti := len(types)
		types = append(types, funcType(f.Params, f.Results))
		funcs = append(funcs, uleb(uint64(ti)))
		if f.Export != "" {
			exports = append(exports, append(name(f.Export), append([]byte{0}, uleb(uint64(len(m.Imports)+i))...)...))
		}
		body := append(append([]byte{0}, f.Body...), OpEnd) // no locals
		codes = append(codes, append(uleb(uint64(len(body))), body...))
	}
	var w bytes.Buffer
	w.WriteString("\x00asm")
	_ = binary.Write(&w, binary.LittleEndian, uint32(1))
	w.Write(section(1, vec(types...)))
	if len(imports) > 0 {
		w.Write(section(2, vec(imports...)))
	}
	w.Write(section(3, vec(funcs...)))
	if !m.NoMemory {
		w.Write(section(5, vec(append([]byte{0}, uleb(uint64(m.MemMin))...))))
		mn := m.MemName
		if mn == "" {
			mn = "memory"
		}
		exports = append(exports, append(name(mn), 2, 0))
	}
	w.Write(section(7, vec(exports...)))
	w.Write(section(10, vec(codes...)))
	if len(m.Data) > 0 {
		seg := append([]byte{0}, I32Const(m.DataAt)...)
		seg = append(seg, OpEnd)
		seg = append(seg, uleb(uint64(len(m.Data)))...)
		seg = append(seg, m.Data...)
		w.Write(section(11, vec(seg)))
	}
	return w.Bytes()
}

// ABIModule is a valid stowhouse ABI v1 plugin: its evaluate has body eval,
// its one-page memory holds data at 1024, and alloc returns 8192.
func ABIModule(eval []byte, data string) Module {
	return Module{
		MemMin: 1,
		Data:   []byte(data),
		DataAt: 1024,
		Funcs: []Func{
			{Export: "stowhouse_abi_v1"},
			{Export: "alloc", Params: []byte{I32}, Results: []byte{I32}, Body: I32Const(8192)},
			{Export: "evaluate", Params: []byte{I32, I32}, Results: []byte{I64}, Body: eval},
		},
	}
}

// Output is an ABI v1 plugin that answers every evaluation with output.
func Output(output string) Module {
	return ABIModule(Packed(1024, uint32(len(output))), output) //nolint:gosec // Test outputs are short.
}
