//go:build wasip1

// Command pluginfs is a plugin that opens a file, so its module imports the
// WASI file system functions, which stowhouse does not provide: it is
// refused at load. It is apart from the other test plugin, and imports only
// os, because the whole module is compiled before it is refused.
package main

import "os"

//go:wasmexport read_file
func readFile() uint32 {
	b, _ := os.ReadFile("/etc/passwd")
	return uint32(len(b))
}

func main() {}
