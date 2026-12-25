//go:build !unix

package scan

import "os/exec"

// ownGroup leaves cmd as os/exec makes it: its cancellation kills the
// scanner's own process and not what it started. This platform has no
// process groups as Unix has them, and the server, which is what runs
// scanners, is not supported on it (ADR 0155); the package only has to
// compile for the client commands of the same binary.
func ownGroup(*exec.Cmd) {}
