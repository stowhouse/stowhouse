//go:build !linux

package scan

import (
	"errors"
	"fmt"
	"os"
	"runtime"
)

// landlockABI reports Landlock unavailable: it is Linux only.
func landlockABI() (int, error) {
	return 0, fmt.Errorf("%w on %s", errLandlockUnavailable, runtime.GOOS)
}

// sandboxExec fails: stowhouse runs the helper only on Linux (newSandbox).
func sandboxExec(sandboxPolicy, []string) error {
	return errors.New("the scanner sandbox is Linux only")
}

// selfExecutable is the stowhouse binary the helper is run from.
func selfExecutable() (string, error) { return os.Executable() }
