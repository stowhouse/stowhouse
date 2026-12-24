//go:build !linux && !darwin

package main

// renameNoReplace is replaced by tests. This platform has no atomic
// rename that refuses an existing destination.
var renameNoReplace = func(_, _ string) error { return errNoReplaceUnsupported }
