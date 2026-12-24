package rpm

// PathGuess is the path a hosted repository keeps the package named file
// under if the name says what its header does (ADR 0074): where to look for
// one stored before, without reading it.
func PathGuess(file string) (string, bool) {
	name, _, _, _, ok := parseRPMFileName(file)
	if !ok {
		return "", false
	}
	return packagePath(name, file), true
}
