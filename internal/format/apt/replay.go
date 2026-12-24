package apt

import "github.com/stowhouse/stowhouse/internal/config"

// PathGuess is the pool path a hosted repository with the settings target
// keeps the .deb named file under if the name says what its control file
// does (ADR 0074): where to look for one stored before, without reading it.
func PathGuess(file string, target config.Repository) (string, bool) {
	pkg, ver, arch, ok := parseDebFileName(file)
	if !ok {
		return "", false
	}
	component := config.DefaultAptComponent
	if target.Apt != nil && target.Apt.Component != "" {
		component = target.Apt.Component
	}
	return poolPath(component, pkg, ver, arch), true
}
