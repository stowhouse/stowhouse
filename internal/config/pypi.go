package config

// PyPISettings configures a pypi proxy repository (ADR 0104).
type PyPISettings struct {
	// ProjectList serves the upstream's list of all projects at /simple/,
	// without the names the repository does not serve. Off, the default,
	// /simple/ is a 404 that says so: no installer asks for it, and PyPI's
	// is close to 50 MB, fetched again whenever upstream.metadata_ttl has
	// passed.
	ProjectList bool `yaml:"project_list,omitempty"`
}

// pypiSettings validates the pypi block of r at path.
func (v *validator) pypiSettings(path string, r *Repository) {
	switch {
	case r.PyPI == nil:
	case r.Format != FormatPyPI:
		v.add(path+".pypi", "set only when format is %s", FormatPyPI)
	case r.Type != TypeProxy:
		v.add(path+".pypi", "set only when type is %s: a hosted repository and a group always list their projects at /simple/", TypeProxy)
	}
}
