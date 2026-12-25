package config

import (
	"fmt"
	"path/filepath"
	"slices"
	"time"
)

// Inspect configures content inspection (ADR 0140): stowhouse opening the
// archives and container images it stores to list the packages inside as
// an SBOM of its own, and to look for secrets. The block is read from the
// file only and applied on restart.
type Inspect struct {
	// Enabled runs the inspection loop. Off by default. YAML key enabled.
	Enabled bool `yaml:"enabled"`
	// Repositories names the repositories whose content is inspected:
	// hosted repositories and oci proxies. Empty, the default, is every
	// one of them. A name that no repository has is refused when the
	// repositories are all in this file; a repository made later through
	// the admin API is inspected once it has that name. YAML key
	// repositories.
	Repositories []string `yaml:"repositories"`
	// Secrets also looks for secrets in what is unpacked. YAML key
	// secrets. Default true.
	Secrets bool `yaml:"secrets"`
	// PollInterval is how often the loop looks for content that has not
	// been inspected; at least 1s. YAML key poll_interval. Default 1m.
	PollInterval Duration `yaml:"poll_interval"`
	// Concurrency is how many artifacts are inspected at once; 1 to 16.
	// YAML key concurrency. Default 1.
	Concurrency int `yaml:"concurrency"`
	// Timeout bounds the inspection of one artifact; positive. YAML key
	// timeout. Default 15m.
	Timeout Duration `yaml:"timeout"`
	// MaxArtifactBytes is the largest artifact inspected, as stored: a
	// file, or the layers of an image together. A larger one is skipped.
	// From 1 MiB. YAML key max_artifact_bytes. Default 4 GiB.
	MaxArtifactBytes int64 `yaml:"max_artifact_bytes"`
	// MaxUnpackedBytes bounds what one artifact may decompress to,
	// nested archives counted again; an artifact that passes it is
	// skipped. From 1 MiB. YAML key max_unpacked_bytes. Default 8 GiB.
	MaxUnpackedBytes int64 `yaml:"max_unpacked_bytes"`
	// TempDir is where files that must be read out of order (jars,
	// binaries) are spooled when they are too large for memory; absolute,
	// or empty for the system temporary directory. YAML key temp_dir.
	TempDir string `yaml:"temp_dir"`
}

const (
	defaultInspectPollInterval = time.Minute
	defaultInspectTimeout      = 15 * time.Minute
	defaultInspectMaxArtifact  = 4 << 30
	defaultInspectMaxUnpacked  = 8 << 30

	minInspectPollInterval = time.Second
	minInspectBytes        = 1 << 20
	maxInspectConcurrency  = 16
)

func defaultInspect() Inspect {
	return Inspect{
		Secrets:          true,
		PollInterval:     Duration(defaultInspectPollInterval),
		Concurrency:      1,
		Timeout:          Duration(defaultInspectTimeout),
		MaxArtifactBytes: defaultInspectMaxArtifact,
		MaxUnpackedBytes: defaultInspectMaxUnpacked,
	}
}

// Inspects reports whether content inspection covers repository r: it is
// enabled, r holds content that is inspected (a hosted repository, or an
// oci proxy), and Repositories is empty or names r.
func (i Inspect) Inspects(r Repository) bool {
	if !i.Enabled || r.Type == TypeGroup || r.Type != TypeHosted && r.Format != FormatOCI {
		return false
	}
	return len(i.Repositories) == 0 || slices.Contains(i.Repositories, r.Name)
}

func (v *validator) inspect(c *Config) {
	i := &c.Inspect
	if i.PollInterval.Std() < minInspectPollInterval {
		v.add("inspect.poll_interval", "must be at least %s, got %s", minInspectPollInterval, i.PollInterval)
	}
	if i.Concurrency < 1 || i.Concurrency > maxInspectConcurrency {
		v.add("inspect.concurrency", "must be from 1 to %d, got %d", maxInspectConcurrency, i.Concurrency)
	}
	if i.Timeout <= 0 {
		v.add("inspect.timeout", "must be positive")
	}
	if i.MaxArtifactBytes < minInspectBytes {
		v.add("inspect.max_artifact_bytes", "must be at least %d (1 MiB), got %d", minInspectBytes, i.MaxArtifactBytes)
	}
	if i.MaxUnpackedBytes < minInspectBytes {
		v.add("inspect.max_unpacked_bytes", "must be at least %d (1 MiB), got %d", minInspectBytes, i.MaxUnpackedBytes)
	}
	if i.TempDir != "" && !filepath.IsAbs(i.TempDir) {
		v.add("inspect.temp_dir", "%q must be an absolute path", i.TempDir)
	}
	for n, name := range i.Repositories {
		path := fmt.Sprintf("inspect.repositories[%d]", n)
		at := slices.IndexFunc(c.Repositories, func(r Repository) bool { return r.Name == name })
		switch {
		case slices.Index(i.Repositories, name) < n:
			v.add(path, "%q is listed twice", name)
		case at < 0 && !c.RuntimeRepositories.Enabled:
			v.add(path, "%q is not a repository", name)
		case at >= 0 && c.Repositories[at].Type == TypeGroup:
			v.add(path, "%q is a group, which holds no content of its own; name its members", name)
		case at >= 0 && c.Repositories[at].Type != TypeHosted && c.Repositories[at].Format != FormatOCI:
			v.add(path, "%q is a proxy of a format other than oci: what it caches is judged by its coordinates and is not inspected", name)
		}
	}
	// The osv scan driver reads the records the OSV sync keeps.
	for n, sc := range c.Scan.Scanners {
		if sc.Driver == ScanDriverOSV && c.Scan.Enabled && (!c.OSV.Enabled || !c.OSV.Vulnerabilities) {
			v.add(fmt.Sprintf("scan.scanners[%d].driver", n), "the %s driver needs osv.enabled and osv.vulnerabilities", ScanDriverOSV)
		}
	}
}
