package testutil

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/meta"
)

// licenceKey is the key of a declaration, which marshals to the same JSON
// exactly when it is the same.
func licenceKey(d meta.Declaration) string {
	if d.Licences == nil && d.Metadata == nil {
		return ""
	}
	b, _ := json.Marshal(d)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

var licenceClassifier = regexp.MustCompile(`^\s*License ::`)

// licenceMetadata is the members of a hosted version's metadata that its
// format reads licences from.
func licenceMetadata(ecosystem string, metadata []byte) meta.Declaration {
	var md map[string]any
	_ = json.Unmarshal(metadata, &md)
	out := map[string]any{}
	keep := func(names ...string) {
		for _, n := range names {
			if v, ok := md[n]; ok && v != nil {
				out[n] = v
			}
		}
	}
	switch ecosystem {
	case "npm":
		keep("license", "licenses")
	case "pypi":
		keep("license_expression")
		of, _ := md["classifiers"].([]any)
		cs := []any{}
		for _, c := range of {
			if s, ok := c.(string); ok && licenceClassifier.MatchString(s) {
				cs = append(cs, s)
			}
		}
		out["classifiers"] = cs
	case "cargo", "conan":
		keep("licences")
	case "rpm", "conda", "apk":
		keep("license")
	case "rubygems":
		keep("licenses")
	case "nuget":
		keep("licenseExpression")
		if u, _ := md["licenseUrl"].(string); strings.Contains(strings.ToLower(u), "//licenses.nuget.org/") {
			keep("licenseUrl")
		}
	case "helm":
		a, _ := md["annotations"].(map[string]any)
		in := map[string]any{}
		if v, ok := a["artifacthub.io/license"]; ok {
			in["artifacthub.io/license"] = v
		}
		out["annotations"] = in
	}
	b, _ := json.Marshal(out)
	if len(b) > 16<<10 {
		return meta.Declaration{Oversized: true}
	}
	return meta.Declaration{Metadata: b}
}

// packageFile reports whether a proxy's cached file is a package's, not
// metadata beside one.
func packageFile(ecosystem, name string) bool {
	switch ecosystem {
	case "pypi":
		return !strings.HasSuffix(name, ".metadata")
	case "rpm":
		return strings.Contains(name, ".rpm#")
	case "helm":
		return strings.HasSuffix(name, ".tgz")
	case "conan":
		return name == "files/conanfile.py"
	}
	return true
}

func compareVersions(a, b meta.LicensedVersion) int {
	return cmp.Or(strings.Compare(a.Repo, b.Repo), strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version))
}

// licensedVersions returns every version of repos that can declare a
// licence, in the listing's order.
func (s *Store) licensedVersions(repos []meta.SBOMRepo) []meta.LicensedVersion {
	out := []meta.LicensedVersion{}
	for _, r := range repos {
		if r.Name == "" || !slices.Contains(meta.LicenceEcosystems, r.Ecosystem) {
			continue
		}
		switch r.Content {
		case meta.SBOMContentHosted:
			s.hosted.mu.Lock()
			for _, v := range s.hosted.versions {
				if v.Repo == r.Name {
					out = append(out, meta.LicensedVersion{Repo: r.Name, Ecosystem: r.Ecosystem, Name: v.Name, Version: v.Version,
						Declaration: licenceMetadata(r.Ecosystem, v.Metadata)})
				}
			}
			s.hosted.mu.Unlock()
		case meta.SBOMContentCached:
			type version struct{ name, version string }
			of, files := map[version][]string{}, map[version]bool{}
			s.MemStore.mu.Lock()
			for _, a := range s.arts {
				if a.Repo != r.Name || a.Coordinates.Ecosystem != r.Ecosystem {
					continue
				}
				v := version{a.Coordinates.Name, a.Coordinates.Version}
				files[v] = files[v] || packageFile(r.Ecosystem, a.Filename)
				if a.Licences != nil && (of[v] == nil || slices.Compare(a.Licences, of[v]) > 0) {
					of[v] = a.Licences
				}
			}
			s.MemStore.mu.Unlock()
			for v, ok := range files {
				if ok {
					out = append(out, meta.LicensedVersion{Repo: r.Name, Ecosystem: r.Ecosystem, Name: v.name, Version: v.version,
						Declaration: meta.Declaration{Licences: slices.Clone(of[v])}})
				}
			}
		}
	}
	slices.SortFunc(out, compareVersions)
	return out
}

// licensedComponents returns every component of the SBOMs repos hold, in
// the listing's order.
func (s *Store) licensedComponents(repos []meta.SBOMRepo) []meta.RepositoryComponent {
	out := []meta.RepositoryComponent{}
	for _, h := range s.heldSBOMs(repos) {
		s.sboms.mu.Lock()
		cs := cloneComponents(s.sboms.components[h.sbom.ID])
		s.sboms.mu.Unlock()
		seen := map[string]bool{}
		for i, c := range cs {
			k := strings.Join(append([]string{c.Name, c.Version, c.PURL}, c.Licences...), "\x00")
			if !seen[k] {
				seen[k] = true
				out = append(out, meta.RepositoryComponent{RepositorySBOM: meta.RepositorySBOM{SBOM: h.sbom, Repo: h.repo, Path: h.path}, Ordinal: i, Component: c})
			}
		}
	}
	slices.SortFunc(out, compareComponents)
	return out
}

func compareComponents(a, b meta.RepositoryComponent) int {
	return cmp.Or(cmp.Compare(b.ID, a.ID), cmp.Compare(a.Ordinal, b.Ordinal), strings.Compare(a.Repo, b.Repo))
}

// componentDeclaration is what c declares; none is empty, not unrecorded.
func componentDeclaration(c meta.RepositoryComponent) meta.Declaration {
	return meta.Declaration{Licences: append([]string{}, c.Component.Licences...)}
}

// ListLicenceGroups implements meta.LicenceReport.
func (s *Store) ListLicenceGroups(_ context.Context, repos []meta.SBOMRepo) ([]meta.LicenceGroup, error) {
	type key struct {
		meta.LicenceKey
		sbom bool
	}
	groups := map[key]*meta.LicenceGroup{}
	add := func(repo, ecosystem string, sbom bool, d meta.Declaration) {
		k := key{meta.LicenceKey{Repo: repo, Key: licenceKey(d)}, sbom}
		if d.Oversized {
			k.Key = "oversized"
		}
		if groups[k] == nil {
			groups[k] = &meta.LicenceGroup{LicenceKey: k.LicenceKey, Ecosystem: ecosystem, SBOM: sbom, Declaration: d}
		}
		groups[k].Count++
	}
	for _, v := range s.licensedVersions(repos) {
		add(v.Repo, v.Ecosystem, false, v.Declaration)
	}
	for _, c := range s.licensedComponents(repos) {
		add(c.Repo, c.Coordinates.Ecosystem, true, componentDeclaration(c))
	}
	if len(groups) > meta.MaxLicenceGroups {
		return nil, meta.ErrTooManyLicences
	}
	out := make([]meta.LicenceGroup, 0, len(groups))
	for _, g := range groups {
		out = append(out, *g)
	}
	return out, nil
}

// ListLicensedVersions implements meta.LicenceReport.
func (s *Store) ListLicensedVersions(_ context.Context, f meta.LicensedVersionFilter) ([]meta.LicensedVersion, error) {
	if a := f.After; a != nil && !storableAll(a.Repo, a.Name, a.Version) {
		return nil, meta.ErrInvalid
	}
	out := s.licensedVersions(f.Repos)
	out = slices.DeleteFunc(out, func(v meta.LicensedVersion) bool {
		if f.Name != "" && v.Name != f.Name || f.Version != "" && v.Version != f.Version {
			return true
		}
		if a := f.After; a != nil && compareVersions(v, meta.LicensedVersion{Repo: a.Repo, Name: a.Name, Version: a.Version}) <= 0 {
			return true
		}
		k := meta.LicenceKey{Repo: v.Repo, Key: licenceKey(v.Declaration)}
		if v.Oversized {
			k.Key = "oversized"
		}
		return f.Keys != nil && !slices.Contains(f.Keys, k)
	})
	return out[:min(len(out), cmp.Or(max(f.Limit, 0), meta.DefaultLicenceRowLimit))], nil
}

// ListLicensedComponents implements meta.LicenceReport.
func (s *Store) ListLicensedComponents(_ context.Context, f meta.LicensedComponentFilter) ([]meta.RepositoryComponent, error) {
	if a := f.After; a != nil && !storableAll(a.Repo) {
		return nil, meta.ErrInvalid
	}
	out := s.licensedComponents(f.Repos)
	out = slices.DeleteFunc(out, func(c meta.RepositoryComponent) bool {
		if f.Name != "" && c.Coordinates.Name != f.Name || f.Version != "" && c.Coordinates.Version != f.Version {
			return true
		}
		if a := f.After; a != nil {
			at := meta.RepositoryComponent{RepositorySBOM: meta.RepositorySBOM{SBOM: meta.SBOM{ID: a.SBOMID}, Repo: a.Repo}, Ordinal: a.Ordinal}
			if compareComponents(c, at) <= 0 {
				return true
			}
		}
		key := licenceKey(componentDeclaration(c))
		return f.Keys != nil && !slices.ContainsFunc(f.Keys, func(k meta.LicenceKey) bool { return k.Key == key })
	})
	return out[:min(len(out), cmp.Or(max(f.Limit, 0), meta.DefaultLicenceRowLimit))], nil
}

// RecordedLicences is what a repository's cached artifacts declare, by
// name@version and filename. Those whose licences are not recorded are nil.
func (s *MemStore) RecordedLicences(repo string) map[string][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][]string{}
	for _, a := range s.arts {
		if a.Repo == repo {
			out[a.Coordinates.Name+"@"+a.Coordinates.Version+" "+a.Filename] = a.Licences
		}
	}
	return out
}
