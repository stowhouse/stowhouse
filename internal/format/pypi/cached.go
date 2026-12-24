package pypi

import (
	"encoding/json"
	"net/url"
	"strings"
)

// Promotion out of a proxy's cache (ADR 0035) builds a hosted release from
// the files of it the proxy has cached, which it finds on the project's
// page as a client reads it through the proxy.

// SimpleJSON is the media type of the JSON project page (PEP 691).
const SimpleJSON = mediaJSON

// CachedFile is one file of a release on a project page a proxy served.
type CachedFile struct {
	// Filename is the distribution's file name.
	Filename string
	// CoordVersion is the version policy judges the file by, and the
	// version of its artifact index entry: PEP 440 normalized.
	CoordVersion string
	// Proxy is the file's path below a proxy's mount (escaped, without a
	// leading slash); Stored its path in a hosted repository.
	Proxy, Stored string
	// RequiresPython is the file's requires-python, or "".
	RequiresPython string
}

// CachedProjectPath is the path of project's page below a proxy's mount.
func CachedProjectPath(project string) string { return "simple/" + url.PathEscape(project) + "/" }

// CachedFiles returns the files of release (the canonical version, a
// hosted release's key) of project (normalized) that page, the JSON
// project page a proxy served, lists and a hosted repository takes:
// wheels and .tar.gz or .zip source distributions whose name spells the
// project and a version of the release, as an upload's must.
func CachedFiles(page []byte, project, release string) ([]CachedFile, error) {
	var doc struct {
		Files []struct {
			Filename       string  `json:"filename"`
			RequiresPython *string `json:"requires-python"`
		} `json:"files"`
	}
	if err := json.Unmarshal(page, &doc); err != nil {
		return nil, err
	}
	var out []CachedFile
	for _, f := range doc.Files {
		c, ok := CachedFileOf(project, release, f.Filename)
		if !ok {
			continue
		}
		if f.RequiresPython != nil {
			c.RequiresPython = *f.RequiresPython
		}
		out = append(out, c)
	}
	return out, nil
}

// CachedFileOf returns the file named filename as a file of release of
// project, when a hosted repository takes it as one (see CachedFiles).
func CachedFileOf(project, release, filename string) (CachedFile, bool) {
	lower := strings.ToLower(filename)
	if len(filename) > maxFilenameBytes || !safeFilename(filename) ||
		!strings.HasSuffix(lower, ".whl") && !strings.HasSuffix(lower, ".tar.gz") && !strings.HasSuffix(lower, ".zip") {
		return CachedFile{}, false
	}
	ver, ok := uploadFileVersion(project, filename, release)
	if !ok {
		return CachedFile{}, false
	}
	return CachedFile{Filename: filename, CoordVersion: versionKey(ver),
		Proxy:  "files/" + url.PathEscape(project) + "/" + url.PathEscape(ver) + "/" + url.PathEscape(filename),
		Stored: storedPath(project, ver, filename)}, true
}

// CachedMetadata is the metadata a hosted release promoted out of a
// proxy's cache is stored with: the fields of an upload's (metadataFields)
// that the hosted handler reads, from what the proxy knows. licences are
// the declared licences the proxy's rules judged the release by; several
// are stored as one expression requiring them all, as a rule judges them.
func CachedMetadata(project, version, requiresPython string, licences []string) []byte {
	md := map[string]any{"name": project, "version": version}
	if requiresPython != "" {
		md["requires_python"] = requiresPython
	}
	switch len(licences) {
	case 0:
	case 1:
		md["license_expression"] = licences[0]
	default:
		md["license_expression"] = "(" + strings.Join(licences, ") AND (") + ")"
	}
	b, _ := json.Marshal(md)
	return b
}

// ListedVersion is a release a project page lists.
type ListedVersion struct {
	// Version is as coordinates carry it: PEP 440 normalized.
	Version string
	// Yanked is whether every file of the release is (PEP 592).
	Yanked bool
}

// ListedVersions returns the releases of project (normalized) that have a
// file on page, a JSON project page a repository served.
func ListedVersions(page []byte, project string) ([]ListedVersion, error) {
	var doc struct {
		Files []struct {
			Filename string `json:"filename"`
			// Yanked is a boolean, or the reason of a yank.
			Yanked any `json:"yanked"`
		} `json:"files"`
	}
	if err := json.Unmarshal(page, &doc); err != nil {
		return nil, err
	}
	at := map[string]int{}
	var out []ListedVersion
	for _, f := range doc.Files {
		ver, ok := fileVersion(project, f.Filename)
		if !ok {
			continue
		}
		key := versionKey(ver)
		_, reason := f.Yanked.(string)
		yanked := reason || f.Yanked == true
		if i, seen := at[key]; seen {
			out[i].Yanked = out[i].Yanked && yanked
			continue
		}
		at[key] = len(out)
		out = append(out, ListedVersion{key, yanked})
	}
	return out, nil
}
