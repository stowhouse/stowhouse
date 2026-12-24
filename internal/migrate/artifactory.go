package migrate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// artifactory reads JFrog Artifactory through its REST API
// (https://jfrog.com/help/r/jfrog-rest-apis), below the context path the
// source URL ends in (/artifactory). The shapes here are the documented
// ones and have not been checked against a running server (ADR 0074).
type artifactory struct{ baseSource }

// NewArtifactory returns the Artifactory server c reads.
func NewArtifactory(c *Client) Source { return &artifactory{baseSource{c}} }

// aqlPage is how many files one query asks for.
const aqlPage = 1000

// maxFolderDepth bounds the folders below one another a walk enters.
const maxFolderDepth = 256

func (*artifactory) Product() string { return "artifactory" }

func (*artifactory) Format(name string) FormatMapping {
	return lookupFormat(artifactoryFormats, name)
}

func (a *artifactory) Ping(ctx context.Context) (string, error) {
	var v struct {
		Version string `json:"version"`
	}
	err := a.c.getJSON(ctx, get("api/system/version"), &v)
	if hasStatus(err, http.StatusForbidden) {
		// The version is not for everybody; ping is.
		_, _, err = a.c.getBytes(ctx, get("api/system/ping"), maxJSONBytes)
	}
	if err != nil {
		return "", fmt.Errorf("migrate: no Artifactory at the source URL, which ends in its context path (usually /artifactory): %w", err)
	}
	return v.Version, nil
}

type artifactoryRepo struct {
	Key         string `json:"key"`
	Type        string `json:"type"`        // the list's: LOCAL, REMOTE, VIRTUAL, FEDERATED
	RClass      string `json:"rclass"`      // the settings': local, remote, virtual, federated
	PackageType string `json:"packageType"` // "Maven" in the list, "maven" in the settings
	URL         string `json:"url"`

	Username              string   `json:"username"`
	Repositories          []string `json:"repositories"`
	DefaultDeploymentRepo string   `json:"defaultDeploymentRepo"`
	IncludesPattern       string   `json:"includesPattern"`
	ExcludesPattern       string   `json:"excludesPattern"`
	BlackedOut            bool     `json:"blackedOut"`
	HandleReleases        *bool    `json:"handleReleases"`
	HandleSnapshots       *bool    `json:"handleSnapshots"`
}

func (a *artifactory) Repositories(ctx context.Context) ([]SourceRepo, error) {
	var list []artifactoryRepo
	if err := a.c.getJSON(ctx, get("api/repositories"), &list); err != nil {
		return nil, fmt.Errorf("migrate: listing the source's repositories: %w", err)
	}
	out := make([]SourceRepo, 0, len(list))
	for _, l := range list {
		s := SourceRepo{Name: l.Key, Format: strings.ToLower(l.PackageType)}
		r := l
		err := a.c.getJSON(ctx, get("api/repositories/"+url.PathEscape(l.Key)), &r)
		// The settings of one repository need an administrator; without,
		// the list has to do.
		brief := hasStatus(err, http.StatusForbidden, http.StatusBadRequest, http.StatusNotFound)
		if err != nil && !brief {
			return nil, fmt.Errorf("migrate: reading the settings of repository %q: %w", l.Key, err)
		}
		class := strings.ToLower(r.RClass)
		if class == "" {
			class = strings.ToLower(l.Type)
		}
		switch class {
		case "local":
			s.Kind = kindHosted
		case "federated":
			s.Kind = kindHosted
			s.note("it is a federated repository: its content is migrated, its federation is not (see replication)")
		case "remote":
			s.Kind, s.RemoteURL = kindProxy, r.URL
			s.Authenticated, s.RemoteUser = r.Username != "", r.Username
			if brief {
				s.note("the credentials may not read this repository's settings: whether it logs in upstream is not known")
			}
		case "virtual":
			s.Kind, s.Members, s.Writable, s.MembersUnknown = kindGroup, r.Repositories, r.DefaultDeploymentRepo, brief
		default:
			s.Kind = class
		}
		if p := r.IncludesPattern; p != "" && p != "**/*" && p != "**" {
			s.note("its includes pattern %q is not carried over: see upstream.include", p)
		}
		if p := r.ExcludesPattern; p != "" {
			s.note("its excludes pattern %q is not carried over: see upstream.exclude", p)
		}
		if r.HandleReleases != nil && r.HandleSnapshots != nil && *r.HandleReleases != *r.HandleSnapshots {
			s.note("that it handles only releases or only snapshots is not enforced here")
		}
		if r.BlackedOut {
			s.note("it is blacked out in the source, which refuses to serve its content")
		}
		out = append(out, s)
	}
	return out, nil
}

type aqlItem struct {
	Path       string `json:"path"`
	Name       string `json:"name"`
	Size       *int64 `json:"size"`
	Created    string `json:"created"`
	Modified   string `json:"modified"`
	ModifiedBy string `json:"modified_by"`
	CreatedBy  string `json:"created_by"`
	SHA1       string `json:"actual_sha1"`
	MD5        string `json:"actual_md5"`
	SHA256     string `json:"sha256"`
}

// Files asks the query language for repo's files in path order, each page
// for what sorts after the last file of the one before: an offset would
// skip or repeat files as others are deployed or deleted during the run,
// and grows slower the further it goes. Artifactory OSS does not sort
// query results; there, and wherever queries are refused, the folders are
// walked instead, at one request per file.
func (a *artifactory) Files(ctx context.Context, repo string, fn func(SourceFile) error) error {
	var lastPath, lastName string
	var previous map[[2]string]bool
	for first := true; ; first = false {
		items, err := a.query(ctx, repo, first, lastPath, lastName)
		if first && hasStatus(err, http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented) {
			return a.walk(ctx, repo, "", 0, fn)
		}
		if err != nil {
			return fmt.Errorf("migrate: listing repository %q: %w", repo, err)
		}
		// A server that left the order out would answer pages that overlap,
		// and files in neither.
		page := make(map[[2]string]bool, len(items))
		for _, it := range items {
			k := [2]string{it.Path, it.Name}
			if previous[k] || page[k] {
				return fmt.Errorf("migrate: listing repository %q: the source does not keep the order of its listing: it repeats %q", repo, it.Path+"/"+it.Name)
			}
			page[k] = true
		}
		previous = page
		for _, it := range items {
			f := SourceFile{Path: it.Name, Size: -1, Modified: firstTime(it.Modified, it.Created), By: it.ModifiedBy}
			if it.Path != "." && it.Path != "" {
				f.Path = it.Path + "/" + it.Name
			}
			if f.By == "" {
				f.By = it.CreatedBy
			}
			if it.Size != nil && *it.Size >= 0 {
				f.Size = *it.Size
			}
			if f.Sums, err = parseSums(it.SHA256, "", it.SHA1, it.MD5); err != nil {
				return fmt.Errorf("migrate: listing repository %q: %q: %w", repo, f.Path, err)
			}
			if err := fn(f); err != nil {
				return err
			}
		}
		if len(items) < aqlPage {
			return nil
		}
		last := items[len(items)-1]
		lastPath, lastName = last.Path, last.Name
	}
}

func (a *artifactory) query(ctx context.Context, repo string, first bool, lastPath, lastName string) ([]aqlItem, error) {
	find := map[string]any{"repo": repo, "type": "file"}
	if !first {
		find["$or"] = []any{
			map[string]any{"path": map[string]any{"$gt": lastPath}},
			map[string]any{"$and": []any{map[string]any{"path": lastPath}, map[string]any{"name": map[string]any{"$gt": lastName}}}},
		}
	}
	criteria, err := json.Marshal(find)
	if err != nil {
		return nil, err
	}
	q := `items.find(` + string(criteria) + `)` +
		`.include("path","name","size","created","modified","modified_by","created_by","actual_sha1","actual_md5","sha256")` +
		`.sort({"$asc":["path","name"]}).limit(` + strconv.Itoa(aqlPage) + `)`
	var res struct {
		Results []aqlItem `json:"results"`
	}
	err = a.c.getJSON(ctx, request{method: http.MethodPost, path: "api/search/aql", body: []byte(q),
		header: http.Header{"Content-Type": {"text/plain"}, "Accept": {"application/json"}}}, &res)
	return res.Results, err
}

// storageInfo is a folder's or a file's storage information.
type storageInfo struct {
	Children []struct {
		URI    string `json:"uri"`
		Folder bool   `json:"folder"`
	} `json:"children"`

	Created      string      `json:"created"`
	CreatedBy    string      `json:"createdBy"`
	LastModified string      `json:"lastModified"`
	ModifiedBy   string      `json:"modifiedBy"`
	MimeType     string      `json:"mimeType"`
	Size         json.Number `json:"size"`
	Checksums    struct {
		SHA1   string `json:"sha1"`
		MD5    string `json:"md5"`
		SHA256 string `json:"sha256"`
	} `json:"checksums"`
}

func (a *artifactory) walk(ctx context.Context, repo, dir string, depth int, fn func(SourceFile) error) error {
	if depth > maxFolderDepth {
		return fmt.Errorf("migrate: listing repository %q: folders nest deeper than %d", repo, maxFolderDepth)
	}
	info, err := a.storage(ctx, repo, dir)
	if err != nil {
		return err
	}
	slices.SortFunc(info.Children, func(x, y struct {
		URI    string `json:"uri"`
		Folder bool   `json:"folder"`
	}) int {
		return strings.Compare(x.URI, y.URI)
	})
	for _, c := range info.Children {
		p := strings.TrimPrefix(c.URI, "/")
		if dir != "" {
			p = dir + "/" + p
		}
		if c.Folder {
			if err := a.walk(ctx, repo, p, depth+1, fn); err != nil {
				return err
			}
			continue
		}
		fi, err := a.storage(ctx, repo, p)
		if hasStatus(err, http.StatusNotFound) {
			continue // Deleted since its folder was read.
		}
		if err != nil {
			return err
		}
		f := SourceFile{Path: p, Size: -1, ContentType: fi.MimeType, Modified: firstTime(fi.LastModified, fi.Created), By: fi.ModifiedBy}
		if f.By == "" {
			f.By = fi.CreatedBy
		}
		if n, err := fi.Size.Int64(); err == nil && n >= 0 {
			f.Size = n
		}
		if f.Sums, err = parseSums(fi.Checksums.SHA256, "", fi.Checksums.SHA1, fi.Checksums.MD5); err != nil {
			return fmt.Errorf("migrate: listing repository %q: %q: %w", repo, p, err)
		}
		if err := fn(f); err != nil {
			return err
		}
	}
	return nil
}

func (a *artifactory) storage(ctx context.Context, repo, path string) (storageInfo, error) {
	var info storageInfo
	req := get("api/storage/" + url.PathEscape(repo))
	if path != "" {
		p, err := escapePath(path)
		if err != nil {
			return info, fmt.Errorf("migrate: listing repository %q: %w", repo, err)
		}
		req.path += "/" + p
	}
	if err := a.c.getJSON(ctx, req, &info); err != nil {
		return info, fmt.Errorf("migrate: listing repository %q: %w", repo, err)
	}
	return info, nil
}

func (*artifactory) File(repo, path string) (request, error) {
	p, err := escapePath(path)
	if err != nil {
		return request{}, err
	}
	return get(url.PathEscape(repo) + "/" + p), nil
}

func (*artifactory) Packument(repo, escaped string) request {
	return get("api/npm/" + url.PathEscape(repo) + "/" + escaped)
}

func (*artifactory) CargoIndex(repo, path string) request {
	return get("api/cargo/" + url.PathEscape(repo) + "/index/" + path)
}

func (*artifactory) Registry(repo, path string) request {
	return get("api/docker/" + url.PathEscape(repo) + "/v2/" + path)
}

// People reads the permission targets, and the users for the realm each
// signs in through and for those no target names.
func (a *artifactory) People(ctx context.Context, fn func(Grant) error) error {
	admin := func(err error, what string) error {
		if hasStatus(err, http.StatusForbidden) {
			err = errors.Join(err, errors.New("reading users and permissions needs an administrator of the source"))
		}
		return fmt.Errorf("migrate: reading the source's %s: %w", what, err)
	}
	var users []struct {
		Name  string `json:"name"`
		Realm string `json:"realm"`
	}
	if err := a.c.getJSON(ctx, get("api/security/users"), &users); err != nil {
		return admin(err, "users")
	}
	var targets []struct {
		Name string `json:"name"`
	}
	if err := a.c.getJSON(ctx, get("api/v2/security/permissions"), &targets); err != nil {
		return admin(err, "permissions")
	}
	type principals struct {
		Users  map[string][]string `json:"users"`
		Groups map[string][]string `json:"groups"`
	}
	grants := map[string]map[string]map[string][]string{"user": {}, "group": {}}
	for _, t := range targets {
		var p struct {
			Repo struct {
				Repositories []string   `json:"repositories"`
				Actions      principals `json:"actions"`
			} `json:"repo"`
		}
		if err := a.c.getJSON(ctx, get("api/v2/security/permissions/"+url.PathEscape(t.Name)), &p); err != nil {
			return admin(err, "permission "+strconv.Quote(t.Name))
		}
		for kind, who := range map[string]map[string][]string{"user": p.Repo.Actions.Users, "group": p.Repo.Actions.Groups} {
			for name, actions := range who {
				if grants[kind][name] == nil {
					grants[kind][name] = map[string][]string{}
				}
				for _, repo := range p.Repo.Repositories {
					grants[kind][name][repo] = append(grants[kind][name][repo], actions...)
				}
			}
		}
	}
	for _, u := range users {
		if err := eachGrant(Grant{Account: u.Name, Kind: "user", Realm: u.Realm}, grants["user"][u.Name], fn); err != nil {
			return err
		}
		delete(grants["user"], u.Name)
	}
	for _, kind := range []string{"user", "group"} {
		for _, name := range slices.Sorted(maps.Keys(grants[kind])) {
			if err := eachGrant(Grant{Account: name, Kind: kind}, grants[kind][name], fn); err != nil {
				return err
			}
		}
	}
	return nil
}
