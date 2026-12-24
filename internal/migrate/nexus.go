package migrate

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
)

// nexus reads Sonatype Nexus Repository 3 through its REST API
// (https://help.sonatype.com/en/rest-and-integration-api.html), below
// /service/rest/v1/. The shapes here are the documented ones and have not
// been checked against a running server (ADR 0074).
type nexus struct{ baseSource }

// NewNexus returns the Nexus Repository 3 server c reads.
func NewNexus(c *Client) Source { return &nexus{baseSource{c}} }

const nexusREST = "service/rest/v1/"

func (*nexus) Product() string { return "nexus" }

func (*nexus) Format(name string) FormatMapping { return lookupFormat(nexusFormats, name) }

// Ping asks the status endpoint, which needs no account. The version is in
// the Server header ("Nexus/3.70.1-02 (OSS)").
func (n *nexus) Ping(ctx context.Context) (string, error) {
	_, h, err := n.c.getBytes(ctx, get(nexusREST+"status"), maxJSONBytes)
	if err != nil {
		return "", fmt.Errorf("migrate: no Nexus Repository 3 at the source URL: %w", err)
	}
	v, _ := strings.CutPrefix(h.Get("Server"), "Nexus/")
	return v, nil
}

// nexusRepo is an entry of repositorySettings, and with URL and Attributes
// one of the shorter repositories list.
type nexusRepo struct {
	Name    string `json:"name"`
	Format  string `json:"format"`
	Type    string `json:"type"`
	Online  *bool  `json:"online"`
	Storage struct {
		WritePolicy string `json:"writePolicy"`
	} `json:"storage"`
	Proxy struct {
		RemoteURL string `json:"remoteUrl"`
	} `json:"proxy"`
	HTTPClient struct {
		Authentication *struct {
			Type     string `json:"type"`
			Username string `json:"username"`
		} `json:"authentication"`
	} `json:"httpClient"`
	Group struct {
		MemberNames    []string `json:"memberNames"`
		WritableMember string   `json:"writableMember"`
	} `json:"group"`
	Apt struct {
		Distribution string `json:"distribution"`
		Flat         bool   `json:"flat"`
	} `json:"apt"`
	Maven struct {
		VersionPolicy string `json:"versionPolicy"`
	} `json:"maven"`
	RoutingRuleName string `json:"routingRuleName"`
	RoutingRule     string `json:"routingRule"`
	Cleanup         *struct {
		PolicyNames []string `json:"policyNames"`
	} `json:"cleanup"`
	Attributes struct {
		Proxy struct {
			RemoteURL string `json:"remoteUrl"`
		} `json:"proxy"`
	} `json:"attributes"`
}

// Repositories reads the full settings, which need an administrator, and
// failing that the list every account may read, which has no group members.
func (n *nexus) Repositories(ctx context.Context) ([]SourceRepo, error) {
	var raw []nexusRepo
	err := n.c.getJSON(ctx, get(nexusREST+"repositorySettings"), &raw)
	brief := hasStatus(err, http.StatusForbidden, http.StatusNotFound)
	if brief {
		raw = nil
		err = n.c.getJSON(ctx, get(nexusREST+"repositories"), &raw)
	}
	if err != nil {
		return nil, fmt.Errorf("migrate: listing the source's repositories: %w", err)
	}
	out := make([]SourceRepo, 0, len(raw))
	for _, r := range raw {
		s := SourceRepo{Name: r.Name, Format: r.Format, Kind: strings.ToLower(r.Type), RemoteURL: r.Proxy.RemoteURL, Distribution: r.Apt.Distribution}
		if s.RemoteURL == "" {
			s.RemoteURL = r.Attributes.Proxy.RemoteURL
		}
		switch s.Kind {
		case kindProxy:
			if a := r.HTTPClient.Authentication; a != nil {
				s.Authenticated, s.RemoteUser = true, a.Username
			}
			if brief {
				s.note("the credentials may not read this repository's settings: whether it logs in upstream is not known")
			}
			if rule := r.RoutingRuleName + r.RoutingRule; rule != "" {
				s.note("routing rule %q is not carried over: see upstream.include and upstream.exclude", rule)
			}
		case kindGroup:
			s.Members, s.Writable, s.MembersUnknown = r.Group.MemberNames, r.Group.WritableMember, brief
		case kindHosted:
			switch strings.ToUpper(r.Storage.WritePolicy) {
			case "ALLOW":
				s.Deployment = config.DeployAllowRedeploy
			case "DENY":
				s.Deployment = config.DeployReadOnly
			case "ALLOW_ONCE_LATEST":
				s.note("its deployment policy lets only the latest tag be redeployed: here no artifact is, unless hosted.deployment is changed")
			}
			if p := strings.ToUpper(r.Maven.VersionPolicy); p == "RELEASE" || p == "SNAPSHOT" {
				s.note("its version policy %s is not enforced here", p)
			}
		}
		if r.Online != nil && !*r.Online {
			s.note("it is offline in the source, which refuses to serve its content")
		}
		if r.Cleanup != nil && len(r.Cleanup.PolicyNames) > 0 {
			s.note("cleanup policies %q are not carried over: see retention", r.Cleanup.PolicyNames)
		}
		out = append(out, s)
	}
	return out, nil
}

func (s *SourceRepo) note(format string, args ...any) {
	s.Notes = append(s.Notes, fmt.Sprintf(format, args...))
}

type nexusPage struct {
	Items             []nexusComponent `json:"items"`
	ContinuationToken string           `json:"continuationToken"`
}

type nexusComponent struct {
	Group   string `json:"group"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Assets  []struct {
		Path     string `json:"path"`
		Checksum struct {
			SHA1   string `json:"sha1"`
			SHA256 string `json:"sha256"`
			SHA512 string `json:"sha512"`
			MD5    string `json:"md5"`
		} `json:"checksum"`
		ContentType  string `json:"contentType"`
		LastModified string `json:"lastModified"`
		BlobCreated  string `json:"blobCreated"`
		Uploader     string `json:"uploader"`
		FileSize     *int64 `json:"fileSize"`
	} `json:"assets"`
}

// Files pages through the components of repo by continuation token.
// Components rather than assets: the assets of one version arrive
// together, with the name and version Nexus read from them.
func (n *nexus) Files(ctx context.Context, repo string, fn func(SourceFile) error) error {
	token := ""
	for {
		q := []string{"repository", repo}
		if token != "" {
			q = append(q, "continuationToken", token)
		}
		var page nexusPage
		if err := n.c.getJSON(ctx, getQuery(nexusREST+"components", q...), &page); err != nil {
			return fmt.Errorf("migrate: listing repository %q: %w", repo, err)
		}
		for _, c := range page.Items {
			name := c.Name
			if c.Group != "" && strings.HasPrefix(c.Group, "@") {
				name = c.Group + "/" + c.Name
			}
			for _, a := range c.Assets {
				f := SourceFile{Path: strings.TrimPrefix(a.Path, "/"), Size: -1, ContentType: a.ContentType, By: a.Uploader,
					Modified: firstTime(a.LastModified, a.BlobCreated), Name: name, Version: c.Version}
				if a.FileSize != nil && *a.FileSize >= 0 {
					f.Size = *a.FileSize
				}
				var err error
				if f.Sums, err = parseSums(a.Checksum.SHA256, a.Checksum.SHA512, a.Checksum.SHA1, a.Checksum.MD5); err != nil {
					return fmt.Errorf("migrate: listing repository %q: %q: %w", repo, a.Path, err)
				}
				if err := fn(f); err != nil {
					return err
				}
			}
		}
		if page.ContinuationToken == "" {
			return nil
		}
		if page.ContinuationToken == token {
			return fmt.Errorf("migrate: listing repository %q: the source repeats its continuation token", repo)
		}
		token = page.ContinuationToken
	}
}

// parseSums decodes the hex checksums a source states; "" is none.
func parseSums(sha256, sha512, sha1, md5 string) (Checksums, error) {
	var c Checksums
	for _, s := range []struct {
		name, hex string
		n         int
		dst       *[]byte
	}{{"sha256", sha256, 32, &c.SHA256}, {"sha512", sha512, 64, &c.SHA512}, {"sha1", sha1, 20, &c.SHA1}, {"md5", md5, 16, &c.MD5}} {
		if s.hex == "" {
			continue
		}
		b, err := hex.DecodeString(s.hex)
		if err != nil || len(b) != s.n {
			return Checksums{}, fmt.Errorf("the source states the %s %.200q", s.name, s.hex)
		}
		*s.dst = b
	}
	return c, nil
}

func (n *nexus) File(repo, path string) (request, error) {
	p, err := escapePath(path)
	if err != nil {
		return request{}, err
	}
	return n.content(repo, p), nil
}

func (*nexus) content(repo, escaped string) request {
	return get("repository/" + url.PathEscape(repo) + "/" + escaped)
}

func (n *nexus) Packument(repo, escaped string) request { return n.content(repo, escaped) }
func (n *nexus) CargoIndex(repo, path string) request   { return n.content(repo, path) }

// Registry is a path of repo's Docker API, which Nexus serves below the
// repository's own URL as well as on its connector port.
func (n *nexus) Registry(repo, path string) request { return n.content(repo, "v2/"+path) }

type nexusUser struct {
	UserID        string   `json:"userId"`
	Source        string   `json:"source"`
	Status        string   `json:"status"`
	Roles         []string `json:"roles"`
	ExternalRoles []string `json:"externalRoles"`
}

type nexusRole struct {
	ID         string   `json:"id"`
	Privileges []string `json:"privileges"`
	Roles      []string `json:"roles"`
}

type nexusPrivilege struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Repository string   `json:"repository"`
	Format     string   `json:"format"`
	Actions    []string `json:"actions"`
	Pattern    string   `json:"pattern"`
}

// People resolves each user's roles, nested ones included, to the
// repository privileges they grant.
func (n *nexus) People(ctx context.Context, fn func(Grant) error) error {
	var users []nexusUser
	var roles []nexusRole
	var privs []nexusPrivilege
	for _, l := range []struct {
		path string
		dst  any
	}{{"security/users", &users}, {"security/roles", &roles}, {"security/privileges", &privs}} {
		if err := n.c.getJSON(ctx, get(nexusREST+l.path), l.dst); err != nil {
			if hasStatus(err, http.StatusForbidden) {
				err = errors.Join(err, errors.New("reading users, roles and privileges needs an administrator of the source"))
			}
			return fmt.Errorf("migrate: reading the source's %s: %w", strings.TrimPrefix(l.path, "security/"), err)
		}
	}
	roleByID := map[string]nexusRole{}
	for _, r := range roles {
		roleByID[r.ID] = r
	}
	privByName := map[string]nexusPrivilege{}
	for _, p := range privs {
		privByName[p.Name] = p
	}
	for _, u := range users {
		actions := map[string][]string{}
		seen := map[string]bool{}
		queue := slices.Concat(u.Roles, u.ExternalRoles)
		for len(queue) > 0 {
			r := roleByID[queue[0]]
			queue = queue[1:]
			if seen[r.ID] {
				continue
			}
			seen[r.ID] = true
			queue = append(queue, r.Roles...)
			for _, name := range r.Privileges {
				p := privByName[name]
				switch {
				case strings.HasPrefix(p.Type, "repository-") && p.Type != "repository-admin":
					repo := p.Repository
					if repo == "*" && p.Format != "" && p.Format != "*" {
						repo = "* (" + p.Format + ")"
					}
					actions[repo] = append(actions[repo], p.Actions...)
				case p.Type == "wildcard" && (p.Pattern == "nexus:*" || strings.HasPrefix(p.Pattern, "nexus:repository-view:*:*")):
					actions["*"] = append(actions["*"], "ALL")
				}
			}
		}
		g := Grant{Account: u.UserID, Kind: "user", Realm: u.Source, Disabled: u.Status != "" && u.Status != "active"}
		if err := eachGrant(g, actions, fn); err != nil {
			return err
		}
	}
	return nil
}
