package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/config"
)

// Download links (ADR 0097). Terraform and OpenTofu send their credentials
// to a registry's API, but fetch the file it names in its answer without
// them. In a repository that needs credentials the link therefore carries
// the permission: a query parameter with who asked, until when it is good,
// and an HMAC-SHA256 over that, the repository and the file's path.
//
// A link is good for reading that one file through that one repository
// (or group), for linkTTL. It is only given to a principal that was just
// allowed to read the file, and policy judges the download as any other.
// Revoking a token does not end the links it was given, which is why they
// live so short. The access log leaves out queries, and so must whatever
// logs requests in front of stowhouse if ten minutes are too long.

// linkParam is the query parameter that carries a link's permission.
const linkParam = "stowhouse_link"

// linkTTL is how long a link is good. Clients fetch it at once, but
// OpenTofu and Terraform fetch the files of one provider after another
// while they hold the answers.
const linkTTL = 10 * time.Minute

// maxLinkLen bounds the parameter: a principal's name, an expiry and at most
// config.MaxAllowedCIDRs ranges.
const maxLinkLen = 4 << 10

// linkContext separates the MAC of a link from any other use the key might
// be put to.
const linkContext = "stowhouse download link v1\n"

// linkClaims is the signed object of a link. What the link is for is not in
// it: the request says that, and the MAC covers it.
type linkClaims struct {
	Principal string `json:"p"`
	Owner     int64  `json:"o,omitempty"`
	ExpiresAt int64  `json:"e"`
	// From are the ranges of the principal's token (ADR 0130), so that the
	// link works from where the token does.
	From []string `json:"c,omitempty"`
	// Run is the agent run whose token was used (ADR 0134). Unlike a
	// token's, its links end with it.
	Run int64 `json:"r,omitempty"`
}

func (a *Authenticator) linkMAC(repo, path, payload string) []byte {
	m := hmac.New(sha256.New, a.linkKey)
	// A repository name has no newline, and the payload no newline either,
	// so the parts cannot run into each other.
	m.Write([]byte(linkContext + repo + "\n" + payload + "\n" + path))
	return m.Sum(nil)
}

// LinkQuery returns the query string, with its '?', that lets a client
// without credentials read path (decoded, below the repository's mount) of
// repository repo, as the request r may: "" when anyone may, or when no key
// to sign links with is configured. The caller has authorized r to read it.
// A member that answers a group's read gets a link for the group, whose URL
// the client follows.
func (a *Authenticator) LinkQuery(r *http.Request, repo, path string) string {
	if a == nil || a.linkKey == nil {
		return ""
	}
	id := IdentityFrom(r.Context())
	if group, ok := ReadAuthorizedBy(r.Context(), repo); ok {
		repo = group
	}
	if id.IsAnonymous() || !a.Required(repo) {
		return ""
	}
	b, err := json.Marshal(linkClaims{Principal: id.Name(), Owner: id.OwnerUserID(), ExpiresAt: a.now().Add(linkTTL).Unix(), From: id.e.from.strings(), Run: id.e.run.ID})
	if err != nil {
		return ""
	}
	payload := base64.RawURLEncoding.EncodeToString(b)
	return "?" + linkParam + "=" + payload + "." + base64.RawURLEncoding.EncodeToString(a.linkMAC(repo, path, payload))
}

// linked returns the entry of a request for a file of repo that carries a
// valid link to it: the principal the link was given to, who may read repo
// and nothing else. Nil for any other request, which is then one without
// credentials; misplaced says that its link is valid, but not from the
// client's address.
func (a *Authenticator) linked(r *http.Request, repo string) (_ *entry, misplaced bool) {
	if a.linkKey == nil || !strings.Contains(r.URL.RawQuery, linkParam+"=") || !safeMethod(r.Method) {
		return nil, false
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/repository/"+repo+"/")
	if !ok {
		return nil, false
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q[linkParam]) != 1 || len(q[linkParam][0]) > maxLinkLen {
		return nil, false
	}
	payload, sig, _ := strings.Cut(q[linkParam][0], ".")
	got, err := base64.RawURLEncoding.Strict().DecodeString(sig)
	if err != nil || !hmac.Equal(got, a.linkMAC(repo, path, payload)) {
		return nil, false
	}
	var c linkClaims
	b, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	if err != nil || json.Unmarshal(b, &c) != nil || c.Principal == "" || !a.now().Before(time.Unix(c.ExpiresAt, 0)) {
		return nil, false
	}
	e := newRightsEntry(c.Principal, newRights([]grant{{repositories: []string{repo}, scopes: []string{config.ScopeRead}}}), nil)
	e.owner, e.from = c.Owner, newSources(c.From)
	ip := audit.ClientIP(r, a.trusted)
	if c.Run != 0 {
		run, err := a.runByID(r.Context(), c.Run, ip)
		if err != nil || run.name != e.name {
			return nil, false
		}
		e.run = run.run
		audit.NoteRun(r.Context(), e.name, e.run)
	}
	if !e.from.allow(ip) {
		a.noteAddress(r, repo, ip, e)
		return nil, true
	}
	return e, false
}
