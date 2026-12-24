package testutil

import (
	"crypto/sha1" //nolint:gosec // npm's shasum, not a security control.
	"crypto/sha512"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/coord"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// The registry the walks of per-repository roles (ADR 0063) run on: what
// someone with a role on RolesBound or RolesGroup may see, among much that
// they may not, every name of which holds RolesHidden.
const (
	// RolesHidden is in the name of every repository, upstream, rule,
	// package, advisory and person that no caller limited to its bindings
	// may learn of.
	RolesHidden = "zzhid"
	// RolesPeer and RolesPeerIP are who the decisions in RolesBound and in
	// the group's member were made for: shown to a maintainer only.
	RolesPeer   = "peer-client"
	RolesPeerIP = "203.0.113.77"

	// RolesBound is a hosted npm repository with package "shown",
	// RolesTarget another, RolesGroup a group of a hidden proxy that has
	// cached "viagroup".
	RolesBound  = "lib"
	RolesTarget = "live"
	RolesGroup  = "grp"
	// RolesUnbound is a hosted npm repository; RolesMissing, of the same
	// length, does not exist.
	// A robot token on it, not the caller's, has its name too.
	RolesUnbound = "zzhid-int"
	RolesMissing = "zzhid-nil"
	rolesMember  = "zzhid-member"
)

// RolesRules are entries of policy.rules and RolesRepositories of
// repositories in a configuration file.
const (
	RolesRules = `    - {name: zzhid-rule, type: min-age, min_age: 1s}
`
	RolesRepositories = `  - {name: lib, format: npm, type: hosted, policy: [zzhid-rule]}
  - {name: live, format: npm, type: hosted, policy: [zzhid-rule]}
  - {name: zzhid-int, format: npm, type: hosted, policy: [zzhid-rule]}
  - {name: zzhid-member, format: npm, type: proxy, policy: [zzhid-rule], upstream: {url: "https://zzhid-upstream.example/", artifact_hosts: []}}
  - {name: grp, format: npm, type: group, group: {members: [zzhid-member]}}
`
)

// SeedRoles fills s with the content of RolesRepositories: packages,
// SBOMs with findings of scanner trivy, decisions, promotions within,
// into and out of the hidden repositories, builds, releases, and audit events
// of RolesBound that name what is hidden.
func SeedRoles(tb testing.TB, s *Store) {
	tb.Helper()
	ctx := tb.Context()
	at := time.Now().Add(-time.Hour)
	must := func(err error) {
		tb.Helper()
		if err != nil {
			tb.Fatal(err)
		}
	}
	npm := func(name, version string) coord.Coordinates {
		return coord.Coordinates{Ecosystem: "npm", Name: name, Version: version}
	}
	bom := func(c coord.Coordinates, d blob.Digest, advisory string) {
		tb.Helper()
		row := meta.SBOM{Coordinates: c, ArtifactDigest: d, Format: meta.SBOMFormatCycloneDX, SpecVersion: "1.6",
			DocumentDigest: blob.Sum([]byte("bom " + c.String())), DocumentSize: 3, Components: 1, Source: meta.SBOMSourceUpload, CreatedAt: at, CreatedBy: "ci"}
		row.Pin = PinBlob(tb, s, row.DocumentDigest)
		sb, _, err := s.PutSBOM(ctx, row, []meta.SBOMComponent{{Name: "part-of-" + c.Name}})
		must(err)
		_, err = s.PutScanResult(ctx, meta.ScanResult{SBOMID: sb.ID, Scanner: "trivy", Driver: "trivy", ScannerVersion: "1", DBVersion: "1", ScannedAt: at,
			Findings: []meta.ScanFinding{{ID: advisory, Package: "part-of-" + c.Name, Version: "1", Severity: meta.SeverityHigh}}})
		must(err)
	}
	publish := func(repo, name, version, advisory string) {
		tb.Helper()
		c := npm(name, version)
		b := []byte(repo + c.String())
		sum := sha1.Sum(b) //nolint:gosec // See the import.
		sum512 := sha512.Sum512(b)
		p := meta.HostedPublish{Repo: repo, Name: name, Actor: "ci", Time: at, Claim: true, Version: &meta.HostedVersion{Version: version, Metadata: []byte(`{}`)},
			Files: []meta.HostedFile{{Path: name + "/-/" + name + "-" + version + ".tgz", Digest: blob.Sum(b), Size: int64(len(b)), SHA1: sum[:], SHA512: sum512[:]}}}
		PinFiles(tb, s, p.Files)
		_, err := s.PutHosted(ctx, p)
		must(err)
		must(s.PutSearchEntry(ctx, meta.SearchEntry{Repo: repo, Ecosystem: "npm", Name: name, Version: version, Description: "widget of " + name, UpdatedAt: at}))
		bom(c, p.Files[0].Digest, advisory)
	}
	event := func(e meta.AuditEvent) {
		tb.Helper()
		e.Time = at
		_, err := s.AppendAudit(ctx, e)
		must(err)
	}
	_, err := s.CreateRobotToken(ctx, meta.RobotToken{Name: RolesUnbound, SHA256: blob.Sum([]byte("zzhid token")).Hex(),
		Repositories: []string{RolesUnbound}, Scopes: []string{"read"}, CreatedAt: at, CreatedBy: "zzhid-admin"})
	must(err)
	publish(RolesBound, "shown", "1.0.0", "CVE-2024-0001")
	publish(RolesBound, "shown", "2.0.0", "CVE-2024-0001")
	publish(RolesUnbound, "zzhid-pkg", "1.0.0", "ZZHID-ADVISORY")
	publish(RolesUnbound, "zzhid-two", "1.0.0", "ZZHID-ADVISORY")
	cached := func(name, version string) {
		tb.Helper()
		c := npm(name, version)
		d := blob.Sum([]byte(c.String()))
		must(s.PutArtifact(ctx, meta.Artifact{ArtifactKey: meta.ArtifactKey{Repo: rolesMember, Coordinates: c, Filename: name + ".tgz"},
			Digest: d, Size: 9, UpstreamURL: "https://zzhid-upstream.example/" + name, CreatedAt: at, Pin: PinBlob(tb, s, d)}))
		must(s.PutSearchEntry(ctx, meta.SearchEntry{Repo: rolesMember, Ecosystem: "npm", Name: name, Version: version, Description: "widget of " + name, UpdatedAt: at}))
		bom(c, d, "ZZHID-ADVISORY")
	}
	cached("viagroup", "1.0.0")
	must(s.ReplaceVulnerabilities(ctx, "npm", []meta.VulnerabilityRecord{{Ecosystem: "npm", Name: "viagroup", ID: "ZZHID-ADVISORY",
		Severity: meta.SeverityHigh, Versions: []string{"1.0.0"}}}, meta.FeedState{Ecosystem: "npm", LastSuccess: at, LastAttempt: at, Records: 1}))
	for _, p := range []struct{ from, to, name string }{
		{RolesUnbound, RolesBound, "arrived"},
		{RolesBound, RolesUnbound, "shown"},
		{RolesBound, RolesTarget, "shown"},
	} {
		if p.name == "arrived" {
			publish(p.from, p.name, "1.0.0", "CVE-2024-0002")
		}
		files, err := s.ListHostedFiles(ctx, meta.HostedFileFilter{Repo: p.from, Prefix: p.name + "/-/" + p.name + "-1.0.0", Limit: 10})
		must(err)
		v, err := s.GetHostedVersion(ctx, p.from, p.name, "1.0.0")
		must(err)
		_, err = s.PromoteHosted(ctx, meta.HostedPromotion{From: p.from, To: p.to, Name: p.name, Version: "1.0.0", Expect: files, ExpectVersion: v,
			Claim: true, Actor: "ci", Time: at})
		must(err)
		c := npm(p.name, "1.0.0")
		event(meta.AuditEvent{Repo: p.to, Action: meta.ActionPromote, Coordinates: c, Principal: RolesPeer, Reason: "promoted " + c.String() + " from " + p.from})
		event(meta.AuditEvent{Repo: p.from, Action: meta.ActionPromote, Coordinates: c, Principal: RolesPeer, Reason: "promoted " + c.String() + " to " + p.to})
	}
	// Build 1 of shown is in part hidden, that of zzhid-build whole.
	for name, artifacts := range map[string][]meta.BuildArtifact{
		"shown":       {{Repo: RolesBound, Name: "shown", Version: "1.0.0"}, {Repo: RolesUnbound, Name: "zzhid-pkg", Version: "1.0.0"}},
		"zzhid-build": {{Repo: RolesUnbound, Name: "zzhid-pkg", Version: "1.0.0"}},
	} {
		for i := range artifacts {
			artifacts[i].Ecosystem = "npm"
		}
		_, _, err := s.PutBuild(ctx, meta.Build{Name: name, Number: "1", Artifacts: artifacts, CreatedAt: at, CreatedBy: "zzhid-ci"},
			meta.BuildClaim{Repo: artifacts[0].Repo, Package: artifacts[0].Name})
		must(err)
		// A release of the same.
		_, _, err = s.PutRelease(ctx, meta.Release{Name: name, Version: "1.0.0", Entries: artifacts, CreatedAt: at, CreatedBy: "zzhid-ci"},
			meta.BuildClaim{Repo: artifacts[0].Repo, Package: artifacts[0].Name},
			func(meta.Release, string) (manifest, signatures []byte, err error) {
				return []byte(`{"zzhid": 1}`), []byte(`{"zzhid": 1}`), nil
			})
		must(err)
	}
	for repo, name := range map[string]string{RolesBound: "shown", rolesMember: "viagroup", RolesUnbound: "zzhid-pkg"} {
		rule := ""
		if repo != RolesBound {
			rule = "zzhid-rule"
		}
		event(meta.AuditEvent{Repo: repo, Action: meta.ActionDecision, Coordinates: npm(name, "1.0.0"), Decision: "allow", Rule: rule,
			Principal: RolesPeer, ClientIP: RolesPeerIP})
	}
	for _, e := range []meta.AuditEvent{
		{Action: meta.ActionPromoteRefuse, Reason: "promote: not found: repository zzhid-int has no version 1.0.0 of shown"},
		{Action: meta.ActionImport, Reason: "imported from bundle zzhid-bundle"},
		{Action: meta.ActionDecision, Decision: "deny",
			Reason: `npm "shown" is claimed by hosted repository zzhid-int: a public package under an internal name is refused (dependency confusion)`},
	} {
		e.Repo, e.Coordinates, e.Principal, e.ClientIP = RolesBound, npm("shown", "2.0.0"), RolesPeer, RolesPeerIP
		event(e)
	}
}
