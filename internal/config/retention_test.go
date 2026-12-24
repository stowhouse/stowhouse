package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

const retentionBase = `
version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
retention: {enabled: true, mode: delete, interval: 12h, arm_after: 1d, max_delete_units: 100}
access: {resolution: 30m, flush_interval: 10s, max_pending: 5000}
repositories:
  - name: npm-staging
    format: npm
    type: hosted
    retention:
      keep_last: 20
      older_than: 90d
      unused_for: 30d
      packages: ["@acme/*"]
      protect:
        dist_tags: [latest, next]
        promoted: false
        packages: ["@acme/core"]
        versions: ["1.0.0"]
  - name: npm-prod
    format: npm
    type: hosted
    retention: {keep_last: 5, order: version, protect: {dist_tags: all}}
  - name: npm-pre
    format: npm
    type: hosted
    retention: {release_type: prerelease, keep_last: 3, older_than: 30d}
  - name: npm-nightly
    format: npm
    type: hosted
    retention: {versions: ["*-nightly*", "dev/**"], keep_last: 3}
  - name: npm-proxy
    format: npm
    type: proxy
    upstream: {url: "https://registry.npmjs.org"}
    retention: {unused_for: 60d, audit: per_package, protect: {versions: ["0.0.1"]}}
  - name: files
    format: generic
    type: hosted
    retention: {keep_last: 3, protect: {packages: ["releases/**"], builds: 10}}
  - name: snapshots
    format: maven
    type: hosted
    retention: {keep_snapshot_builds: 5}
  - name: images
    format: oci
    type: hosted
    retention:
      keep_last_tags: 10
      untagged_after: 7d
      protect:
        tags: ["latest", "v*"]
        digests: ["sha256:` + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" + `"]
`

func TestParseRetention(t *testing.T) {
	cfg := mustParse(t, retentionBase)
	if g := cfg.Retention; !g.Enabled || g.Mode != RetentionModeDelete || g.Interval.Std() != 12*time.Hour || g.MinAge.Std() != 24*time.Hour ||
		g.MaxDeleteFraction != 0.5 || g.MaxDeleteUnits != 100 || g.Batch != 200 {
		t.Errorf("retention = %+v", g)
	}
	if a := cfg.Access; !a.Enabled || a.Resolution.Std() != 30*time.Minute || a.MaxPending != 5000 {
		t.Errorf("access = %+v", a)
	}
	s, _ := cfg.Repository("npm-staging")
	b := s.Retention
	if b.KeepLast != 20 || b.OlderThan.Std() != 90*24*time.Hour || b.Protect.AllDistTags() || !b.Protect.ProtectsDistTag("next") ||
		b.Protect.ProtectsDistTag("beta") || b.Protect.ProtectsPromoted() {
		t.Errorf("npm-staging = %+v", b)
	}
	p, _ := cfg.Repository("npm-prod")
	if p.Retention.Order != RetentionOrderVersion || !p.Retention.Protect.AllDistTags() || !p.Retention.Protect.ProtectsDistTag("anything") || !p.Retention.Protect.ProtectsPromoted() {
		t.Errorf("npm-prod = %+v", p.Retention)
	}
	if b := (&RepositoryRetention{KeepLast: 3, OlderThan: Duration(30 * 24 * time.Hour)}); b.Hash() != "de33c63f38e18e11" {
		t.Errorf("the hash of a block without newer keys changed to %s: an upgrade would disarm it", b.Hash())
	}
	if f, _ := cfg.Repository("files"); f.Retention.Protect.Builds != 10 {
		t.Errorf("files = %+v", f.Retention)
	}
	if y, _ := cfg.Repository("npm-pre"); y.Retention.ReleaseType != RetentionPrerelease {
		t.Errorf("npm-pre = %+v", y.Retention)
	}
	n, _ := cfg.Repository("npm-nightly")
	if b := n.Retention; !slices.Equal(b.Versions, []string{"*-nightly*", "dev/**"}) || b.Hash() == (&RepositoryRetention{KeepLast: 3}).Hash() {
		t.Errorf("npm-nightly = %+v", b)
	}
	if c := n.Clone(); &c.Retention.Versions[0] == &n.Retention.Versions[0] {
		t.Error("Clone shares versions")
	}
	if m, _ := cfg.Repository("snapshots"); m.Retention.KeepSnapshotBuilds != 5 || m.Retention.Hash() == (&RepositoryRetention{KeepLast: 5}).Hash() {
		t.Errorf("snapshots = %+v", m.Retention)
	}
	if def := DefaultRetention(); def.Enabled || def.Mode != RetentionModeDryRun {
		t.Errorf("DefaultRetention = %+v", def)
	}
	if def := DefaultAccess(); !def.Enabled || def.FlushInterval.Std() != 30*time.Second {
		t.Errorf("DefaultAccess = %+v", def)
	}
	if mustParse(t, minimal).Retention != DefaultRetention() {
		t.Error("an omitted retention block is not the default")
	}
}

func TestRetentionValidation(t *testing.T) {
	repo := func(format, typ, block string) string {
		extra := ""
		if typ == TypeProxy {
			extra = `, upstream: {url: "https://up.example"}`
		}
		if typ == TypeGroup {
			extra = `, group: {members: [m]}`
		}
		return retentionBase + "  - {name: m, format: npm, type: proxy, upstream: {url: \"https://up.example\"}}\n" +
			"  - {name: x, format: " + format + ", type: " + typ + extra + ", retention: " + block + "}\n"
	}
	for name, c := range map[string]struct{ cfg, want string }{
		"group":                 {repo("npm", TypeGroup, "{unused_for: 30d}"), "a group holds nothing"},
		"no criterion":          {repo("npm", TypeHosted, "{protect: {versions: [a]}}"), "needs at least one criterion"},
		"proxy keep_last":       {repo("npm", TypeProxy, "{keep_last: 2}"), "keep_last: not supported for a proxy npm repository; it supports unused_for"},
		"proxy unused floor":    {repo("npm", TypeProxy, "{unused_for: 1h}"), "unused_for: must be at least 24h0m0s"},
		"hosted unused floor":   {repo("npm", TypeHosted, "{unused_for: 1d}"), "unused_for: must be at least 168h0m0s on a hosted repository"},
		"hosted oci criterion":  {repo("oci", TypeHosted, "{keep_last: 2}"), "it supports keep_last_tags, untagged_after"},
		"npm untagged":          {repo("npm", TypeHosted, "{untagged_after: 7d}"), "untagged_after: not supported"},
		"negative keep_last":    {repo("npm", TypeHosted, "{keep_last: -1, older_than: 1d}"), "keep_last: must be at least 1"},
		"negative tags":         {repo("oci", TypeHosted, "{keep_last_tags: -1, untagged_after: 1d}"), "keep_last_tags: must be at least 1"},
		"snapshot builds npm":   {repo("npm", TypeHosted, "{keep_last: 1, keep_snapshot_builds: 3}"), "keep_snapshot_builds: not supported for a hosted npm repository"},
		"snapshot builds proxy": {repo("maven", TypeProxy, "{unused_for: 2d, keep_snapshot_builds: 3}"), "keep_snapshot_builds: not supported for a proxy maven repository"},
		"negative builds":       {repo("maven", TypeHosted, "{keep_snapshot_builds: -1, keep_last: 2}"), "keep_snapshot_builds: must be at least 1"},
		"too many builds":       {repo("maven", TypeHosted, "{keep_snapshot_builds: 101}"), "keep_snapshot_builds: must be at most 100, got 101"},
		"maven criteria":        {repo("maven", TypeHosted, "{untagged_after: 7d}"), "it supports keep_last, older_than, unused_for, keep_snapshot_builds"},
		"order on maven":        {repo("maven", TypeHosted, "{keep_snapshot_builds: 1, order: version}"), "order: version is allowed only on a hosted npm or pypi"},
		"negative older_than":   {repo("npm", TypeHosted, "{older_than: -1h, keep_last: 1}"), "older_than: must not be negative"},
		"untagged floor":        {repo("oci", TypeHosted, "{untagged_after: 10m}"), "untagged_after: must be at least 1h0m0s"},
		"packages pattern":      {repo("npm", TypeHosted, "{keep_last: 1, packages: ['a//b']}"), "packages[0]"},
		"per_package hosted":    {repo("npm", TypeHosted, "{keep_last: 1, audit: per_package}"), "allowed only on a proxy"},
		"audit value":           {repo("npm", TypeHosted, "{keep_last: 1, audit: some}"), "audit: must be per_unit or per_package"},
		"order value":           {repo("npm", TypeHosted, "{keep_last: 1, order: semver}"), "order: must be publish or version"},
		"order on generic":      {repo("generic", TypeHosted, "{keep_last: 1, order: version}"), "order: version is allowed only on a hosted npm or pypi"},
		"order on proxy":        {repo("npm", TypeProxy, "{unused_for: 2d, order: version}"), "order: version is allowed only on a hosted npm or pypi"},
		"release_type value":    {repo("npm", TypeHosted, "{keep_last: 1, release_type: beta}"), `release_type: must be prerelease or release, got "beta"`},
		"release_type alone":    {repo("npm", TypeHosted, "{release_type: prerelease}"), "needs at least one criterion (keep_last, older_than, unused_for)"},
		"release_type builds":   {repo("maven", TypeHosted, "{release_type: prerelease, keep_snapshot_builds: 3}"), "release_type: needs keep_last, older_than or unused_for"},
		"release and builds":    {repo("maven", TypeHosted, "{release_type: release, keep_last: 3, keep_snapshot_builds: 3}"), "release_type: release cannot be combined with keep_snapshot_builds"},
		"release_type generic":  {repo("generic", TypeHosted, "{keep_last: 1, release_type: release}"), "release_type: not supported for a hosted generic repository"},
		"release_type oci":      {repo("oci", TypeHosted, "{keep_last_tags: 1, release_type: release}"), "release_type: not supported for a hosted oci repository"},
		"release_type proxy":    {repo("npm", TypeProxy, "{unused_for: 2d, release_type: prerelease}"), "release_type: not supported for a proxy npm repository"},
		"versions alone":        {repo("npm", TypeHosted, "{versions: ['1.*']}"), "needs at least one criterion (keep_last, older_than, unused_for)"},
		"versions pattern":      {repo("npm", TypeHosted, "{keep_last: 1, versions: ['1.*', '[']}"), "retention.versions[1]"},
		"versions empty":        {repo("npm", TypeHosted, "{keep_last: 1, versions: ['']}"), "retention.versions[0]"},
		"versions inner **":     {repo("npm", TypeHosted, "{keep_last: 1, versions: ['1.**']}"), "must be a whole segment"},
		"block versions files":  {repo("generic", TypeHosted, "{keep_last: 1, versions: ['1.*']}"), "retention.versions: not supported for a hosted generic repository"},
		"block versions proxy":  {repo("npm", TypeProxy, "{unused_for: 2d, versions: ['1.*']}"), "retention.versions: not supported for a proxy repository"},
		"versions untagged":     {repo("oci", TypeHosted, "{untagged_after: 7d, versions: ['pr-*']}"), "retention.versions: needs keep_last_tags"},
		"dist_tags on pypi":     {repo("pypi", TypeHosted, "{keep_last: 1, protect: {dist_tags: all}}"), "dist_tags: set only on a hosted npm repository"},
		"dist_tag value":        {repo("npm", TypeHosted, "{keep_last: 1, protect: {dist_tags: ['a b']}}"), "dist_tags[0]"},
		"promoted on proxy":     {repo("npm", TypeProxy, "{unused_for: 2d, protect: {promoted: true}}"), "promoted: set only on a hosted npm or pypi"},
		"versions on generic":   {repo("generic", TypeHosted, "{keep_last: 1, protect: {versions: [a]}}"), "versions: set only on"},
		"version value":         {repo("npm", TypeHosted, "{keep_last: 1, protect: {versions: ['']}}"), "versions[0]"},
		"protect packages":      {repo("npm", TypeHosted, "{keep_last: 1, protect: {packages: ['']}}"), "protect.packages[0]"},
		"tags on npm":           {repo("npm", TypeHosted, "{keep_last: 1, protect: {tags: [latest]}}"), "tags: set only on a hosted oci"},
		"tag pattern":           {repo("oci", TypeHosted, "{keep_last_tags: 1, protect: {tags: ['[']}}"), "tags[0]"},
		"digests on npm":        {repo("npm", TypeHosted, "{keep_last: 1, protect: {digests: ['sha256:00']}}"), "digests: set only on a hosted oci"},
		"builds on proxy":       {repo("npm", TypeProxy, "{unused_for: 2d, protect: {builds: 1}}"), "builds: set only on a hosted repository"},
		"builds below 1":        {repo("npm", TypeHosted, "{keep_last: 1, protect: {builds: -1}}"), "builds: must be 1 to 1000"},
		"builds over bound":     {repo("oci", TypeHosted, "{keep_last_tags: 1, protect: {builds: 1001}}"), "builds: must be 1 to 1000"},
		"digest value":          {repo("oci", TypeHosted, "{keep_last_tags: 1, protect: {digests: ['sha256:XY']}}"), "digests[0]"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(c.cfg))
			if err == nil || !strings.Contains(err.Error(), c.want) || !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

// TestRetentionVersionsFormats: every hosted format whose units are versions
// or tags takes versions.
func TestRetentionVersionsFormats(t *testing.T) {
	for _, format := range []string{FormatNPM, FormatPyPI, FormatGo, FormatCargo, FormatMaven, FormatOCI, FormatApt, FormatRPM, FormatAPK, FormatHelm,
		FormatNuGet, FormatComposer, FormatConan, FormatConda, FormatRubyGems, FormatTerraform, FormatGeneric} {
		b := &RepositoryRetention{Versions: []string{"*-dev"}, KeepLast: 1}
		if format == FormatOCI {
			b = &RepositoryRetention{Versions: []string{"*-dev"}, KeepLastTags: 1, UntaggedAfter: Duration(24 * time.Hour)}
		}
		err := ValidateRetention(Repository{Name: "r", Format: format, Type: TypeHosted, Retention: b})
		if (err == nil) != (format != FormatGeneric) {
			t.Errorf("%s: %v", format, err)
		}
	}
	// keep_snapshot_builds judges the builds of the versions selected.
	if err := ValidateRetention(Repository{Name: "r", Format: FormatMaven, Type: TypeHosted,
		Retention: &RepositoryRetention{Versions: []string{"2.*"}, KeepSnapshotBuilds: 3}}); err != nil {
		t.Error(err)
	}
}

func TestRetentionBlockValidation(t *testing.T) {
	for name, c := range map[string]struct{ yaml, want string }{
		"mode":         {"retention: {mode: wipe}", "retention.mode: must be dry-run or delete"},
		"interval":     {"retention: {interval: 1s}", "retention.interval: must be at least 1m0s"},
		"min_age":      {"retention: {min_age: 10m}", "retention.min_age: must be at least 1h0m0s"},
		"arm_after":    {"retention: {interval: 48h}", "retention.arm_after: must be at least interval"},
		"fraction":     {"retention: {max_delete_fraction: 0}", "retention.max_delete_fraction"},
		"units":        {"retention: {max_delete_units: -1}", "retention.max_delete_units: must not be negative"},
		"facts_grace":  {"retention: {facts_grace: 1m}", "retention.facts_grace: must be at least 1h0m0s"},
		"batch":        {"retention: {batch: 0}", "retention.batch: must be from 1 to 10000"},
		"history":      {"retention: {history: 0}", "retention.history: must be positive"},
		"resolution":   {"access: {resolution: 1s}", "access.resolution: must be at least 1m0s"},
		"flush":        {"access: {flush_interval: 0}", "access.flush_interval: must be at least 1s"},
		"pending":      {"access: {max_pending: 10}", "access.max_pending: must be from 1000 to 10000000"},
		"loss > floor": {"access: {resolution: 23h, flush_interval: 2h}", "must be less than retention.min_age"},
		// Two replicas can each skip a key for resolution: the lag is
		// twice resolution.
		"cross-replica lag": {"access: {resolution: 12h, flush_interval: 1s}", "twice resolution plus flush_interval"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(minimal + c.yaml + "\n"))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestRetentionDistTagsYAML(t *testing.T) {
	var d RetentionDistTags
	for _, bad := range []string{"some", "{a: b}"} {
		if err := yaml.Unmarshal([]byte(bad), &d); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := yaml.Unmarshal([]byte("[1, [2]]"), &d); err == nil {
		t.Error("a nested list accepted")
	}
	if err := yaml.Unmarshal([]byte("[]"), &d); err != nil || d.All || d.Tags == nil || len(d.Tags) != 0 {
		t.Errorf("[] = %+v, %v", d, err)
	}
	for _, c := range []struct {
		d    RetentionDistTags
		want string
	}{{RetentionDistTags{All: true}, "all\n"}, {RetentionDistTags{Tags: []string{"a"}}, "- a\n"}, {RetentionDistTags{}, "[]\n"}} {
		b, err := yaml.Marshal(c.d)
		if err != nil || string(b) != c.want {
			t.Errorf("Marshal(%+v) = %q, %v; want %q", c.d, b, err, c.want)
		}
	}
}

func TestRetentionHashAndClone(t *testing.T) {
	var nilBlock *RepositoryRetention
	if nilBlock.Hash() != "" || nilBlock.clone() != nil {
		t.Error("a nil block")
	}
	cfg := mustParse(t, retentionBase)
	s, _ := cfg.Repository("npm-staging")
	h := s.Retention.Hash()
	if len(h) != 16 {
		t.Fatalf("hash = %q", h)
	}
	c := s.Clone()
	c.Retention.Protect.DistTags.Tags[0] = "changed"
	*c.Retention.Protect.Promoted = true
	c.Retention.Packages[0] = "x"
	if s.Retention.Protect.DistTags.Tags[0] != "latest" || s.Retention.Protect.ProtectsPromoted() || s.Retention.Packages[0] != "@acme/*" {
		t.Error("Clone shares the retention block")
	}
	if c.Retention.Hash() == h {
		t.Error("a changed block has the same hash")
	}
	if again, _ := cfg.Repository("npm-staging"); again.Retention.Hash() != h {
		t.Error("the hash is not stable")
	}
}

func TestRetentionRuntimeRoundTrip(t *testing.T) {
	cfg := mustParse(t, retentionBase)
	for _, name := range []string{"npm-staging", "npm-prod", "npm-proxy", "files", "images"} {
		r, _ := cfg.Repository(name)
		b, err := MarshalRepositoryJSON(r)
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseRepositoryJSON(b)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, b)
		}
		if back.Retention.Hash() != r.Retention.Hash() {
			t.Errorf("%s: the block changed through JSON:\n%s", name, b)
		}
	}
	// A runtime repository's block is validated with it.
	base := mustParse(t, minimal)
	if _, err := base.MergeRuntimeRepository(Repository{Name: "rt", Format: FormatNPM, Type: TypeHosted,
		Retention: &RepositoryRetention{UnusedFor: Duration(time.Hour)}}); err == nil || !strings.Contains(err.Error(), "retention.unused_for") {
		t.Errorf("runtime merge = %v", err)
	}
}

func TestValidateRetention(t *testing.T) {
	if err := ValidateRetention(Repository{Name: "r", Format: FormatNPM, Type: TypeHosted, Retention: &RepositoryRetention{KeepLast: 1}}); err != nil {
		t.Errorf("valid block = %v", err)
	}
	err := ValidateRetention(Repository{Name: "r", Format: FormatNPM, Type: TypeHosted, Retention: &RepositoryRetention{UnusedFor: Duration(time.Hour)}})
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Path != "retention.unused_for" {
		t.Errorf("err = %v", err)
	}
	if err := ValidateRetention(Repository{Name: "r"}); err != nil {
		t.Errorf("no block = %v", err)
	}
}

// TestRetentionNeedsAccess checks unused_for and untagged_after are
// refused while access tracking is off: every unit would look unused.
func TestRetentionNeedsAccess(t *testing.T) {
	for name, c := range map[string]struct{ block, want string }{
		"unused_for":     {"{format: npm, type: hosted, retention: {unused_for: 8d}}", "retention.unused_for: needs access tracking"},
		"untagged_after": {"{format: oci, type: hosted, retention: {untagged_after: 2h}}", "retention.untagged_after: needs access tracking"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := minimal + "  - {name: x, " + c.block[1:] + "\naccess: {enabled: false}\n"
			if _, err := Parse(strings.NewReader(cfg)); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
	// keep_last needs no tracking.
	if _, err := Parse(strings.NewReader(minimal + "  - {name: x, format: npm, type: hosted, retention: {keep_last: 2}}\naccess: {enabled: false}\n")); err != nil {
		t.Errorf("keep_last without tracking: %v", err)
	}
}

// TestKeepSnapshotBuildsCeiling: the ceiling itself is accepted, one over
// it refused, in the file and in a runtime repository alike.
func TestKeepSnapshotBuildsCeiling(t *testing.T) {
	block := func(n int) string {
		return retentionBase + fmt.Sprintf("  - {name: x, format: maven, type: hosted, retention: {keep_snapshot_builds: %d}}\n", n)
	}
	cfg := mustParse(t, block(MaxKeepSnapshotBuilds))
	if r, _ := cfg.Repository("x"); r.Retention.KeepSnapshotBuilds != MaxKeepSnapshotBuilds {
		t.Errorf("retention = %+v", r.Retention)
	}
	if _, err := Parse(strings.NewReader(block(MaxKeepSnapshotBuilds + 1))); err == nil || !strings.Contains(err.Error(), "keep_snapshot_builds: must be at most 100") {
		t.Errorf("one over the ceiling: %v", err)
	}
}
