package config

import (
	"errors"
	"maps"
	"strings"
	"testing"
	"time"
)

const quotaHead = `
version: 1
file_definitions_enabled: true
auth: {anonymous_read: true}
storage:
  blob: {type: fs, fs: {path: /data/blobs}}
`

const quotaBase = quotaHead + `usage: {reconcile_interval: 6h}
repositories:
  - {name: npm-internal, format: npm, type: hosted, quota: {max_bytes: 1000}}
  - {name: images, format: oci, type: hosted, quota: {max_bytes: 2000}}
  - {name: npm-proxy, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}, cache: {max_bytes: 500}}
  - {name: plain, format: npm, type: hosted}
`

func TestParseQuota(t *testing.T) {
	cfg := mustParse(t, quotaBase)
	if cfg.Usage.ReconcileInterval.Std() != 6*time.Hour {
		t.Errorf("usage.reconcile_interval = %s", cfg.Usage.ReconcileInterval)
	}
	for name, want := range map[string][2]int64{"npm-internal": {1000, 0}, "images": {2000, 0}, "npm-proxy": {0, 500}, "plain": {0, 0}} {
		r, ok := cfg.Repository(name)
		if !ok {
			t.Fatalf("no repository %s", name)
		}
		if r.QuotaBytes() != want[0] || r.CacheBytes() != want[1] {
			t.Errorf("%s: quota %d cache %d, want %v", name, r.QuotaBytes(), r.CacheBytes(), want)
		}
	}
	if d := mustParse(t, minimal); d.Usage.ReconcileInterval.Std() != 24*time.Hour {
		t.Errorf("default usage.reconcile_interval = %s", d.Usage.ReconcileInterval)
	}
}

func TestQuotaValidation(t *testing.T) {
	for name, c := range map[string]struct{ repo, want string }{
		"quota on a proxy": {`{name: x, format: npm, type: proxy, upstream: {url: "https://up.example"}, quota: {max_bytes: 1}}`,
			"repositories[0].quota: set only when type is hosted"},
		"quota on a group": {`{name: x, format: npm, type: group, group: {members: [y]}, quota: {max_bytes: 1}}`, "quota: set only when type is hosted"},
		"zero quota":       {`{name: x, format: npm, type: hosted, quota: {max_bytes: 0}}`, "quota.max_bytes: must be positive"},
		"negative quota":   {`{name: x, format: generic, type: hosted, quota: {max_bytes: -5}}`, "quota.max_bytes: must be positive"},
		"cache on hosted":  {`{name: x, format: npm, type: hosted, cache: {max_bytes: 1}}`, "cache: set only when type is proxy"},
		"short evict interval": {`{name: x, format: npm, type: proxy, upstream: {url: "https://up.example"}, cache: {max_bytes: 1, evict_interval: 30s}}`,
			"cache.evict_interval: must be at least 1m0s"},
		"negative evict interval": {`{name: x, format: npm, type: proxy, upstream: {url: "https://up.example"}, cache: {max_bytes: 1, evict_interval: -5m}}`,
			"cache.evict_interval: must be at least 1m0s"},
		"zero cache": {`{name: x, format: npm, type: proxy, upstream: {url: "https://up.example"}, cache: {max_bytes: 0}}`,
			"cache.max_bytes: must be positive"},
	} {
		t.Run(name, func(t *testing.T) {
			src := quotaHead + "repositories:\n  - " + c.repo + "\n  - {name: y, format: npm, type: proxy, upstream: {url: \"https://up.example\"}}\n"
			_, err := Parse(strings.NewReader(src))
			if err == nil || !strings.Contains(err.Error(), c.want) || !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
	if _, err := Parse(strings.NewReader(minimal + "usage: {reconcile_interval: 1s}\n")); err == nil ||
		!strings.Contains(err.Error(), "usage.reconcile_interval: must be at least 1m0s") {
		t.Errorf("short reconcile interval: %v", err)
	}
}

func TestQuotaRuntimeRoundTripAndClone(t *testing.T) {
	cfg := mustParse(t, quotaBase)
	for _, name := range []string{"npm-internal", "npm-proxy"} {
		r, _ := cfg.Repository(name)
		b, err := MarshalRepositoryJSON(r)
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseRepositoryJSON(b)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, b)
		}
		if back.QuotaBytes() != r.QuotaBytes() || back.CacheBytes() != r.CacheBytes() {
			t.Errorf("%s changed through JSON:\n%s", name, b)
		}
	}
	// A runtime repository's blocks are validated with it, and a merged
	// copy shares nothing with the one given.
	base := mustParse(t, minimal)
	if _, err := base.MergeRuntimeRepository(Repository{Name: "rt", Format: FormatNPM, Type: TypeHosted,
		Cache: &RepositoryCache{MaxBytes: 1}}); err == nil || !strings.Contains(err.Error(), "cache: set only when type is proxy") {
		t.Errorf("runtime merge = %v", err)
	}
	in := Repository{Name: "rt", Format: FormatNPM, Type: TypeHosted, Quota: &RepositoryQuota{MaxBytes: 7}}
	r, err := base.MergeRuntimeRepository(in)
	if err != nil {
		t.Fatal(err)
	}
	if r.QuotaBytes() != 7 {
		t.Fatalf("merged = %+v", r)
	}
	in.Quota.MaxBytes = 9
	if r.QuotaBytes() != 7 {
		t.Error("the merged repository shares its quota block with the input")
	}
	proxy := Repository{Name: "p", Cache: &RepositoryCache{MaxBytes: 3}}
	c := proxy.Clone()
	proxy.Cache.MaxBytes = 4
	if c.CacheBytes() != 3 {
		t.Error("clone shares the cache block")
	}
}

func TestCacheEvictInterval(t *testing.T) {
	src := quotaHead + `repositories:
  - {name: a, format: npm, type: proxy, upstream: {url: "https://up.example"}, cache: {max_bytes: 500, evict_interval: 5m}}
  - {name: b, format: npm, type: proxy, upstream: {url: "https://up.example"}, cache: {max_bytes: 500}}
  - {name: c, format: npm, type: proxy, upstream: {url: "https://up.example"}}
`
	cfg, err := Parse(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []time.Duration{5 * time.Minute, 0, 0} {
		if got := cfg.Repositories[i].CacheEvictInterval(); got != want {
			t.Errorf("%s: evict interval %s, want %s", cfg.Repositories[i].Name, got, want)
		}
	}
	// Off a proxy, or without a budget, the key means nothing.
	r := Repository{Type: TypeHosted, Cache: &RepositoryCache{MaxBytes: 1, EvictInterval: Duration(time.Hour)}}
	if r.CacheEvictInterval() != 0 {
		t.Error("a hosted repository has an evict interval")
	}
}

func TestParseNamespaceQuotas(t *testing.T) {
	cfg := mustParse(t, quotaHead+`repositories:
  - {name: npm-internal, format: npm, type: hosted, quota: {max_bytes: 1000, namespaces: {"@acme": 400, "@tools": 100}}}
  - {name: images, format: oci, type: hosted, quota: {namespaces: {team-a: 2000}}}
  - {name: files, format: generic, type: hosted, quota: {namespaces: {releases: 5}}}
  - {name: mvn, format: maven, type: hosted, quota: {namespaces: {com.example: 7}}}
  - {name: plain, format: npm, type: hosted, quota: {max_bytes: 10}}
`)
	for name, want := range map[string]struct {
		max int64
		ns  map[string]int64
	}{
		"npm-internal": {1000, map[string]int64{"@acme": 400, "@tools": 100}},
		"images":       {0, map[string]int64{"team-a": 2000}},
		"files":        {0, map[string]int64{"releases": 5}},
		"mvn":          {0, map[string]int64{"com.example": 7}},
		"plain":        {10, nil},
	} {
		r, ok := cfg.Repository(name)
		if !ok {
			t.Fatalf("no repository %s", name)
		}
		if r.QuotaBytes() != want.max || !maps.Equal(r.NamespaceQuotas(), want.ns) {
			t.Errorf("%s: quota %d namespaces %v, want %+v", name, r.QuotaBytes(), r.NamespaceQuotas(), want)
		}
		b, err := MarshalRepositoryJSON(r)
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseRepositoryJSON(b)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, b)
		}
		if back.QuotaBytes() != want.max || !maps.Equal(back.NamespaceQuotas(), want.ns) {
			t.Errorf("%s changed through JSON:\n%s", name, b)
		}
	}
	if (Repository{}).NamespaceQuotas() != nil {
		t.Error("a repository without a quota block has namespace limits")
	}
	// A merged runtime copy shares no map with the one given.
	base := mustParse(t, minimal)
	given := Repository{Name: "rt", Format: FormatNPM, Type: TypeHosted,
		Quota: &RepositoryQuota{Namespaces: map[string]int64{"@acme": 5}}}
	merged, err := base.MergeRuntimeRepository(given)
	if err != nil {
		t.Fatal(err)
	}
	given.Quota.Namespaces["@acme"] = 99
	if merged.NamespaceQuotas()["@acme"] != 5 {
		t.Errorf("the merged repository shares its namespace limits: %v", merged.NamespaceQuotas())
	}
}

func TestNamespaceQuotaValidation(t *testing.T) {
	for name, c := range map[string]struct{ repo, want string }{
		"on a proxy": {`{name: x, format: npm, type: proxy, upstream: {url: "https://up.example"}, quota: {namespaces: {"@a": 1}}}`,
			"repositories[0].quota: set only when type is hosted"},
		"empty quota block":  {`{name: x, format: npm, type: hosted, quota: {}}`, "quota.max_bytes: must be positive"},
		"negative max_bytes": {`{name: x, format: npm, type: hosted, quota: {max_bytes: -1, namespaces: {"@a": 1}}}`, "quota.max_bytes: must be positive"},
		"zero limit":         {`{name: x, format: npm, type: hosted, quota: {namespaces: {"@a": 0}}}`, `quota.namespaces["@a"]: must be positive`},
		"negative limit":     {`{name: x, format: oci, type: hosted, quota: {namespaces: {team: -3}}}`, `quota.namespaces["team"]: must be positive`},
		"npm without @":      {`{name: x, format: npm, type: hosted, quota: {namespaces: {acme: 1}}}`, `quota.namespaces["acme"]: an npm namespace is a scope`},
		"npm bare @":         {`{name: x, format: npm, type: hosted, quota: {namespaces: {"@": 1}}}`, `quota.namespaces["@"]: an npm namespace is a scope`},
		"npm doubled @":      {`{name: x, format: npm, type: hosted, quota: {namespaces: {"@@acme": 1}}}`, `quota.namespaces["@@acme"]: an npm namespace is a scope`},
		"npm colon":          {`{name: x, format: npm, type: hosted, quota: {namespaces: {"@acme:foo": 1}}}`, `quota.namespaces["@acme:foo"]: an npm namespace is a scope`},
		"npm leading dot":    {`{name: x, format: npm, type: hosted, quota: {namespaces: {"@.acme": 1}}}`, `quota.namespaces["@.acme"]: an npm namespace is a scope`},
		"maven wildcard":     {`{name: x, format: maven, type: hosted, quota: {namespaces: {"com.example.*": 1}}}`, `quota.namespaces["com.example.*"]: a maven namespace is a groupId`},
		"maven empty part":   {`{name: x, format: maven, type: hosted, quota: {namespaces: {"com..example": 1}}}`, `quota.namespaces["com..example"]: a maven namespace is a groupId`},
		"maven trailing dot": {`{name: x, format: maven, type: hosted, quota: {namespaces: {"com.example.": 1}}}`, `quota.namespaces["com.example."]: a maven namespace is a groupId`},
		"a path":             {`{name: x, format: oci, type: hosted, quota: {namespaces: {team/app: 1}}}`, `quota.namespaces["team/app"]: must be one namespace`},
		"oci upper case":     {`{name: x, format: oci, type: hosted, quota: {namespaces: {TEAM: 1}}}`, `quota.namespaces["TEAM"]: an oci namespace is the first path component`},
		"oci pattern":        {`{name: x, format: oci, type: hosted, quota: {namespaces: {"team*": 1}}}`, `quota.namespaces["team*"]: an oci namespace is the first path component`},
		"empty":              {`{name: x, format: generic, type: hosted, quota: {namespaces: {"": 1}}}`, `quota.namespaces[""]: must be one namespace`},
		"maven coordinates":  {`{name: x, format: maven, type: hosted, quota: {namespaces: {"com.example:lib": 1}}}`, `a maven namespace is a groupId`},
		"pypi":               {`{name: x, format: pypi, type: hosted, quota: {namespaces: {team: 1}}}`, `quota.namespaces: set only on npm, oci, generic and maven repositories`},
	} {
		t.Run(name, func(t *testing.T) {
			src := quotaHead + "repositories:\n  - " + c.repo + "\n  - {name: y, format: npm, type: proxy, upstream: {url: \"https://up.example\"}}\n"
			_, err := Parse(strings.NewReader(src))
			if err == nil || !strings.Contains(err.Error(), c.want) || !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}
