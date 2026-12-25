package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const trashBase = quotaHead + `trash: {enabled: true, retention: 30d, purge_interval: 5m}
repositories:
  - {name: npm-internal, format: npm, type: hosted}
  - {name: short, format: generic, type: hosted, trash: {retention: 2h}}
  - {name: off, format: pypi, type: hosted, trash: {enabled: false}}
  - {name: images, format: oci, type: hosted}
  - {name: npm-proxy, format: npm, type: proxy, upstream: {url: "https://registry.npmjs.org"}}
`

func TestParseTrash(t *testing.T) {
	day := 24 * time.Hour
	cfg := mustParse(t, trashBase)
	if tr := cfg.Trash; !tr.Enabled || tr.Retention.Std() != 30*day || tr.PurgeInterval.Std() != 5*time.Minute {
		t.Errorf("trash = %+v", tr)
	}
	for name, want := range map[string]time.Duration{"npm-internal": 30 * day, "short": 2 * time.Hour, "off": 0, "images": 0, "npm-proxy": 0} {
		r, ok := cfg.Repository(name)
		if !ok {
			t.Fatalf("no repository %s", name)
		}
		if keep, on := cfg.TrashFor(r); keep != want || on != (want > 0) {
			t.Errorf("%s: TrashFor = %s, %v; want %s", name, keep, on, want)
		}
	}
	// Off by default, and a repository may still turn it on for itself.
	d := mustParse(t, quotaHead+`repositories:
  - {name: plain, format: npm, type: hosted}
  - {name: kept, format: npm, type: hosted, trash: {enabled: true}}
`)
	if tr := d.Trash; tr.Enabled || tr.Retention.Std() != 14*day || tr.PurgeInterval.Std() != time.Hour {
		t.Errorf("default trash = %+v", tr)
	}
	plain, _ := d.Repository("plain")
	if _, on := d.TrashFor(plain); on {
		t.Error("the trash is on by default")
	}
	kept, _ := d.Repository("kept")
	if keep, on := d.TrashFor(kept); !on || keep != 14*day {
		t.Errorf("a repository's own trash = %s, %v", keep, on)
	}
	// A replication target mirrors its source: never.
	kept.Replication = &Replication{}
	if _, on := d.TrashFor(kept); on {
		t.Error("the trash is on for a replication target")
	}
}

func TestTrashValidation(t *testing.T) {
	for name, c := range map[string]struct{ src, want string }{
		"short retention": {"trash: {retention: 10m}\n", "trash.retention: must be at least 1h0m0s"},
		"zero retention":  {"trash: {retention: 0}\n", "trash.retention: must be at least 1h0m0s"},
		"long retention":  {"trash: {retention: 4000d}\n", "trash.retention: must be at most"},
		"short purge":     {"trash: {purge_interval: 10s}\n", "trash.purge_interval: must be at least 1m0s"},
		"on a proxy": {"repositories:\n  - {name: x, format: npm, type: proxy, upstream: {url: \"https://up.example\"}, trash: {enabled: true}}\n",
			"repositories[0].trash.enabled: set only when type is hosted"},
		"on oci": {"repositories:\n  - {name: x, format: oci, type: hosted, trash: {enabled: true}}\n",
			"trash.enabled: the trash does not cover format oci"},
		"short repository retention": {"repositories:\n  - {name: x, format: npm, type: hosted, trash: {retention: 1m}}\n",
			"repositories[0].trash.retention: must be at least 1h0m0s"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(quotaHead + c.src))
			if err == nil || !strings.Contains(err.Error(), c.want) || !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
	// Turning it off needs no hosted repository: the key is harmless there.
	mustParse(t, quotaHead+"repositories:\n  - {name: x, format: oci, type: hosted, trash: {enabled: false}}\n")
}

func TestTrashRuntimeRoundTripAndClone(t *testing.T) {
	cfg := mustParse(t, trashBase)
	r, _ := cfg.Repository("short")
	b, err := MarshalRepositoryJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseRepositoryJSON(b)
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if back.Trash == nil || back.Trash.Retention != r.Trash.Retention {
		t.Errorf("changed through JSON:\n%s", b)
	}
	on := true
	in := Repository{Name: "rt", Format: FormatNPM, Type: TypeHosted, Trash: &RepositoryTrash{Enabled: &on}}
	c := in.Clone()
	*in.Trash.Enabled = false
	if !*c.Trash.Enabled {
		t.Error("clone shares the trash block")
	}
}
