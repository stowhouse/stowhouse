package replication

import (
	"bytes"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
)

// FuzzDecodePage feeds the target's page reader arbitrary bodies: it
// never panics, and every line it accepts is a kind a feed carries,
// rewritten to name the target repository.
func FuzzDecodePage(f *testing.F) {
	d := blob.Sum([]byte("x")).String()
	for _, seed := range []string{
		"",
		`{"kind":"hosted_version","v":1,"op":"delete","rec":{"key":["npm","lib","1.0.0"]}}` + "\n",
		`{"kind":"oci_tag","v":1,"op":"delete","rec":{"key":["npm","app","v1"]}}` + "\n" +
			`{"kind":"oci_manifest","v":1,"op":"delete","rec":{"key":["npm","app","` + d + `"]}}` + "\n",
		`{"kind":"hosted_name","v":1,"op":"put","rec":{"repo":"npm","name":"lib","claimed_at":"2026-11-27T10:00:00Z","claimed_by":"ci"}}` + "\n",
		`{"kind":"hosted_name","v":1,"op":"put","rec":{"repo":"other","name":"lib","claimed_at":"2026-11-27T10:00:00Z","claimed_by":"ci"}}` + "\n",
		`{"kind":"hosted_name"`,
	} {
		f.Add([]byte(seed))
	}
	p := &Puller{o: PullerOptions{Repo: config.Repository{Name: "mirror"}}, source: "npm"}
	f.Fuzz(func(t *testing.T, b []byte) {
		ls, _, err := p.decodePage(bytes.NewReader(b), 0)
		if err != nil {
			return
		}
		for _, l := range ls {
			switch r := l.Rec.(type) {
			case *record.Deleted:
				if r.Fields[0] != "mirror" {
					t.Fatalf("delete of %q", r.Fields)
				}
			case *record.Attestation, *record.SBOM:
			default:
				if l.Rec.Key()[0] != "mirror" {
					t.Fatalf("%s record of %q accepted", l.Kind, l.Rec.Key())
				}
			}
		}
	})
}
