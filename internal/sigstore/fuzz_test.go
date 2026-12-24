package sigstore_test

import (
	"testing"

	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/testutil/fakesigstore"
)

// FuzzParseBundle feeds arbitrary bytes to the bundle parser, which reads
// untrusted uploads (npm publish attachments, attestation uploads, upstream
// documents). It must never panic, and whatever it accepts must have a kind
// and version, and a DSSE statement that either parses or is refused.
func FuzzParseBundle(f *testing.F) {
	fs, err := fakesigstore.New()
	if err != nil {
		f.Fatal(err)
	}
	stmt := fakesigstore.Statement(fakesigstore.SLSAProvenanceV1, nil, fakesigstore.SHA256Subject("a", []byte("a")))
	for _, v := range []string{fakesigstore.V01, fakesigstore.V02, fakesigstore.V03} {
		b, err := fs.Attest(fakesigstore.GitHubWorkflow("a/b", "w.yml", "refs/heads/main"), stmt, fakesigstore.Options{Version: v, Timestamp: true})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	b, err := fs.SignBlob(fakesigstore.Identity{Issuer: "i", Subject: "a@example.com"}, []byte("a"), fakesigstore.Options{})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`))
	l, err := fs.CosignSign(fakesigstore.Identity{Issuer: "i", Subject: "a@example.com"}, fakesigstore.SimpleSigning("r/a", "sha256:"+hexOf(make([]byte, 32))), fakesigstore.Options{})
	if err != nil {
		f.Fatal(err)
	}
	doc, err := sigstore.CosignLayer{MediaType: l.MediaType, Data: l.Payload, Annotations: l.Annotations}.Bundle()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(doc)
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := sigstore.ParseBundle(data)
		if err != nil {
			return
		}
		if b.Version == "" || (b.Kind != sigstore.KindDSSE && b.Kind != sigstore.KindMessageSignature && b.Kind != sigstore.KindCosignSignature) {
			t.Fatalf("accepted bundle without version or kind: %+v", b)
		}
		if b.Kind == sigstore.KindCosignSignature && !b.Covers(sigstore.Digest{Algorithm: "sha256", Value: make([]byte, 32)}) && b.Covers(sigstore.Digest{Algorithm: "sha512", Value: make([]byte, 64)}) {
			t.Fatalf("cosign signature covers a sha512 digest: %+v", b)
		}
		if b.Kind == sigstore.KindDSSE {
			if st, err := b.Statement(); err == nil && (len(st.Subjects) == 0 || st.PredicateType == "") {
				t.Fatalf("accepted statement without subjects or predicate type: %+v", st)
			}
		}
	})
}

// FuzzParseStatement feeds arbitrary bytes to the in-toto statement parser.
// Whatever it accepts has a subject, a digest per subject and a predicate
// type, and HasSubject never panics on it.
func FuzzParseStatement(f *testing.F) {
	f.Add(fakesigstore.Statement(fakesigstore.SLSAProvenanceV1, map[string]any{"k": "v"}, fakesigstore.SHA256Subject("a", []byte("a"))))
	f.Add([]byte(`{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"a","digest":{"sha512":"00"}}],"predicateType":"p"}`))
	f.Add([]byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"digest":{"":""}}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		st, err := sigstore.ParseStatement(data)
		if err != nil {
			return
		}
		if len(st.Subjects) == 0 || st.PredicateType == "" {
			t.Fatalf("accepted %q", data)
		}
		for _, s := range st.Subjects {
			if len(s.Digest) == 0 {
				t.Fatalf("accepted subject without digest: %q", data)
			}
		}
		st.HasSubject(sigstore.Digest{Algorithm: "sha256", Value: make([]byte, 32)})
	})
}
