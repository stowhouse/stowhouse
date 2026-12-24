package npm

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/hosted"
)

func hostedStoredForTest() hosted.Stored {
	return hosted.Stored{Digest: blob.Sum([]byte("x")), Size: 1, SHA1: make([]byte, 20), SHA512: make([]byte, 64)}
}

// recordSink is a dataSink that keeps what it is handed, for tests.
type recordSink struct {
	data             []bytes.Buffer
	names            []string
	open             bool
	ended            int
	aborted          error
	beginErr, endErr error
}

func (s *recordSink) begin(name string) (io.Writer, error) {
	if s.beginErr != nil {
		return nil, s.beginErr
	}
	s.names = append(s.names, name)
	s.data = append(s.data, bytes.Buffer{})
	s.open = true
	return &s.data[len(s.data)-1], nil
}

func (s *recordSink) end() error {
	s.open = false
	s.ended++
	return s.endErr
}

func (s *recordSink) abort(err error) { s.open, s.aborted = false, err }

// FuzzParsePutBody checks that the publish-body parser never panics, that
// every error it returns for a document is errBadBody, that what it
// accepts is consistent (each version it keeps is a JSON object it can
// read), and that the attachment filter agrees with a plain decode of the
// whole document: an accepted body is valid JSON, and the data its sink
// received for each attachment is that attachment's "data" string,
// however escaped.
func FuzzParsePutBody(f *testing.F) {
	for _, s := range []string{
		`{}`,
		`{"name":"p","versions":{"1.0.0":{"name":"p","version":"1.0.0","dist":{"shasum":"x"}}},"dist-tags":{"latest":"1.0.0"},"_attachments":{"p-1.0.0.tgz":{"data":"eA==","length":1}}}`,
		`{"versions":null,"dist-tags":null,"_attachments":null}`,
		`{"_attachments":{"a":{"data":"!!"}}}`,
		`{"_attachments":{"a":{"length":1,"data":"e\/A\u003d=\n"}}}`,
		`{"_attachm\u0065nts":{"a\"b":{"d\u0061ta":"eA=="}},"x":"\"data\""}`,
		`{"x":{"_attachments":{"a":{"data":"eA=="}}},"_attachments":{"a":{"data":["eA=="]}}}`,
		`{"_attachments":{"a":{"data":"e\u00e9"}}}`,
		`{"name":"a","name":"b"}`,
		`[1]`,
		`{"versions":{"1":2}}`,
		`{"_attachments":{"a":{"data":"","length":1e3}}}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		sink := &recordSink{}
		b, err := parsePutBody(bytes.NewReader(in), sink)
		if sink.open {
			t.Fatalf("parsePutBody(%q) left a data string open in the sink", in)
		}
		if err != nil {
			if !errors.Is(err, errBadBody) {
				t.Fatalf("parsePutBody(%q): error %v is not errBadBody", in, err)
			}
			return
		}
		if len(b.order) != len(b.versions) {
			t.Fatalf("order %v and versions %d disagree", b.order, len(b.versions))
		}
		for _, v := range b.order {
			if _, err := readManifest(b.versions[v]); err != nil {
				t.Fatalf("kept manifest %q does not read: %v", b.versions[v], err)
			}
		}
		// Maps match member names exactly, as the parser does.
		var doc map[string]any
		if err := json.Unmarshal(in, &doc); err != nil {
			t.Fatalf("parsePutBody accepted %q, which does not decode: %v", in, err)
		}
		atts, _ := doc["_attachments"].(map[string]any)
		if len(b.attachments) != len(atts) || len(sink.data) != len(b.attachments) || sink.ended != len(sink.data) {
			t.Fatalf("%q: %d attachments, %d in the document, %d data strings sunk, %d ended",
				in, len(b.attachments), len(atts), len(sink.data), sink.ended)
		}
		for i, a := range b.attachments {
			att, _ := atts[a.name].(map[string]any)
			want, ok := att["data"].(string)
			if !ok || sink.data[i].String() != want {
				t.Fatalf("%q: attachment %q sunk %q, decodes to %v", in, a.name, sink.data[i].String(), att["data"])
			}
			if sink.names[i] != a.name && (sink.names[i] != "" || len(a.name) < maxKeyBytes/6) {
				t.Fatalf("%q: attachment %q sunk under name %q", in, a.name, sink.names[i])
			}
		}
	})
}

// FuzzParseHostedPath checks that an accepted path has a valid package
// name where one is expected and a usable tag and revision.
func FuzzParseHostedPath(f *testing.F) {
	for _, s := range []string{"/p", "/@s%2fp/-rev/1-a", "/-/npm/v1/attestations/@s/p@1.0.0", "/-/npm/v1/attestations/p@1.0.0", "/@s/p/-/p-1.0.0.tgz/-rev/2", "/-/whoami", "/-/package/@s/p/dist-tags/next", "/-/package/p/dist-tags"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		rt, err := parseHostedPath(in)
		if err != nil {
			return
		}
		switch rt.kind {
		case routePackument, routeTarball, routeDistTags, routeDistTag, routeAttestations:
			if validName(rt.name) != nil {
				t.Fatalf("parseHostedPath(%q) accepted name %q", in, rt.name)
			}
		}
		if rt.kind == routeAttestations && (rt.version == "" || strings.ContainsAny(rt.version, "/\\")) {
			t.Fatalf("parseHostedPath(%q) accepted attestations version %q", in, rt.version)
		}
		if rt.kind == routeDistTag && !validTag(rt.tag) {
			t.Fatalf("parseHostedPath(%q) accepted tag %q", in, rt.tag)
		}
		if strings.ContainsAny(rt.rev, "/\\") {
			t.Fatalf("parseHostedPath(%q) accepted rev %q", in, rt.rev)
		}
	})
}
