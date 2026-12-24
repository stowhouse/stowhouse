package npm

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// TestAttachmentFilterData checks what the filter hands the sink for data
// strings spelled every way JSON allows, and what it refuses that the
// decoder, seeing only "", could not.
func TestAttachmentFilterData(t *testing.T) {
	for _, tc := range []struct {
		data, want string
		bad        bool
	}{
		{data: `eA==`, want: "eA=="},
		{data: `e\/A\\\"\u003D=`, want: `e/A\"==`},
		{data: `eA\n\r\t\b\f==`, want: "eA\n\r\t\b\f=="},
		{data: `\u0065\u0041`, want: "eA"},
		{data: `\u00e9\u2014`, want: "é—"},
		{data: "e\u00e9A — x\x7f", want: "eéA — x\x7f"},
		{data: "a\uFFFDb", want: "a\uFFFDb"},
		{data: `\ud83d\ude00`, bad: true},
		{data: `\udc00`, bad: true},
		{data: `\u00g9`, bad: true},
		{data: `\x41`, bad: true},
		{data: "e\x01A", bad: true},
		{data: "e\xffA", bad: true},
		{data: "e\xe2\x80A", bad: true},
		{data: "e\xc0\x80A", bad: true},
	} {
		body := `{"_attachments":{"p.tgz":{"length":1,"data":"` + tc.data + `"}},"name":"p"}`
		sink := &recordSink{}
		b, err := parsePutBody(iotest.OneByteReader(strings.NewReader(body)), sink)
		switch {
		case tc.bad:
			if !errors.Is(err, errBadBody) || sink.open {
				t.Errorf("data %q: %v, sink open %t; want errBadBody", tc.data, err, sink.open)
			}
		case err != nil || len(sink.data) != 1 || sink.data[0].String() != tc.want || b.name != "p" || b.attachments[0].length != 1:
			t.Errorf("data %q: %+v, %v; sunk %d strings, want %q", tc.data, b, err, len(sink.data), tc.want)
		}
	}
}

// TestAttachmentFilterPaths checks that only the data of an attachment is
// diverted, under escaped member names too, and that long keys are passed
// through without being compared.
func TestAttachmentFilterPaths(t *testing.T) {
	long := strings.Repeat("k", maxKeyBytes+10)
	for _, tc := range []struct {
		body string
		want []string
	}{
		{`{"_attachments":{"a":{"data":"one"},"b":{"data":"two"}}}`, []string{"one", "two"}},
		{`{"\u005fattachments":{"a\"":{"d\u0061ta":"x"}}}`, []string{"x"}},
		{`{"other":{"a":{"data":"no"}},"_attachments":{}}`, nil},
		{`{"versions":{"1.0.0":{"_attachments":{"a":{"data":"no"}}}}}`, nil},
		{`{"` + long + `":"v","_attachments":{"a":{"data":"x","` + long + `":{"data":"no"}}}}`, []string{"x"}},
		{`{"readme":"\"_attachments\": {\"a\": {\"data\": \"no\"}}","_attachments":{"a":{"x":["data"],"data":"y"}}}`, []string{"y"}},
	} {
		sink := &recordSink{}
		if _, err := parsePutBody(strings.NewReader(tc.body), sink); err != nil {
			t.Errorf("%s: %v", tc.body, err)
			continue
		}
		var got []string
		for _, d := range sink.data {
			got = append(got, d.String())
		}
		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s: sunk %q, want %q", tc.body, got, tc.want)
		}
	}
}

// TestAttachmentFilterErrors checks that the sink's errors and a body that
// fails inside a data string end the parse, and that the sink is told to
// abort a data string the parse leaves open.
func TestAttachmentFilterErrors(t *testing.T) {
	body := `{"_attachments":{"a":{"data":"eA=="}}}`
	boom := errors.New("boom")
	if _, err := parsePutBody(strings.NewReader(body), &recordSink{beginErr: boom}); !errors.Is(err, boom) {
		t.Errorf("begin error: %v", err)
	}
	if _, err := parsePutBody(strings.NewReader(body), &recordSink{endErr: boom}); !errors.Is(err, boom) {
		t.Errorf("end error: %v", err)
	}
	sink := &recordSink{}
	cut := body[:strings.Index(body, "eA")+1]
	if _, err := parsePutBody(io.MultiReader(strings.NewReader(cut), iotest.ErrReader(boom)), sink); !errors.Is(err, boom) || !errors.Is(sink.aborted, boom) {
		t.Errorf("read error in the data: %v, aborted with %v", err, sink.aborted)
	}
	sink = &recordSink{}
	if _, err := parsePutBody(strings.NewReader(cut), sink); !errors.Is(err, errBadBody) || sink.aborted == nil || sink.open {
		t.Errorf("truncated in the data: %v, aborted with %v", err, sink.aborted)
	}
	// A sink whose writer fails stops the parse with its error.
	ws := &writeFailSink{err: boom}
	if _, err := parsePutBody(strings.NewReader(body), ws); !errors.Is(err, boom) {
		t.Errorf("write error: %v", err)
	}
	// An empty read buffer reads nothing.
	f := newAttachmentFilter(strings.NewReader(body), &recordSink{})
	if n, err := f.Read(nil); n != 0 || err != nil {
		t.Errorf("Read(nil) = %d, %v", n, err)
	}
}

type writeFailSink struct {
	recordSink
	err error
}

func (s *writeFailSink) begin(string) (io.Writer, error) { return failWriter{s.err}, nil }

type failWriter struct{ err error }

func (w failWriter) Write([]byte) (int, error) { return 0, w.err }

// TestAttachmentFilterMemory is the guard on publish memory: the decoder
// never sees a tarball's data, so its buffer stays the size of the rest
// of the document, however large the tarball.
func TestAttachmentFilterMemory(t *testing.T) {
	tgz := bytes.Repeat([]byte{7}, 1<<20)
	body := fmt.Sprintf(`{"name":"p","versions":{"1.0.0":{"name":"p","version":"1.0.0"}},"_attachments":{"p-1.0.0.tgz":{"data":%q}}}`,
		base64.StdEncoding.EncodeToString(tgz))
	var passed countingWriter
	sink := &recordSink{}
	f := newAttachmentFilter(strings.NewReader(body), sink)
	if _, err := io.Copy(&passed, f); err != nil {
		t.Fatal(err)
	}
	if passed.n > 200 || sink.data[0].Len() != base64.StdEncoding.EncodedLen(len(tgz)) {
		t.Errorf("the decoder was passed %d bytes; the sink got %d", passed.n, sink.data[0].Len())
	}
}
