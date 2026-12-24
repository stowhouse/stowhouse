package bundle

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"testing"

	"github.com/stowhouse/stowhouse/internal/bundle/record"
)

// swappingFile serves orig until the pass-th read from offset 0 (Verify
// is pass 1, the preflight 2, the apply 3), and swapped from then on: a
// bundle written by someone else after it was verified.
type swappingFile struct {
	orig, swapped []byte
	pass          int

	mu     sync.Mutex
	passes int
	pos    int64
}

func (s *swappingFile) ReadAt(p []byte, off int64) (int, error) {
	s.mu.Lock()
	if off == 0 {
		s.passes++
	}
	b := s.orig
	if s.passes >= s.pass {
		b = s.swapped
	}
	s.mu.Unlock()
	return bytes.NewReader(b).ReadAt(p, off)
}

func (s *swappingFile) Seek(off int64, whence int) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch whence {
	case io.SeekStart:
		s.pos = off
	case io.SeekCurrent:
		s.pos += off
	case io.SeekEnd:
		s.pos = int64(len(s.orig)) + off
	}
	return s.pos, nil
}

// recordsSwap changes old to repl (of the same length) in the record
// parts of b, leaving the blobs alone.
func recordsSwap(t *testing.T, b []byte, old, repl string) []byte {
	t.Helper()
	end := bytes.Index(b, []byte("blobs/sha256/"))
	if end < 0 || !bytes.Contains(b[:end], []byte(old)) {
		t.Fatalf("%q not in the record parts", old)
	}
	out := bytes.Clone(b)
	copy(out[:end], bytes.ReplaceAll(out[:end], []byte(old), []byte(repl)))
	return out
}

// TestImportRefusesRecordsChangedAfterVerify (B1): record parts are read
// again after Verify; a part whose bytes changed since (between Verify
// and the preflight, or between the preflight and the apply) fails the
// import with ErrChanged and nothing of it is applied.
func TestImportRefusesRecordsChangedAfterVerify(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	swapped := recordsSwap(t, b, `"2.0.0"`, `"7.0.0"`)
	for name, pass := range map[string]int{"before preflight": 2, "before apply": 3} {
		t.Run(name, func(t *testing.T) {
			tg := newTarget(t, importConfig(t, nil, nil))
			opts := tg.opts(s.pub)
			opts.SkipPublishPolicy, opts.ImportConfig = true, true
			_, err := Import(t.Context(), &swappingFile{orig: b, swapped: swapped, pass: pass}, opts)
			if !errors.Is(err, ErrChanged) {
				t.Fatalf("import = %v, want ErrChanged", err)
			}
			for _, v := range []string{"2.0.0", "7.0.0"} {
				if _, err := tg.store.GetHostedVersion(t.Context(), "npm-internal", "pkg", v); err == nil {
					t.Errorf("version %s written from a changed part", v)
				}
			}
		})
	}
	t.Run("unchanged", func(t *testing.T) {
		tg := newTarget(t, importConfig(t, nil, nil))
		opts := tg.opts(s.pub)
		opts.SkipPublishPolicy, opts.ImportConfig = true, true
		rep, err := Import(t.Context(), &swappingFile{orig: b, swapped: b, pass: 2}, opts)
		if err != nil || rep.Counts[record.KindHostedVersion].Written == 0 {
			t.Fatalf("import = %+v, %v", rep, err)
		}
	})
}

// TestEachRecordRefusesOtherParts: a part that is not the manifest's
// next one (another name, size or kind) is ErrChanged, never a panic.
func TestEachRecordRefusesOtherParts(t *testing.T) {
	s := importableSource(t)
	b := fullExport(s)
	tg := newTarget(t, importConfig(t, nil, nil))
	vr, err := Verify(t.Context(), bytes.NewReader(b), VerifyOptions{TrustedKeys: tg.opts(s.pub).TrustedKeys})
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(m *Manifest){
		"path":   func(m *Manifest) { m.Records[0].Path = "records/nope/000001.ndjson" },
		"kind":   func(m *Manifest) { m.Records[0].Kind = "nope" },
		"digest": func(m *Manifest) { m.Records[0].SHA256 = "00" },
		"count":  func(m *Manifest) { m.Records[0].Count++ },
		"extra": func(m *Manifest) {
			m.Records = append(m.Records, Part{Kind: "nope", Path: "records/nope/000001.ndjson"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := vr.Manifest
			m.Records = append([]Part(nil), vr.Manifest.Records...)
			change(&m)
			v := *vr
			v.Manifest = m
			im := &importer{f: bytes.NewReader(b), size: int64(len(b)), vr: &v}
			err := im.eachRecord(t.Context(), func(int, int64, record.Record) error { return nil })
			if !errors.Is(err, ErrChanged) {
				t.Errorf("eachRecord = %v, want ErrChanged", err)
			}
		})
	}
}
