package blob

import (
	"testing"
	"time"
)

// TestS3ListMissingLastModified checks a listed object without a
// LastModified, or with one that does not parse, is still listed, with a
// zero ModTime (which garbage collection treats as young, never as old).
func TestS3ListMissingLastModified(t *testing.T) {
	h := Sum([]byte("x")).Hex()
	key := `<Key>p/sha256/` + h[:2] + `/` + h + `</Key><Size>1</Size>`
	for name, extra := range map[string]string{
		"missing":     "",
		"unparseable": "<LastModified>yesterday</LastModified>",
		"valid":       "<LastModified>2026-11-20T08:30:00.000Z</LastModified>",
	} {
		page, err := parseListObjects("p/", []byte(`<ListBucketResult><Contents>`+key+extra+`</Contents></ListBucketResult>`))
		if err != nil || len(page.entries) != 1 {
			t.Fatalf("%s: %+v, %v", name, page, err)
		}
		got := page.entries[0].info.ModTime
		want := time.Time{}
		if name == "valid" {
			want = time.Date(2026, 11, 20, 8, 30, 0, 0, time.UTC)
		}
		if !got.Equal(want) {
			t.Errorf("%s: ModTime = %v, want %v", name, got, want)
		}
	}
}
