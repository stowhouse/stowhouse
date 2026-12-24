package meta

import "testing"

// FuzzBlankSQLText checks blanking never panics, keeps the length, and
// only ever turns bytes into spaces.
func FuzzBlankSQLText(f *testing.F) {
	for _, s := range []string{`SELECT 'a''b' -- c`, `SELECT $q$x$q$ /* y */ "z"`, `E'\'`, `$`, `/*`, `--`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, sql string) {
		got := blankSQLText(sql, true)
		if len(got) != len(sql) {
			t.Fatalf("length %d, want %d", len(got), len(sql))
		}
		for i := range len(got) {
			if got[i] != sql[i] && got[i] != ' ' {
				t.Fatalf("byte %d changed to %q", i, got[i])
			}
		}
		_ = isReadOnlySQL(sql)
	})
}

// FuzzKeywordPairs checks splitting a keyword/value connection string
// never panics and yields only non-empty keys.
func FuzzKeywordPairs(f *testing.F) {
	for _, s := range []string{`host=h password='a\' b'`, `a = b`, `x='`, `=`, `k=\`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, kv := range keywordPairs(s) {
			if kv[0] == "" {
				t.Fatalf("empty key in %q", s)
			}
		}
	})
}
