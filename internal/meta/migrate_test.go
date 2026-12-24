package meta

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestLoadMigrations(t *testing.T) {
	tests := []struct {
		name    string
		files   []string
		wantErr bool
	}{
		{"contiguous", []string{"0002_b.sql", "0001_a.sql", "README.md"}, false},
		{"gap", []string{"0001_a.sql", "0003_c.sql"}, true},
		{"duplicate", []string{"0001_a.sql", "1_b.sql"}, true},
		{"no number", []string{"init.sql"}, true},
		{"zero", []string{"0000_a.sql"}, true},
		{"starts at two", []string{"0002_a.sql"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys := fstest.MapFS{}
			for _, f := range tt.files {
				fsys["m/"+f] = &fstest.MapFile{Data: []byte("SELECT 1")}
			}
			_, err := loadMigrations(fsys, "m")
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// TestEmbeddedMigrations checks the shipped migrations load and keep to the
// rules migrate depends on, without a database.
func TestEmbeddedMigrations(t *testing.T) {
	ms, err := loadMigrations(postgresMigrationFS, postgresMigrationDir)
	if err != nil {
		t.Fatalf("embedded migrations: %v", err)
	}
	if len(ms) == 0 {
		t.Fatal("no embedded migrations")
	}
	for _, m := range ms {
		upper := strings.ToUpper(m.sql)
		// Each migration runs in one transaction, which these break.
		for _, bad := range []string{"CONCURRENTLY", "BEGIN;", "COMMIT;", "VACUUM"} {
			if strings.Contains(upper, bad) {
				t.Errorf("%s contains %s, which cannot run inside the migration transaction", m.name, bad)
			}
		}
		// Tables are created in the store's schema through search_path.
		if strings.Contains(upper, "PUBLIC.") {
			t.Errorf("%s qualifies a name with public; leave names unqualified", m.name)
		}
	}
}

func TestLockKey(t *testing.T) {
	keys := map[int64][3]string{}
	for _, in := range [][3]string{
		{lockSpaceMigrate, "public", ""},
		{lockSpaceUser, "public", ""},
		{lockSpaceUser, "public", "osv-sync"},
		{lockSpaceUser, "other", "osv-sync"},
		{lockSpaceUser, "a", "bc"},
		{lockSpaceUser, "ab", "c"},
		{lockSpaceOSV, "public", "npm"},
		{lockSpaceOSV, "public", "PyPI"},
	} {
		k := lockKey(in[0], in[1], in[2])
		if prev, dup := keys[k]; dup {
			t.Errorf("lockKey%v = lockKey%v", in, prev)
		}
		keys[k] = in
		if lockKey(in[0], in[1], in[2]) != k {
			t.Errorf("lockKey%v is not stable", in)
		}
	}
}
