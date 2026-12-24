package meta

import (
	"context"
	"errors"
	"testing"
)

// pruneFake is the part of Hosted and Search PruneSearchEntry uses.
type pruneFake struct {
	Hosted
	Search
	versions    []HostedVersion
	files       []HostedFile
	versionsErr error
	filesErr    error
	deleted     []string
}

func (f *pruneFake) ListHostedVersions(context.Context, string, string) ([]HostedVersion, error) {
	return f.versions, f.versionsErr
}

func (f *pruneFake) ListHostedFiles(context.Context, HostedFileFilter) ([]HostedFile, error) {
	return f.files, f.filesErr
}

func (f *pruneFake) DeleteSearchEntry(_ context.Context, repo, name string) error {
	f.deleted = append(f.deleted, repo+":"+name)
	return nil
}

func TestPruneSearchEntry(t *testing.T) {
	boom := errors.New("boom")
	tests := []struct {
		name    string
		f       pruneFake
		deleted bool
		err     error
	}{
		{"nothing left", pruneFake{}, true, nil},
		{"a version left", pruneFake{versions: []HostedVersion{{}}}, false, nil},
		{"a file left", pruneFake{files: []HostedFile{{}}}, false, nil},
		{"versions fail", pruneFake{versionsErr: boom}, false, boom},
		{"files fail", pruneFake{filesErr: boom}, false, boom},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := PruneSearchEntry(context.Background(), &tt.f, &tt.f, "r", "n")
			if !errors.Is(err, tt.err) || (len(tt.f.deleted) == 1) != tt.deleted {
				t.Errorf("err %v, deleted %q", err, tt.f.deleted)
			}
		})
	}
}
