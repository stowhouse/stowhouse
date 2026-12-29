//go:build unix

package upstream

import (
	"bytes"
	"fmt"
	"path/filepath"
	"syscall"
	"testing"
)

// TestCredentialDirPipe checks a pipe with a credential's name is listed
// as unusable beside a file that is usable, and does not block. It is here
// for Mkfifo, which only Unix has.
func TestCredentialDirPipe(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "good.yaml"), []byte("hosts: [a.example]\ntoken: "+dirSecret))
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe.yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	d := openDir(t, dir, &log)
	infos, _ := d.List()
	got := map[string]bool{}
	for _, i := range infos {
		got[i.Name] = i.Problem == ""
	}
	want := map[string]bool{"good": true, "pipe": false}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("usable = %v, want %v", got, want)
	}
}
