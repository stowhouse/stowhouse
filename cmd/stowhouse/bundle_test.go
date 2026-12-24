package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha1" //nolint:gosec // The hosted store keeps SHA-1 beside SHA-256.
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/testutil"
)

// bundleEnv points the export command at an in-memory store holding one
// hosted version and a pinned blob store, and returns the configuration
// path, a signing key in $STOWHOUSE_TEST_BUNDLE_KEY and its public key file.
func bundleEnv(t *testing.T) (cfg, pubFile string) {
	t.Helper()
	cfg, store := gcConfig(t)
	bs := testutil.PinnedFS(t, store)
	oldBlobs := openBlobs
	// Each command closes its blob store; keep the shared one open.
	openBlobs = func(context.Context, config.Blob) (blob.Store, error) { return keepOpen{bs}, nil }
	t.Cleanup(func() { openBlobs = oldBlobs })
	content := "tarball"
	info, err := bs.Put(t.Context(), strings.NewReader(content), blob.Digest{})
	if err != nil {
		t.Fatal(err)
	}
	s1 := sha1.Sum([]byte(content)) //nolint:gosec // See the import.
	if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "npm-internal", Name: "pkg",
		Version: &meta.HostedVersion{Version: "1.0.0", Metadata: []byte(`{}`)},
		Files:   []meta.HostedFile{{Path: "pkg/-/pkg-1.0.0.tgz", Digest: info.Digest, Size: info.Size, SHA1: s1[:], Pin: info.Pin}},
		Actor:   "ci", Time: time.Now()}); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	t.Setenv("STOWHOUSE_TEST_BUNDLE_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	pder, _ := x509.MarshalPKIXPublicKey(pub)
	pubFile = filepath.Join(t.TempDir(), "bundle.pub")
	writeFile(t, pubFile, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pder})))
	return cfg, pubFile
}

func runCLI(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

// TestCLIExportAndVerify exports a signed bundle to a file and verifies it
// with the trusted key, and refuses it under another.
func TestCLIExportAndVerify(t *testing.T) {
	cfg, pub := bundleEnv(t)
	out := filepath.Join(t.TempDir(), "b.tar")
	code, _, errOut := runCLI(t, "", "export", "-config", cfg, "-out", out, "-signing-key-env", "STOWHOUSE_TEST_BUNDLE_KEY", "-repos", "npm-internal")
	if code != 0 || !strings.Contains(errOut, "signed by") || !strings.Contains(errOut, "1 blobs") {
		t.Fatalf("export: exit %d: %s", code, errOut)
	}
	if _, err := os.Stat(out + ".partial"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("partial file left: %v", err)
	}
	code, stdout, errOut := runCLI(t, "", "bundle", "verify", "-trusted-key", pub, out)
	if code != 0 || !strings.Contains(stdout, "hosted_version v1") || !strings.Contains(stdout, "signed by") {
		t.Fatalf("verify: exit %d: %s %s", code, stdout, errOut)
	}
	_, other := bundleEnv(t)
	if code, _, errOut := runCLI(t, "", "bundle", "verify", "-trusted-key", other, out); code != 1 || !strings.Contains(errOut, "refused") {
		t.Errorf("verify under another key: exit %d: %s", code, errOut)
	}
	if code, _, _ := runCLI(t, "", "bundle", "verify", "-allow-unsigned", out); code != 1 {
		t.Errorf("verify of a signed bundle with no trusted key: exit %d", code)
	}
}

// TestCLIExportUnsignedToStdout streams an unsigned bundle to stdout and
// verifies it from stdin with -allow-unsigned, which warns.
func TestCLIExportUnsignedToStdout(t *testing.T) {
	cfg, _ := bundleEnv(t)
	var buf bytes.Buffer
	old := exportStdout
	exportStdout = &buf
	t.Cleanup(func() { exportStdout = old })
	code, _, errOut := runCLI(t, "", "export", "-config", cfg, "-out", "-", "-unsigned")
	if code != 0 || !strings.Contains(errOut, "unsigned") {
		t.Fatalf("export: exit %d: %s", code, errOut)
	}
	code, stdout, errOut := runCLI(t, buf.String(), "bundle", "verify", "-allow-unsigned", "-")
	if code != 0 || !strings.Contains(stdout, "UNSIGNED") || !strings.Contains(errOut, "warning") {
		t.Errorf("verify: exit %d: %s %s", code, stdout, errOut)
	}
}

// TestCLIBundleUsage checks the usage and setup errors of both commands.
func TestCLIBundleUsage(t *testing.T) {
	cfg, pub := bundleEnv(t)
	dir := t.TempDir()
	notPEM := filepath.Join(dir, "not.pem")
	writeFile(t, notPEM, "not a key")
	t.Setenv("STOWHOUSE_TEST_BAD_KEY", "not a key")
	out := filepath.Join(dir, "b.tar")
	for name, tc := range map[string]struct {
		args []string
		code int
	}{
		"export no out":        {[]string{"export", "-config", cfg, "-unsigned"}, 2},
		"export no key":        {[]string{"export", "-config", cfg, "-out", out}, 2},
		"export key unsigned":  {[]string{"export", "-config", cfg, "-out", out, "-unsigned", "-signing-key-env", "X"}, 2},
		"export no config":     {[]string{"export", "-out", out, "-unsigned"}, 2},
		"export bad flag":      {[]string{"export", "-nope"}, 2},
		"export unset env":     {[]string{"export", "-config", cfg, "-out", out, "-signing-key-env", "STOWHOUSE_TEST_UNSET"}, 1},
		"export bad key":       {[]string{"export", "-config", cfg, "-out", out, "-signing-key-env", "STOWHOUSE_TEST_BAD_KEY"}, 1},
		"export unknown repo":  {[]string{"export", "-config", cfg, "-out", out, "-unsigned", "-repos", "nope"}, 1},
		"export bad out dir":   {[]string{"export", "-config", cfg, "-out", filepath.Join(dir, "missing", "b.tar"), "-unsigned"}, 1},
		"bundle no command":    {[]string{"bundle"}, 2},
		"bundle other command": {[]string{"bundle", "import"}, 2},
		"verify no file":       {[]string{"bundle", "verify", "-trusted-key", pub}, 2},
		"verify no key":        {[]string{"bundle", "verify", out}, 2},
		"verify bad flag":      {[]string{"bundle", "verify", "-nope"}, 2},
		"verify missing key":   {[]string{"bundle", "verify", "-trusted-key", filepath.Join(dir, "none.pub"), out}, 1},
		"verify bad key":       {[]string{"bundle", "verify", "-trusted-key", notPEM, out}, 1},
		"verify missing file":  {[]string{"bundle", "verify", "-trusted-key", pub, filepath.Join(dir, "none.tar")}, 1},
	} {
		code, _, errOut := runCLI(t, "", tc.args...)
		if code != tc.code {
			t.Errorf("%s: exit %d, want %d: %s", name, code, tc.code, errOut)
		}
		if strings.Contains(errOut, "not a key") && name == "export bad key" {
			t.Errorf("%s: error echoes the key's value", name)
		}
	}
	if _, err := os.Stat(out + ".partial"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a failed export left %s.partial: %v", out, err)
	}
}

// TestCLIExportStoreErrors checks that failing to open either store fails
// the command.
func TestCLIExportStoreErrors(t *testing.T) {
	cfg, _ := bundleEnv(t)
	out := filepath.Join(t.TempDir(), "b.tar")
	oldBlobs := openBlobs
	openBlobs = func(context.Context, config.Blob) (blob.Store, error) { return nil, errors.New("no blobs") }
	if code, _, errOut := runCLI(t, "", "export", "-config", cfg, "-out", out, "-unsigned"); code != 1 || !strings.Contains(errOut, "no blobs") {
		t.Errorf("blob store error: exit %d: %s", code, errOut)
	}
	openBlobs = oldBlobs
	oldMeta := openMeta
	openMeta = func(context.Context, config.Metadata) (meta.Store, error) { return nil, errors.New("no database") }
	t.Cleanup(func() { openMeta = oldMeta })
	if code, _, errOut := runCLI(t, "", "export", "-config", cfg, "-out", out, "-unsigned"); code != 1 || !strings.Contains(errOut, "no database") {
		t.Errorf("metadata store error: exit %d: %s", code, errOut)
	}
}

// TestCLIExportOutputFile checks how export writes -out: a private file
// (0600), an existing -out refused without -force and replaced with it, a
// symlink planted where the old fixed temporary name was never followed,
// and no temporary file left behind on success or failure.
func TestCLIExportOutputFile(t *testing.T) {
	cfg, _ := bundleEnv(t)
	// Each export closes its blob store; keep the shared one open.
	open := openBlobs
	openBlobs = func(ctx context.Context, c config.Blob) (blob.Store, error) {
		bs, err := open(ctx, c)
		return keepOpen{bs}, err
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "b.tar")
	victim := filepath.Join(dir, "victim")
	writeFile(t, victim, "keep")
	if err := os.Symlink(victim, out+".partial"); err != nil {
		t.Fatal(err)
	}
	export := func(extra ...string) (int, string) {
		code, _, errOut := runCLI(t, "", append([]string{"export", "-config", cfg, "-out", out, "-unsigned"}, extra...)...)
		return code, errOut
	}
	if code, errOut := export(); code != 0 {
		t.Fatalf("export: exit %d: %s", code, errOut)
	}
	if fi, err := os.Stat(out); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("bundle mode: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" { //nolint:gosec // A test file.
		t.Error("export wrote through the planted symlink")
	}
	first, _ := os.ReadFile(out) //nolint:gosec // A test file.
	if code, errOut := export(); code != 1 || !strings.Contains(errOut, "-force") {
		t.Errorf("existing out: exit %d: %s", code, errOut)
	}
	if b, _ := os.ReadFile(out); !bytes.Equal(b, first) { //nolint:gosec // A test file.
		t.Error("a refused export changed the existing bundle")
	}
	if code, errOut := export("-force"); code != 0 {
		t.Errorf("-force: exit %d: %s", code, errOut)
	}
	if code, errOut := export("-force", "-repos", "nope"); code != 1 {
		t.Errorf("failing export: exit %d: %s", code, errOut)
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".b.tar.*"))
	if len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

// TestPlaceRefusesRace checks that the final move never replaces an out
// created after the existence check, and that -force replaces it.
func TestPlaceRefusesRace(t *testing.T) {
	dir := t.TempDir()
	tmp, out := filepath.Join(dir, "tmp"), filepath.Join(dir, "out")
	writeFile(t, tmp, "new")
	writeFile(t, out, "theirs")
	if err := place(tmp, out, false, io.Discard); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Errorf("place over a new out: %v", err)
	}
	if b, _ := os.ReadFile(out); string(b) != "theirs" { //nolint:gosec // A test file.
		t.Error("place replaced the out")
	}
	if err := place(tmp, out, true, io.Discard); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(out); string(b) != "new" { //nolint:gosec // A test file.
		t.Error("forced place did not replace the out")
	}
	if err := syncDir(filepath.Join(dir, "none")); err == nil {
		t.Error("sync of a missing directory succeeded")
	}
}

// TestPlaceWithoutHardLinks checks placement on a filesystem without hard
// links (exFAT, FAT, some SMB and NFS mounts): a link failing with ENOTSUP
// or EPERM falls back to a rename when out does not exist, and refuses,
// keeping the temporary file, when it does.
func TestPlaceWithoutHardLinks(t *testing.T) {
	old := linkFile
	t.Cleanup(func() { linkFile = old })
	for _, errno := range []error{syscall.ENOTSUP, syscall.EPERM} {
		linkFile = func(o, n string) error { return &os.LinkError{Op: "link", Old: o, New: n, Err: errno} }
		dir := t.TempDir()
		tmp, out := filepath.Join(dir, "tmp"), filepath.Join(dir, "out")
		writeFile(t, tmp, "bundle")
		if err := place(tmp, out, false, io.Discard); err != nil {
			t.Fatalf("%v: %v", errno, err)
		}
		if b, _ := os.ReadFile(out); string(b) != "bundle" { //nolint:gosec // A test file.
			t.Errorf("%v: out holds %q", errno, b)
		}
		if _, err := os.Stat(tmp); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%v: temporary file left: %v", errno, err)
		}
		writeFile(t, tmp, "second")
		if err := place(tmp, out, false, io.Discard); err == nil || !strings.Contains(err.Error(), "exists") {
			t.Errorf("%v: place over an existing out: %v", errno, err)
		}
		if b, _ := os.ReadFile(tmp); string(b) != "second" { //nolint:gosec // A test file.
			t.Errorf("%v: the temporary file was not kept", errno)
		}
	}
}

// TestPlaceWithoutLinksOrNoReplaceRename checks that when hard links fail
// and the filesystem has no atomic no-replace rename either, place fails
// without touching out and keeps the complete temporary bundle, even when
// out does not exist yet: a check and a plain rename would be racy.
func TestPlaceWithoutLinksOrNoReplaceRename(t *testing.T) {
	oldLink, oldRename := linkFile, renameNoReplace
	t.Cleanup(func() { linkFile, renameNoReplace = oldLink, oldRename })
	linkFile = func(o, n string) error { return &os.LinkError{Op: "link", Old: o, New: n, Err: syscall.ENOTSUP} }
	renameNoReplace = func(_, _ string) error { return errNoReplaceUnsupported }
	dir := t.TempDir()
	tmp, out := filepath.Join(dir, "tmp"), filepath.Join(dir, "out")
	writeFile(t, tmp, "bundle")
	if err := place(tmp, out, false, io.Discard); !errors.Is(err, errNoReplaceUnsupported) {
		t.Fatalf("place: %v", err)
	}
	if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("out was created: %v", err)
	}
	if b, _ := os.ReadFile(tmp); string(b) != "bundle" { //nolint:gosec // A test file.
		t.Errorf("the temporary file was not kept: %q", b)
	}
	if err := place(tmp, out, true, io.Discard); err != nil {
		t.Errorf("forced place: %v", err)
	}
}

// TestPlaceRacingWriterWithoutLinks checks that a destination installed
// while the link fails keeps its bytes, and the completed temporary bundle
// stays recoverable, using the real no-replace rename.
func TestPlaceRacingWriterWithoutLinks(t *testing.T) {
	old := linkFile
	t.Cleanup(func() { linkFile = old })
	dir := t.TempDir()
	tmp, out := filepath.Join(dir, "tmp"), filepath.Join(dir, "out")
	writeFile(t, tmp, "bundle")
	linkFile = func(o, n string) error {
		writeFile(t, n, "theirs") // a competing writer wins after the link fails
		return &os.LinkError{Op: "link", Old: o, New: n, Err: syscall.ENOTSUP}
	}
	if err := place(tmp, out, false, io.Discard); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("place: %v", err)
	}
	if b, _ := os.ReadFile(out); string(b) != "theirs" { //nolint:gosec // A test file.
		t.Errorf("out holds %q", b)
	}
	if b, _ := os.ReadFile(tmp); string(b) != "bundle" { //nolint:gosec // A test file.
		t.Errorf("the temporary file was not kept: %q", b)
	}
}

// TestPlaceWarnsOnLeftoverTemp checks that a temporary file that cannot be
// removed after a successful link is a warning, not a failure.
func TestPlaceWarnsOnLeftoverTemp(t *testing.T) {
	old := linkFile
	t.Cleanup(func() { linkFile = old })
	dir := t.TempDir()
	tmp, out := filepath.Join(dir, "tmp"), filepath.Join(dir, "out")
	// The link "succeeds" by writing out itself and removing tmp, so the
	// later removal of tmp fails.
	writeFile(t, tmp, "bundle")
	linkFile = func(o, n string) error {
		if err := os.Rename(o, n); err != nil {
			return err
		}
		return nil
	}
	var warn bytes.Buffer
	if err := place(tmp, out, false, &warn); err != nil || !strings.Contains(warn.String(), "warning") {
		t.Errorf("place: %v, %q", err, warn.String())
	}
}

// TestCLIExportKeepsBundleOnPlacementFailure checks that a bundle whose
// export completed is kept, and named, when it cannot be moved into place.
func TestCLIExportKeepsBundleOnPlacementFailure(t *testing.T) {
	cfg, _ := bundleEnv(t)
	old := linkFile
	t.Cleanup(func() { linkFile = old })
	dir := t.TempDir()
	out := filepath.Join(dir, "b.tar")
	linkFile = func(o, n string) error {
		writeFile(t, n, "raced") // out appears while the link fails
		return &os.LinkError{Op: "link", Old: o, New: n, Err: syscall.ENOTSUP}
	}
	code, _, errOut := runCLI(t, "", "export", "-config", cfg, "-out", out, "-unsigned")
	left, _ := filepath.Glob(filepath.Join(dir, ".b.tar.*.partial"))
	if code != 1 || len(left) != 1 || !strings.Contains(errOut, left[0]) {
		t.Fatalf("exit %d, kept %v: %s", code, left, errOut)
	}
	if _, err := verifyFile(t, left[0]); err != nil {
		t.Errorf("kept bundle: %v", err)
	}
}

// verifyFile runs bundle verify on path, allowing an unsigned bundle.
func verifyFile(t *testing.T, path string) (string, error) {
	t.Helper()
	code, stdout, errOut := runCLI(t, "", "bundle", "verify", "-allow-unsigned", path)
	if code != 0 {
		return stdout, errors.New(errOut)
	}
	return stdout, nil
}

// TestCLIVerifyQuotesManifestStrings checks that the strings verify prints
// from the bundle are quoted, so a control character cannot reach the
// terminal.
func TestCLIVerifyQuotesManifestStrings(t *testing.T) {
	cfg, _ := bundleEnv(t)
	var buf bytes.Buffer
	old, oldVersion := exportStdout, version
	exportStdout, version = &buf, "1.0\x1b[2J"
	t.Cleanup(func() { exportStdout, version = old, oldVersion })
	if code, _, errOut := runCLI(t, "", "export", "-config", cfg, "-out", "-", "-unsigned"); code != 0 {
		t.Fatalf("export: exit %d: %s", code, errOut)
	}
	code, stdout, errOut := runCLI(t, buf.String(), "bundle", "verify", "-allow-unsigned", "-")
	if code != 0 || strings.Contains(stdout, "\x1b") || !strings.Contains(stdout, `"1.0\x1b[2J"`) {
		t.Errorf("verify: exit %d: %q %s", code, stdout, errOut)
	}
}

// keepOpen is a blob store whose Close does nothing.
type keepOpen struct{ blob.Store }

func (keepOpen) Close() error { return nil }
