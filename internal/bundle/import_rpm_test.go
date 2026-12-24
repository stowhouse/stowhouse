package bundle

import (
	"crypto/sha1" //nolint:gosec // The digest the store keeps for clients that ask for it.
	"crypto/sha512"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/meta"
)

// A hosted rpm repository's uploaded updateinfo and comps (ADR 0050's
// amendment) are stored as versions and travel as such, but they are not
// packages: an import does not ask package policy about them, as the
// upload did not, while a package without a licence is still refused by
// a licence rule and the quota still counts the documents.
func TestImportRPMMetadataDocumentsSkipPackagePolicy(t *testing.T) {
	s := newSource(t)
	s.repos = append(s.repos, config.Repository{Name: "rpms", Format: config.FormatRPM, Type: config.TypeHosted})
	put := func(name, version, path, content string) {
		t.Helper()
		_, err := s.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "rpms", Name: name,
			Version: &meta.HostedVersion{Version: version}, Files: []meta.HostedFile{s.file(path, content)},
			Redeploy: true, Actor: "alice", Time: t0})
		if err != nil {
			t.Fatal(err)
		}
	}
	put(config.RPMUpdateinfoFile, config.RPMMetadataVersion, config.RPMUpdateinfoFile, "<updates/>")
	put(config.RPMCompsFile, config.RPMMetadataVersion, config.RPMCompsFile, "<comps/>")
	put("hello", "1.0-1.noarch", "Packages/h/hello-1.0-1.noarch.rpm", "not judged for its bytes")
	b, _ := s.export(s.opts())

	// A version named like a document but carrying a package file is
	// misplaced: the repository would index the file as the package its
	// name spells, so the bundle is refused before anything is written.
	smuggle := newSource(t)
	smuggle.repos = append(smuggle.repos, config.Repository{Name: "rpms", Format: config.FormatRPM, Type: config.TypeHosted})
	if _, err := smuggle.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "rpms", Name: config.RPMUpdateinfoFile,
		Version:  &meta.HostedVersion{Version: config.RPMMetadataVersion},
		Files:    []meta.HostedFile{smuggle.file("Packages/e/evil-1.0-1.noarch.rpm", "a package")},
		Redeploy: true, Actor: "mallory", Time: t0}); err != nil {
		t.Fatal(err)
	}
	smuggled, _ := smuggle.export(smuggle.opts())

	target := func(quota string) (*target, *ImportReport) {
		t.Helper()
		src := fmt.Sprintf("version: 1\nfile_definitions_enabled: true\nstorage:\n  blob: {type: fs, fs: {path: %q}}\n  metadata: {type: postgres, postgres: {dsn_env: X}}\n"+
			"audit: {output: stderr}\nauth: {anonymous_read: true}\n"+
			"policy:\n  rules:\n    - {name: mit, type: licence, licence: {allow: [MIT], on_unknown: deny}}\n"+
			"repositories:\n  - {name: rpms, format: rpm, type: hosted, policy: [mit], rpm: {signing_key_env: X}%s}\n", t.TempDir(), quota)
		cfg, err := config.Parse(strings.NewReader(src))
		if err != nil {
			t.Fatalf("config: %v\n%s", err, src)
		}
		tg := newTarget(t, cfg)
		opts := tg.opts(s.pub)
		opts.ImportConfig, opts.ImportFederation, opts.OnConflict = false, false, ConflictSkip
		rep, err := tg.importBytes(b, opts)
		if err != nil {
			t.Fatal(err)
		}
		return tg, rep
	}

	tg, rep := target("")
	if c := rep.Counts[record.KindHostedVersion]; c.Written != 2 || c.Refused != 1 {
		t.Fatalf("versions %+v, want the two documents written and the package refused: %+v", c, rep)
	}
	for _, name := range []string{config.RPMUpdateinfoFile, config.RPMCompsFile} {
		if _, err := tg.store.GetHostedFile(t.Context(), "rpms", name); err != nil {
			t.Errorf("%s after the import: %v", name, err)
		}
	}
	if _, err := tg.store.GetHostedVersion(t.Context(), "rpms", "hello", "1.0-1.noarch"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the package without a licence: %v", err)
	}

	opts := tg.opts(smuggle.pub)
	opts.ImportConfig, opts.ImportFederation, opts.OnConflict = false, false, ConflictSkip
	if _, err := tg.importBytes(smuggled, opts); !errors.Is(err, ErrPreflight) || !errors.Is(err, ErrInvalid) {
		t.Errorf("a package file under a document's name: import = %v, want ErrPreflight and ErrInvalid", err)
	}
	if _, err := tg.store.GetHostedFile(t.Context(), "rpms", "Packages/e/evil-1.0-1.noarch.rpm"); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the smuggled package: %v", err)
	}

	// The exemption is from package policy only.
	_, rep = target(", quota: {max_bytes: 12}")
	if c := rep.Counts[record.KindHostedVersion]; c.Written != 1 || c.Refused != 2 {
		t.Errorf("under a quota of 12 bytes: versions %+v, want one document written", c)
	}
}

// An import that replaces a stored document with one uploaded earlier
// keeps the stored, newer time: the document's time dates the
// repository's signed repomd.xml, which must not go back, and the store
// decides it in the publish's transaction rather than from the import's
// audit event.
func TestImportRPMMetadataDocumentKeepsNewerTime(t *testing.T) {
	s := newSource(t)
	s.repos = append(s.repos, config.Repository{Name: "rpms", Format: config.FormatRPM, Type: config.TypeHosted})
	if _, err := s.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "rpms", Name: config.RPMUpdateinfoFile,
		Version: &meta.HostedVersion{Version: config.RPMMetadataVersion},
		Files:   []meta.HostedFile{s.file(config.RPMUpdateinfoFile, "<updates/>")}, Redeploy: true, Actor: "alice", Time: t0}); err != nil {
		t.Fatal(err)
	}
	b, _ := s.export(s.opts())

	src := fmt.Sprintf("version: 1\nfile_definitions_enabled: true\nstorage:\n  blob: {type: fs, fs: {path: %q}}\n  metadata: {type: postgres, postgres: {dsn_env: X}}\n"+
		"audit: {output: stderr}\nauth: {anonymous_read: true}\n"+
		"repositories:\n  - {name: rpms, format: rpm, type: hosted, rpm: {signing_key_env: X}}\n", t.TempDir())
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatalf("config: %v\n%s", err, src)
	}
	tg := newTarget(t, cfg)
	// The target holds a document uploaded two days after the bundle's.
	const stored = "<updates><!-- newer --></updates>"
	info, err := tg.blobs.Put(t.Context(), strings.NewReader(stored), blob.Sum([]byte(stored)))
	if err != nil {
		t.Fatal(err)
	}
	s1 := sha1.Sum([]byte(stored)) //nolint:gosec // The digest the store keeps for clients that ask for it.
	s512 := sha512.Sum512([]byte(stored))
	newer := t0.Add(48 * time.Hour)
	if _, err := tg.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "rpms", Name: config.RPMUpdateinfoFile,
		Version: &meta.HostedVersion{Version: config.RPMMetadataVersion},
		Files: []meta.HostedFile{{Path: config.RPMUpdateinfoFile, Digest: info.Digest, Size: info.Size, ContentType: "application/xml",
			SHA1: s1[:], SHA512: s512[:], Pin: info.Pin}},
		Redeploy: true, Actor: "bob", Time: newer}); err != nil {
		t.Fatal(err)
	}
	opts := tg.opts(s.pub)
	opts.ImportConfig, opts.ImportFederation, opts.OnConflict = false, false, ConflictReplace
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	if c := rep.Counts[record.KindHostedVersion]; c.Written != 1 {
		t.Fatalf("versions %+v, want the document written: %+v", c, rep)
	}
	f, err := tg.store.GetHostedFile(t.Context(), "rpms", config.RPMUpdateinfoFile)
	if err != nil {
		t.Fatal(err)
	}
	if f.Digest != blob.Sum([]byte("<updates/>")) {
		t.Errorf("the imported document did not replace the stored one: %s", f.Digest)
	}
	if f.CreatedAt.Before(newer) {
		t.Errorf("the replaced document is dated %s, before the %s of the one it replaced", f.CreatedAt, newer)
	}
	// The same bundle again changes nothing, whatever the conflict mode:
	// the newer time the target kept is not a difference.
	for _, mode := range []OnConflict{ConflictFail, ConflictSkip, ConflictReplace} {
		opts.OnConflict = mode
		rep, err := tg.importBytes(b, opts)
		if err != nil {
			t.Fatalf("%s: importing the same bundle again: %v", mode, err)
		}
		if c := rep.Counts[record.KindHostedVersion]; c.Identical != 1 || c.Written != 0 || c.Conflicts != 0 {
			t.Errorf("%s: importing the same bundle again: versions %+v, want it identical", mode, c)
		}
	}
	// A document that differs is still a difference.
	other := newSource(t)
	other.repos = append(other.repos, config.Repository{Name: "rpms", Format: config.FormatRPM, Type: config.TypeHosted})
	if _, err := other.store.PutHosted(t.Context(), meta.HostedPublish{Repo: "rpms", Name: config.RPMUpdateinfoFile,
		Version: &meta.HostedVersion{Version: config.RPMMetadataVersion},
		Files:   []meta.HostedFile{other.file(config.RPMUpdateinfoFile, "<updates><!-- other --></updates>")}, Redeploy: true, Actor: "alice", Time: t0}); err != nil {
		t.Fatal(err)
	}
	ob, _ := other.export(other.opts())
	opts = tg.opts(other.pub)
	opts.ImportConfig, opts.ImportFederation, opts.OnConflict = false, false, ConflictSkip
	rep, err = tg.importBytes(ob, opts)
	if err != nil {
		t.Fatal(err)
	}
	if c := rep.Counts[record.KindHostedVersion]; c.Conflicts != 1 {
		t.Errorf("another document under skip: versions %+v, want a conflict", c)
	}
}

// An import does not pass through the upload, so it holds a document to
// what the upload does: one that is not the XML its path names is
// refused, and what the target holds stays. (The size limit is the same
// check, rpm.CheckStoredDocument.) A replica applies its source's
// changes through the same import.
func TestImportRPMMetadataDocumentChecked(t *testing.T) {
	s := newSource(t)
	s.repos = append(s.repos, config.Repository{Name: "rpms", Format: config.FormatRPM, Type: config.TypeHosted})
	put := func(store meta.Hosted, f meta.HostedFile) {
		t.Helper()
		if _, err := store.PutHosted(t.Context(), meta.HostedPublish{Repo: "rpms", Name: f.Path,
			Version: &meta.HostedVersion{Version: config.RPMMetadataVersion}, Files: []meta.HostedFile{f},
			Redeploy: true, Actor: "alice", Time: t0}); err != nil {
			t.Fatal(err)
		}
	}
	// What a source that never checked its documents could hold: a
	// comps.xml under the advisories' path, and bytes that are not XML.
	put(s.store, s.file(config.RPMUpdateinfoFile, "<comps></comps>"))
	put(s.store, s.file(config.RPMCompsFile, "\x1f\x8b not xml"))
	b, _ := s.export(s.opts())

	src := fmt.Sprintf("version: 1\nfile_definitions_enabled: true\nstorage:\n  blob: {type: fs, fs: {path: %q}}\n  metadata: {type: postgres, postgres: {dsn_env: X}}\n"+
		"audit: {output: stderr}\nauth: {anonymous_read: true}\n"+
		"repositories:\n  - {name: rpms, format: rpm, type: hosted, hosted: {deployment: allow_redeploy}, rpm: {signing_key_env: X}}\n", t.TempDir())
	cfg, err := config.Parse(strings.NewReader(src))
	if err != nil {
		t.Fatalf("config: %v\n%s", err, src)
	}
	tg := newTarget(t, cfg)
	const stored = "<updates><!-- the target's --></updates>"
	info, err := tg.blobs.Put(t.Context(), strings.NewReader(stored), blob.Sum([]byte(stored)))
	if err != nil {
		t.Fatal(err)
	}
	s1 := sha1.Sum([]byte(stored)) //nolint:gosec // The digest the store keeps for clients that ask for it.
	s512 := sha512.Sum512([]byte(stored))
	put(tg.store, meta.HostedFile{Path: config.RPMUpdateinfoFile, Digest: info.Digest, Size: info.Size, ContentType: "application/xml",
		SHA1: s1[:], SHA512: s512[:], Pin: info.Pin})

	opts := tg.opts(s.pub)
	opts.ImportConfig, opts.ImportFederation, opts.OnConflict = false, false, ConflictReplace
	rep, err := tg.importBytes(b, opts)
	if err != nil {
		t.Fatal(err)
	}
	if c := rep.Counts[record.KindHostedVersion]; c.Written != 0 || c.Refused != 2 {
		t.Fatalf("versions %+v, want both documents refused: %+v", c, rep)
	}
	for _, i := range rep.Refusals {
		if i.Stage != StageFormat || i.Rule != RuleRPMDocument || !strings.Contains(i.Reason, i.Key[1]) {
			t.Errorf("refusal %+v, want one by %s %s naming the document", i, StageFormat, RuleRPMDocument)
		}
	}
	if f, err := tg.store.GetHostedFile(t.Context(), "rpms", config.RPMUpdateinfoFile); err != nil || f.Digest != info.Digest {
		t.Errorf("the target's updateinfo after the import = %s, %v; want its own kept", f.Digest, err)
	}
	if _, err := tg.store.GetHostedFile(t.Context(), "rpms", config.RPMCompsFile); !errors.Is(err, meta.ErrNotFound) {
		t.Errorf("the comps that is not XML: %v, want it left out", err)
	}
}
