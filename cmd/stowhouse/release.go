package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/stowhouse/stowhouse/internal/builds"
	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/client"
)

const releaseUsage = `usage: stowhouse release create   [flags] [-file REPO/PATH ...] NAME VERSION [REPO/PACKAGE@VERSION ...]
       stowhouse release ls       [flags] [-limit N] [NAME]
       stowhouse release show     [flags] NAME VERSION
       stowhouse release promote  [flags] NAME VERSION FROM=TO ...
       stowhouse release manifest [flags] [-out DIR] NAME VERSION
       stowhouse release verify   -trusted-key FILE ... [-signature FILE] MANIFEST

A release is a named set of versions stored in hosted repositories, each pinned by the digests it
has when the release is made. It never changes. promote copies all of its versions, or none, and
takes for each repository of the release the one its versions go to. Repeating it is safe.

An image is REPO/IMAGE@TAG or REPO/IMAGE@sha256:DIGEST; -file names a file of a generic repository.

manifest saves release.json and, of a release that is signed, release.sig. verify checks them
without a server and prints what was signed. -signature is by default the manifest's name with
.sig in place of .json.

flags of every command but verify:
  -url URL            the server, such as https://stowhouse.example.com (default $STOWHOUSE_URL)
  -token-env NAME     environment variable holding the token (default STOWHOUSE_TOKEN)
  -token-file FILE    file holding the token instead, "-" for stdin
  -allow-plain-http   send the token over plain http to another machine
  -json               print the outcome as one JSON object

Exit status: 0 done; 1 it failed, and nothing was promoted, or the signature does not verify;
2 usage.
`

type releaseOptions struct {
	files, trusted listFlag
	signature      string
}

var releaseCommands = map[string]artifactCommand{
	"create":   {2, 0, func(fs *flag.FlagSet, o *artifactOptions) { fs.Var(&o.release.files, "file", "") }, releaseCreate},
	"ls":       {0, 1, func(fs *flag.FlagSet, o *artifactOptions) { fs.IntVar(&o.limit, "limit", 20, "") }, releaseList},
	"show":     {2, 2, func(*flag.FlagSet, *artifactOptions) {}, releaseShow},
	"promote":  {3, 0, func(*flag.FlagSet, *artifactOptions) {}, releasePromote},
	"manifest": {2, 2, func(fs *flag.FlagSet, o *artifactOptions) { fs.StringVar(&o.out, "out", ".", "") }, releaseManifest},
	"verify": {1, 1, func(fs *flag.FlagSet, o *artifactOptions) {
		fs.Var(&o.release.trusted, "trusted-key", "")
		fs.StringVar(&o.release.signature, "signature", "", "")
	}, releaseVerify},
}

// releaseCmd implements `stowhouse release` (ADR 0127), a client of a running
// server as `stowhouse artifact` is.
func releaseCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return clientCommands{name: "release", usage: releaseUsage, commands: releaseCommands, offline: "verify"}.main(args, stdin, stdout, stderr)
}

func releaseCreate(ctx context.Context, r *artifactRun, args []string) error {
	var entries []client.ReleaseEntry
	for _, a := range args[2:] {
		repo, rest, _ := strings.Cut(a, "/")
		// The last "@": a scoped npm name starts with one.
		at := strings.LastIndexByte(rest, '@')
		if repo == "" || at <= 0 || at == len(rest)-1 {
			return usageError{fmt.Errorf("%q is not REPO/PACKAGE@VERSION; a generic repository's files take -file", a)}
		}
		entries = append(entries, client.ReleaseEntry{Repository: repo, Package: rest[:at], Version: rest[at+1:]})
	}
	for _, f := range r.release.files {
		repo, path, _ := strings.Cut(f, "/")
		if repo == "" || path == "" {
			return usageError{fmt.Errorf("-file %q is not REPO/PATH", f)}
		}
		entries = append(entries, client.ReleaseEntry{Repository: repo, Path: path})
	}
	if len(entries) == 0 {
		return usageError{errors.New("name the versions of the release")}
	}
	rel, err := r.c.CreateRelease(ctx, args[0], args[1], entries)
	if err != nil {
		return err
	}
	return r.showRelease(rel)
}

func (r *artifactRun) showRelease(rel client.Release) error {
	if r.json {
		writeJSONOut(r.stdout, rel)
		return nil
	}
	r.line("%s %s, made %s%s%s", rel.Name, rel.Version, rel.CreatedAt.UTC().Format(time.RFC3339), by(rel.CreatedBy), signedNote(rel.Signed))
	for _, e := range rel.Entries {
		r.line("  %-8s %s/%s", e.State, e.Repository, releaseVersion(e.Package, e.Version, e.Tag, e.Path))
	}
	if rel.Hidden > 0 {
		r.line("  and %d you may not read", rel.Hidden)
	}
	for _, p := range rel.Promotions {
		var to []string
		seen := map[string]bool{}
		for _, v := range p.Versions {
			if !seen[v.To] {
				seen[v.To] = true
				to = append(to, v.To)
			}
		}
		r.line("promoted %s%s to %s", p.PromotedAt.UTC().Format(time.RFC3339), by(p.PromotedBy), strings.Join(to, ", "))
	}
	return nil
}

func by(who string) string {
	if who == "" {
		return ""
	}
	return " by " + who
}

func signedNote(signed *bool) string {
	switch {
	case signed == nil:
		return ""
	case *signed:
		return ", signed"
	}
	return ", not signed"
}

// releaseVersion names a version of a release as its clients would.
func releaseVersion(pkg, version, tag, path string) string {
	switch {
	case path != "":
		return path
	case tag != "":
		return pkg + "@" + tag + " (" + version + ")"
	case version == "":
		return pkg // A generic file.
	}
	return pkg + "@" + version
}

func releaseList(ctx context.Context, r *artifactRun, args []string) error {
	if r.limit < 1 {
		return usageError{errors.New("-limit is at least 1")}
	}
	rels, more, err := r.c.Releases(ctx, strings.Join(args, ""), r.limit)
	if err != nil {
		return err
	}
	if r.json {
		writeJSONOut(r.stdout, struct {
			Releases []client.Release `json:"releases"`
			More     bool             `json:"more"`
		}{append([]client.Release{}, rels...), more})
		return nil
	}
	for _, rel := range rels {
		r.line("%s %s, made %s%s, %d versions", rel.Name, rel.Version, rel.CreatedAt.UTC().Format(time.RFC3339), by(rel.CreatedBy), len(rel.Entries)+rel.Hidden)
	}
	if more {
		fmt.Fprintln(r.stderr, "stowhouse: there are more; raise -limit or name a release")
	}
	return nil
}

func releaseShow(ctx context.Context, r *artifactRun, args []string) error {
	rel, err := r.c.Release(ctx, args[0], args[1])
	if err != nil {
		return err
	}
	return r.showRelease(rel)
}

func releasePromote(ctx context.Context, r *artifactRun, args []string) error {
	var routes []client.ReleaseRoute
	for _, a := range args[2:] {
		from, to, _ := strings.Cut(a, "=")
		if from == "" || to == "" {
			return usageError{fmt.Errorf("%q is not FROM=TO", a)}
		}
		routes = append(routes, client.ReleaseRoute{From: from, To: to})
	}
	done, err := r.c.PromoteRelease(ctx, args[0], args[1], routes)
	if errors.Is(err, context.Canceled) {
		err = errors.New("interrupted: whether it was promoted is not known; the same command again tells, and is safe")
	}
	if r.json {
		out := struct {
			client.ReleasePromoted
			Error string `json:"error,omitempty"`
		}{ReleasePromoted: done}
		if err != nil {
			out.Error = err.Error()
		}
		writeJSONOut(r.stdout, out)
	}
	for _, v := range done.Versions {
		name := v.From + "/" + releaseVersion(v.Package, v.Version, "", "")
		switch {
		case v.Error != "":
			fmt.Fprintf(r.stderr, "stowhouse: %s to %s: %s\n", printable(name), printable(v.To), printable(v.Error))
		case err == nil && !r.json:
			r.line("%s %s to %s", v.Status, name, v.To)
			if len(v.DryRunFindings) > 0 {
				r.line("  a dry-run rule would refuse it: %s", strings.Join(v.DryRunFindings, ", "))
			}
		}
	}
	return err
}

func releaseManifest(ctx context.Context, r *artifactRun, args []string) error {
	manifest, sig, err := r.c.ReleaseManifest(ctx, args[0], args[1])
	if err != nil {
		return err
	}
	names := []string{"release.json", "release.sig"}
	for i, b := range [][]byte{manifest, sig} {
		if len(b) == 0 {
			continue
		}
		name := filepath.Join(r.out, names[i])
		if err := os.WriteFile(name, b, 0o644); err != nil { //nolint:gosec // Neither file is a secret.
			return err
		}
		r.line("saved %s", name)
	}
	if len(sig) == 0 {
		fmt.Fprintln(r.stderr, "stowhouse: the release is not signed")
	}
	return nil
}

func releaseVerify(_ context.Context, r *artifactRun, args []string) error {
	if len(r.release.trusted) == 0 {
		return usageError{errors.New("verify needs -trusted-key: the public key of the server that made the release")}
	}
	var trusted []ed25519.PublicKey
	for _, f := range r.release.trusted {
		b, err := os.ReadFile(f) //nolint:gosec // Named by the operator.
		if err != nil {
			return err
		}
		k, err := bundle.ParsePublicKey(b)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		trusted = append(trusted, k)
	}
	sigFile := r.release.signature
	if sigFile == "" {
		sigFile = strings.TrimSuffix(args[0], ".json") + ".sig"
	}
	manifest, err := os.ReadFile(args[0]) //nolint:gosec // The user names the file.
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(sigFile) //nolint:gosec // Named by the operator.
	if err != nil {
		return err
	}
	m, key, err := builds.VerifyRelease(manifest, sig, trusted)
	if err != nil {
		return err
	}
	if r.json {
		writeJSONOut(r.stdout, struct {
			KeyID   string                 `json:"key_id"`
			Release builds.ReleaseManifest `json:"release"`
		}{key, m})
		return nil
	}
	r.line("%s %s, made %s by %s, signed with key %s", m.Name, m.Version, m.CreatedAt.Format(time.RFC3339), m.CreatedBy, key)
	for _, e := range m.Entries {
		r.line("  %s/%s", e.Repository, releaseVersion(e.Package, e.Version, e.Tag, e.Path))
		for _, f := range e.Files {
			r.line("    %s  %s", f.SHA256, f.Path)
		}
	}
	return nil
}
