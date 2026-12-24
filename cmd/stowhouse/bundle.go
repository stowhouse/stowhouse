package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/server"
	"github.com/stowhouse/stowhouse/internal/sigstore"
)

const exportUsage = `usage: stowhouse export -config FILE -out FILE|- [-force]
       (-signing-key-env NAME ... | -sigstore-token-env NAME [-fulcio-url URL] [-rekor-url URL] | -unsigned)
       [-repos a,b] [-include-config] [-include-cache] [-include-osv] [-skip-missing-cache]
       [-since BUNDLE ...]
`

const bundleUsage = `usage: stowhouse bundle verify (-trusted-key FILE ... | -trusted-identity ISSUER=SUBJECT ... | -trusted-identities FILE | -allow-unsigned)
       [-sigstore-trusted-root FILE] FILE|-
`

// stdout is where -out - writes; tests replace it.
var exportStdout io.Writer = os.Stdout

// listFlag is a repeatable string flag.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// exportCmd implements `stowhouse export` (ADR 0039): it writes a signed
// bundle of the selected repositories, reading the database and the blob
// store directly, as `stowhouse gc` does. Replicas keep serving.
func exportCmd(args []string, stderr io.Writer) int {
	var out, repos string
	var force bool
	var keyEnvs, since listFlag
	var tokenEnv, fulcioURL, rekorURL string
	opts := bundle.ExportOptions{Version: version}
	cfg, code := loadConfig("export", args, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&out, "out", "", "bundle file to write (mode 0600, written to a temporary file beside it and renamed on success), or - for stdout")
		fs.BoolVar(&force, "force", false, "replace -out if it exists")
		fs.StringVar(&repos, "repos", "", "comma-separated repositories to export (default: every repository)")
		fs.BoolVar(&opts.IncludeConfig, "include-config", false, "include every runtime repository, runtime rule and federation rule")
		fs.BoolVar(&opts.IncludeCache, "include-cache", false, "include the proxy cache of the selected repositories")
		fs.BoolVar(&opts.IncludeOSV, "include-osv", false, "include the whole OSV snapshot")
		fs.BoolVar(&opts.SkipMissingCache, "skip-missing-cache", false, "drop cache records whose blob is missing instead of failing")
		fs.Var(&keyEnvs, "signing-key-env", "environment variable holding a PKCS#8 PEM Ed25519 signing key (repeatable)")
		fs.BoolVar(&opts.Unsigned, "unsigned", false, "write a bundle without a signature")
		fs.StringVar(&tokenEnv, "sigstore-token-env", "", "sign keylessly: environment variable holding the OIDC identity token Fulcio certifies the signer from (needs the network)")
		fs.StringVar(&fulcioURL, "fulcio-url", "", "with -sigstore-token-env, the Fulcio instance (default the public-good one)")
		fs.StringVar(&rekorURL, "rekor-url", "", "with -sigstore-token-env, the Rekor instance (default the public-good one)")
		fs.Var(&since, "since", "an earlier bundle this one builds on: write only the records that changed since it and not the blobs it carried (repeatable; import them first)")
	})
	if cfg == nil {
		return code
	}
	if out == "" || (len(keyEnvs) == 0 && tokenEnv == "") == !opts.Unsigned || ((fulcioURL != "" || rekorURL != "") && tokenEnv == "") {
		fmt.Fprint(stderr, exportUsage)
		return 2
	}
	if repos != "" {
		opts.Repos = strings.Split(repos, ",")
	}
	for _, name := range keyEnvs {
		v := os.Getenv(name)
		if v == "" {
			fmt.Fprintf(stderr, "stowhouse: environment variable %s, which should hold the signing key, is unset or empty\n", name)
			return 1
		}
		k, err := bundle.ParsePrivateKey([]byte(v))
		if err != nil {
			fmt.Fprintf(stderr, "stowhouse: %v (from %s)\n", err, name)
			return 1
		}
		opts.Signers = append(opts.Signers, k)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if tokenEnv != "" {
		tok := os.Getenv(tokenEnv)
		if tok == "" {
			fmt.Fprintf(stderr, "stowhouse: environment variable %s, which should hold the OIDC identity token, is unset or empty\n", tokenEnv)
			return 1
		}
		opts.Keyless = func(ctx context.Context, manifest []byte) ([]byte, error) {
			return sigstore.SignBlob(ctx, manifest, sigstore.SignOptions{IDToken: tok, FulcioURL: fulcioURL, RekorURL: rekorURL})
		}
	}
	for _, path := range since {
		b, err := readBase(ctx, path)
		if err != nil {
			fmt.Fprintf(stderr, "stowhouse: %v\n", err)
			return 1
		}
		opts.Since = append(opts.Since, b)
	}
	ms, err := openMeta(ctx, cfg.Storage.Metadata)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	defer func() { _ = ms.Close() }()
	bs, err := openBlobStore(ctx, cfg, ms)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	defer func() { _ = bs.Close() }()
	if ps, ok := bs.(blob.PinnerSetter); ok {
		ps.SetPinner(server.StorePinner(ms, cfg.GC.PinTTL.Std()))
	}
	opts.Store, opts.Blobs, opts.Repositories, opts.PinTTL = ms, bs, cfg.Repositories, cfg.GC.PinTTL.Std()

	rep, err := writeBundle(ctx, out, force, opts, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	m := rep.Manifest
	var records int64
	for _, p := range m.Records {
		records += p.Count
	}
	fmt.Fprintf(stderr, "stowhouse: bundle %q: %d records in %d parts, %d blobs (%d bytes)", m.BundleID, records, len(m.Records), m.Blobs.Count, m.Blobs.Bytes)
	switch {
	case len(rep.KeyIDs) > 0:
		fmt.Fprintf(stderr, ", signed by %s", strings.Join(rep.KeyIDs, ", "))
		if rep.Keyless {
			fmt.Fprint(stderr, " and keylessly")
		}
	case rep.Keyless:
		fmt.Fprint(stderr, ", signed keylessly")
	default:
		fmt.Fprint(stderr, ", unsigned")
	}
	if inc := m.Incremental; inc != nil {
		fmt.Fprintf(stderr, ", incremental on %q (%d records unchanged and left out, %d blobs left to the target)", inc.Since, rep.Unchanged, len(inc.ExpectedBlobs))
	}
	fmt.Fprintln(stderr)
	for _, g := range slices.Sorted(maps.Keys(rep.Expanded)) {
		fmt.Fprintf(stderr, "stowhouse: group %q expanded to its members %s\n", g, strings.Join(rep.Expanded[g], ","))
	}
	for _, d := range rep.Dropped {
		fmt.Fprintf(stderr, "stowhouse: dropped (blob missing): %q\n", d)
	}
	return 0
}

// readBase reads the earlier bundle an incremental export builds on.
func readBase(ctx context.Context, path string) (*bundle.Base, error) {
	f, err := os.Open(path) //nolint:gosec // The operator names the file.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := bundle.ReadBase(ctx, f)
	if err != nil {
		return nil, fmt.Errorf("-since %s: %w", path, err)
	}
	return b, nil
}

// writeBundle exports to out: stdout for "-", otherwise a new temporary
// file (mode 0600, a name no one else holds) in out's directory, synced
// and then moved to out, with the directory synced after, so a failed or
// concurrent export never leaves or clobbers a file that looks complete.
// An existing out is refused unless force. Once the bundle is complete,
// a failure to move it into place keeps the temporary file and names it:
// an export can take hours.
func writeBundle(ctx context.Context, out string, force bool, opts bundle.ExportOptions, stderr io.Writer) (*bundle.ExportReport, error) {
	if out == "-" {
		return bundle.Export(ctx, exportStdout, opts)
	}
	if !force {
		if _, err := os.Lstat(out); err == nil {
			return nil, fmt.Errorf("%s exists; pass -force to replace it", out)
		}
	}
	dir := filepath.Dir(out)
	f, err := os.CreateTemp(dir, "."+filepath.Base(out)+".*.partial")
	if err != nil {
		return nil, err
	}
	tmp := f.Name()
	rep, err := bundle.Export(ctx, f, opts)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	if err := place(tmp, out, force, stderr); err != nil {
		return nil, fmt.Errorf("%w; the complete bundle is kept at %s", err, tmp)
	}
	if err := syncDir(dir); err != nil {
		fmt.Fprintf(stderr, "stowhouse: warning: syncing %s after writing %s: %v\n", dir, out, err)
	}
	return rep, nil
}

// linkFile is os.Link; tests replace it to act as a filesystem without
// hard links.
var linkFile = os.Link

// errNoReplaceUnsupported reports that the platform or filesystem has no
// atomic rename that refuses an existing destination.
var errNoReplaceUnsupported = errors.New("atomic no-replace rename is not supported here")

// place moves tmp to out. Without force it links rather than renames, so
// an out created since the check is refused, never replaced. Where the
// filesystem has no hard links (FAT and exFAT media, some SMB and NFS
// mounts) it uses an atomic rename that refuses an existing out. Where
// that is also unsupported it fails and leaves tmp for the operator: a
// check followed by a plain rename would let a concurrent writer's out be
// replaced.
func place(tmp, out string, force bool, stderr io.Writer) error {
	if force {
		return os.Rename(tmp, out)
	}
	err := linkFile(tmp, out)
	switch {
	case errors.Is(err, fs.ErrExist):
		return fmt.Errorf("%s exists; pass -force to replace it", out)
	case err != nil:
		rerr := renameNoReplace(tmp, out)
		switch {
		case rerr == nil:
			return nil
		case errors.Is(rerr, fs.ErrExist):
			return fmt.Errorf("%s exists; pass -force to replace it", out)
		}
		return fmt.Errorf("cannot place %s without replacing a concurrent file: linking failed and an atomic no-replace rename failed: %w; pass -force to replace it", out, errors.Join(err, rerr))
	}
	if err := os.Remove(tmp); err != nil {
		fmt.Fprintf(stderr, "stowhouse: warning: %s is complete, but removing the temporary %s failed: %v\n", out, tmp, err)
	}
	return nil
}

// syncDir makes a rename or link in dir durable.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // The operator names the file's directory.
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// bundleCmd implements `stowhouse bundle verify`: the verification pass of
// an import, alone. It needs no configuration or database.
func bundleCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprint(stderr, bundleUsage)
		return 2
	}
	fs := flag.NewFlagSet("stowhouse bundle verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var keyFiles, identities, identityFiles listFlag
	var rootFile string
	var opts bundle.VerifyOptions
	fs.Var(&keyFiles, "trusted-key", "PKIX PEM Ed25519 public key a signature may verify under (repeatable)")
	fs.Var(&identities, "trusted-identity", "ISSUER=SUBJECT of a keyless signer a sigstore signature may come from (repeatable)")
	fs.Var(&identityFiles, "trusted-identities", "JSON file listing keyless signers, with issuer or issuer_regex and subject or subject_regex (repeatable)")
	fs.StringVar(&rootFile, "sigstore-trusted-root", "", "sigstore trusted root for keyless signatures (default the public-good root embedded in this build)")
	fs.BoolVar(&opts.AllowUnsigned, "allow-unsigned", false, "accept a bundle that carries no signature")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 1 || (len(keyFiles) == 0 && len(identities) == 0 && len(identityFiles) == 0 && !opts.AllowUnsigned) {
		fmt.Fprint(stderr, bundleUsage)
		return 2
	}
	var err error
	if opts.Sigstore, err = sigstoreTrust(identities, identityFiles, func() (sigstore.RootSource, error) {
		return sigstore.Load(config.Sigstore{TrustedRootFile: rootFile}, nil)
	}); err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	for _, path := range keyFiles {
		b, err := os.ReadFile(path) //nolint:gosec // The operator names the file.
		if err != nil {
			fmt.Fprintf(stderr, "stowhouse: %v\n", err)
			return 1
		}
		k, err := bundle.ParsePublicKey(b)
		if err != nil {
			fmt.Fprintf(stderr, "stowhouse: %s: %v\n", path, err)
			return 1
		}
		opts.TrustedKeys = append(opts.TrustedKeys, k)
	}
	in := stdin
	if path := fs.Arg(0); path != "-" {
		f, err := os.Open(path) //nolint:gosec // The operator names the file.
		if err != nil {
			fmt.Fprintf(stderr, "stowhouse: %v\n", err)
			return 1
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rep, err := bundle.Verify(ctx, in, opts)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: bundle refused: %v\n", err)
		return 1
	}
	m := rep.Manifest
	signer := "signed by " + rep.KeyID // hex or a keyless identity, checked against trust the operator gave
	if rep.Unsigned {
		signer = "UNSIGNED (accepted by -allow-unsigned)"
		fmt.Fprintln(stderr, "stowhouse: warning: the bundle carries no signature; its origin is not authenticated")
	}
	// The manifest's strings come from the bundle: quoted, so no control
	// character reaches the terminal.
	fmt.Fprintf(stdout, "bundle %q from %q (%q), created %s, %s\n", m.BundleID, m.Source.InstallID, m.Source.StowhouseVersion,
		m.CreatedAt.Format("2006-01-02T15:04:05Z07:00"), signer)
	for _, p := range m.Records {
		fmt.Fprintf(stdout, "  %s v%d %s: %d records\n", p.Kind, p.V, p.Path, p.Count)
	}
	fmt.Fprintf(stdout, "  blobs: %d (%d bytes)\n", m.Blobs.Count, m.Blobs.Bytes)
	if inc := m.Incremental; inc != nil {
		fmt.Fprintf(stdout, "  incremental on bundle %q: %d blobs are left to the target\n", inc.Since, len(inc.ExpectedBlobs))
	}
	return 0
}
