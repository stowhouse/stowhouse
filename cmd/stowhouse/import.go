package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"github.com/stowhouse/stowhouse/internal/audit"
	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/provenance"
	"github.com/stowhouse/stowhouse/internal/sbom"
	"github.com/stowhouse/stowhouse/internal/server"
	"github.com/stowhouse/stowhouse/internal/sigstore"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

const importUsage = `usage: stowhouse import -config FILE (-trusted-key FILE ... | -trusted-identity ISSUER=SUBJECT ... | -trusted-identities FILE | -allow-unsigned)
       [-map SRC=DST ...] [-on-conflict fail|skip|replace] [-skip-publish-policy] [-ignore-quota]
       [-import-config [-import-federation] [-skip-credential-env-check]] FILE
`

// importCmd implements `stowhouse import` (ADR 0039): it verifies a
// bundle, checks it against the target and applies it to the database
// and blob store directly, as `stowhouse gc` does, under a cluster lock.
// Replicas keep serving and apply imported runtime configuration within
// one poll. Exit status 3 means another import holds the lock.
func importCmd(args []string, stdout, stderr io.Writer) int {
	var keyFiles, identities, identityFiles, mappings listFlag
	var cfgPath, onConflict string
	opts := bundle.ImportOptions{Actor: "cli"}
	fs := flag.NewFlagSet("stowhouse import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfgPath, "config", "", "configuration file (required)")
	fs.Var(&keyFiles, "trusted-key", "PKIX PEM Ed25519 public key a signature may verify under (repeatable)")
	fs.Var(&identities, "trusted-identity", "ISSUER=SUBJECT of a keyless signer a sigstore signature may come from (repeatable); verified against the configured sigstore trusted root")
	fs.Var(&identityFiles, "trusted-identities", "JSON file listing keyless signers, with issuer or issuer_regex and subject or subject_regex (repeatable)")
	fs.Var(&mappings, "map", "SRC=DST: import the records of the bundle's repository SRC into the target's repository DST (repeatable)")
	fs.BoolVar(&opts.AllowUnsigned, "allow-unsigned", false, "accept a bundle that carries no signature (audited)")
	fs.StringVar(&onConflict, "on-conflict", string(bundle.ConflictFail), "what to do with a record the target holds differently: fail, skip or replace")
	fs.BoolVar(&opts.SkipPublishPolicy, "skip-publish-policy", false, "do not judge hosted and OCI content by the target's promote and publish rules (admin; audited)")
	fs.BoolVar(&opts.IgnoreQuota, "ignore-quota", false, "do not refuse content over a repository's quota (admin; audited)")
	fs.BoolVar(&opts.ImportConfig, "import-config", false, "apply the bundle's runtime rules and runtime repositories (signed bundles only; audited)")
	fs.BoolVar(&opts.ImportFederation, "import-federation", false, "with -import-config, also apply its federation rules, which grant access to outside identities")
	var skipCredentialEnv bool
	fs.BoolVar(&skipCredentialEnv, "skip-credential-env-check", false, "with -import-config, do not require the upstream credentials of imported runtime repositories to be usable here: variables set in this command's environment, names in upstream_credentials.dir")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !skipCredentialEnv {
		opts.CredentialEnv = os.Getenv
	}
	if cfgPath == "" || fs.NArg() != 1 || (len(keyFiles) == 0 && len(identities) == 0 && len(identityFiles) == 0 && !opts.AllowUnsigned) || ((opts.ImportFederation || skipCredentialEnv) && !opts.ImportConfig) {
		fmt.Fprint(stderr, importUsage)
		return 2
	}
	path := fs.Arg(0)
	mode, err := bundle.ParseOnConflict(onConflict)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 2
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	opts.OnConflict, opts.Config, opts.PinTTL = mode, cfg, cfg.GC.PinTTL.Std()
	if opts.TrustedKeys, err = readTrustedKeys(keyFiles); err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	if len(mappings) > 0 {
		if opts.Map, err = parseMappings(mappings); err != nil {
			fmt.Fprintf(stderr, "stowhouse: %v\n", err)
			return 2
		}
	}
	f, err := os.Open(path) //nolint:gosec // The operator names the file.
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	defer func() { _ = f.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewTextHandler(stderr, nil))
	if !skipCredentialEnv {
		// A directory that cannot be read is an error only for a
		// repository that needs it.
		opts.Credentials, _ = upstream.NewCredentialDir(ctx, upstream.CredentialDirOptions{Config: cfg.UpstreamCredentials})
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
		ps.SetPinner(server.StorePinner(ms, opts.PinTTL))
	}
	roots, err := sigstore.Load(cfg.SupplyChain.Sigstore, log)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	var out io.WriteCloser = nopWriteCloser{stderr}
	if cfg.Audit.Output != config.AuditStdout && cfg.Audit.Output != config.AuditStderr {
		if out, err = audit.OpenOutput(cfg.Audit.Output); err != nil {
			fmt.Fprintf(stderr, "stowhouse: %v\n", err)
			return 1
		}
	}
	defer func() { _ = out.Close() }()
	rec, err := audit.New(audit.Options{Output: out, Store: ms})
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	defer func() { _ = rec.Close(context.Background()) }()
	if opts.Sigstore, err = sigstoreTrust(identities, identityFiles, func() (sigstore.RootSource, error) { return roots, nil }); err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	opts.Store, opts.Blobs, opts.Audit, opts.Logger = ms, bs, rec, log
	opts.Engines = bundle.PolicyEngines(ms, provenance.NewFacts(ms, bs, roots), sbom.NewLicenceFacts(ms, bs))

	rep, err := bundle.Import(ctx, f, opts)
	if rep != nil {
		printImportReport(stdout, rep)
	}
	switch {
	case errors.Is(err, bundle.ErrLocked):
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 3
	case err != nil:
		fmt.Fprintf(stderr, "stowhouse: import refused or stopped: %v\n", err)
		return 1
	}
	return 0
}

// parseMappings parses repeated SRC=DST values.
func parseMappings(vals []string) (map[string]string, error) {
	out := map[string]string{}
	for _, v := range vals {
		src, dst, ok := strings.Cut(v, "=")
		if !ok || src == "" || dst == "" {
			return nil, fmt.Errorf("-map %q is not SRC=DST", v)
		}
		if _, dup := out[src]; dup {
			return nil, fmt.Errorf("-map names repository %q twice", src)
		}
		out[src] = dst
	}
	return out, nil
}

// readIdentities reads the keyless signers a reader accepts: ISSUER=SUBJECT
// pairs (exact values) and JSON files of sigstore identities.
func readIdentities(pairs, files []string) ([]sigstore.Identity, error) {
	var out []sigstore.Identity
	for _, v := range pairs {
		issuer, subject, ok := strings.Cut(v, "=")
		if !ok || issuer == "" || subject == "" {
			return nil, fmt.Errorf("-trusted-identity %q is not ISSUER=SUBJECT", v)
		}
		out = append(out, sigstore.Identity{Issuer: issuer, Subject: subject})
	}
	for _, path := range files {
		b, err := os.ReadFile(path) //nolint:gosec // The operator names the file.
		if err != nil {
			return nil, err
		}
		var ids []sigstore.Identity
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&ids); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, ids...)
	}
	for _, id := range out {
		if err := id.Validate(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// sigstoreTrust is how a reader accepts keyless signatures: nil when it
// names no signer. roots is called only then.
func sigstoreTrust(pairs, files []string, roots func() (sigstore.RootSource, error)) (*bundle.SigstoreTrust, error) {
	ids, err := readIdentities(pairs, files)
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	rs, err := roots()
	if err != nil {
		return nil, err
	}
	return &bundle.SigstoreTrust{Verifier: sigstore.NewVerifier(rs), Policy: sigstore.Policy{Identities: ids}}, nil
}

// readTrustedKeys reads PKIX PEM Ed25519 public keys.
func readTrustedKeys(files []string) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for _, path := range files {
		b, err := os.ReadFile(path) //nolint:gosec // The operator names the file.
		if err != nil {
			return nil, err
		}
		k, err := bundle.ParsePublicKey(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, k)
	}
	return out, nil
}

// printImportReport writes what an import did. Keys and reasons come from
// the bundle: quoted.
func printImportReport(w io.Writer, rep *bundle.ImportReport) {
	signer := "signed by " + rep.KeyID
	if rep.Unsigned {
		signer = "UNSIGNED (accepted by -allow-unsigned)"
	}
	resumed := ""
	if rep.Resumed {
		resumed = ", resumed"
	}
	fmt.Fprintf(w, "bundle %q, %s, run %d%s; blobs copied %d, already held %d\n", rep.BundleID, signer, rep.RunID, resumed,
		rep.BlobsWritten, rep.BlobsPresent)
	if rep.Since != "" {
		fmt.Fprintf(w, "  incremental on bundle %q", rep.Since)
		if !rep.BaseImported {
			fmt.Fprint(w, ": WARNING, this installation has no finished import of it (the blobs it leaves out are present)")
		}
		fmt.Fprintln(w)
	}
	kinds := make([]string, 0, len(rep.Counts))
	for k := range rep.Counts {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	for _, k := range kinds {
		c := rep.Counts[k]
		fmt.Fprintf(w, "  %s: %d written, %d identical, %d conflicts, %d refused, %d resumed\n", k, c.Written, c.Identical, c.Conflicts, c.Refused, c.Resumed)
	}
	for _, i := range rep.Conflicts {
		fmt.Fprintf(w, "  conflict: %q\n", i.String())
	}
	for _, i := range rep.Refusals {
		fmt.Fprintf(w, "  refused: %q\n", i.String())
	}
	for _, i := range rep.DryRun {
		fmt.Fprintf(w, "  dry-run (would refuse, written): %q\n", i.Repo+": "+i.Rule+": "+i.Reason)
	}
}
