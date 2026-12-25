// Command stowhouse is the stowhouse server and command-line entry point.
//
// main stays thin: it parses flags, loads the configuration file and hands
// it to internal/server, which builds and runs the node. Everything a node
// does is in the configuration file (ADR 0007); the only flag that changes
// behaviour, -listen, overrides server.listen for local use.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/stowhouse/stowhouse/internal/auth"
	"github.com/stowhouse/stowhouse/internal/clientcert"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/ldap"
	"github.com/stowhouse/stowhouse/internal/loglevel"
	"github.com/stowhouse/stowhouse/internal/scan"
	"github.com/stowhouse/stowhouse/internal/server"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// Set by the release build through -ldflags; see .goreleaser.yaml.
var (
	version = "dev"
	commit  = ""
	date    = ""
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	if why := unsupportedCommand(runtime.GOOS, args); why != "" {
		fmt.Fprintln(stderr, why)
		return 1
	}
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, versionString())
		return 0
	case "serve":
		return serve(args[1:], stderr)
	case "check-config":
		return checkConfig(args[1:], stdout, stderr)
	case "token":
		return token(args[1:], stdin, stdout, stderr)
	case "gc":
		return gcCmd(args[1:], stdout, stderr)
	case "blobs":
		return blobsCmd(args[1:], stdout, stderr)
	case "export":
		return exportCmd(args[1:], stderr)
	case "bundle":
		return bundleCmd(args[1:], stdin, stdout, stderr)
	case "import":
		return importCmd(args[1:], stdout, stderr)
	case "migrate":
		// The database's own migrations; every other subcommand moves
		// repositories from another registry (ADR 0074).
		if len(args) > 1 && args[1] == "status" {
			return migrateStatusCmd(args[2:], stdout, stderr)
		}
		return migrateCmd(args[1:], stdout, stderr)
	case "retention":
		return retentionCmd(args[1:], stdout, stderr)
	case "audit":
		return auditCmd(args[1:], stdout, stderr)
	case "policy":
		return policyCmd(args[1:], stdin, stdout, stderr)
	case "mcp":
		return mcpCmd(args[1:], stdin, stdout, stderr)
	case "artifact":
		return artifactCmd(args[1:], stdin, stdout, stderr)
	case "release":
		return releaseCmd(args[1:], stdin, stdout, stderr)
	case "build":
		return buildCmd(args[1:], stdin, stdout, stderr)
	case "trash":
		return trashCmd(args[1:], stdin, stdout, stderr)
	case "sandbox":
		return sandboxCmd(args[1:], stdin, stdout, stderr)
	case "replication":
		if len(args) > 1 && replicationClientCommands[args[1]].run != nil {
			return replicationClientCmd(args[1:], stdin, stdout, stderr)
		}
		return replicationCmd(args[1:], stdout, stderr)
	case "support-bundle":
		return supportBundleCmd(args[1:], stdout, stderr)
	case "admin":
		return adminCmd(args[1:], stdin, stdout, stderr)
	case scan.SandboxCommand:
		// Hidden: the scanner sandbox helper stowhouse runs itself (ADR
		// 0051). On success it does not return.
		return scan.SandboxMain(args[1:], stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "stowhouse: unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage: stowhouse <command> [flags]

Commands:
  serve -config FILE [-listen ADDR]
                run the server; -listen overrides server.listen
  check-config -config FILE
                validate the configuration file and print the effective
                configuration (defaults applied, no secret values)
  token new     generate a token; prints the token (shown once) on the
                first line and its sha256 for the configuration on the second
  token hash    read a token from stdin and print its sha256
  gc -config FILE [-delete] [-force N] [-report FILE]
                run blob garbage collection once; a dry run unless -delete
                (exit status 3 when another run holds the lock)
  gc explain -config FILE DIGEST
                show what references, pins or marks one blob
  gc check -config FILE [-verify [-bytes-per-second N] [DIGEST ...]]
                check every referenced blob is present (run clean before
                enabling delete mode); -verify also reads each one, or the
                DIGESTs given, and compares the content with the digest
  gc scrub-status -config FILE
                show where the background scrub (gc.scrub) stands and which
                blobs are damaged
  gc reset-marker -config FILE
                rewrite the blob store's ownership marker for this database
  gc reset-enforce -config FILE
                switch off blob reference enforcement, before a rollback
  blobs copy -config FILE [-parallel N] [-bytes-per-second N]
                with storage.blob_move configured: copy the blobs the new
                store does not have, then check whether the replicas can be
                switched, or the old store let go; deletes nothing, and can
                be interrupted and run again (exit status 1 when the answer
                is no, 3 when another copy holds the lock)
  blobs check -config FILE
                the check alone
  export -config FILE -out FILE|- (-signing-key-env NAME | -unsigned)
         [-repos a,b] [-include-config] [-include-cache] [-include-osv]
         [-skip-missing-cache]
                write a signed offline bundle of the selected repositories
  bundle verify (-trusted-key FILE ... | -allow-unsigned) FILE|-
                check a bundle's layout, digests and signature
  import -config FILE (-trusted-key FILE ... | -allow-unsigned)
         [-on-conflict fail|skip|replace] [-skip-publish-policy]
         [-ignore-quota] [-import-config [-import-federation] [-skip-credential-env-check]] FILE
                verify a bundle and apply it to this installation (exit
                status 3 when another import holds the lock)
  migrate status -config FILE [-json]
                before an upgrade, with the new binary: list the schema
                migrations of the database, applied and pending, and which
                pending ones block writes; changes nothing (exit status 4
                when some are pending)
  migrate nexus | artifactory -config FILE -url URL [-user-env NAME
         -password-env NAME] [-repos a,b] [-apply] ...
                plan, or with -apply carry out, moving repositories from a
                Nexus Repository 3 or an Artifactory; run "stowhouse
                migrate" for the flags (exit status 3 when an import or
                another migration holds the lock). It has nothing to do
                with the schema migrations "migrate status" lists
  retention -config FILE [-delete] [-force] [-repo NAME] [-report FILE]
                run retention once; a dry run unless -delete (exit status 3
                when another run holds the lock)
  retention explain -config FILE REPO NAME [VERSION]
                show each unit of one package with the decision a run
                would make now
  audit verify -config FILE [-json] [-expect SEQ:HASH ...]
                walk the audit log's hash chain (audit.chain) and report
                the first link that does not hold (exit status 4 when one
                does not)
  policy explain -url URL -repo NAME [-lockfile FILE ...] [COORDINATES ...]
                ask a running server, with a token from the environment or a
                file, whether the policy of a repository lets versions
                through, those of a lockfile for one, without downloading
                them; run "stowhouse policy" for the flags (exit status 4
                when one is refused, 5 when one is unknown)
  mcp -url URL [-token-env NAME | -token-file FILE]
                speak the Model Context Protocol on stdin and stdout, for an
                agent that asks a running server whether versions are
                allowed and which one is instead; it only reads
  artifact put | get | ls | rm | search | query | props | promote -url URL ...
                upload, download, list, delete, find and promote files on a
                running server, by path, pattern or query, with a token from
                the environment, a file or stdin; run "stowhouse artifact"
                for the usage
  build publish | show | diff | promote | import -url URL ...
                record what a CI run published, used and ran on, compare and
                promote builds, and import a JFrog Build Info document; run
                "stowhouse build" for the usage
  release create | ls | show | promote | manifest | verify -url URL ...
                name versions that belong together on a running server,
                promote all of them or none, and check a release's signed
                manifest offline; run "stowhouse release" for the usage
  trash ls | show | restore | purge | empty -url URL ...
                list what deletes in hosted repositories left in the trash of
                a running server, put an entry back, or delete entries for
                good; run "stowhouse trash" for the usage
  sandbox setup -url URL -profile NAME ...
                write the configuration of every package client of an agent
                sandbox or a CI runner into its home directory, for the
                repositories of a profile, without losing what is there; run
                "stowhouse sandbox" for the usage
  replication reseed -config FILE [-apply] [-lock-wait DURATION] REPO
                make a replicated repository its source's copy in place:
                read the source's whole feed and delete what the target
                holds and the source does not; a dry run unless -apply
                (exit status 3 when the repository's lock is held)
  replication seed -config FILE [-lock-wait DURATION] REPO BUNDLE_ID
                install the cursor of an imported bundle as a replicated
                repository's state, so it replicates from the export on
  replication push [-wait DURATION] [REPO ...] | status -url URL ...
                on a source, tell the installations that replicate it to
                pull now and print how far each is; on a target, print each
                repository's cursor and lag; run "stowhouse replication"
                for the usage
  admin list | create | reset-password | set-role | unlock | reset-mfa | sessions |
        end-sessions | enable | disable | delete -config FILE ... [USER]
                manage users on the database, for when nobody can sign in;
                run "stowhouse admin" for the flags. A password is read from
                a file or stdin, never from an argument
  support-bundle -config FILE -out FILE|- [-server URL] [-metrics-token-env NAME]
                write a ZIP file for a support request: version, schema
                migrations, background job records, the running server's
                metrics and the configuration without secrets; never
                replaces an existing FILE
  version       print the build version
  help          print this help
`)
}

// loadConfig parses the -config flag (and any extra flags registered by
// define) for command name and loads the file. On failure it returns the
// exit code: 2 for a usage error, 1 for a configuration error.
func loadConfig(name string, args []string, stderr io.Writer, define func(*flag.FlagSet)) (*config.Config, int) {
	fs := flag.NewFlagSet("stowhouse "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "", "configuration file (required)")
	if define != nil {
		define(fs)
	}
	if err := fs.Parse(args); err != nil {
		return nil, 2
	}
	if *path == "" || fs.NArg() > 0 {
		fmt.Fprintf(stderr, "usage: stowhouse %s -config FILE\n", name)
		return nil, 2
	}
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return nil, 1
	}
	return cfg, 0
}

func serve(args []string, stderr io.Writer) int {
	var listen string
	cfg, code := loadConfig("serve", args, stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&listen, "listen", "", "address to listen on, overriding server.listen")
	})
	if cfg == nil {
		return code
	}
	cfg.OverrideListen(listen)

	// The level is the controller's to decide, so that it can change while
	// the server runs (ADR 0155): the JSON handler lets everything through.
	logLevel := loglevel.New(loglevel.Options{Default: cfg.Log.SlogLevel()})
	logger := slog.New(logLevel.Handler(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.Level(math.MinInt)})))
	fips := readFIPS()
	if err := fips.check(); err != nil {
		logger.Error("startup failed", "error", err.Error())
		return 1
	}
	fips.log(logger, cfg)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv, err := server.New(ctx, server.Options{
		Config:    cfg,
		Version:   version,
		BuildInfo: versionString(),
		Logger:    logger,
		LogLevel:  logLevel,
	})
	if err != nil {
		logger.Error("startup failed", "error", err.Error())
		return 1
	}
	if m := srv.Sessions(); m != nil {
		// The first local admin, from ui.local_users.bootstrap_admin_env
		// (ADR 0062); the error never holds the variable's value.
		if err := m.Bootstrap(ctx, os.Getenv, srv.Audit()); err != nil {
			logger.Error("startup failed", "error", err.Error())
			_ = srv.Close(context.WithoutCancel(ctx))
			return 1
		}
		// Moves authenticator secrets to the first key (ADR 0120).
		if err := m.ResealMFA(ctx); err != nil {
			logger.Error("startup failed", "error", err.Error())
			_ = srv.Close(context.WithoutCancel(ctx))
			return 1
		}
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Server.Listen)
	if err != nil {
		logger.Error("listen failed", "error", err.Error())
		_ = srv.Close(context.WithoutCancel(ctx))
		return 1
	}
	if err := srv.Serve(ctx, ln); err != nil {
		logger.Error("server failed", "error", err.Error())
		return 1
	}
	return 0
}

// checkConfig loads and validates the file, and the tokens file, CA bundles
// and certificates it names, and prints the effective configuration.
// The file never holds secret values (ADR 0007: secrets are
// named by environment variable, and URLs may not carry user info), so
// nothing in it needs masking; the referenced variables are listed with
// whether they are set, never with their values.
func checkConfig(args []string, stdout, stderr io.Writer) int {
	cfg, code := loadConfig("check-config", args, stderr, nil)
	if cfg == nil {
		return code
	}
	out, err := yaml.Marshal(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	var clients *clientcert.Authority
	if t := cfg.Server.TLS; t != nil && t.ClientAuth.On() {
		// As the server reads them at start.
		if clients, err = clientcert.New(clientcert.Options{Config: t.ClientAuth}); err != nil {
			fmt.Fprintf(stderr, "stowhouse: %v\n", err)
			return 1
		}
	}
	authn, err := auth.New(auth.Options{Config: cfg, ClientCertificates: clients})
	if err != nil {
		fmt.Fprintf(stderr, "stowhouse: %v\n", err)
		return 1
	}
	for _, r := range cfg.Repositories {
		if err := upstream.CheckNetworkFiles(r.Upstream); err != nil {
			fmt.Fprintf(stderr, "stowhouse: repository %s: upstream.%v\n", r.Name, err)
			return 1
		}
	}
	if l := cfg.UI.LDAP; l != nil {
		if err := ldap.CheckFiles(l.CAFile, l.BindPasswordFile); err != nil {
			fmt.Fprintf(stderr, "stowhouse: ui.ldap: %v\n", err)
			return 1
		}
	}
	if p := cfg.UI.ProxySignIn; cfg.UI.Enabled && p != nil {
		// An unset one is reported below, with the other variables.
		if secret := os.Getenv(p.SecretEnv); secret != "" {
			if err := config.CheckProxySecret(secret); err != nil {
				fmt.Fprintf(stderr, "stowhouse: ui.proxy_sign_in: the secret in environment variable %s %v\n", p.SecretEnv, err)
				return 1
			}
		}
	}
	certificate := ""
	if t := cfg.Server.TLS; t != nil {
		if certificate, err = server.DescribeTLS(*t); err != nil {
			fmt.Fprintf(stderr, "stowhouse: server.tls: %v\n", err)
			return 1
		}
	}
	fmt.Fprintln(stdout, "# Configuration is valid. Effective configuration with defaults applied.")
	fmt.Fprintf(stdout, "# auth: anonymous read %t, %d tokens", cfg.Auth.AnonymousRead, authn.Tokens())
	if cfg.Auth.TokensFile != "" {
		fmt.Fprintf(stdout, " (including %s)", cfg.Auth.TokensFile)
	}
	fmt.Fprintln(stdout)
	for _, r := range cfg.Repositories {
		if open := cfg.AnonymousReadFor(r); open != cfg.Auth.AnonymousRead {
			fmt.Fprintf(stdout, "# auth: anonymous read %t for repository %s\n", open, r.Name)
		}
	}
	for _, v := range secretEnv(cfg) {
		state := "unset"
		if os.Getenv(v.name) != "" {
			state = "set"
		}
		fmt.Fprintf(stdout, "# %s: environment variable %s is %s\n", v.what, v.name, state)
	}
	printProxySignIn(stdout, cfg)
	if certificate != "" {
		fmt.Fprintf(stdout, "# server.tls: %s\n", certificate)
	}
	if clients != nil {
		fmt.Fprintf(stdout, "# server.tls.client_auth: %s\n", clients.Describe())
	}
	for _, n := range readFIPS().notes(cfg) {
		fmt.Fprintf(stdout, "# FIPS 140-3 mode: %s\n", n)
	}
	printCredentials(stdout, cfg)
	printSigningKeys(stdout, cfg)
	_, _ = stdout.Write(out)
	return 0
}

// printProxySignIn says, as comments, who ui.proxy_sign_in believes, and what
// is missing for it.
func printProxySignIn(stdout io.Writer, cfg *config.Config) {
	p := cfg.UI.ProxySignIn
	if p == nil || !cfg.UI.Enabled {
		return
	}
	fmt.Fprintf(stdout, "# ui.proxy_sign_in: whoever connects from %s with the secret can sign in as anybody\n", strings.Join(p.AllowedPeers, ", "))
	if os.Getenv(p.SecretEnv) == "" {
		fmt.Fprintf(stdout, "# ui.proxy_sign_in: the server does not start without its secret in %s\n", p.SecretEnv)
	}
	trusted := cfg.Server.TrustedProxyPrefixes()
	for _, peer := range p.PeerPrefixes() {
		if !slices.ContainsFunc(trusted, func(t netip.Prefix) bool { return t.Bits() <= peer.Bits() && t.Contains(peer.Addr()) }) {
			fmt.Fprintf(stdout, "# ui.proxy_sign_in: %s is not in server.trusted_proxies, so the audit log has the proxy's address for people who sign in through it\n", peer)
		}
	}
}

// printCredentials says what upstream_credentials.dir holds here and which
// of the file's repositories cannot use the credential they name, as
// comments: neither keeps a node from starting, except that a directory
// that cannot be read does.
func printCredentials(stdout io.Writer, cfg *config.Config) {
	dir, err := upstream.NewCredentialDir(context.Background(), upstream.CredentialDirOptions{Config: cfg.UpstreamCredentials})
	if err != nil {
		fmt.Fprintf(stdout, "# %v (the server does not start without it)\n", err)
	}
	infos, _ := dir.List()
	for _, c := range infos {
		state := "is usable (" + c.Kind + ") for " + strings.Join(c.Hosts, ", ")
		if c.Problem != "" {
			state = "cannot be used: " + c.Problem
		}
		fmt.Fprintf(stdout, "# upstream credential %s %s\n", c.Name, state)
	}
	for _, r := range cfg.Repositories {
		if err := dir.Check(r); err != nil {
			fmt.Fprintf(stdout, "# repository %s does not reach its upstream: %s\n", r.Name, strings.ReplaceAll(err.Error(), "\n", "; "))
		}
	}
}

// printSigningKeys says, as comments, what each key of signing_keys signs
// with here: its fingerprints, or why it cannot be used, which keeps a node
// from starting only when a repository of the file names it.
func printSigningKeys(stdout io.Writer, cfg *config.Config) {
	now := time.Now()
	for _, k := range cfg.SigningKeys {
		if v := k.Vault; v != nil {
			// Not asked here: check-config makes no request to anything.
			fmt.Fprintf(stdout, "# signing key %s is held by Vault (%s, %s/%s, versions %v): the server opens it when it starts\n",
				k.Name, v.Address, v.MountPath(), v.Key, v.Versions)
			continue
		}
		s, kind, err := format.ReadSigningKeys(k.KeyEnvs, os.Getenv, now)
		if err != nil {
			fmt.Fprintf(stdout, "# signing key %s cannot be used: %s\n", k.Name, strings.ReplaceAll(err.Error(), "\n", "; "))
			continue
		}
		signing, expired := s.Fingerprints(now)
		fmt.Fprintf(stdout, "# signing key %s signs with %s%s\n", k.Name, strings.Join(signing, " and "), map[string]string{format.KeyRSA: " (RSA, for apk repositories)"}[kind])
		for _, fp := range expired {
			fmt.Fprintf(stdout, "# signing key %s: %s has expired and does not sign\n", k.Name, fp)
		}
	}
}

// token implements `stowhouse token new` and `stowhouse token hash`.
// Tokens are printed only by `new`, once, to stdout; `hash` reads one from
// stdin so that it never appears in the shell history or process list.
func token(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: stowhouse token new | stowhouse token hash < TOKEN")
		return 2
	}
	switch args[0] {
	case "new":
		tok, err := auth.NewToken()
		if err != nil {
			fmt.Fprintf(stderr, "stowhouse: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, tok)
		fmt.Fprintln(stdout, auth.Hash(tok))
		return 0
	case "hash":
		b, err := io.ReadAll(io.LimitReader(stdin, auth.MaxTokenLength+3))
		if err != nil {
			fmt.Fprintf(stderr, "stowhouse: read token: %v\n", err)
			return 1
		}
		tok := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
		if !auth.ValidToken(tok) {
			fmt.Fprintf(stderr, "stowhouse: a token is 1 to %d printable ASCII characters with no whitespace, on one line\n", auth.MaxTokenLength)
			return 1
		}
		fmt.Fprintln(stdout, auth.Hash(tok))
		return 0
	default:
		fmt.Fprintf(stderr, "stowhouse: unknown token command %q\n", args[0])
		return 2
	}
}

type envRef struct{ what, name string }

// secretEnv lists the environment variables cfg reads secrets from.
func secretEnv(cfg *config.Config) []envRef {
	var refs []envRef
	if pg := cfg.Storage.Metadata.Postgres; pg != nil {
		refs = append(refs, envRef{"postgres connection string", pg.DSNEnv})
	}
	for i, b := range cfg.Storage.Blobs() {
		of := ""
		if i > 0 {
			of = b.Setting + " "
		}
		if s3 := b.S3; s3 != nil && (s3.Credentials == "" || s3.Credentials == config.S3CredentialsEnv) {
			refs = append(refs,
				envRef{of + "s3 access key ID", s3.AccessKeyIDEnv},
				envRef{of + "s3 secret access key", s3.SecretAccessKeyEnv},
				envRef{of + "s3 session token (optional)", s3.SessionTokenEnv})
		}
		if a := b.Azure; a != nil && a.Credentials == config.AzureSharedKey {
			refs = append(refs, envRef{of + "azure storage account key", a.AccountKeyEnv})
		}
	}
	if cfg.UI.Enabled {
		for _, o := range cfg.UI.SSO() {
			what := "oidc client secret"
			if o.Name != config.DefaultOIDCProvider {
				what += " of " + o.Name
			}
			refs = append(refs, envRef{what, o.ClientSecretEnv})
		}
	}
	if l := cfg.UI.LDAP; cfg.UI.Enabled && l != nil && l.BindPasswordEnv != "" {
		refs = append(refs, envRef{"ldap bind password", l.BindPasswordEnv})
	}
	if p := cfg.UI.ProxySignIn; cfg.UI.Enabled && p != nil {
		refs = append(refs, envRef{"secret of the reverse proxy that signs people in", p.SecretEnv})
	}
	for _, sp := range cfg.UI.SAMLProviders {
		if cfg.UI.Enabled && sp.RequestSigningKeyEnv != "" {
			refs = append(refs, envRef{"saml request signing key of " + sp.Name, sp.RequestSigningKeyEnv})
		}
	}
	if l := cfg.UI.LocalUsers; cfg.UI.Enabled && l.Enabled {
		refs = append(refs, envRef{"local admin bootstrap value (optional)", l.BootstrapAdminEnv})
		for _, name := range l.MFA.KeyEnvs {
			refs = append(refs, envRef{"key of the authenticator secrets", name})
		}
	}
	for _, r := range cfg.Repositories {
		if c := r.Upstream.Credentials; c != nil && c.AWSECR != nil && c.AWSECR.Source == config.S3CredentialsEnv {
			id, secret, session := c.AWSECR.KeyEnvs()
			refs = append(refs,
				envRef{"repository " + r.Name + " aws access key ID", id},
				envRef{"repository " + r.Name + " aws secret access key", secret},
				envRef{"repository " + r.Name + " aws session token (optional)", session})
		}
		if u := r.Upstream; u.ProxyUsernameEnv != "" {
			refs = append(refs, envRef{"repository " + r.Name + " proxy username", u.ProxyUsernameEnv},
				envRef{"repository " + r.Name + " proxy password", u.ProxyPasswordEnv})
		}
		if c := r.Upstream.Credentials; c != nil {
			for _, f := range []struct{ what, name string }{
				{"upstream username", c.UsernameEnv}, {"upstream password", c.PasswordEnv}, {"upstream token", c.TokenEnv},
			} {
				if f.name != "" {
					refs = append(refs, envRef{"repository " + r.Name + " " + f.what, f.name})
				}
			}
		}
	}
	for _, k := range cfg.SigningKeys {
		for _, name := range k.KeyEnvs {
			refs = append(refs, envRef{"signing key " + k.Name, name})
		}
		if k.Vault != nil && k.Vault.TokenEnv != "" {
			refs = append(refs, envRef{"Vault token of signing key " + k.Name, k.Vault.TokenEnv})
		}
	}
	for _, r := range cfg.Repositories {
		if r.SigningKeyName() != "" {
			continue // Listed above.
		}
		for _, name := range cfg.SigningKeys.EnvsFor(r) {
			refs = append(refs, envRef{"repository " + r.Name + " signing key", name})
		}
	}
	for _, name := range cfg.RuntimeRepositories.CredentialEnv {
		refs = append(refs, envRef{"runtime repositories upstream credential (runtime_repositories.credential_env)", name})
	}
	return refs
}

// versionString prefers the release ldflags and falls back to the module
// version Go records for `go install`/`go build` from a module.
func versionString() string {
	v := version
	if v == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			v = bi.Main.Version
		}
	}
	s := "stowhouse " + v
	if commit != "" {
		s += " (" + commit
		if date != "" {
			s += ", " + date
		}
		s += ")"
	}
	if f := readFIPS().String(); f != "" {
		s += ", " + f
	}
	return s
}
