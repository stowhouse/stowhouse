package bundle

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/stowhouse/stowhouse/internal/blob"
	"github.com/stowhouse/stowhouse/internal/bundle/record"
	"github.com/stowhouse/stowhouse/internal/config"
	"github.com/stowhouse/stowhouse/internal/format"
	"github.com/stowhouse/stowhouse/internal/meta"
	"github.com/stowhouse/stowhouse/internal/upstream"
)

// need is what a record asks of the repository it names.
type need struct {
	// typ is the repository type and formats the formats it may have
	// (empty: any).
	typ     string
	formats []string
	// notFormats are formats it may not have.
	notFormats []string
}

var (
	needClaim   = need{typ: config.TypeHosted, formats: []string{config.FormatNPM, config.FormatPyPI, config.FormatMaven, config.FormatGo, config.FormatCargo, config.FormatApt, config.FormatRPM, config.FormatGeneric, config.FormatOCI, config.FormatHelm, config.FormatNuGet, config.FormatConda, config.FormatRubyGems, config.FormatTerraform, config.FormatComposer, config.FormatConan, config.FormatAPK, config.FormatHuggingFace, config.FormatPub, config.FormatSwift, config.FormatAnsible, config.FormatCRAN, config.FormatHex}}
	needVersion = need{typ: config.TypeHosted, notFormats: []string{config.FormatGeneric, config.FormatOCI}}
	needGeneric = need{typ: config.TypeHosted, formats: []string{config.FormatGeneric}}
	needDistTag = need{typ: config.TypeHosted, formats: []string{config.FormatNPM}}
	needOCI     = need{typ: config.TypeHosted, formats: []string{config.FormatOCI}}
	needProxy   = need{typ: config.TypeProxy}
)

// check reports what is wrong with r for a record of kind.
func (n need) check(kind string, r config.Repository) error {
	switch {
	case r.Type != n.typ:
		return fmt.Errorf("%s records need a %s repository; %s is %s", kind, n.typ, r.Name, r.Type)
	case len(n.formats) > 0 && !slices.Contains(n.formats, r.Format):
		return fmt.Errorf("%s records need a repository of format %s; %s is %s", kind, strings.Join(n.formats, " or "), r.Name, r.Format)
	case slices.Contains(n.notFormats, r.Format):
		return fmt.Errorf("%s records do not go into a %s repository such as %s", kind, r.Format, r.Name)
	}
	return nil
}

// recordNeed returns the repository rec names and what it needs of it;
// ok is false for a record that names none.
func recordNeed(rec record.Record) (repo string, n need, ok bool) {
	switch r := rec.(type) {
	case *record.HostedName:
		return r.Repo, needClaim, true
	case *record.HostedVersion:
		return r.Repo, needVersion, true
	case *record.HostedFile:
		return r.Repo, needGeneric, true
	case *record.HostedDistTag:
		return r.Repo, needDistTag, true
	case *record.OCIBlobLink:
		return r.Repo, needOCI, true
	case *record.OCIManifest:
		return r.Repo, needOCI, true
	case *record.OCITag:
		return r.Repo, needOCI, true
	case *record.Document:
		return r.Repo, needProxy, true
	case *record.Artifact:
		return r.Repo, need{typ: config.TypeProxy, formats: []string{r.Ecosystem}}, true
	}
	return "", need{}, false
}

// preflight is section 4's step 2: every repository the records name
// exists in the target with the type and format they need, and the
// bundle's runtime configuration validates against the target's file. It
// reads the records once and writes nothing.
func (im *importer) preflight(ctx context.Context) error {
	// First: reading the records measures their blobs, which an
	// incremental bundle leaves to the target.
	if err := im.checkIncremental(ctx); err != nil {
		return err
	}
	needs := map[string]map[string]need{}
	// misplaced is, by repository and format, the first hosted version
	// with a file that is not where a repository of that format keeps it.
	misplaced := map[string]map[string]error{}
	im.runtime = map[string]map[string]record.Record{}
	err := im.eachRecord(ctx, func(_ int, _ int64, rec record.Record) error {
		switch rec.(type) {
		case *record.RuntimeRule, *record.RuntimeRepository, *record.FederationRule:
			if im.runtime[rec.Kind()] == nil {
				im.runtime[rec.Kind()] = map[string]record.Record{}
			}
			im.runtime[rec.Kind()][rec.Key()[0]] = rec
			return nil
		}
		repo, n, ok := recordNeed(rec)
		if !ok {
			return nil
		}
		// The sizes need no repository; the layout does, and the
		// repositories are resolved below, so the versions are kept
		// by repository until then (one that breaks a format's layout
		// per repository is enough to refuse the bundle).
		if err := im.wellFormed(ctx, rec, nil); err != nil {
			return fmt.Errorf("%s %q: %w", rec.Kind(), rec.Key(), err)
		}
		if v, ok := rec.(*record.HostedVersion); ok {
			for _, format := range placedFormats {
				if misplaced[repo][format] != nil {
					continue
				}
				for _, f := range v.Files {
					if misplacedFile(format, v.Name, v.Version, f.Path) {
						if misplaced[repo] == nil {
							misplaced[repo] = map[string]error{}
						}
						misplaced[repo][format] = fmt.Errorf("%s %q: %w", rec.Kind(), rec.Key(), misplacedError(format, v, f.Path))
						break
					}
				}
			}
		}
		if needs[repo] == nil {
			needs[repo] = map[string]need{}
		}
		needs[repo][rec.Kind()+"\x00"+strings.Join(n.formats, ",")] = n
		return nil
	})
	if err != nil {
		return err
	}
	for _, src := range slices.Sorted(maps.Keys(im.opts.Map)) {
		if !im.mapped[src] {
			return fmt.Errorf("%w: the mapping %s=%s names a repository the bundle holds no records for", ErrPreflight, src, im.opts.Map[src])
		}
	}
	if err := im.configAllowed(); err != nil {
		return fmt.Errorf("%w: %w", ErrPreflight, err)
	}
	if err := im.resolveConfig(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrPreflight, err)
	}
	var errs []error
	for _, repo := range slices.Sorted(maps.Keys(needs)) {
		r, ok := im.repos[repo]
		if !ok {
			from := ""
			for src, dst := range im.opts.Map {
				if dst == repo {
					from = fmt.Sprintf(" (the bundle's %q, mapped to it)", src)
				}
			}
			errs = append(errs, fmt.Errorf("the bundle holds content of repository %q%s, which the target does not have (in its file, among its runtime repositories or in the bundle's configuration records)", repo, from))
			continue
		}
		for _, key := range slices.Sorted(maps.Keys(needs[repo])) {
			kind, _, _ := strings.Cut(key, "\x00")
			if err := needs[repo][key].check(kind, r); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: %w", ErrPreflight, errors.Join(errs...))
	}
	// A misplaced file is the target's refusal as much as the bundle's
	// fault: where a version's files belong is decided by the format of
	// the target's repository of that name. The error is both, and like
	// every preflight refusal it leaves nothing written. (A false size is
	// wrong whatever the target: ErrInvalid alone, above.)
	for _, repo := range slices.Sorted(maps.Keys(misplaced)) {
		if err := misplaced[repo][im.repos[repo].Format]; err != nil {
			return fmt.Errorf("%w: %w: %w", ErrPreflight, ErrInvalid, err)
		}
	}
	return nil
}

// configAllowed refuses a bundle carrying runtime configuration the
// options do not let in: rules and repositories need ImportConfig,
// federation rules ImportFederation too, and an unsigned bundle may
// carry none at all (ADR 0039 section 5).
func (im *importer) configAllowed() error {
	rules, repos, fed := len(im.runtime[record.KindRuntimeRule]), len(im.runtime[record.KindRuntimeRepository]), len(im.runtime[record.KindFederationRule])
	switch {
	case rules+repos+fed == 0:
		return nil
	case im.vr.Unsigned:
		return fmt.Errorf("the unsigned bundle carries runtime configuration (%d rules, %d repositories, %d federation rules), which is never imported unsigned", rules, repos, fed)
	case !im.opts.ImportConfig:
		return fmt.Errorf("the bundle carries runtime configuration (%d rules, %d repositories, %d federation rules); pass -import-config to apply it", rules, repos, fed)
	case fed > 0 && !im.opts.ImportFederation:
		return fmt.Errorf("the bundle carries %d federation rules, which grant access to outside identities; pass -import-federation as well to apply them", fed)
	}
	return nil
}

// willWrite reports whether the bundle's configuration record of kind and
// name decides the target's object: the target has none, or the import
// replaces it.
func (im *importer) willWrite(exists bool) bool {
	return !exists || im.opts.OnConflict == ConflictReplace
}

// resolveConfig computes the target's effective configuration and
// repositories once the bundle's configuration records are applied, and
// validates each of those records as the admin API would (its rules
// against the file, its repositories against the file and the runtime
// rules, groups against the other repositories).
func (im *importer) resolveConfig(ctx context.Context) error {
	cfg := im.opts.Config
	im.repos = map[string]config.Repository{}
	for _, r := range cfg.Repositories {
		im.repos[r.Name] = r
	}
	im.eff = cfg
	if len(im.runtime) > 0 && !cfg.RuntimeRepositories.Enabled {
		return errors.New("the bundle carries runtime configuration, but runtime_repositories is not enabled in the target's configuration")
	}
	if !cfg.RuntimeRepositories.Enabled {
		return nil
	}
	state, err := im.opts.Store.RuntimeSnapshot(ctx)
	if err != nil {
		return err
	}

	// Rules: the target's, with the bundle's that will be written.
	ruleSpecs, fromBundle := map[string][]byte{}, map[string]bool{}
	for _, r := range state.Rules {
		ruleSpecs[r.Name] = r.Spec
	}
	for name, rec := range im.runtime[record.KindRuntimeRule] {
		_, exists := ruleSpecs[name]
		if im.willWrite(exists) {
			ruleSpecs[name], fromBundle[name] = rec.(*record.RuntimeRule).Spec, true
		}
	}
	var errs []error
	var rules []config.Rule
	for _, name := range slices.Sorted(maps.Keys(ruleSpecs)) {
		r, err := parseRuntimeRule(cfg, name, ruleSpecs[name])
		switch {
		case err != nil && fromBundle[name]:
			errs = append(errs, fmt.Errorf("runtime rule %q: %w", name, err))
		case err == nil:
			rules = append(rules, r)
		}
	}
	im.eff = cfg.WithRuntimeRules(rules)

	// Repositories: the target's, with the bundle's that will be written;
	// groups last, against the others.
	repoSpecs := map[string][]byte{}
	fromBundle = map[string]bool{}
	// identical are the bundle's repositories the target holds exactly
	// as the bundle has them. planRuntime, deciding by the same
	// comparison, does not write them, so their credential variables
	// are the target's affair and a replay or a resumed run is not
	// refused over one: neither for the repository itself nor for a
	// group of the bundle that names it, which a run resumed after the
	// proxy was written and before the group was still has to write.
	// They are validated like the rest all the same: the import may
	// replace a rule they name.
	identical := map[string]bool{}
	held := map[string]meta.RuntimeRepository{}
	for _, r := range state.Repositories {
		repoSpecs[r.Name], held[r.Name] = r.Spec, r
	}
	for name, rec := range im.runtime[record.KindRuntimeRepository] {
		r := rec.(*record.RuntimeRepository)
		cur, exists := held[name]
		identical[name] = exists && len(runtimeRepositoryDiff(cur, r)) == 0
		if im.willWrite(exists) {
			repoSpecs[name], fromBundle[name] = r.Spec, true
		}
	}
	var members []config.Repository
	var groups []string
	for _, name := range slices.Sorted(maps.Keys(repoSpecs)) {
		spec, err := config.ParseRepositoryJSON(repoSpecs[name])
		if err == nil && spec.Type == config.TypeGroup {
			groups = append(groups, name)
			continue
		}
		r, err := mergeRuntimeRepository(im.eff, name, repoSpecs[name])
		var credErr error
		if err == nil {
			// A proxy whose credential variable is unset or unusable is
			// not served: the bundle's is not imported. One the target
			// already holds stays a repository content may go to (the
			// import does not write it, and this command's environment
			// need not be a replica's), but is no member for a group,
			// unless it is the bundle's own (identical): the bundle's
			// group names the proxy the bundle carries, which the import
			// wrote, or would have written, under this same check.
			// planRuntime checks again whatever it writes: an admin may
			// change the target after this.
			credErr = im.checkCredentials(r)
		}
		switch {
		case err == nil && credErr != nil && fromBundle[name] && !identical[name]:
			errs = append(errs, fmt.Errorf("runtime repository %q: %w", name, credErr))
		case err != nil && fromBundle[name]:
			errs = append(errs, fmt.Errorf("runtime repository %q: %w", name, err))
		case err == nil:
			im.repos[name] = r
			if credErr == nil || identical[name] {
				members = append(members, r)
			}
		}
	}
	geff := im.eff.WithRuntimeRepositories(members)
	im.geff = geff
	for _, name := range groups {
		r, err := mergeRuntimeRepository(geff, name, repoSpecs[name])
		if err == nil && fromBundle[name] && !identical[name] {
			err = im.checkCredentials(r)
		}
		switch {
		case err != nil && fromBundle[name]:
			errs = append(errs, fmt.Errorf("runtime repository %q: %w", name, err))
		case err == nil:
			im.repos[name] = r
		}
	}

	// Federation rules: each of the bundle's beside the target's others.
	stored, _, err := im.opts.Store.ListFederationRules(ctx)
	if err != nil {
		return err
	}
	fed := map[string][]byte{}
	for _, r := range stored {
		fed[r.Name] = r.Spec
	}
	for _, name := range slices.Sorted(maps.Keys(im.runtime[record.KindFederationRule])) {
		spec := im.runtime[record.KindFederationRule][name].(*record.FederationRule).Spec
		if _, exists := fed[name]; !im.willWrite(exists) {
			continue
		}
		var others []config.FederationRule
		for other, os := range fed {
			if o, err := config.ParseFederationRuleJSON(os); err == nil && other != name {
				others = append(others, o)
			}
		}
		r, err := config.ParseFederationRuleJSON(spec)
		if err == nil {
			_, err = cfg.MergeRuntimeFederationRule(others, r)
		}
		if err == nil && r.Name != name {
			err = fmt.Errorf("named %q", r.Name)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("federation rule %q: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// checkCredentials checks the upstream credentials and the signing key
// (ADR 0111) of the runtime repository r against this command's environment and credentials
// directory, unless the run skips it.
func (im *importer) checkCredentials(r config.Repository) error {
	if im.opts.CredentialEnv == nil {
		return nil
	}
	if err := im.opts.Credentials.Check(r); err != nil {
		return fmt.Errorf("%w (run the import with the replicas' credentials directory, or pass -skip-credential-env-check)", err)
	}
	if k, ok := im.eff.SigningKeys.VaultFor(r); ok {
		// Vault holds the key: there is no variable to look for here, and
		// the replicas open it at their start. Its kind is in the file.
		if err := format.CheckSigningKeyKind(r.Format, format.RemoteKeyKind(k)); err != nil {
			return &config.FieldError{Path: r.SigningKeyField(), Msg: err.Error()}
		}
	} else if r.SigningKeyName() != "" {
		_, kind, err := format.ReadSigningKeys(im.eff.SigningKeys.EnvsFor(r), im.opts.CredentialEnv, im.opts.Now())
		if err != nil {
			return &config.FieldError{Path: r.SigningKeyField(), Msg: err.Error() + " " + credentialEnvWhere}
		}
		if err := format.CheckSigningKeyKind(r.Format, kind); err != nil {
			return &config.FieldError{Path: r.SigningKeyField(), Msg: err.Error()}
		}
	}
	return upstream.CheckRuntimeCredentials(im.eff.RuntimeRepositories, r.Upstream.Credentials, im.opts.CredentialEnv, credentialEnvWhere)
}

// credentialEnvWhere ends the refusal of an unset credential variable
// (upstream.CheckRuntimeCredentials).
const credentialEnvWhere = "in this command's environment; run the import with the replicas' environment, or pass -skip-credential-env-check"

// parseRuntimeRule decodes and validates a runtime rule's spec stored
// under name against cfg.
func parseRuntimeRule(cfg *config.Config, name string, spec []byte) (config.Rule, error) {
	r, err := config.ParseRuleJSON(spec)
	if err != nil {
		return config.Rule{}, err
	}
	if r, err = cfg.MergeRuntimeRule(r); err != nil {
		return config.Rule{}, err
	}
	if r.Name != name {
		return config.Rule{}, fmt.Errorf("stored under %q but named %q", name, r.Name)
	}
	return r, nil
}

// mergeRuntimeRepository decodes and validates a runtime repository's
// spec stored under name against cfg, as a replica does before serving it.
func mergeRuntimeRepository(cfg *config.Config, name string, spec []byte) (config.Repository, error) {
	r, err := config.ParseRepositoryJSON(spec)
	if err != nil {
		return config.Repository{}, err
	}
	if r, err = cfg.MergeRuntimeRepository(r); err != nil {
		return config.Repository{}, err
	}
	if r.Name != name {
		return config.Repository{}, fmt.Errorf("stored under %q but named %q", name, r.Name)
	}
	return r, nil
}

// memberRefs are the members a group spec names that are not
// repositories of the file: the runtime ones the store checks.
func (im *importer) memberRefs(spec []byte) []string {
	var out []string
	for _, m := range meta.GroupMembers(spec) {
		if _, ok := im.opts.Config.Repository(m); !ok {
			out = append(out, m)
		}
	}
	return out
}

// checkIncremental refuses an incremental bundle when the target lacks a
// blob the bundle leaves out, and reports whether the target imported the
// bundle it builds on.
func (im *importer) checkIncremental(ctx context.Context) error {
	inc := im.vr.Manifest.Incremental
	if inc == nil {
		return nil
	}
	im.expected = make(map[blob.Digest]bool, len(inc.ExpectedBlobs))
	var missing []blob.Digest
	have := blob.Lookup(len(inc.ExpectedBlobs), func(i int) (bool, error) { return im.opts.Blobs.Exists(ctx, inc.ExpectedBlobs[i]) })
	for i, d := range inc.ExpectedBlobs {
		im.expected[d] = true
		if err := have[i].Err; err != nil {
			return fmt.Errorf("bundle: checking blob %s: %w", d, err)
		}
		if !have[i].Val {
			missing = append(missing, d)
		}
	}
	if len(missing) > 0 {
		first := make([]string, 0, 3)
		for _, d := range missing[:min(3, len(missing))] {
			first = append(first, d.String())
		}
		return fmt.Errorf("%w: the incremental bundle builds on bundle %q, and the target lacks %d of the %d blobs it leaves out, such as %s: import the earlier bundle first",
			ErrPreflight, inc.Since, len(missing), len(inc.ExpectedBlobs), strings.Join(first, ", "))
	}
	im.report.Since = inc.Since
	runs, err := im.opts.Store.ListBundleImports(ctx, inc.Since, 0)
	if err != nil {
		return fmt.Errorf("bundle: previous imports of %s: %w", inc.Since, err)
	}
	for _, r := range runs {
		if r.State == meta.BundleImportDone {
			im.report.BaseImported = true
		}
	}
	if !im.report.BaseImported {
		im.opts.Logger.WarnContext(ctx, "incremental bundle: the target has no finished import of the bundle it builds on", "bundle", im.vr.Manifest.BundleID, "since", inc.Since)
	}
	return nil
}
