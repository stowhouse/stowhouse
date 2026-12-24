package record

// RenameRepos passes the name of every repository rec names through f and
// stores the result, in place: the repository of a hosted or OCI record or
// of a cached document or artifact, and the source and target of a
// promotion. Kinds that name no repository (attestations and SBOMs are
// keyed by coordinates; configuration records hold their repositories
// inside a specification) are left as they are, and so are the key
// orderings the caller relied on: the caller renames records it has
// already ordered and checked.
func RenameRepos(rec Record, f func(string) string) {
	switch r := rec.(type) {
	case *HostedName:
		r.Repo = f(r.Repo)
	case *HostedVersion:
		r.Repo = f(r.Repo)
	case *HostedFile:
		r.Repo = f(r.Repo)
	case *HostedDistTag:
		r.Repo = f(r.Repo)
	case *OCIBlobLink:
		r.Repo = f(r.Repo)
	case *OCIManifest:
		r.Repo = f(r.Repo)
	case *OCITag:
		r.Repo = f(r.Repo)
	case *Document:
		r.Repo = f(r.Repo)
	case *Artifact:
		r.Repo = f(r.Repo)
	case *Promotion:
		r.From, r.To = f(r.From), f(r.To)
	}
}

// NamesNoRepository reports whether rec is of a kind that holds
// repositories inside a specification, which RenameRepos cannot rename:
// runtime repositories, runtime rules and federation rules.
func NamesNoRepository(rec Record) bool {
	switch rec.(type) {
	case *RuntimeRepository, *RuntimeRule, *FederationRule:
		return true
	}
	return false
}
