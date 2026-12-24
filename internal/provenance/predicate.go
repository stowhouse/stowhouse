package provenance

import (
	"encoding/json"
	"strings"

	"github.com/stowhouse/stowhouse/internal/sigstore"
)

// buildFacts is what a provenance predicate says about the build: the
// source repository it built from and the builder that ran it, "" when it
// says nothing.
type buildFacts struct {
	source  string
	builder string
	// workflow is the path of the workflow that ran in the source
	// repository (SLSA v1 from GitHub Actions and npm provenance only).
	workflow string
}

// slsaV1 is the part of a SLSA v1 provenance predicate the rule reads.
type slsaV1 struct {
	BuildDefinition struct {
		ExternalParameters struct {
			// Workflow is GitHub Actions' (and npm provenance's) record
			// of the workflow that ran: its repository URL.
			Workflow struct {
				Repository string `json:"repository"`
				Path       string `json:"path"`
			} `json:"workflow"`
		} `json:"externalParameters"`
		ResolvedDependencies []struct {
			URI string `json:"uri"`
		} `json:"resolvedDependencies"`
	} `json:"buildDefinition"`
	RunDetails struct {
		Builder struct {
			ID string `json:"id"`
		} `json:"builder"`
	} `json:"runDetails"`
}

// slsaV02 is the part of a SLSA v0.2 provenance predicate the rule reads.
type slsaV02 struct {
	Builder struct {
		ID string `json:"id"`
	} `json:"builder"`
	Invocation struct {
		ConfigSource struct {
			URI string `json:"uri"`
		} `json:"configSource"`
	} `json:"invocation"`
	Materials []struct {
		URI string `json:"uri"`
	} `json:"materials"`
}

// parseBuildFacts reads the source repository and builder ID from a
// predicate of type predicateType. SLSA v1: the workflow repository of the
// external parameters, else the first resolved dependency, and the run's
// builder ID. SLSA v0.2: the invocation's config source, else the first
// material, and the builder ID. Any other predicate type, or a predicate
// that is not such an object, says nothing.
func parseBuildFacts(predicateType string, predicate []byte) buildFacts {
	switch predicateType {
	case PredicateSLSAProvenanceV1:
		var p slsaV1
		if json.Unmarshal(predicate, &p) != nil {
			return buildFacts{}
		}
		w := p.BuildDefinition.ExternalParameters.Workflow
		f := buildFacts{source: w.Repository, builder: p.RunDetails.Builder.ID, workflow: w.Path}
		if f.source == "" && len(p.BuildDefinition.ResolvedDependencies) > 0 {
			f.source = p.BuildDefinition.ResolvedDependencies[0].URI
		}
		return f
	case PredicateSLSAProvenanceV02:
		var p slsaV02
		if json.Unmarshal(predicate, &p) != nil {
			return buildFacts{}
		}
		f := buildFacts{source: p.Invocation.ConfigSource.URI, builder: p.Builder.ID}
		if f.source == "" && len(p.Materials) > 0 {
			f.source = p.Materials[0].URI
		}
		return f
	}
	return buildFacts{}
}

// signerBuildFacts reads the source repository and workflow path from a
// CI signer's certificate: Fulcio's source repository URI extension (OID
// 1.3.6.1.4.1.57264.1.12) and the path of its build config URI (.1.18)
// below that repository, without the "@<ref>". Fulcio certifies both from
// the CI's OIDC token as the repository whose run signed and its
// top-level workflow, for GitHub Actions, GitLab and every other CI it
// supports. The certificate's subject is not used: on GitHub it is the
// job's workflow ref, which for a run calling a reusable workflow in
// another repository names that repository, so any repository could
// claim acme/app's subject by calling acme/app's reusable workflow; on
// GitLab it is the CI config ref, which a project can point at another
// project's file. It is what an attestation whose predicate says nothing
// about the build (PyPI's publish attestation) is matched by. A
// certificate without the extensions says nothing.
func signerBuildFacts(s sigstore.Signer) buildFacts {
	f := buildFacts{source: s.SourceRepository}
	if f.source == "" {
		return buildFacts{}
	}
	if rest, ok := strings.CutPrefix(s.BuildConfig, f.source+"/"); ok {
		// GitLab writes "<project>//<path>@<ref>".
		rest = strings.TrimPrefix(rest, "/")
		if at := strings.LastIndexByte(rest, '@'); at >= 0 {
			rest = rest[:at]
		}
		f.workflow = rest
	}
	return f
}

// SignerBuild returns the source repository URL and the workflow path a
// CI signer's certificate names (signerBuildFacts): for GitHub,
// "https://github.com/<owner>/<repo>" and ".github/workflows/<file>". A
// certificate without Fulcio's CI extensions names neither: "", "".
func SignerBuild(s sigstore.Signer) (repository, workflow string) {
	f := signerBuildFacts(s)
	return f.source, f.workflow
}

// statementBuildFacts is what a statement in a bundle signed by signer
// says about the build. Its builder is the predicate's
// (parseBuildFacts). Its source repository and workflow depend on the
// signer: for a keyless signer, only what its certificate certifies
// (signerBuildFacts), none when the certificate has no Fulcio source
// repository extension (an email identity, an older certificate), since
// the predicate is whatever the signer wrote and a CI run in any
// repository, or anyone with an email identity, could otherwise claim
// another's; for a key signer, the predicate's, as the rule trusts the
// key and what it signed. A PyPI publish attestation's predicate is empty,
// so its facts are the certificate's alone.
func statementBuildFacts(st *sigstore.Statement, signer sigstore.Signer) buildFacts {
	f := parseBuildFacts(st.PredicateType, st.Predicate)
	if signer.Kind == sigstore.SignerCertificate {
		cert := signerBuildFacts(signer)
		f.source, f.workflow = cert.source, cert.workflow
	}
	return f
}

// normalizeRepo returns a source repository URI as a rule compares it:
// without a "git+" scheme prefix, a "#fragment", an "@ref" after the host
// and a trailing "/" or ".git".
func normalizeRepo(s string) string {
	s = strings.TrimPrefix(s, "git+")
	s, _, _ = strings.Cut(s, "#")
	if _, rest, ok := strings.Cut(s, "://"); ok {
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			if j := strings.IndexByte(rest[i:], '@'); j >= 0 {
				s = s[:len(s)-len(rest)+i+j]
			}
		}
	}
	s = strings.TrimSuffix(s, "/")
	return strings.TrimSuffix(s, ".git")
}

// sameRepo reports whether two source repository URIs name the same
// repository: equal once normalized, ignoring case (GitHub and GitLab
// owner and repository names are case-insensitive).
func sameRepo(a, b string) bool {
	na := normalizeRepo(a)
	return na != "" && strings.EqualFold(na, normalizeRepo(b))
}
