package meta

import (
	"context"
	"strings"
	"testing"

	"github.com/stowhouse/stowhouse/internal/blob"
)

// The export snapshot's queries, answered by the fake server in text
// format, so the scans are checked without a database: every column type
// the iterators read, the nested arrays included. TestPostgresExport runs
// the same iterators against Postgres in CI.

// PostgreSQL type OIDs the export replies use, beside the fake's own.
const (
	oidBytea      = 17
	oidJSONB      = 3802
	oidTextArray  = 1009
	oidByteaArray = 1001
	oidInt8Array  = 1016
	oidTsArray    = 1185
)

const fakeTime = "2026-11-21 10:30:00.123456+00"

func hexDigest(s string) string { return `\x` + blob.Sum([]byte(s)).Hex() }

// exportReplies maps a fragment of each export query to its answer; bad
// replaces every digest with one byte, which no scan accepts.
func exportReplies(bad bool) map[string]pgReply {
	d := hexDigest
	if bad {
		d = func(string) string { return `\x01` }
	}
	sha1 := `\x` + strings.Repeat("01", 20)
	rule := []string{"rule", `{"type":"min-age"}`, "3", "admin", fakeTime, "admin", fakeTime, "f"}
	ruleCols, ruleOIDs := []string{"name", "spec", "version", "created_by", "created_at", "updated_by", "updated_at", "replicated"},
		[]uint32{oidText, oidJSONB, oidInt8, oidText, oidTimestamptz, oidText, oidTimestamptz, oidBool}
	row := func(cols []string, oids []uint32, vals ...[]string) pgReply {
		return pgReply{cols: cols, oids: oids, rows: vals, tag: "SELECT 1"}
	}
	return map[string]pgReply{
		"FROM gc_state":            row([]string{"install_id", "v", "seq"}, []uint32{oidText, oidInt8, oidInt8}, []string{"install-1", "14", "81"}),
		"FROM runtime_rules ORDER": row(ruleCols, ruleOIDs, rule),
		"FROM runtime_repositories ORDER": row(append(ruleCols[:3:3], "rule_refs", "created_by", "created_at", "updated_by", "updated_at", "replicated"),
			[]uint32{oidText, oidJSONB, oidInt8, oidTextArray, oidText, oidTimestamptz, oidText, oidTimestamptz, oidBool},
			[]string{"repo", `{"name":"repo"}`, "4", "{b,a}", "admin", fakeTime, "admin", fakeTime, "f"}),
		"FROM federation_rules ORDER": row(ruleCols[:7], ruleOIDs[:7], rule[:7]),
		"SELECT repo, name, version FROM hosted_versions": row([]string{"repo", "name", "version"}, []uint32{oidText, oidText, oidText},
			[]string{"h", "pkg", "1.0.0"}),
		"SELECT repo, name, digest FROM oci_manifests": row([]string{"repo", "name", "digest"}, []uint32{oidText, oidText, oidBytea},
			[]string{"o", "img", d("m")}),
		"SELECT DISTINCT repo, ecosystem": row([]string{"repo", "ecosystem", "name", "version"}, []uint32{oidText, oidText, oidText, oidText},
			[]string{"p", "npm", "lib", "1.0"}),
		"FROM attestations": row([]string{"id", "ecosystem", "name", "version", "artifact_digest", "predicate_type", "bundle_digest",
			"bundle_size", "source", "verified", "result", "trusted_root_id", "verified_at", "created_at"},
			[]uint32{oidInt8, oidText, oidText, oidText, oidText, oidText, oidBytea, oidInt8, oidText, oidBool, oidJSONB, oidText, oidTimestamptz, oidTimestamptz},
			[]string{"9", "npm", "pkg", "1.0.0", "sha256:" + strings.Repeat("a", 64), "p", d("bundle"), size(bad), "upload", "t", `{"ok":true}`, "root", fakeTime, fakeTime}),
		"FROM sboms s": row([]string{"ecosystem", "name", "version", "artifact_digest", "format", "spec_version", "document_name", "tool",
			"document_digest", "document_size", "components", "source", "created_at", "created_by", "encoding", "comps"},
			[]uint32{oidText, oidText, oidText, oidBytea, oidText, oidText, oidText, oidText, oidBytea, oidInt8, oidInt8, oidText,
				oidTimestamptz, oidText, oidText, oidJSONB},
			[]string{"npm", "pkg", "1.0.0", d("artifact"), "spdx", "2.3", "doc", "syft", d("sbom"), "7", "2", "upload", fakeTime, "ci", "",
				sbomJSON(bad)},
			[]string{"npm", "pkg", "1.0.0", d("artifact"), "spdx", "2.3", "doc", "syft", d("sbom-2"), "7", "0", "upload", fakeTime, "ci",
				"tag-value", pgNull}),
		"FROM hosted_names": row([]string{"repo", "name", "claimed_at", "claimed_by"}, []uint32{oidText, oidText, oidTimestamptz, oidText},
			[]string{"h", "pkg", fakeTime, "alice"}),
		"FROM hosted_versions v": row([]string{"repo", "name", "version", "metadata", "deprecated", "created_at", "created_by", "properties",
			"paths", "digests", "sizes", "types", "sha1s", "sha512s", "created", "creators"},
			[]uint32{oidText, oidText, oidText, oidJSONB, oidText, oidTimestamptz, oidText, oidJSONB,
				oidTextArray, oidByteaArray, oidInt8Array, oidTextArray, oidByteaArray, oidByteaArray, oidTsArray, oidTextArray},
			[]string{"h", "pkg", "1.0.0", `{"name":"pkg"}`, "", fakeTime, "alice", `{"build":"7"}`,
				"{a.tgz,b.tgz}", `{"\` + d("a") + `","\` + d("b") + `"}`, "{1,2}", "{t,t}", `{"\` + sha1 + `","\` + sha1 + `"}`, `{NULL,NULL}`,
				`{"` + fakeTime + `","` + fakeTime + `"}`, "{alice,alice}"},
			[]string{"h", "pkg", "2.0.0", `{}`, "old", fakeTime, "alice", pgNull, pgNull, pgNull, pgNull, pgNull, pgNull, pgNull, pgNull, pgNull}),
		"WHERE version IS NULL": row([]string{"repo", "path", "name", "version", "digest", "size", "content_type", "sha1", "sha512", "created_at", "created_by", "properties"},
			[]uint32{oidText, oidText, oidText, oidText, oidBytea, oidInt8, oidText, oidBytea, oidBytea, oidTimestamptz, oidText, oidJSONB},
			[]string{"g", "f.txt", "f.txt", pgNull, d("f"), "1", "text/plain", sha1, pgNull, fakeTime, "carol", `{"env":"ci"}`}),
		"FROM hosted_dist_tags": row([]string{"repo", "name", "tag", "version"}, []uint32{oidText, oidText, oidText, oidText},
			[]string{"h", "pkg", "latest", "1.0.0"}),
		"FROM oci_blob_links": row([]string{"repo", "name", "digest", "created_at", "created_by"}, []uint32{oidText, oidText, oidBytea, oidTimestamptz, oidText},
			[]string{"o", "img", d("layer"), fakeTime, "dave"}),
		"FROM oci_manifests m": row([]string{"repo", "name", "digest", "media_type", "artifact_type", "subject", "annotations", "size",
			"created_at", "created_by", "kinds", "children"},
			[]uint32{oidText, oidText, oidBytea, oidText, oidText, oidBytea, oidText, oidInt8, oidTimestamptz, oidText, oidTextArray, oidByteaArray},
			[]string{"o", "img", d("m"), "mt", "", d("s"), "", "1", fakeTime, "dave", "{blob}", `{"\` + d("layer") + `"}`}),
		"FROM oci_tags": row([]string{"repo", "name", "tag", "digest", "updated_at"}, []uint32{oidText, oidText, oidText, oidBytea, oidTimestamptz},
			[]string{"o", "img", "v1", d("m"), fakeTime}),
		"FROM promotions": row([]string{"id", "source_repo", "target_repo", "name", "version", "moved", "replaced", "files", "promoted_at", "promoted_by"},
			[]uint32{oidInt8, oidText, oidText, oidText, oidText, oidBool, oidBool, oidJSONB, oidTimestamptz, oidText},
			[]string{"5", "a", "b", "pkg", "1.0.0", "f", "f", promotionFiles(bad), fakeTime, "promoter"}),
		"FROM documents": row([]string{"repo", "key", "etag", "last_modified", "content_type", "fetched_at", "digest", "size"},
			[]uint32{oidText, oidText, oidBytea, oidBytea, oidBytea, oidTimestamptz, oidBytea, oidInt8},
			[]string{"p", "/k", `\x00ff`, `\x`, `\x`, fakeTime, d("doc"), "3"}),
		"FROM artifacts WHERE": row([]string{"repo", "ecosystem", "name", "version", "filename", "digest", "size", "upstream_url", "created_at"},
			[]uint32{oidText, oidText, oidText, oidText, oidText, oidBytea, oidInt8, oidText, oidTimestamptz},
			[]string{"p", "npm", "lib", "1.0", "lib.tgz", d("art"), "3", "https://x", fakeTime}),
		"FROM osv_feeds": row([]string{"ecosystem", "etag", "last_modified", "last_attempt", "last_success", "last_error", "records"},
			[]uint32{oidText, oidBytea, oidBytea, oidTimestamptz, oidTimestamptz, oidText, oidInt8},
			[]string{"npm", `\x65`, `\x`, fakeTime, pgNull, "", "1"}),
		"FROM osv_malicious": row([]string{"name", "id", "summary", "modified", "versions", "ranges"},
			[]uint32{oidText, oidText, oidText, oidTimestamptz, oidJSONB, oidJSONB},
			[]string{"evil", "MAL-1", "", pgNull, osvJSON(bad, `["1.0.0"]`), osvJSON(bad, `[]`)}),
	}
}

// sbomJSON is two aggregated components, or JSON that is not.
func sbomJSON(bad bool) string {
	if bad {
		return `{"not":"an array"}`
	}
	return `[["a","1","pkg:npm/a@1",["MIT"]],["b","","",[]]]`
}

// size is an int8 value, or text that is not one.
func size(bad bool) string {
	if bad {
		return "six"
	}
	return "6"
}

func promotionFiles(bad bool) string {
	if bad {
		return `[{"path":"p","sha256":"zz","size":1}]`
	}
	return `[{"path":"p","sha256":"` + strings.Repeat("a", 64) + `","size":1}]`
}

func osvJSON(bad bool, v string) string {
	if bad {
		return `{"not":"an array"}`
	}
	return v
}

// answerExport answers the export queries from replies, and every one
// with code when it is set.
func answerExport(f *fakePG, replies map[string]pgReply, code string) {
	f.answer = func(q string, _ int) (pgReply, bool) {
		// The more specific fragments first: the artifacts DISTINCT query
		// also contains "FROM artifacts WHERE".
		for _, frag := range []string{"SELECT DISTINCT repo, ecosystem", "FROM hosted_versions v", "WHERE version IS NULL", "FROM oci_manifests m"} {
			if strings.Contains(q, frag) {
				return withCode(replies[frag], code), true
			}
		}
		for frag, r := range replies {
			if strings.Contains(q, frag) {
				return withCode(r, code), true
			}
		}
		return pgReply{}, false
	}
}

func withCode(r pgReply, code string) pgReply {
	if code != "" {
		return pgReply{code: code}
	}
	return r
}

// TestFakeExportScans reads every iterator from the fake and checks the
// decoded rows.
func TestFakeExportScans(t *testing.T) {
	f := newFakePG(t)
	answerExport(f, exportReplies(false), "")
	e := collectExport(t, f.store(), nil)
	switch {
	case e.info.InstallID != "install-1" || e.info.SchemaMigration != 14 || e.info.ChangesSeq != 81:
		t.Errorf("info %+v", e.info)
	case len(e.rules) != 1 || len(e.federation) != 1 || len(e.repos) != 1 || e.repos[0].RuleRefs[0] != "a":
		t.Errorf("runtime rows %v %v %+v", e.rules, e.federation, e.repos)
	case len(e.versions) != 3 || e.versions[1].Version != blob.Sum([]byte("m")).String():
		t.Errorf("versions %+v", e.versions)
	case len(e.attestations) != 1 || e.attestations[0].ID != 0 || e.attestations[0].BundleDigest != blob.Sum([]byte("bundle")):
		t.Errorf("attestations %+v", e.attestations)
	case len(e.sboms) != 2 || e.sboms[0].DocumentDigest != blob.Sum([]byte("sbom")) || len(e.components[0]) != 2 ||
		e.sboms[0].Encoding != SBOMEncodingJSON || e.sboms[1].Encoding != SBOMEncodingTagValue ||
		e.components[0][0].Licences[0] != "MIT" || e.components[0][1].Licences != nil || len(e.components[1]) != 0 || e.components[1] == nil:
		t.Errorf("sboms %+v %+v", e.sboms, e.components)
	case len(e.versionsRows) != 2 || len(e.versionFiles[0]) != 2 || len(e.versionFiles[1]) != 0 ||
		e.versionsRows[0].Properties["build"] != "7" || e.versionsRows[1].Properties != nil:
		t.Errorf("hosted versions %+v %v", e.versionsRows, e.versionFiles)
	case len(e.files) != 1 || e.files[0].Digest != blob.Sum([]byte("f")) || e.files[0].SHA512 != nil || e.files[0].Properties["env"] != "ci":
		t.Errorf("hosted files %+v", e.files)
	case len(e.manifests) != 1 || e.manifests[0].Subject != blob.Sum([]byte("s")) || len(e.refs[0]) != 1:
		t.Errorf("manifests %+v %+v", e.manifests, e.refs)
	case len(e.links) != 1 || len(e.ociTags) != 1 || len(e.tags) != 1 || len(e.claims) != 1:
		t.Errorf("links %d tags %d dist-tags %d claims %d", len(e.links), len(e.ociTags), len(e.tags), len(e.claims))
	case len(e.promotions) != 1 || e.promotions[0].Files[0].Size != 1:
		t.Errorf("promotions %+v", e.promotions)
	case len(e.docs) != 1 || e.docs[0].ETag != "\x00\xff" || len(e.arts) != 1:
		t.Errorf("documents %+v artifacts %+v", e.docs, e.arts)
	case len(e.feeds) != 1 || e.feeds[0].ETag != "e" || !e.feeds[0].LastSuccess.IsZero() || len(e.malicious) != 1:
		t.Errorf("osv %+v %+v", e.feeds, e.malicious)
	}
}

// TestFakeExportErrors checks that a query error and an unscannable row
// fail each iterator, and that a failed begin fails the snapshot.
func TestFakeExportErrors(t *testing.T) {
	ctx := context.Background()
	for name, setup := range map[string]func(f *fakePG){
		"query error": func(f *fakePG) { answerExport(f, exportReplies(false), "42P01") },
		"bad rows":    func(f *fakePG) { answerExport(f, exportReplies(true), "") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakePG(t)
			setup(f)
			s := f.store()
			nop := func(any) error { return nil }
			iterators := map[string]func(ExportSnapshot) error{
				"Info":         func(x ExportSnapshot) error { _, err := x.Info(ctx); return err },
				"RuntimeRules": func(x ExportSnapshot) error { return x.RuntimeRules(ctx, func(r RuntimeRule) error { return nop(r) }) },
				"RuntimeRepositories": func(x ExportSnapshot) error {
					return x.RuntimeRepositories(ctx, func(r RuntimeRepository) error { return nop(r) })
				},
				"FederationRules": func(x ExportSnapshot) error {
					return x.FederationRules(ctx, func(r FederationRule) error { return nop(r) })
				},
				"Versions": func(x ExportSnapshot) error {
					return x.Versions(ctx, nil, true, func(v ExportVersion) error { return nop(v) })
				},
				"Attestations": func(x ExportSnapshot) error { return x.Attestations(ctx, func(a Attestation) error { return nop(a) }) },
				"SBOMs": func(x ExportSnapshot) error {
					return x.SBOMs(ctx, func(sb SBOM, _ []SBOMComponent) error { return nop(sb) })
				},
				"HostedClaims": func(x ExportSnapshot) error {
					return x.HostedClaims(ctx, nil, func(c HostedClaim) error { return nop(c) })
				},
				"HostedVersions": func(x ExportSnapshot) error {
					return x.HostedVersions(ctx, nil, func(v HostedVersion, _ []HostedFile) error { return nop(v) })
				},
				"HostedFiles": func(x ExportSnapshot) error {
					return x.HostedFiles(ctx, nil, func(h HostedFile) error { return nop(h) })
				},
				"HostedDistTags": func(x ExportSnapshot) error {
					return x.HostedDistTags(ctx, nil, func(d HostedDistTag) error { return nop(d) })
				},
				"OCIBlobLinks": func(x ExportSnapshot) error {
					return x.OCIBlobLinks(ctx, nil, func(l OCIBlobLink) error { return nop(l) })
				},
				"OCIManifests": func(x ExportSnapshot) error {
					return x.OCIManifests(ctx, nil, func(m OCIManifest, _ []OCIRef) error { return nop(m) })
				},
				"OCITags":    func(x ExportSnapshot) error { return x.OCITags(ctx, nil, func(o OCITag) error { return nop(o) }) },
				"Promotions": func(x ExportSnapshot) error { return x.Promotions(ctx, nil, func(p Promotion) error { return nop(p) }) },
				"Documents":  func(x ExportSnapshot) error { return x.Documents(ctx, nil, func(d Document) error { return nop(d) }) },
				"Artifacts":  func(x ExportSnapshot) error { return x.Artifacts(ctx, nil, func(a Artifact) error { return nop(a) }) },
				"FeedStates": func(x ExportSnapshot) error { return x.FeedStates(ctx, func(st FeedState) error { return nop(st) }) },
				"Malicious": func(x ExportSnapshot) error {
					return x.Malicious(ctx, "npm", func(r MaliciousRecord) error { return nop(r) })
				},
			}
			// Rows that only need text scan without a digest decode cleanly
			// even with bad digests.
			clean := map[string]bool{"Info": true, "RuntimeRules": true, "RuntimeRepositories": true, "FederationRules": true,
				"HostedClaims": true, "HostedDistTags": true, "FeedStates": true}
			for it, run := range iterators {
				err := s.ExportSnapshot(ctx, run)
				if name == "bad rows" && clean[it] {
					if err != nil {
						t.Errorf("%s: %v", it, err)
					}
					continue
				}
				if err == nil {
					t.Errorf("%s: no error", it)
				}
			}
		})
	}
	f := newFakePG(t)
	f.answer = func(q string, _ int) (pgReply, bool) {
		if strings.HasPrefix(strings.ToLower(q), "begin") {
			return pgReply{code: "57P01"}, true
		}
		return pgReply{}, false
	}
	if err := f.store().ExportSnapshot(ctx, func(ExportSnapshot) error { return nil }); err == nil {
		t.Error("snapshot whose begin failed succeeded")
	}
	f.answer = func(q string, _ int) (pgReply, bool) {
		if strings.EqualFold(q, "commit") {
			return pgReply{code: "40001"}, true
		}
		return pgReply{}, false
	}
	if err := f.store().ExportSnapshot(ctx, func(ExportSnapshot) error { return nil }); err == nil {
		t.Error("snapshot whose commit failed succeeded")
	}
}
