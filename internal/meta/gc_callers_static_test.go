package meta

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// guardedWrites are the Store methods whose rows reference a blob and so
// run the guard: each refuses a digest that has neither the writer's
// live pin nor a committed reference (ErrBlobUnpinned).
var guardedWrites = []string{
	"PutDocument", "PutArtifact", "PutAttestation", "PutHosted",
	"AppendOCIUpload", "PutOCIManifest", "LinkOCIBlob", "PromoteHosted", "PutSBOM",
}

// unpinnedWrites are the guarded writes outside this package that pass no
// pin of their own, each with the reference that proves its digest
// present. A new caller has to pass the pin its blob Put returned
// (blob.Info.Pin) or be added here with its proof.
var unpinnedWrites = map[string]string{
	"internal/upstream/document.go:revalidated:PutDocument(cached)":                  "a 304, or a HEAD naming the cached digest, rewrites the cached row, which references the digest",
	"internal/upstream/document.go:refreshDocument:PutDocument(neg)":                 "a not-found entry has no digest",
	"internal/upstream/seen.go:IndexDocument:PutArtifact(a)":                         "the document row Document wrote references doc.Digest",
	"internal/upstream/seen.go:Link:PutDocument(d)":                                  "the target is an index already in the artifact index (fetched, then passed policy)",
	"internal/hosted/hosted.go:Publish:PutHosted(p)":                                 "every file carries the pin of its Put (Stored.File copies Stored.Pin)",
	"internal/server/claims.go:PutHosted:PutHosted(p)":                               "passes the caller's publish through unchanged",
	"internal/server/claims.go:LinkOCIBlob:LinkOCIBlob(l)":                           "passes the caller's link through unchanged",
	"internal/server/claims.go:PutOCIManifest:PutOCIManifest(p)":                     "passes the caller's put through unchanged",
	"internal/bundle/import_apply.go:putVersion:PutHosted(pub)":                      "every file carries the pin import's ensureBlobs took with PinBlob before copying or finding its blob",
	"internal/bundle/import_apply.go:planGenericFile:PutHosted(pub)":                 "the file carries the pin import's ensureBlobs took with PinBlob before copying or finding its blob",
	"internal/bundle/import_apply.go:planTag:PutOCIManifest(meta.OCIManifestPut{…})": "points a tag at a manifest the image already holds: its oci_manifests row references the digest",
	"internal/promote/promote.go:commit:PromoteHosted(p)":                            "copies files the source's hosted_files rows reference, or, from a proxy's cache, its artifact index entries; PromoteHosted's guard proves each digest by those rows, under L(d), before a move deletes them",
}

// TestGuardedWritesPassPins checks every caller of a guarded write in the
// rest of the module (outside this package and testutil, tests left out):
// the row it writes must set Pin, or the call must be in unpinnedWrites.
// A new format's cache or publish path cannot skip the pin unnoticed; it
// would fail every write once GC runs, and only on a store with a pinner.
func TestGuardedWritesPassPins(t *testing.T) {
	root := filepath.Join("..", "..")
	seen := map[string]bool{}
	pinned := 0
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel := filepath.ToSlash(strings.TrimPrefix(p, root+string(filepath.Separator)))
			if d.IsDir() {
				if rel == "internal/meta" || strings.HasPrefix(rel, "internal/testutil") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					c, ok := n.(*ast.CallExpr)
					if !ok || !slices.Contains(guardedWrites, callName(c)) || len(c.Args) != 2 {
						return true
					}
					if setsPin(fn.Body, c.Args[1]) {
						pinned++
						return true
					}
					key := rel + ":" + fn.Name.Name + ":" + callName(c) + "(" + exprString(fset, c.Args[1]) + ")"
					seen[key] = true
					if _, ok := unpinnedWrites[key]; !ok {
						t.Errorf("%s: %s writes a blob reference without a pin; pass the pin of its Put, or list it in unpinnedWrites with the reference that proves the blob present",
							fset.Position(c.Pos()), key)
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for key := range unpinnedWrites {
		if !seen[key] {
			t.Errorf("unpinnedWrites lists %s, which no longer exists or now passes a pin", key)
		}
	}
	if pinned < 5 {
		t.Errorf("found %d pinned writes, want at least 5: the walk is not reading the callers", pinned)
	}
}

// setsPin reports whether arg, the row a guarded write is given, sets
// Pin: a composite literal with a Pin field, or a variable that body
// builds with one or assigns .Pin to.
func setsPin(body *ast.BlockStmt, arg ast.Expr) bool {
	if lit, ok := arg.(*ast.CompositeLit); ok {
		return litSetsPin(lit)
	}
	id, ok := arg.(*ast.Ident)
	if !ok {
		return false
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || found {
			return !found
		}
		for i, l := range as.Lhs {
			switch l := l.(type) {
			case *ast.Ident:
				if l.Name == id.Name && i < len(as.Rhs) {
					if lit, ok := as.Rhs[i].(*ast.CompositeLit); ok && litSetsPin(lit) {
						found = true
					}
				}
			case *ast.SelectorExpr:
				if x, ok := l.X.(*ast.Ident); ok && x.Name == id.Name && l.Sel.Name == "Pin" {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

func litSetsPin(lit *ast.CompositeLit) bool {
	for _, e := range lit.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Pin" {
				return true
			}
		}
	}
	return false
}

// exprString prints e for a key of unpinnedWrites, a composite literal
// as its type only.
func exprString(fset *token.FileSet, e ast.Expr) string {
	if lit, ok := e.(*ast.CompositeLit); ok {
		return exprString(fset, lit.Type) + "{…}"
	}
	var b strings.Builder
	if err := printer.Fprint(&b, fset, e); err != nil {
		return "?"
	}
	return b.String()
}
