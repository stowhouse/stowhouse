// The program api_clients_test.go runs with the Go client. main.ts and
// main.py do and print the same.
package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"

	stowhouse "github.com/stowhouse/stowhouse/clients/go"
)

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func main() {
	ctx := context.Background()
	c, err := stowhouse.NewClientWithResponses(os.Getenv("STOWHOUSE_URL"),
		stowhouse.WithRequestEditorFn(stowhouse.BearerToken(os.Getenv("STOWHOUSE_TOKEN"))))
	check(err)

	spec := stowhouse.RepositorySpec{Name: "made", Format: "npm", Type: "hosted"}
	created, err := c.CreateRepositoryWithResponse(ctx, spec)
	check(err)
	first := created.HTTPResponse.Header.Get("ETag")
	fmt.Println("create", created.StatusCode(), created.JSON201.Name, created.JSON201.Config.Format)
	dry := true
	spec.DryRun = &dry
	replaced, err := c.ReplaceRepositoryWithResponse(ctx, "made", &stowhouse.ReplaceRepositoryParams{IfMatch: first}, spec)
	check(err)
	fmt.Println("replace", replaced.StatusCode(), *replaced.JSON200.Config.DryRun)
	spec.DryRun = nil
	stale, err := c.ReplaceRepositoryWithResponse(ctx, "made", &stowhouse.ReplaceRepositoryParams{IfMatch: first}, spec)
	check(err)
	fmt.Println("stale", stale.StatusCode(), stale.JSON412.Code)
	missing, err := c.GetRepositoryWithResponse(ctx, "missing")
	check(err)
	fmt.Println("missing", missing.StatusCode(), missing.JSON404.Code)
	got, err := c.GetRepositoryWithResponse(ctx, "made")
	check(err)
	repo, err := got.JSON200.AsRepository()
	check(err)
	fmt.Println("get", got.StatusCode(), repo.Name, repo.Config.Type)
	export, err := c.ExportRepositoriesWithResponse(ctx)
	check(err)
	fmt.Println("export", export.StatusCode(), strings.Contains(string(export.Body), "name: made"))
	deleted, err := c.DeleteRepositoryWithResponse(ctx, "made", &stowhouse.DeleteRepositoryParams{IfMatch: replaced.HTTPResponse.Header.Get("ETag")})
	check(err)
	fmt.Println("delete", deleted.StatusCode())

	q, limit := "stowhouse", int64(1)
	for _, sort := range []stowhouse.SearchPackagesParamsSort{stowhouse.SearchPackagesParamsSortName, stowhouse.SearchPackagesParamsSortMinusName} {
		var names []string
		var offset int64
		for {
			page, err := c.SearchPackagesWithResponse(ctx, &stowhouse.SearchPackagesParams{Q: &q, Sort: &sort, Limit: &limit, Offset: &offset})
			check(err)
			for _, p := range page.JSON200.Results {
				names = append(names, p.Name)
			}
			if page.JSON200.NextOffset == nil {
				break
			}
			offset = *page.JSON200.NextOffset
		}
		fmt.Println("search", sort, strings.Join(names, " "))
	}
	bad := stowhouse.SearchPackagesParamsSort("size")
	refused, err := c.SearchPackagesWithResponse(ctx, &stowhouse.SearchPackagesParams{Q: &q, Sort: &bad})
	check(err)
	fmt.Println("bad sort", refused.StatusCode(), *refused.JSON400.Field)

	const npm, module = "@stowhouse/stowhouse-client", "github.com/stowhouse/stowhouse/clients/go"
	for _, p := range [][2]string{{"npm", npm}, {"go", module}} {
		pkg, err := c.ListHostedVersionsWithResponse(ctx, p[0], p[1])
		check(err)
		fmt.Println("versions", pkg.JSON200.Package, len(pkg.JSON200.Versions))
	}
	sbom := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"openapi-fetch","version":"0.17.0"}]}`)
	stored, err := c.PutSBOMWithBodyWithResponse(ctx, "npm", npm, os.Getenv("NPM_VERSION"), "application/vnd.cyclonedx+json", bytes.NewReader(sbom))
	check(err)
	name := "openapi-fetch"
	found, err := c.SearchComponentsWithResponse(ctx, &stowhouse.SearchComponentsParams{Name: &name})
	check(err)
	fmt.Println("sbom", stored.StatusCode() < 300, found.JSON200.Components[0].Package, *found.JSON200.Components[0].Component.Version)
}
