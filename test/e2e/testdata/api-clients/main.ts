// The program api_clients_test.go runs with the TypeScript client. main.go
// and main.py do and print the same.
import { createClient, type Schemas } from "@stowhouse/stowhouse-client";

declare const process: { env: { STOWHOUSE_URL: string; STOWHOUSE_TOKEN: string; NPM_VERSION: string } };

const api = createClient({ baseUrl: process.env.STOWHOUSE_URL, token: process.env.STOWHOUSE_TOKEN });

const spec: Schemas["RepositorySpec"] = { name: "made", format: "npm", type: "hosted" };
const created = await api.POST("/api/v1/repositories", { body: spec });
const first = created.response.headers.get("ETag")!;
console.log("create", created.response.status, created.data!.name, created.data!.config!.format);
const path = { name: "made" };
const replaced = await api.PUT("/api/v1/repositories/{name}", {
  params: { path, header: { "If-Match": first } },
  body: { ...spec, dry_run: true },
});
console.log("replace", replaced.response.status, replaced.data!.config!.dry_run);
const stale = await api.PUT("/api/v1/repositories/{name}", {
  params: { path, header: { "If-Match": first } },
  body: spec,
});
console.log("stale", stale.response.status, stale.error!.code);
const missing = await api.GET("/api/v1/repositories/{name}", { params: { path: { name: "missing" } } });
console.log("missing", missing.response.status, missing.error!.code);
const got = await api.GET("/api/v1/repositories/{name}", { params: { path } });
const repo = got.data as Schemas["Repository"];
console.log("get", got.response.status, repo.name, repo.config!.type);
const exported = await api.GET("/api/v1/export/repositories", { parseAs: "text" });
console.log("export", exported.response.status, exported.data!.includes("name: made"));
const deleted = await api.DELETE("/api/v1/repositories/{name}", {
  params: { path, header: { "If-Match": replaced.response.headers.get("ETag")! } },
});
console.log("delete", deleted.response.status);

for (const sort of ["name", "-name"] as const) {
  const names: string[] = [];
  for (let offset: number | undefined = 0; offset !== undefined; ) {
    const page: { data?: Schemas["SearchPage"] } = await api.GET("/api/v1/search", {
      params: { query: { q: "stowhouse", sort, limit: 1, offset } },
    });
    names.push(...page.data!.results.map((p) => p.name));
    offset = page.data!.next_offset;
  }
  console.log("search", sort, names.join(" "));
}
// @ts-expect-error The types know which orders there are.
const refused = await api.GET("/api/v1/search", { params: { query: { q: "stowhouse", sort: "size" } } });
console.log("bad sort", refused.response.status, (refused.error as Schemas["Error"]).field);

const npm = "@stowhouse/stowhouse-client";
for (const [repo, name] of [["npm", npm], ["go", "github.com/stowhouse/stowhouse/clients/go"]] as const) {
  const pkg = await api.GET("/api/v1/hosted/{repo}/packages/{name}/versions", { params: { path: { repo, name } } });
  console.log("versions", pkg.data!.package, pkg.data!.versions.length);
}
const stored = await api.PUT("/api/v1/hosted/{repo}/sboms/{name}/{version}", {
  params: { path: { repo: "npm", name: npm, version: process.env.NPM_VERSION } },
  headers: { "Content-Type": "application/vnd.cyclonedx+json" },
  body: { bomFormat: "CycloneDX", specVersion: "1.6", components: [{ type: "library", name: "openapi-fetch", version: "0.17.0" }] },
});
const found = await api.GET("/api/v1/components", { params: { query: { name: "openapi-fetch" } } });
const match = found.data!.components[0]!;
console.log("sbom", stored.response.ok, match.package, match.component.version);
