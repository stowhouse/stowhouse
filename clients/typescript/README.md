# stowhouse client for TypeScript and JavaScript

A client of the [stowhouse](https://github.com/stowhouse/stowhouse) admin API
(`/api/v1`): types generated from its OpenAPI document with
[openapi-typescript](https://openapi-ts.dev), over
[openapi-fetch](https://openapi-ts.dev/openapi-fetch/), a small wrapper of
`fetch`. ES module, Node.js 20 or later.

```ts
import { createClient, type Schemas } from "@stowhouse/stowhouse-client";

const api = createClient({
  baseUrl: "https://stowhouse.example.com",
  token: process.env.STOWHOUSE_TOKEN,
});

const { data, error, response } = await api.GET("/api/v1/search", {
  params: { query: { q: "widget", sort: "-updated" } },
});
if (error) {
  throw new Error(`stowhouse answered ${response.status}: ${error.error}`);
}
for (const p of data.results) {
  console.log(p.repository, p.name, p.version);
}
```

The token goes with each request, over plain `http://` too: use an https URL.
The client sets no timeout of its own: pass `signal: AbortSignal.timeout(30_000)`
beside `params` to end a request that takes longer.

An answer that is not JSON (an export, a CSV) needs `parseAs: "text"`, and a
body that is not JSON (an SBOM as XML) `bodySerializer: (b) => b` with its
`Content-Type` in `headers`.

Installing it, and which server a version goes with:
[docs/api-clients.md](https://github.com/stowhouse/stowhouse/blob/main/docs/api-clients.md).
