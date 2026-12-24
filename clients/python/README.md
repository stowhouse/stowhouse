# stowhouse client for Python

A client of the [stowhouse](https://github.com/stowhouse/stowhouse) admin API
(`/api/v1`), generated from its OpenAPI document with
[openapi-python-client](https://github.com/openapi-generators/openapi-python-client).
Python 3.11 or later; synchronous and asyncio.

```python
import os

from stowhouse_client.client import AuthenticatedClient
from stowhouse_client.api.packages import search_packages
from stowhouse_client.models import SearchPage

client = AuthenticatedClient("https://stowhouse.example.com", token=os.environ["STOWHOUSE_TOKEN"])

res = search_packages.sync_detailed(client=client, q="widget", sort="-updated")
if not isinstance(res.parsed, SearchPage):
    raise RuntimeError(f"stowhouse answered {res.status_code}: {res.content!r}")
for p in res.parsed.results:
    print(p.repository, p.name, p.version)
```

The token goes with each request, over plain `http://` too: use an https URL.
There is no timeout unless you give one: `AuthenticatedClient(...,
timeout=httpx2.Timeout(30))`, with `import httpx2`.

An operation is a module of the package of its tag, with `sync`,
`sync_detailed`, `asyncio` and `asyncio_detailed`.

One operation is missing, the upload of an SBOM: the generator cannot choose
between its content types. Send it with the HTTP client underneath:

```python
client.get_httpx_client().put(
    "/api/v1/hosted/npm-internal/sboms/%40acme%2Fwidget/1.2.0",
    content=open("bom.json", "rb").read(),
    headers={"Content-Type": "application/vnd.cyclonedx+json"},
).raise_for_status()
```

Installing it, and which server a version goes with:
[docs/api-clients.md](https://github.com/stowhouse/stowhouse/blob/main/docs/api-clients.md).
