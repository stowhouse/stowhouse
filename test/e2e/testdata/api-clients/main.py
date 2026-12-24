# The program api_clients_test.go runs with the Python client. main.go and
# main.ts do and print the same.
import asyncio
import os
from urllib.parse import quote

from stowhouse_client.api.hosted import list_hosted_versions
from stowhouse_client.api.packages import search_components, search_packages
from stowhouse_client.api.repositories import (
    create_repository,
    delete_repository,
    export_repositories,
    get_repository,
    replace_repository,
)
from stowhouse_client.client import AuthenticatedClient
from stowhouse_client.models import RepositorySpec
from stowhouse_client.types import UNSET


def show(*values):
    print(*(str(v).lower() if isinstance(v, bool) else v for v in values))


client = AuthenticatedClient(os.environ["STOWHOUSE_URL"], token=os.environ["STOWHOUSE_TOKEN"])

spec = RepositorySpec(name="made", format_="npm", type_="hosted")
created = create_repository.sync_detailed(client=client, body=spec)
first = created.headers["ETag"]
show("create", int(created.status_code), created.parsed.name, created.parsed.config.format_)
spec.dry_run = True
replaced = replace_repository.sync_detailed("made", client=client, body=spec, if_match=first)
show("replace", int(replaced.status_code), replaced.parsed.config.dry_run)
spec.dry_run = None
stale = replace_repository.sync_detailed("made", client=client, body=spec, if_match=first)
show("stale", int(stale.status_code), stale.parsed.code)
missing = get_repository.sync_detailed("missing", client=client)
show("missing", int(missing.status_code), missing.parsed.code)
got = asyncio.run(get_repository.asyncio_detailed("made", client=client))
show("get", int(got.status_code), got.parsed.name, got.parsed.config.type_)
exported = export_repositories.sync_detailed(client=client)
show("export", int(exported.status_code), "name: made" in exported.parsed)
deleted = delete_repository.sync_detailed("made", client=client, if_match=replaced.headers["ETag"])
show("delete", int(deleted.status_code))

for sort in ("name", "-name"):
    names, offset = [], 0
    while offset is not UNSET:
        page = search_packages.sync(client=client, q="stowhouse", sort=sort, limit=1, offset=offset)
        names += [p.name for p in page.results]
        offset = page.next_offset
    show("search", sort, *names)
refused = search_packages.sync_detailed(client=client, q="stowhouse", sort="size")
show("bad sort", int(refused.status_code), refused.parsed.field)

NPM = "@stowhouse/stowhouse-client"
for repo, name in (("npm", NPM), ("go", "github.com/stowhouse/stowhouse/clients/go")):
    pkg = list_hosted_versions.sync(repo, name, client=client)
    show("versions", pkg.package, len(pkg.versions))
# The generated client has no upload of an SBOM; its README shows this.
stored = client.get_httpx_client().put(
    f"/api/v1/hosted/npm/sboms/{quote(NPM, safe='')}/{os.environ['NPM_VERSION']}",
    json={
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"type": "library", "name": "openapi-fetch", "version": "0.17.0"}],
    },
    headers={"Content-Type": "application/vnd.cyclonedx+json"},
)
found = search_components.sync(client=client, name="openapi-fetch")
show("sbom", stored.is_success, found.components[0].package, found.components[0].component.version)
