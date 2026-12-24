# Packages and Docker Compose

Each release has deb and rpm packages for amd64 and arm64 that install the
stowhouse binary and a systemd service. A compose file starts stowhouse with
its own PostgreSQL for a first look. [operations.md](operations.md) covers how
a node behaves at run time. On Kubernetes, use the [Helm chart](helm.md).

## Install

You need a systemd distribution and a PostgreSQL database
([PostgreSQL](operations.md#postgresql)).

1. Download the package, `checksums.txt` and `checksums.txt.sigstore.json` from
   the release, and verify them as the [README](../README.md#releases) shows.
   The packages are not in an apt or dnf repository.

2. Install it. This starts nothing.

   ```sh
   sudo apt install ./stowhouse_<version>_linux_amd64.deb   # Debian, Ubuntu
   sudo dnf install ./stowhouse_<version>_linux_amd64.rpm   # Fedora, RHEL and their kin
   ```

3. Set the database connection string in `/etc/stowhouse/stowhouse.env`:

   ```sh
   sudoedit /etc/stowhouse/stowhouse.env   # STOWHOUSE_POSTGRES_DSN=postgres://...
   ```

4. Make a token. The first line is the token, shown once. Put the second
   line, its sha256, in `/etc/stowhouse/tokens.yaml`:

   ```sh
   stowhouse token new
   sudoedit /etc/stowhouse/tokens.yaml
   ```

5. Review `/etc/stowhouse/stowhouse.yaml`, validate it and start the service:

   ```sh
   sudo -u stowhouse stowhouse check-config -config /etc/stowhouse/stowhouse.yaml
   sudo systemctl enable --now stowhouse
   curl http://127.0.0.1:8080/readyz   # 503 until the first OSV sync is done
   ```

The packaged configuration proxies npm and PyPI and listens on loopback only.
To serve a network, put a TLS reverse proxy in front
([nginx and Caddy](operations.md#a-proxy-on-a-bare-host)) or give stowhouse a
certificate ([TLS](operations.md#tls)), and set `server.base_url`.

| Path | What it is | Owner and mode |
| --- | --- | --- |
| `/etc/stowhouse/stowhouse.yaml` | The configuration. | `root:stowhouse` 0640 |
| `/etc/stowhouse/tokens.yaml` | Token digests, read again when it changes. | `root:stowhouse` 0640 |
| `/etc/stowhouse/stowhouse.env` | Secrets, as environment variables. Only systemd reads it. | `root:root` 0600 |
| `/var/lib/stowhouse` | Blobs. Made at the first start. | `stowhouse` 0750 |
| `/var/cache/stowhouse` | For a scanner's database. Made at the first start. | `stowhouse` 0750 |
| `/usr/share/doc/stowhouse/stowhouse.example.yaml` | Every setting and its default. | |

A command that needs the database, such as `stowhouse gc`, needs the same user
and variables as the service:

```sh
sudo systemd-run --pipe --wait -p User=stowhouse -p EnvironmentFile=/etc/stowhouse/stowhouse.env \
  stowhouse gc -config /etc/stowhouse/stowhouse.yaml
```

## The service

The unit runs as the system user `stowhouse` with no capabilities. The file
system is read-only to it except the two directories above and a private `/tmp`
and `/var/tmp`, and home directories are hidden. Change it with a drop-in
(`sudo systemctl edit stowhouse`), not by editing the unit, which an upgrade
replaces:

- **Another blob directory**: `ReadWritePaths=/srv/stowhouse`, a directory the
  `stowhouse` user owns.
- **A long `server.shutdown_drain_delay`**: set `TimeoutStopSec` to at least the
  delay plus 25 s. It is 90 s.

**Scanners** ([Vulnerability rescans](operations.md#vulnerability-rescans))
keep their sandbox under the unit: its system call filter allows Landlock. Set
`scan.sandbox: required` where the kernel has it. Install the scanner outside
`/home`, and give it a database directory that exists before the first scan:

```sh
sudo systemctl start stowhouse   # makes /var/cache/stowhouse
sudo -u stowhouse mkdir /var/cache/stowhouse/trivy
echo 'TRIVY_CACHE_DIR=/var/cache/stowhouse/trivy' | sudo tee -a /etc/stowhouse/stowhouse.env >/dev/null
```

## Upgrade and removal

Read [Upgrades](operations.md#upgrades) and back up the database first:
migrations run when the new version starts, and an older binary then refuses
the database. Install the new package as above. If the service is running, the
package restarts it, but only when the new version accepts
`/etc/stowhouse/stowhouse.yaml`; otherwise the old process keeps running and
the package says so. A stopped service stays stopped.

An edited file in `/etc/stowhouse` is never overwritten. When the packaged copy
changed too, dpkg asks (and keeps yours by default), and rpm puts the new one
beside it as `.rpmnew`.

Removing the package stops and disables the service. The blobs, the database
and the `stowhouse` user are always kept, also by `apt purge`. `apt remove`
keeps the configuration and `apt purge` deletes it, which is what purge means
in Debian; rpm keeps edited files as `.rpmsave`.

## Docker Compose

[examples/docker-compose.yaml](../examples/docker-compose.yaml) runs stowhouse
and PostgreSQL 18 on one machine. It serves plain HTTP on
`http://localhost:8080`, on loopback only, and publishes no database port.
Images are pinned by digest. It needs Docker Compose 2.23.1 or later. From a
checkout of this repository:

```sh
image=ghcr.io/stowhouse/stowhouse:0.10.0
set -- $(docker run --rm "$image" token new)   # the token, then its sha256
(umask 077; printf 'POSTGRES_PASSWORD=%s\nSTOWHOUSE_TOKEN_SHA256=%s\n' \
  "$(openssl rand -hex 32)" "$2" > examples/.env)
echo "$1"   # your token, shown once: keep it
docker compose -f examples/docker-compose.yaml up -d
curl http://localhost:8080/readyz   # 503 until the first OSV sync is done
```

There is no default password: without `examples/.env` compose refuses to
start. PostgreSQL has a health check that stowhouse waits for. stowhouse has
none, because its image holds no shell or HTTP client to run one: watch
`/readyz` instead. The README shows how to
[point clients at it](../README.md#quickstart).

`docker compose -f examples/docker-compose.yaml down` keeps the data; `down -v`
deletes it. PostgreSQL reads the password only when it creates its data, so
keep `examples/.env` as long as the volume. To move to another stowhouse
release, change the tag and the digest in the file, and check the image with
`cosign verify` first ([helm.md](helm.md#image-digest)).
