#!/bin/sh
# Turns a CI platform's OIDC token into client configuration for stowhouse.
# The GitHub action, the GitLab component and the Jenkins step all run this
# file: the last two carry a copy, which integrations_test.go keeps equal.
#
# Everything comes in through the environment and is checked before use:
#   STOWHOUSE_DIR        directory to create for the files (it must not exist)
#   STOWHOUSE_URL        the server's base URL, https (http for loopback only)
#   STOWHOUSE_ID_TOKEN   the platform's OIDC token
#   STOWHOUSE_EXCHANGE   true: trade it for a stowhouse token; false: use it
#   STOWHOUSE_NPM        npm repositories; the first is the default registry
#   STOWHOUSE_PYPI       the PyPI repository to install from
#   STOWHOUSE_GO         go repositories, in GOPROXY order
#   STOWHOUSE_CARGO      cargo repositories, each a registry of its name
#   STOWHOUSE_MAVEN      the Maven repository, as the mirror of everything
#   STOWHOUSE_OCI        true: log docker, crane, oras and helm in
#
# It writes, readable by this user only:
#   env         NAME=value lines to export; no secrets
#   token-env   names of variables to set to the token, one a line
#   token       the token
#   npmrc, netrc, settings.xml, docker/config.json   as asked for
#
# It prints no token, and names a refused setting without its value. The
# files are built from the settings above rather than read from the admin
# API's client-config, which needs the viewer scope: that is every
# repository, and a rule with it may have no paths.
set -euf
{ set +x; } 2>/dev/null
LC_ALL=C
export LC_ALL
umask 077

die() {
  printf 'stowhouse: %s\n' "$1" >&2
  exit 1
}
nl='
'

# The URL. The characters allowed have no meaning in a shell, XML, JSON, an
# .npmrc or a netrc file, and leave out '@', so a host is what it looks like.
url=${STOWHOUSE_URL:-}
url=${url%/}
case $url in
  *[!A-Za-z0-9._~:/%-]*) die 'the URL has a character that is not allowed' ;;
  https://*) scheme=https default_port=443 ;;
  http://*) scheme=http default_port=80 ;;
  *) die 'the URL must start with https://' ;;
esac
rest=${url#*://}
authority=${rest%%/*}
path=${rest#"$authority"}
host=$(printf '%s' "${authority%%:*}" | tr '[:upper:]' '[:lower:]')
port=
case $authority in
  *:*) port=${authority#*:} ;;
esac
case $port in
  *[!0-9]*) die 'the URL has a bad port' ;;
esac
[ -n "$host" ] || die 'the URL has no host'
if [ "$scheme" = http ]; then
  case $host in
    localhost | 127.0.0.1) ;;
    *) die 'the URL must be https: over http the token could be read on the way' ;;
  esac
fi

# names <setting> <value> <most>: checks a list of repository names.
names() {
  count=0
  for n in $2; do
    case $n in
      [!a-z0-9]* | *[!a-z0-9._-]*) die "$1: not a repository name" ;;
    esac
    count=$((count + 1))
  done
  [ "$count" -le "$3" ] || die "$1: takes one repository"
}
npm=${STOWHOUSE_NPM:-} pypi=${STOWHOUSE_PYPI:-} go=${STOWHOUSE_GO:-}
cargo=${STOWHOUSE_CARGO:-} maven=${STOWHOUSE_MAVEN:-}
names npm "$npm" 100
names pypi "$pypi" 1
names go "$go" 100
names cargo "$cargo" 100
names maven "$maven" 1
# Maven before 3.9 ignores MAVEN_ARGS without a word, and would fetch from
# Maven Central instead of the server.
if [ -n "$maven" ] && command -v mvn >/dev/null; then
  version=$(mvn --version 2>/dev/null | sed -n 's/.*Apache Maven \([0-9]*\.[0-9]*\).*/\1/p')
  case $version in
    [012].* | 3.[0-8]) die "maven: needs Maven 3.9 or later, and mvn is $version, which would not use the server" ;;
    '') printf 'stowhouse: mvn did not tell its version; before 3.9 it does not use the server\n' >&2 ;;
  esac
fi
case ${STOWHOUSE_OCI:-false} in
  true | false) ;;
  *) die 'oci: must be true or false' ;;
esac

token=${STOWHOUSE_ID_TOKEN:-}
[ -n "$token" ] || die 'there is no OIDC token'
case $token in
  *[!A-Za-z0-9._-]*) die 'the OIDC token is not a JWT' ;;
esac

dir=${STOWHOUSE_DIR:?}
case $dir in
  *"$nl"*) die 'the directory name has a line break' ;;
esac

case ${STOWHOUSE_EXCHANGE:-true} in
  false) ;;
  true)
    command -v curl >/dev/null || die 'curl is needed, 7.55 or later'
    # The header goes through a pipe, so the token is in no argument list.
    # curl follows no redirect, which would take the token elsewhere.
    reply=$(printf 'Authorization: Bearer %s\n' "$token" |
      curl -sS --proto "=$scheme" --max-time 30 --retry 2 -X POST -H @- \
        -w '\n%{http_code}' "$url/auth/workload-token") || die 'the token exchange got no answer'
    case ${reply##*"$nl"} in
      200) ;;
      401) die 'the server does not accept the OIDC token (401): check the issuer, audience and max_token_lifetime of the auth.federation rule; its log has the reason' ;;
      403) die "no auth.federation rule matches the OIDC token's claims (403)" ;;
      404) die 'no token exchange at this URL (404): set auth.token_exchange.key_file on the server and route /auth/workload-token, or turn exchange off here' ;;
      429) die 'the server refuses this client for now, after too many failures or requests (429)' ;;
      *) die "the token exchange was answered ${reply##*"$nl"}" ;;
    esac
    token=$(printf '%s' "$reply" | tr -d '\n' | sed -n 's/.*"token": *"\(stwx_[A-Za-z0-9._-]*\)".*/\1/p')
    [ -n "$token" ] || die 'the token exchange answered no token'
    ;;
  *) die 'exchange: must be true or false' ;;
esac

mkdir -p -- "$(dirname -- "$dir")"
mkdir -- "$dir" || die 'the directory exists already'
trap 'rm -rf -- "$dir"' EXIT
printf '%s\n' "$token" >"$dir/token"

setenv() {
  case $2 in
    *"$nl"*) die "$1 has a line break" ;;
  esac
  printf '%s=%s\n' "$1" "$2" >>"$dir/env"
}
setenv STOWHOUSE_URL "$url"
echo STOWHOUSE_TOKEN >"$dir/token-env"
repo=$url/repository

if [ -n "$npm" ]; then
  # npm finds the token under the registry's URL as a URL parser prints it:
  # the host in lower case, without the scheme's own port.
  key=//$host
  [ -z "$port" ] || [ "$port" = "$default_port" ] || key=$key:$port
  first=true
  for n in $npm; do
    [ "$first" = false ] || printf 'registry=%s/%s/\n' "$repo" "$n"
    first=false
    # shellcheck disable=SC2016 # npm expands the variable.
    printf '%s%s/repository/%s/:_authToken=${STOWHOUSE_TOKEN}\n' "$key" "$path" "$n"
  done >"$dir/npmrc"
  setenv NPM_CONFIG_USERCONFIG "$dir/npmrc"
fi

if [ -n "$pypi$go" ]; then
  # pip and uv look the host up without its port, go with it.
  printf 'machine %s login token password %s\n' "$host" "$token" >"$dir/netrc"
  [ -z "$port" ] || printf 'machine %s login token password %s\n' "$authority" "$token" >>"$dir/netrc"
  setenv NETRC "$dir/netrc"
fi

for n in $pypi; do
  setenv PIP_INDEX_URL "$repo/$n/simple/"
  setenv UV_DEFAULT_INDEX "$repo/$n/simple/"
done

if [ -n "$go" ]; then
  proxies=
  for n in $go; do
    proxies=${proxies:+$proxies,}$repo/$n
  done
  setenv GOPROXY "$proxies"
fi

for n in $cargo; do
  # cargo reads registries.<name> from these; "-" and "." are "_" in them.
  var=CARGO_REGISTRIES_$(printf '%s' "$n" | tr 'a-z.-' 'A-Z__')
  setenv "${var}_INDEX" "sparse+$repo/$n/"
  echo "${var}_TOKEN" >>"$dir/token-env"
done
[ -z "$cargo" ] || setenv CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS cargo:token

for n in $maven; do
  case $dir in
    *[[:space:]]*) die 'maven: the directory name has a space, which MAVEN_ARGS cannot hold' ;;
  esac
  cat >"$dir/settings.xml" <<XML
<settings>
  <mirrors>
    <mirror>
      <id>stowhouse</id>
      <mirrorOf>*</mirrorOf>
      <url>$repo/$n</url>
    </mirror>
  </mirrors>
  <servers>
    <server>
      <id>stowhouse</id>
      <username>token</username>
      <password>\${env.STOWHOUSE_TOKEN}</password>
    </server>
  </servers>
</settings>
XML
  setenv MAVEN_ARGS "--settings $dir/settings.xml${MAVEN_ARGS:+ $MAVEN_ARGS}"
done

if [ "${STOWHOUSE_OCI:-false}" = true ]; then
  # A name with no dot and no port is a Docker Hub namespace to the clients.
  registry=$authority
  case $registry in
    localhost | *[.:]*) ;;
    *) registry=$registry:$default_port ;;
  esac
  mkdir -- "$dir/docker"
  printf '{"auths":{"%s":{"auth":"%s"}}}\n' "$registry" \
    "$(printf 'token:%s' "$token" | base64 | tr -d '\n')" >"$dir/docker/config.json"
  setenv DOCKER_CONFIG "$dir/docker"
fi

trap - EXIT
printf 'stowhouse: configured for %s\n' "$url"
