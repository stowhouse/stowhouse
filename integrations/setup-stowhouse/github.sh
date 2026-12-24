#!/bin/sh
# The GitHub Actions side of setup.sh: gets the job's ID token, masks every
# token before a later command could print it, and hands the settings to the
# steps that follow. Inputs arrive in the environment (see action.yml).
set -eu
{ set +x; } 2>/dev/null
umask 077

die() {
  printf '::error::stowhouse: %s\n' "$1"
  exit 1
}

[ "${RUNNER_OS:-}" != Windows ] || die 'Windows runners are not supported'
command -v curl >/dev/null || die 'curl is needed, 7.55 or later'
if [ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] || [ -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]; then
  die 'no ID token to ask for: the job needs "permissions: id-token: write", which a pull request from a fork never gets'
fi

audience=${STOWHOUSE_AUDIENCE:-${STOWHOUSE_URL%/}}
case $audience in
  '' | *[!A-Za-z0-9._~:/-]*) die 'the audience is empty or has a character that is not allowed' ;;
esac

reply=$(printf 'Authorization: Bearer %s\n' "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" |
  curl -sSf --max-time 30 --retry 2 -H @- "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$audience") ||
  die 'GitHub gave no ID token'
STOWHOUSE_ID_TOKEN=$(printf '%s' "$reply" | tr -d '\n' | sed -n 's/.*"value": *"\([A-Za-z0-9._-]*\)".*/\1/p')
[ -n "$STOWHOUSE_ID_TOKEN" ] || die 'GitHub answered no ID token'
printf '::add-mask::%s\n' "$STOWHOUSE_ID_TOKEN"

# The runner empties RUNNER_TEMP when the job ends; a composite action has
# no step of its own that runs then.
STOWHOUSE_DIR=$(mktemp -d "$RUNNER_TEMP/stowhouse.XXXXXX")/config
export STOWHOUSE_ID_TOKEN STOWHOUSE_DIR
sh "$GITHUB_ACTION_PATH/setup.sh"

token=$(cat "$STOWHOUSE_DIR/token")
printf '::add-mask::%s\n' "$token"
# As docker/config.json holds it.
printf '::add-mask::%s\n' "$(printf 'token:%s' "$token" | base64 | tr -d '\n')"

cat "$STOWHOUSE_DIR/env" >>"$GITHUB_ENV"
while IFS= read -r name; do
  printf '%s=%s\n' "$name" "$token"
done <"$STOWHOUSE_DIR/token-env" >>"$GITHUB_ENV"
