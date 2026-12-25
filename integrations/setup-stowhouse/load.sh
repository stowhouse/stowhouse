# Signs the commands that follow in to stowhouse, on a CI platform that has
# no integration of its own (CircleCI, Buildkite, Bitbucket Pipelines, Azure
# Pipelines; docs/ci.md). Source it, do not run it:
#
#   STOWHOUSE_SETUP=ci/stowhouse/setup.sh      # a copy of setup.sh, beside this file
#   STOWHOUSE_URL=https://stowhouse.example.com
#   STOWHOUSE_ID_TOKEN=...                     # the platform's OIDC token
#   STOWHOUSE_NPM="npm-all npm-internal"       # and the other settings of setup.sh
#   . ci/stowhouse/load.sh
#
# It runs setup.sh, which writes the clients' files into a new private
# directory, and exports what setup.sh says to: STOWHOUSE_TOKEN,
# STOWHOUSE_URL and the clients' variables. They last as long as this
# shell, so the commands that need them belong in the same step. The
# directory is $STOWHOUSE_DIR, below a directory mktemp made: remove that
# one when the job ends if the platform keeps its workspace.
#
# STOWHOUSE_EXCHANGE defaults to false here: the platform's token is used
# as it is. No platform this file is for can mask an exchanged token.
# It prints no token, and turns command tracing (set -x) off for the rest
# of the shell, since tracing would print the variables it exports. If it
# fails it returns 1 with no token exported.
{ set +x; } 2>/dev/null
if [ -z "${STOWHOUSE_SETUP:-}" ] || [ ! -f "$STOWHOUSE_SETUP" ]; then
  echo 'stowhouse: set STOWHOUSE_SETUP to the path of setup.sh' >&2
  return 1
fi
stowhouse_tmp=$(umask 077 && mktemp -d "${TMPDIR:-/tmp}/stowhouse.XXXXXX") || return 1
STOWHOUSE_DIR=$stowhouse_tmp/config
STOWHOUSE_EXCHANGE=${STOWHOUSE_EXCHANGE:-false}
export STOWHOUSE_DIR STOWHOUSE_EXCHANGE STOWHOUSE_URL STOWHOUSE_ID_TOKEN
export STOWHOUSE_NPM STOWHOUSE_PYPI STOWHOUSE_GO STOWHOUSE_CARGO STOWHOUSE_MAVEN STOWHOUSE_OCI
if ! sh "$STOWHOUSE_SETUP"; then
  # What setup.sh wrote before it failed stays in the private directory,
  # which only this user can read; nothing is exported from it.
  unset stowhouse_tmp STOWHOUSE_DIR STOWHOUSE_ID_TOKEN
  return 1
fi
while IFS= read -r stowhouse_line; do
  export "${stowhouse_line?}"
done <"$STOWHOUSE_DIR/env"
while IFS= read -r stowhouse_line; do
  export "$stowhouse_line=$(cat "$STOWHOUSE_DIR/token")"
done <"$STOWHOUSE_DIR/token-env"
unset stowhouse_line stowhouse_tmp STOWHOUSE_ID_TOKEN
